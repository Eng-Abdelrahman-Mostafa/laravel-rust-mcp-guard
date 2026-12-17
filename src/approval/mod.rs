//! Dangerous calls wait for the user's approval in the application.
//!
//! A call that needs approval is stored with its arguments encrypted and hashed, the user is
//! notified (an `mcp_notifications` row, a broadcast on `private-mcp.approvals.{user id}` and the
//! application's [`ApprovalNotifier`]), and the client gets a pending answer. When the user
//! approves in the app, the call runs once, on the server, with the token and permissions checked
//! again. The client learns the result through a task, a URL elicitation retry or the
//! `get_approval_status` tool.

pub mod routes;
pub mod store;

use std::sync::Arc;
use std::time::Instant;

use futures::FutureExt;
use futures::future::BoxFuture;
use serde_json::{Map, Value, json};

use crate::audit::Recorder;
use crate::context::ClientInfo;
use crate::db::{iso, now};
use crate::dispatch::{Call, Retry, error_result, open_state, run_handler, seal_state};
use crate::error::ToolError;
use crate::protocol::{CallToolResult, RpcError};
use crate::service::Mcp;
use crate::tool::Tool;

pub use store::{Approval, ApprovalStore, NotificationStore, Status, StoredNotification};

/// Tells the application about a new approval, for example with a mail or a push notification
/// through its own notification classes. The package already stores an in-app notification and
/// broadcasts the event; this hook is for anything else.
pub trait ApprovalNotifier: Send + Sync + 'static {
    /// A call waits for `approval.user_id`'s decision. `url` is the page that shows it.
    fn approval_requested<'a>(
        &'a self,
        approval: &'a Approval,
        url: &'a str,
    ) -> BoxFuture<'a, laravel::Result<()>>;
}

struct FnNotifier<F>(F);

impl<F, Fut> ApprovalNotifier for FnNotifier<F>
where
    F: Fn(Approval, String) -> Fut + Send + Sync + 'static,
    Fut: std::future::Future<Output = laravel::Result<()>> + Send + 'static,
{
    fn approval_requested<'a>(
        &'a self,
        approval: &'a Approval,
        url: &'a str,
    ) -> BoxFuture<'a, laravel::Result<()>> {
        Box::pin((self.0)(approval.clone(), url.to_owned()))
    }
}

/// A notifier from a closure.
pub fn notifier_fn<F, Fut>(function: F) -> Arc<dyn ApprovalNotifier>
where
    F: Fn(Approval, String) -> Fut + Send + Sync + 'static,
    Fut: std::future::Future<Output = laravel::Result<()>> + Send + 'static,
{
    Arc::new(FnNotifier(function))
}

/// The page that shows an approval.
#[must_use]
pub fn approval_url(service: &Mcp, base_url: &str, id: &str) -> String {
    match &service.config.approval_url {
        Some(template) => {
            let url = template.replace("{id}", id);
            if url.starts_with('/') {
                format!("{base_url}{url}")
            } else {
                url
            }
        }
        None => format!("{base_url}{}/approvals/{id}", service.config.prefix()),
    }
}

/// The broadcast channel of a user's approvals (without the `private-` prefix).
#[must_use]
pub fn channel_name(user_id: &str) -> String {
    format!("mcp.approvals.{user_id}")
}

/// What the dispatcher answers for a call that needs approval.
pub(crate) struct GateAnswer {
    pub(crate) value: Value,
    pub(crate) status: &'static str,
    pub(crate) approval_id: String,
    pub(crate) result: Option<Value>,
}

fn summary(tool: &Tool, redacted: &Value) -> String {
    let mut text = match &tool.title {
        Some(title) => format!("{title} ({})", tool.name),
        None => tool.name.clone(),
    };
    if let Some(object) = redacted.as_object()
        && !object.is_empty()
    {
        let mut parts: Vec<String> = object
            .iter()
            .take(6)
            .map(|(key, value)| {
                let value = match value {
                    Value::String(text) => text.chars().take(60).collect::<String>(),
                    other => other.to_string().chars().take(60).collect(),
                };
                format!("{key}: {value}")
            })
            .collect();
        if object.len() > 6 {
            parts.push("…".into());
        }
        text.push_str(" with ");
        text.push_str(&parts.join(", "));
    }
    text
}

async fn notify(service: &Mcp, approval: &Approval, url: &str) {
    let payload = json!({
        "approval_id": approval.id,
        "tool": approval.tool,
        "summary": approval.summary,
        "url": url,
        "expires_at": iso(approval.expires_at),
    });
    if let Err(error) = NotificationStore::push(
        &approval.user_type,
        &approval.user_id,
        "mcp.approval_requested",
        &payload,
    )
    .await
    {
        tracing::error!(error = %error, "couldn't store the MCP approval notification");
    }
    if let Err(error) = laravel::broadcast::private(channel_name(&approval.user_id))
        .send_now("mcp.approval.requested", payload.clone())
        .await
    {
        tracing::warn!(error = %error, "couldn't broadcast the MCP approval");
    }
    if let Some(notifier) = &service.notifier
        && let Err(error) = notifier.approval_requested(approval, url).await
    {
        tracing::error!(error = %error, "the application's MCP approval notifier failed");
    }
}

fn pending_value(approval: &Approval, url: &str) -> Value {
    let message = format!(
        "This action needs the user's approval. Ask them to approve it in the app ({url}). It expires at {}. Then call get_approval_status with approval_id \"{}\" to get the result. Nothing has been changed yet.",
        iso(approval.expires_at),
        approval.id
    );
    CallToolResult::text(message)
        .with_structured(json!({
            "status": "pending_approval",
            "approval_id": approval.id,
            "approval_url": url,
            "expires_at": iso(approval.expires_at),
        }))
        .to_json()
}

fn url_request(approval: &Approval, url: &str) -> Value {
    json!({
        "approval": {
            "method": "elicitation/create",
            "params": {
                "mode": "url",
                "url": url,
                "elicitationId": approval.id,
                "message": format!("Approve or reject this action in the app: {}", approval.summary),
            }
        }
    })
}

fn task_value(approval: &Approval, url: &str) -> Value {
    let mut task = task_json(approval, url);
    if let Some(object) = task.as_object_mut() {
        object.remove("result");
        object.remove("error");
        object.insert("resultType".into(), json!("task"));
    }
    task
}

/// Decide how to answer a call that needs approval, creating the approval or resuming one.
pub(crate) async fn gate(
    call: &Call,
    tool: &Tool,
    arguments: &Value,
    retry: &Retry,
) -> Result<GateAnswer, RpcError> {
    let service = &call.service;
    if let Some(state) = &retry.state {
        let extra = open_state(call, "approval", &tool.name, arguments, state).await?;
        let id = extra
            .get("a")
            .and_then(Value::as_str)
            .unwrap_or_default()
            .to_owned();
        let approval = ApprovalStore::find(&id)
            .await
            .map_err(|error| RpcError::internal(&error.to_string()))?
            .ok_or_else(|| RpcError::invalid_params("Unknown approval."))?;
        let url = approval_url(service, &call.base_url, &approval.id);
        return Ok(match approval.effective_status(now()) {
            Status::Pending | Status::Approved | Status::Executing => {
                let state = seal_state(
                    call,
                    "approval",
                    &tool.name,
                    arguments,
                    json!({ "a": approval.id }),
                )
                .map_err(|error| RpcError::internal(&error.to_string()))?;
                GateAnswer {
                    value: json!({
                        "resultType": "input_required",
                        "inputRequests": url_request(&approval, &url),
                        "requestState": state,
                    }),
                    status: "pending_approval",
                    approval_id: approval.id,
                    result: None,
                }
            }
            _ => {
                let value = final_result(&approval);
                GateAnswer {
                    status: "approval_result",
                    approval_id: approval.id,
                    result: Some(value.clone()),
                    value,
                }
            }
        });
    }

    let mode = if call.client.modern && call.client.supports_tasks() {
        "task"
    } else if call.client.elicits_urls() {
        "url"
    } else {
        "poll"
    };
    let redacted = service.redactor().value(arguments);
    let mut categories: Vec<String> = tool
        .categories()
        .iter()
        .map(|category| format!("{category:?}").to_lowercase())
        .collect();
    if categories.is_empty() {
        categories.push("destructive".into());
    }
    let approval = ApprovalStore::create(store::NewApproval {
        server: call.server.name.clone(),
        tool: tool.name.clone(),
        user_id: call.principal.user_id.clone(),
        user_type: call.principal.user_type.clone(),
        token_id: call.principal.token_id,
        arguments: arguments.clone(),
        summary: summary(tool, &redacted),
        arguments_redacted: redacted,
        categories,
        client_mode: mode,
        ttl_seconds: call.settings.approval_ttl_seconds,
    })
    .await
    .map_err(|error| RpcError::internal(&error.to_string()))?;
    let url = approval_url(service, &call.base_url, &approval.id);
    notify(service, &approval, &url).await;
    let value = match mode {
        "task" => task_value(&approval, &url),
        "url" => {
            let state = seal_state(
                call,
                "approval",
                &tool.name,
                arguments,
                json!({ "a": approval.id }),
            )
            .map_err(|error| RpcError::internal(&error.to_string()))?;
            json!({
                "resultType": "input_required",
                "inputRequests": url_request(&approval, &url),
                "requestState": state,
            })
        }
        _ => pending_value(&approval, &url),
    };
    Ok(GateAnswer {
        value,
        status: "pending_approval",
        approval_id: approval.id,
        result: None,
    })
}

/// The tool result of a decided approval.
fn final_result(approval: &Approval) -> Value {
    match approval.effective_status(now()) {
        Status::Executed | Status::Failed => approval
            .result_encrypted
            .as_deref()
            .and_then(|encrypted| laravel::crypt::decrypt::<Value>(encrypted).ok())
            .unwrap_or_else(|| {
                error_result("The approved action ran, but its result can't be read.")
            }),
        Status::Rejected => error_result(match &approval.reason {
            Some(reason) => {
                format!("The user rejected this action: {reason}. Nothing was changed.")
            }
            None => "The user rejected this action. Nothing was changed.".into(),
        }),
        Status::Expired => error_result(
            "The approval request expired before the user decided. Nothing was changed; call the tool again to ask again.",
        ),
        Status::Cancelled => {
            error_result("The approval request was cancelled. Nothing was changed.")
        }
        Status::Pending | Status::Approved | Status::Executing => {
            error_result("The action is still waiting for approval.")
        }
    }
}

fn task_status(approval: &Approval) -> &'static str {
    match approval.effective_status(now()) {
        Status::Pending | Status::Approved | Status::Executing => "working",
        Status::Executed | Status::Failed | Status::Rejected => "completed",
        Status::Expired => "failed",
        Status::Cancelled => "cancelled",
    }
}

fn task_json(approval: &Approval, url: &str) -> Value {
    let status = task_status(approval);
    let message = match approval.effective_status(now()) {
        Status::Pending => format!("Waiting for the user to approve this action in the app: {url}"),
        Status::Approved | Status::Executing => "Approved; running.".into(),
        Status::Executed | Status::Failed => "Finished.".into(),
        Status::Rejected => "The user rejected this action.".into(),
        Status::Expired => "The approval request expired.".into(),
        Status::Cancelled => "Cancelled.".into(),
    };
    let ttl_ms = (approval.expires_at - now()).max(0) * 1000;
    let mut task = json!({
        "taskId": approval.id,
        "status": status,
        "statusMessage": message,
        "createdAt": iso(approval.created_at),
        "lastUpdatedAt": iso(approval.updated_at),
        "ttlMs": if status == "working" { json!(ttl_ms) } else { Value::Null },
        "pollIntervalMs": 5000,
    });
    match status {
        "completed" => task["result"] = final_result(approval),
        "failed" => {
            task["error"] = json!({ "code": -32000, "message": "The approval request expired before the user decided." });
        }
        _ => {}
    }
    task
}

async fn own_approval(call: &Call, id: &str) -> Result<Approval, RpcError> {
    let approval = ApprovalStore::find(id)
        .await
        .map_err(|error| RpcError::internal(&error.to_string()))?;
    match approval {
        Some(approval)
            if approval.user_id == call.principal.user_id
                && approval.user_type == call.principal.user_type
                && approval.server == call.server.name =>
        {
            Ok(approval)
        }
        _ => Err(RpcError::invalid_params("Unknown task.")),
    }
}

/// `tasks/get`, `tasks/update` and `tasks/cancel` for approval tasks.
pub(crate) async fn task_method(
    call: &Call,
    method: &str,
    params: &Map<String, Value>,
) -> Result<Value, RpcError> {
    let id = params
        .get("taskId")
        .and_then(Value::as_str)
        .ok_or_else(|| RpcError::invalid_params("taskId is required."))?;
    let approval = own_approval(call, id).await?;
    let url = approval_url(&call.service, &call.base_url, &approval.id);
    match method {
        "tasks/get" => Ok(task_json(&approval, &url)),
        "tasks/update" => Err(RpcError::invalid_params(
            "This task waits for the user's decision in the app and takes no input.",
        )),
        _ => {
            if approval.effective_status(now()) != Status::Pending {
                return Err(RpcError::invalid_params(
                    "The task can no longer be cancelled.",
                ));
            }
            ApprovalStore::cancel(&approval.id)
                .await
                .map_err(|error| RpcError::internal(&error.to_string()))?;
            let cancelled = own_approval(call, id).await?;
            Ok(task_json(&cancelled, &url))
        }
    }
}

/// The `get_approval_status` tool.
pub(crate) async fn status_result(call: &Call, id: &str) -> Result<CallToolResult, ToolError> {
    let approval = own_approval(call, id)
        .await
        .map_err(|_| ToolError::not_found("Unknown approval id."))?;
    let status = approval.effective_status(now());
    let url = approval_url(&call.service, &call.base_url, &approval.id);
    let mut structured = json!({
        "approval_id": approval.id,
        "status": match status {
            Status::Approved | Status::Executing => "running",
            Status::Executed | Status::Failed => "completed",
            other => other.as_str(),
        },
        "tool": approval.tool,
        "approval_url": url,
        "expires_at": iso(approval.expires_at),
    });
    if status.is_final() && status != Status::Pending {
        let result = final_result(&approval);
        structured["result"] = result;
    }
    let text = match status {
        Status::Pending => format!("Still waiting for the user's approval in the app ({url})."),
        Status::Approved | Status::Executing => {
            "Approved; it is running now. Check again in a few seconds.".into()
        }
        Status::Executed | Status::Failed => {
            "The user approved it and it ran. The result is in `result`.".into()
        }
        Status::Rejected => "The user rejected it. Nothing was changed.".into(),
        Status::Expired => "It expired before the user decided. Nothing was changed.".into(),
        Status::Cancelled => "It was cancelled. Nothing was changed.".into(),
    };
    Ok(CallToolResult::text(text).with_structured(structured))
}

/// Why a decision was refused.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum DecideError {
    /// No such approval, or not the decider's.
    NotFound,
    /// Already decided.
    Conflict,
    /// Expired before the decision.
    Expired,
}

/// Mark pending approvals past their expiry as expired and audit each one as `expired`, in the
/// tenant it belongs to. Returns how many.
///
/// # Errors
///
/// Fails when the database fails.
pub async fn expire_stale() -> laravel::Result<u64> {
    expire_stale_of(None).await
}

/// [`expire_stale`] limited to one owner's approvals (`Some("")` for the central application's).
///
/// # Errors
///
/// Fails when the database fails.
pub async fn expire_stale_of(tenant: Option<&str>) -> laravel::Result<u64> {
    let expired = ApprovalStore::expire_stale_of(tenant).await?;
    for approval in &expired {
        let entry = audit_entry(approval, "expired");
        if let Err(error) =
            crate::tenant::within(&approval.tenant_id, Recorder::record(entry).map(Ok)).await
        {
            tracing::warn!(error = %error, approval = %approval.id, "couldn't audit an expired MCP approval");
        }
    }
    Ok(expired.len() as u64)
}

/// Approve or reject an approval for the user `decider_*`, then run it when approved.
///
/// # Errors
///
/// Fails when the database fails.
pub async fn decide(
    service: &Arc<Mcp>,
    id: &str,
    decider_id: &str,
    decider_type: &str,
    approve: bool,
    reason: Option<&str>,
    base_url: &str,
) -> laravel::Result<Result<Approval, DecideError>> {
    let Some(approval) = ApprovalStore::find(id).await? else {
        return Ok(Err(DecideError::NotFound));
    };
    let owner = approval.user_id == decider_id && approval.user_type == decider_type;
    if !owner {
        let subject =
            crate::auth::PermissionSubject::new(decider_id, decider_type, crate::tenant::current());
        let may = match &service.current_settings().await?.approve_others_permission {
            Some(permission) => service.user_can(&subject, permission).await?,
            None => false,
        };
        if !may {
            return Ok(Err(DecideError::NotFound));
        }
    }
    if approval.effective_status(now()) == Status::Expired {
        expire_stale().await?;
        return Ok(Err(DecideError::Expired));
    }
    let reason = reason.map(str::trim).filter(|reason| !reason.is_empty());
    if !ApprovalStore::decide(id, approve, &format!("{decider_type}:{decider_id}"), reason).await? {
        return Ok(Err(DecideError::Conflict));
    }
    let payload =
        json!({ "approval_id": id, "status": if approve { "approved" } else { "rejected" } });
    if let Err(error) = laravel::broadcast::private(channel_name(&approval.user_id))
        .send_now("mcp.approval.decided", payload)
        .await
    {
        tracing::warn!(error = %error, "couldn't broadcast the MCP approval decision");
    }
    if approve {
        execute(service, id, base_url).await?;
    } else {
        let mut entry = audit_entry(&approval, "rejected");
        entry.error_message = reason.map(str::to_owned);
        Recorder::record(entry).await;
    }
    Ok(ApprovalStore::find(id).await?.ok_or(DecideError::NotFound))
}

fn audit_entry(approval: &Approval, status: &'static str) -> crate::audit::AuditEntry {
    crate::audit::AuditEntry {
        server: approval.server.clone(),
        kind: "tool",
        name: approval.tool.clone(),
        status,
        arguments: Some(approval.arguments_redacted.clone()),
        approval_id: Some(approval.id.clone()),
        ..Default::default()
    }
}

async fn fail(service: &Mcp, approval: &Approval, message: &str) -> laravel::Result<()> {
    let result = error_result(message);
    ApprovalStore::finish(
        &approval.id,
        Status::Failed,
        &result,
        &service.redactor().result(&result),
        true,
    )
    .await?;
    let mut entry = audit_entry(approval, "denied");
    entry.error_message = Some(message.to_owned());
    Recorder::record(entry).await;
    Ok(())
}

/// Run an approved call, once. Does nothing unless the approval is `approved` and this caller
/// wins the claim.
///
/// # Errors
///
/// Fails when the database fails.
pub async fn execute(service: &Arc<Mcp>, id: &str, base_url: &str) -> laravel::Result<()> {
    if !ApprovalStore::claim(id).await? {
        return Ok(());
    }
    let Some(approval) = ApprovalStore::find(id).await? else {
        return Ok(());
    };
    let signature_ok = crate::crypto::verify(
        "approval",
        approval.signed_text().as_bytes(),
        &approval.signature,
    )?;
    let arguments: Option<Value> = laravel::crypt::decrypt(&approval.arguments_encrypted).ok();
    let Some(arguments) = arguments.filter(|arguments| {
        signature_ok
            && crate::crypto::sha256_hex(crate::dispatch::canonical(arguments).as_bytes())
                == approval.arguments_hash
    }) else {
        return fail(
            service,
            &approval,
            "The approved call was altered after it was requested, so it didn't run.",
        )
        .await;
    };
    let Some(authenticated) = service.principal_of_token(approval.token_id).await? else {
        return fail(
            service,
            &approval,
            "The token that requested this action was revoked or expired, so it didn't run.",
        )
        .await;
    };
    if authenticated.principal.user_id != approval.user_id {
        return fail(
            service,
            &approval,
            "The token no longer belongs to the user who approved, so it didn't run.",
        )
        .await;
    }
    let Some(server) = service.server(&approval.server).cloned() else {
        return fail(
            service,
            &approval,
            "The server of this action no longer exists.",
        )
        .await;
    };
    let Some(tool) = server.catalogue.tool(&approval.tool).cloned() else {
        return fail(
            service,
            &approval,
            "The tool of this action no longer exists.",
        )
        .await;
    };
    if !service
        .allows(
            &authenticated.principal,
            tool.group_name(),
            tool.access(),
            &tool.permissions,
        )
        .await?
    {
        return fail(
            service,
            &approval,
            "The user no longer has permission for this action, so it didn't run.",
        )
        .await;
    }
    let call = Call::new(
        Arc::clone(service),
        Arc::clone(&server),
        authenticated.principal,
        authenticated.user,
        ClientInfo::default(),
        None,
        None,
        base_url.to_owned(),
    );
    let started = Instant::now();
    let context = call.context(&tool.name, Some(approval.id.clone()), Map::new());
    let outcome = run_handler(&call, &tool, context, arguments).await;
    let result = match outcome {
        Ok(result) => result.to_json(),
        Err(ToolError::InputRequired(_)) => error_result(
            "This action asks the user a question, which isn't possible after approval.",
        ),
        Err(error) => error_result(error.safe_message()),
    };
    let is_error = result
        .get("isError")
        .and_then(Value::as_bool)
        .unwrap_or(false);
    let redacted = service.redactor().result(&result);
    ApprovalStore::finish(&approval.id, Status::Executed, &result, &redacted, is_error).await?;
    let mut entry = call.audit("tool", &tool.name, if is_error { "error" } else { "ok" });
    entry.arguments = Some(approval.arguments_redacted.clone());
    entry.result = Some(redacted);
    entry.approval_id = Some(approval.id.clone());
    entry.duration_ms = i64::try_from(started.elapsed().as_millis()).unwrap_or(i64::MAX);
    Recorder::record(entry).await;
    Ok(())
}
