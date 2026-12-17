//! JSON-RPC methods, independent of the HTTP transport.

use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::sync::{Arc, Mutex};
use std::time::Instant;

use serde_json::{Map, Value, json};
use tokio::sync::mpsc::UnboundedSender;
use tokio_util::sync::CancellationToken;

use crate::audit::{AuditEntry, Recorder};
use crate::auth::{LoadedUser, Principal};
use crate::catalogue::{Catalogue, decode_cursor, encode_cursor};
use crate::context::{ClientInfo, ContextBuilder, ToolContext};
use crate::error::ToolError;
use crate::protocol::{self, CallToolResult, RpcError};
use crate::server::ServerRuntime;
use crate::service::Mcp;
use crate::tool::{Access, Tool};

/// One authenticated request.
pub(crate) struct Call {
    pub(crate) service: Arc<Mcp>,
    pub(crate) server: Arc<ServerRuntime>,
    pub(crate) principal: Arc<Principal>,
    pub(crate) user: LoadedUser,
    pub(crate) client: ClientInfo,
    pub(crate) toolset: Option<String>,
    pub(crate) connection_id: Option<i64>,
    pub(crate) ip: Option<String>,
    pub(crate) base_url: String,
    pub(crate) progress: Option<(Value, UnboundedSender<Value>)>,
    pub(crate) cancel: CancellationToken,
    /// The settings in effect for the request's owner.
    pub(crate) settings: crate::settings::McpSettings,
    memo: Mutex<HashMap<String, bool>>,
}

impl Call {
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn new(
        service: Arc<Mcp>,
        server: Arc<ServerRuntime>,
        principal: Principal,
        user: LoadedUser,
        client: ClientInfo,
        toolset: Option<String>,
        ip: Option<String>,
        base_url: String,
    ) -> Self {
        let settings = crate::settings::McpSettings::from_config(&service.config);
        Self {
            settings,
            service,
            server,
            principal: Arc::new(principal),
            user,
            client,
            toolset,
            connection_id: None,
            ip,
            base_url,
            progress: None,
            cancel: CancellationToken::new(),
            memo: Mutex::new(HashMap::new()),
        }
    }

    /// Whether the caller may use a capability, with the user's permissions looked up once per
    /// request.
    pub(crate) async fn allowed(
        &self,
        group: &str,
        access: Access,
        permissions: &BTreeSet<String>,
    ) -> laravel::Result<bool> {
        if !self.principal.scope.covers(group, access, permissions) {
            return Ok(false);
        }
        if permissions.is_empty() {
            return Ok(true);
        }
        let Some(gate) = &self.service.gate else {
            return Ok(false);
        };
        let subject = Mcp::subject(&self.principal);
        for permission in permissions {
            let known = self
                .memo
                .lock()
                .ok()
                .and_then(|memo| memo.get(permission).copied());
            let holds = match known {
                Some(holds) => holds,
                None => {
                    let holds = gate.allows(&subject, permission).await?;
                    if let Ok(mut memo) = self.memo.lock() {
                        memo.insert(permission.clone(), holds);
                    }
                    holds
                }
            };
            if !holds {
                return Ok(false);
            }
        }
        Ok(true)
    }

    pub(crate) async fn tool_allowed(&self, tool: &Tool) -> laravel::Result<bool> {
        if crate::meta_tools::is_builtin(&tool.name) {
            return Ok(true);
        }
        self.allowed(tool.group_name(), tool.access(), &tool.permissions)
            .await
    }

    pub(crate) fn context(
        &self,
        name: &str,
        approval_id: Option<String>,
        input_responses: Map<String, Value>,
    ) -> ToolContext {
        ContextBuilder {
            principal: Arc::clone(&self.principal),
            user: Some(Arc::clone(&self.user.value)),
            server: self.server.name.clone(),
            client: self.client.clone(),
            progress: self.progress.clone(),
            cancel: self.cancel.clone(),
            approval_id,
            input_responses,
            service: Some(Arc::clone(&self.service)),
            base_url: self.base_url.clone(),
        }
        .build(name)
    }

    pub(crate) fn audit(&self, kind: &'static str, name: &str, status: &'static str) -> AuditEntry {
        AuditEntry {
            server: self.server.name.clone(),
            kind,
            name: name.to_owned(),
            status,
            principal: Some((*self.principal).clone()),
            client_name: self.client.name.clone(),
            client_version: self.client.version.clone(),
            connection_id: self.connection_id,
            ip_address: self.ip.clone(),
            ..AuditEntry::default()
        }
    }

    fn list_cache(&self) -> Option<Value> {
        self.client
            .modern
            .then(|| json!({ "ttlMs": self.service.config.list_ttl_ms, "cacheScope": "private" }))
    }
}

/// The capabilities this server declares.
pub(crate) fn capabilities(call: &Call) -> Value {
    let mut capabilities = json!({
        "tools": { "listChanged": false },
        "resources": { "subscribe": false, "listChanged": false },
        "prompts": { "listChanged": false },
        "completions": {},
    });
    if call.client.modern && call.server.approval_mode == crate::server::ApprovalMode::Approval {
        capabilities["extensions"] = json!({ protocol::TASKS_EXTENSION: {} });
    }
    capabilities
}

/// Add the fields every modern result carries.
pub(crate) fn finish(call: &Call, mut result: Value) -> Value {
    if !call.client.modern {
        return result;
    }
    if let Some(object) = result.as_object_mut() {
        object
            .entry("resultType")
            .or_insert_with(|| Value::String("complete".into()));
        let meta = object
            .entry("_meta")
            .or_insert_with(|| Value::Object(Map::new()));
        if let Some(meta) = meta.as_object_mut() {
            meta.insert(protocol::META_SERVER_INFO.into(), call.server.info());
        }
    }
    result
}

fn merge(mut result: Value, extra: Option<Value>) -> Value {
    if let (Some(object), Some(Value::Object(extra))) = (result.as_object_mut(), extra) {
        object.extend(extra);
    }
    result
}

/// Handle one request.
pub(crate) async fn handle(
    call: &Call,
    method: &str,
    params: &Map<String, Value>,
) -> Result<Value, RpcError> {
    let params = params.clone();
    let result = match method {
        "ping" => Ok(json!({})),
        "server/discover" if call.client.modern => Ok(merge(
            json!({
                "supportedVersions": protocol::MODERN_VERSIONS,
                "capabilities": capabilities(call),
                "instructions": call.server.instructions,
            }),
            call.client.modern.then(
                || json!({ "ttlMs": call.service.config.list_ttl_ms, "cacheScope": "private" }),
            ),
        )),
        "tools/list" => tools_list(call, &params).await,
        "tools/call" => tools_call(call, &params).await,
        "resources/list" => resources_list(call, &params, false).await,
        "resources/templates/list" => resources_list(call, &params, true).await,
        "resources/read" => resources_read(call, &params).await,
        "prompts/list" => prompts_list(call, &params).await,
        "prompts/get" => prompts_get(call, &params).await,
        "completion/complete" => complete(call, &params).await,
        "tasks/get" | "tasks/cancel" | "tasks/update"
            if call.client.modern && call.client.supports_tasks() =>
        {
            crate::approval::task_method(call, method, &params).await
        }
        _ => Err(RpcError::method_not_found(method)),
    }?;
    Ok(finish(call, result))
}

fn internal(error: &laravel::Error) -> RpcError {
    let reference = crate::crypto::reference_id(8);
    tracing::error!(%reference, error = %error, "MCP request failed");
    RpcError::internal(&reference)
}

async fn page<T>(
    call: &Call,
    params: &Map<String, Value>,
    scope: &str,
    items: Vec<T>,
) -> Result<(Vec<T>, Option<String>), RpcError> {
    let size = call.service.config.page_size.max(1);
    let offset = match params.get("cursor").and_then(Value::as_str) {
        None => 0,
        Some(cursor) => decode_cursor(scope, cursor)
            .map_err(|error| internal(&error))?
            .ok_or_else(|| RpcError::invalid_params("Invalid cursor."))?,
    };
    let total = items.len();
    let items: Vec<T> = items.into_iter().skip(offset).take(size).collect();
    let next = if offset + size < total {
        Some(encode_cursor(scope, offset + size).map_err(|error| internal(&error))?)
    } else {
        None
    };
    Ok((items, next))
}

async fn tools_list(call: &Call, params: &Map<String, Value>) -> Result<Value, RpcError> {
    let mut visible = Vec::new();
    for tool in call.server.catalogue.tools() {
        if !Catalogue::in_toolset(tool, call.toolset.as_deref()) {
            continue;
        }
        if call
            .tool_allowed(tool)
            .await
            .map_err(|error| internal(&error))?
        {
            visible.push(tool.definition());
        }
    }
    let scope = format!(
        "tools|{}|{}|{}",
        call.server.name,
        call.toolset.as_deref().unwrap_or_default(),
        call.principal.token_id
    );
    let (tools, next) = page(call, params, &scope, visible).await?;
    let mut result = json!({ "tools": tools });
    if let Some(next) = next {
        result["nextCursor"] = Value::String(next);
    }
    Ok(merge(result, call.list_cache()))
}

async fn tools_call(call: &Call, params: &Map<String, Value>) -> Result<Value, RpcError> {
    let name = params
        .get("name")
        .and_then(Value::as_str)
        .ok_or_else(|| RpcError::invalid_params("tools/call needs a tool name."))?;
    let arguments = match params.get("arguments") {
        None | Some(Value::Null) => Value::Object(Map::new()),
        Some(value @ Value::Object(_)) => value.clone(),
        Some(_) => {
            return Err(RpcError::invalid_params(
                "Tool arguments must be an object.",
            ));
        }
    };
    let retry = Retry::from_params(params);
    call_tool(call, name, arguments, retry).await
}

/// A retried request's `requestState` and `inputResponses`.
#[derive(Debug, Clone, Default)]
pub(crate) struct Retry {
    pub(crate) state: Option<String>,
    pub(crate) responses: Map<String, Value>,
}

impl Retry {
    fn from_params(params: &Map<String, Value>) -> Self {
        Self {
            state: params
                .get("requestState")
                .and_then(Value::as_str)
                .map(str::to_owned),
            responses: params
                .get("inputResponses")
                .and_then(Value::as_object)
                .cloned()
                .unwrap_or_default(),
        }
    }
}

/// The JSON of a tool error result.
pub(crate) fn error_result(message: impl Into<String>) -> Value {
    CallToolResult::error(message).to_json()
}

/// Run a tool through the whole pipeline: lookup, permission, rate limit, validation, approval,
/// elicitation and audit.
pub(crate) fn call_tool<'a>(
    call: &'a Call,
    name: &'a str,
    arguments: Value,
    retry: Retry,
) -> futures::future::BoxFuture<'a, Result<Value, RpcError>> {
    Box::pin(async move {
        let started = Instant::now();
        let redactor = call.service.redactor();
        let mut entry = call.audit("tool", name, "ok");
        entry.arguments = Some(redactor.value(&arguments));

        let Some(tool) = call.server.catalogue.tool(name).cloned() else {
            entry.status = "denied";
            entry.error_message = Some("Unknown tool.".into());
            Recorder::record(entry).await;
            return Err(RpcError::invalid_params(format!("Unknown tool: {name}")));
        };

        if !call
            .tool_allowed(&tool)
            .await
            .map_err(|error| internal(&error))?
        {
            entry.status = "denied";
            entry.error_message = Some("Permission denied.".into());
            Recorder::record(entry).await;
            return Ok(error_result(format!(
                "You don't have permission to use {name}. Your token's scope or your account's permissions don't include it."
            )));
        }

        match crate::limit::tool_call(
            call.principal.token_id,
            call.settings.rate_limit_per_minute,
            name,
            tool.rate_limit,
        )
        .await
        {
            Ok(Some(seconds)) => {
                entry.status = "rate_limited";
                Recorder::record(entry).await;
                return Ok(error_result(format!(
                    "Too many calls. Wait {seconds} seconds before calling {name} again."
                )));
            }
            Ok(None) => {}
            Err(error) => return Err(internal(&error)),
        }

        if matches!(name, "call_tool" | "get_tool_result") {
            return match crate::meta_tools::forward(call, name, arguments, retry).await {
                Ok(result) => {
                    entry.duration_ms = elapsed(started);
                    if result.is_err() {
                        entry.status = "error";
                    }
                    Recorder::record(entry).await;
                    result
                }
                Err(error) => Ok(conclude(call, entry, started, Err(error)).await),
            };
        }
        if crate::meta_tools::is_builtin(name) {
            let outcome = crate::meta_tools::run(call, name, arguments).await;
            return Ok(conclude(call, entry, started, outcome).await);
        }

        let mut arguments = arguments;
        if call.server.needs_confirm_flag(&tool) {
            let confirmed = arguments.get("confirm").and_then(Value::as_bool) == Some(true);
            if !confirmed {
                entry.status = "needs_confirmation";
                Recorder::record(entry).await;
                return Ok(error_result(format!(
                    "{name} changes data that can't easily be restored. Describe exactly what it will do, ask the user, and call it again with \"confirm\": true only after they agree."
                )));
            }
            if let Some(object) = arguments.as_object_mut() {
                object.remove("confirm");
            }
        }

        if let Err(error) = tool.handler.check(&arguments) {
            entry.status = "invalid";
            entry.error_message = Some(error.safe_message());
            Recorder::record(entry).await;
            return Ok(error_result(error.safe_message()));
        }

        if call
            .server
            .needs_approval_with(&tool, &arguments, &call.settings)
        {
            let outcome = crate::approval::gate(call, &tool, &arguments, &retry).await;
            return match outcome {
                Ok(answer) => {
                    entry.status = answer.status;
                    entry.approval_id = Some(answer.approval_id.clone());
                    entry.duration_ms = elapsed(started);
                    if let Some(result) = &answer.result {
                        entry.result = Some(redactor.result(result));
                    }
                    Recorder::record(entry).await;
                    Ok(answer.value)
                }
                Err(error) => {
                    entry.status = "error";
                    entry.error_message = Some(error.message.clone());
                    Recorder::record(entry).await;
                    Err(error)
                }
            };
        }

        // Elicitation retries: verify the state and collect earlier answers.
        let mut responses = Map::new();
        if let Some(state) = &retry.state {
            match open_elicit_state(call, name, &arguments, state).await {
                Ok(previous) => {
                    responses = previous;
                    responses.extend(retry.responses.clone());
                }
                Err(error) => {
                    entry.status = "invalid";
                    entry.error_message = Some(error.message.clone());
                    Recorder::record(entry).await;
                    return Err(error);
                }
            }
        }

        let context = call.context(name, None, responses.clone());
        let outcome = run_handler(call, &tool, context, arguments.clone()).await;
        let outcome = match outcome {
            Err(ToolError::InputRequired(requests)) => {
                if call.client.elicits_forms() {
                    let state = seal_elicit_state(call, name, &arguments, &responses)
                        .map_err(|error| internal(&error))?;
                    entry.status = "input_required";
                    entry.duration_ms = elapsed(started);
                    Recorder::record(entry).await;
                    return Ok(json!({
                        "resultType": "input_required",
                        "inputRequests": requests,
                        "requestState": state,
                    }));
                }
                Err(ToolError::message(
                    "This tool needs to ask the user a question, and this client can't show questions.",
                ))
            }
            other => other,
        };
        Ok(conclude(call, entry, started, outcome).await)
    })
}

fn elapsed(started: Instant) -> i64 {
    i64::try_from(started.elapsed().as_millis()).unwrap_or(i64::MAX)
}

/// Run a handler, stopping when the call is cancelled, and check the result against the tool's
/// output schema.
pub(crate) async fn run_handler(
    call: &Call,
    tool: &Tool,
    context: ToolContext,
    arguments: Value,
) -> Result<CallToolResult, ToolError> {
    let future = tool.handler.call(context, arguments);
    let result = tokio::select! {
        result = future => result,
        () = call.cancel.cancelled() => Err(ToolError::message("The call was cancelled.")),
    }?;
    if let (Some(schema), Some(structured)) = (&tool.output_schema, &result.structured_content)
        && !result.is_error
        && let Some(problem) = crate::schema::validate(schema, structured)
    {
        return Err(ToolError::internal(format!(
            "the result of {} doesn't match its output schema: {problem}",
            tool.name
        )));
    }
    Ok(result)
}

/// Turn a handler outcome into the result JSON, apply the size cap and write the audit row.
pub(crate) async fn conclude(
    call: &Call,
    mut entry: AuditEntry,
    started: Instant,
    outcome: Result<CallToolResult, ToolError>,
) -> Value {
    let redactor = call.service.redactor();
    entry.duration_ms = elapsed(started);
    let value = match outcome {
        Ok(result) => {
            let value = result.to_json();
            let size = value.to_string().len();
            let cap = call.service.config.max_result_bytes;
            if cap > 0 && size > cap {
                entry.status = "error";
                entry.error_message = Some(format!("Result too large ({size} bytes)."));
                error_result(format!(
                    "The result is too large ({size} bytes, the limit is {cap}). Narrow the request with filters or a smaller page, or ask for the data as a file."
                ))
            } else {
                if result.is_error {
                    entry.status = "error";
                    entry.error_message = Some(redactor.text(&result.text_content()));
                }
                entry.result = Some(redactor.result(&value));
                value
            }
        }
        Err(error) => {
            entry.status = error.audit_status();
            entry.error_message = Some(redactor.text(&error.safe_message()));
            entry.error_reference = error.reference().map(str::to_owned);
            error_result(error.safe_message())
        }
    };
    Recorder::record(entry).await;
    value
}

fn arguments_hash(arguments: &Value) -> String {
    crate::crypto::sha256_hex(canonical(arguments).as_bytes())
}

/// JSON with object keys sorted, for hashing.
pub(crate) fn canonical(value: &Value) -> String {
    fn sort(value: &Value) -> Value {
        match value {
            Value::Object(object) => {
                let sorted: BTreeMap<&String, Value> =
                    object.iter().map(|(key, item)| (key, sort(item))).collect();
                serde_json::to_value(sorted).unwrap_or(Value::Null)
            }
            Value::Array(items) => Value::Array(items.iter().map(sort).collect()),
            other => other.clone(),
        }
    }
    sort(value).to_string()
}

/// Seal a `requestState`, bound to the caller, the target and the arguments, valid for 15
/// minutes and usable once.
pub(crate) fn seal_state(
    call: &Call,
    kind: &str,
    target: &str,
    arguments: &Value,
    extra: Value,
) -> laravel::Result<String> {
    crate::crypto::seal(
        "request-state",
        &json!({
            "k": kind,
            "t": target,
            "h": arguments_hash(arguments),
            "tok": call.principal.token_id,
            "u": call.principal.user_id,
            "ten": call.principal.tenant_id,
            "srv": call.server.name,
            "exp": crate::db::now() + 900,
            "n": crate::crypto::random_token(16),
            "x": extra,
        }),
    )
}

/// Open a `requestState` made by [`seal_state`], checking every binding and spending its nonce.
pub(crate) async fn open_state(
    call: &Call,
    kind: &str,
    target: &str,
    arguments: &Value,
    state: &str,
) -> Result<Value, RpcError> {
    let invalid = || {
        RpcError::invalid_params("Invalid or expired requestState. Call the tool again without it.")
    };
    let payload = crate::crypto::unseal("request-state", state)
        .map_err(|error| internal(&error))?
        .ok_or_else(invalid)?;
    let text = |key: &str| {
        payload
            .get(key)
            .and_then(Value::as_str)
            .unwrap_or_default()
            .to_owned()
    };
    let expires = payload.get("exp").and_then(Value::as_i64).unwrap_or(0);
    let matches = text("k") == kind
        && text("t") == target
        && text("h") == arguments_hash(arguments)
        && payload.get("tok").and_then(Value::as_i64) == Some(call.principal.token_id)
        && text("u") == call.principal.user_id
        && text("ten") == call.principal.tenant_id
        && text("srv") == call.server.name
        && expires > crate::db::now();
    if !matches {
        return Err(invalid());
    }
    let nonce = crate::crypto::sha256_hex(text("n").as_bytes());
    let spent = laravel::db::query!(
        crate::db::CENTRAL,
        "INSERT INTO mcp_used_states (nonce, expires_at) VALUES ({nonce}, {expires})"
    )
    .insert()
    .await;
    if spent.is_err() {
        return Err(invalid());
    }
    Ok(payload.get("x").cloned().unwrap_or(Value::Null))
}

fn seal_elicit_state(
    call: &Call,
    name: &str,
    arguments: &Value,
    responses: &Map<String, Value>,
) -> laravel::Result<String> {
    seal_state(
        call,
        "elicit",
        name,
        arguments,
        Value::Object(responses.clone()),
    )
}

async fn open_elicit_state(
    call: &Call,
    name: &str,
    arguments: &Value,
    state: &str,
) -> Result<Map<String, Value>, RpcError> {
    let previous = open_state(call, "elicit", name, arguments, state).await?;
    Ok(previous.as_object().cloned().unwrap_or_default())
}

async fn resources_list(
    call: &Call,
    params: &Map<String, Value>,
    templates: bool,
) -> Result<Value, RpcError> {
    let mut visible = Vec::new();
    for resource in call.server.catalogue.resources() {
        if resource.template != templates {
            continue;
        }
        if call
            .allowed(resource.group_name(), Access::Read, &resource.permissions)
            .await
            .map_err(|error| internal(&error))?
        {
            visible.push(resource.definition());
        }
    }
    let key = if templates {
        "resourceTemplates"
    } else {
        "resources"
    };
    let scope = format!("{key}|{}|{}", call.server.name, call.principal.token_id);
    let (items, next) = page(call, params, &scope, visible).await?;
    let mut result = json!({ key: items });
    if let Some(next) = next {
        result["nextCursor"] = Value::String(next);
    }
    Ok(merge(result, call.list_cache()))
}

async fn resources_read(call: &Call, params: &Map<String, Value>) -> Result<Value, RpcError> {
    let uri = params
        .get("uri")
        .and_then(Value::as_str)
        .ok_or_else(|| RpcError::invalid_params("resources/read needs a uri."))?;
    let started = Instant::now();
    let mut entry = call.audit("resource", uri, "ok");
    let not_found = || RpcError::new(-32002, "Resource not found").data(json!({ "uri": uri }));
    let Some((resource, variables)) = call.server.catalogue.resource_for(uri) else {
        entry.status = "denied";
        entry.error_message = Some("Unknown resource.".into());
        Recorder::record(entry).await;
        return Err(not_found());
    };
    let resource = Arc::clone(resource);
    if !call
        .allowed(resource.group_name(), Access::Read, &resource.permissions)
        .await
        .map_err(|error| internal(&error))?
    {
        entry.status = "denied";
        entry.error_message = Some("Permission denied.".into());
        Recorder::record(entry).await;
        return Err(not_found());
    }
    let Some(handler) = &resource.handler else {
        Recorder::record(entry).await;
        return Err(not_found());
    };
    let context = call.context(uri, None, Map::new());
    let outcome = tokio::select! {
        outcome = handler.read(context, uri.to_owned(), variables) => outcome,
        () = call.cancel.cancelled() => Err(ToolError::message("The read was cancelled.")),
    };
    entry.duration_ms = elapsed(started);
    match outcome {
        Ok(contents) => {
            Recorder::record(entry).await;
            Ok(merge(json!({ "contents": contents }), call.list_cache()))
        }
        Err(ToolError::NotFound(_)) => {
            entry.status = "error";
            entry.error_message = Some("Not found.".into());
            Recorder::record(entry).await;
            Err(not_found())
        }
        Err(error) => {
            entry.status = error.audit_status();
            entry.error_message = Some(error.safe_message());
            entry.error_reference = error.reference().map(str::to_owned);
            Recorder::record(entry).await;
            Err(RpcError::new(
                protocol::code::INTERNAL_ERROR,
                error.safe_message(),
            ))
        }
    }
}

async fn prompts_list(call: &Call, params: &Map<String, Value>) -> Result<Value, RpcError> {
    let mut visible = Vec::new();
    for prompt in call.server.catalogue.prompts() {
        if call
            .allowed(prompt.group_name(), Access::Read, &prompt.permissions)
            .await
            .map_err(|error| internal(&error))?
        {
            visible.push(prompt.definition());
        }
    }
    let scope = format!("prompts|{}|{}", call.server.name, call.principal.token_id);
    let (prompts, next) = page(call, params, &scope, visible).await?;
    let mut result = json!({ "prompts": prompts });
    if let Some(next) = next {
        result["nextCursor"] = Value::String(next);
    }
    Ok(merge(result, call.list_cache()))
}

fn string_map(value: Option<&Value>) -> BTreeMap<String, String> {
    value
        .and_then(Value::as_object)
        .map(|object| {
            object
                .iter()
                .map(|(key, value)| {
                    let text = value
                        .as_str()
                        .map_or_else(|| value.to_string(), str::to_owned);
                    (key.clone(), text)
                })
                .collect()
        })
        .unwrap_or_default()
}

async fn prompts_get(call: &Call, params: &Map<String, Value>) -> Result<Value, RpcError> {
    let name = params
        .get("name")
        .and_then(Value::as_str)
        .ok_or_else(|| RpcError::invalid_params("prompts/get needs a name."))?;
    let mut entry = call.audit("prompt", name, "ok");
    let started = Instant::now();
    let Some(prompt) = call.server.catalogue.prompt(name).cloned() else {
        entry.status = "denied";
        Recorder::record(entry).await;
        return Err(RpcError::invalid_params(format!("Unknown prompt: {name}")));
    };
    if !call
        .allowed(prompt.group_name(), Access::Read, &prompt.permissions)
        .await
        .map_err(|error| internal(&error))?
    {
        entry.status = "denied";
        Recorder::record(entry).await;
        return Err(RpcError::invalid_params(format!("Unknown prompt: {name}")));
    }
    let arguments = string_map(params.get("arguments"));
    entry.arguments = Some(call.service.redactor().value(&json!(arguments)));
    let missing = prompt.missing_arguments(&arguments);
    if !missing.is_empty() {
        entry.status = "invalid";
        Recorder::record(entry).await;
        return Err(RpcError::invalid_params(format!(
            "Missing required arguments: {}",
            missing.join(", ")
        )));
    }
    let Some(handler) = &prompt.handler else {
        Recorder::record(entry).await;
        return Err(RpcError::invalid_params(format!("Unknown prompt: {name}")));
    };
    let outcome = handler
        .render(call.context(name, None, Map::new()), arguments)
        .await;
    entry.duration_ms = elapsed(started);
    match outcome {
        Ok(result) => {
            Recorder::record(entry).await;
            Ok(serde_json::to_value(result).unwrap_or_else(|_| json!({ "messages": [] })))
        }
        Err(error) => {
            entry.status = error.audit_status();
            entry.error_message = Some(error.safe_message());
            entry.error_reference = error.reference().map(str::to_owned);
            Recorder::record(entry).await;
            Err(RpcError::invalid_params(error.safe_message()))
        }
    }
}

async fn complete(call: &Call, params: &Map<String, Value>) -> Result<Value, RpcError> {
    let reference = params
        .get("ref")
        .and_then(Value::as_object)
        .ok_or_else(|| RpcError::invalid_params("completion/complete needs a ref."))?;
    let argument = params
        .get("argument")
        .and_then(Value::as_object)
        .ok_or_else(|| RpcError::invalid_params("completion/complete needs an argument."))?;
    let argument_name = argument
        .get("name")
        .and_then(Value::as_str)
        .unwrap_or_default();
    let prefix = argument
        .get("value")
        .and_then(Value::as_str)
        .unwrap_or_default()
        .to_owned();
    let completer = match reference.get("type").and_then(Value::as_str) {
        Some("ref/prompt") => {
            let name = reference
                .get("name")
                .and_then(Value::as_str)
                .unwrap_or_default();
            let prompt = call
                .server
                .catalogue
                .prompt(name)
                .ok_or_else(|| RpcError::invalid_params(format!("Unknown prompt: {name}")))?;
            if !call
                .allowed(prompt.group_name(), Access::Read, &prompt.permissions)
                .await
                .map_err(|error| internal(&error))?
            {
                return Err(RpcError::invalid_params(format!("Unknown prompt: {name}")));
            }
            prompt.completions.get(argument_name).cloned()
        }
        Some("ref/resource") => {
            let uri = reference
                .get("uri")
                .and_then(Value::as_str)
                .unwrap_or_default();
            let resource = call
                .server
                .catalogue
                .resources()
                .iter()
                .find(|resource| resource.uri == uri)
                .ok_or_else(|| RpcError::invalid_params(format!("Unknown resource: {uri}")))?;
            if !call
                .allowed(resource.group_name(), Access::Read, &resource.permissions)
                .await
                .map_err(|error| internal(&error))?
            {
                return Err(RpcError::invalid_params(format!("Unknown resource: {uri}")));
            }
            resource.completions.get(argument_name).cloned()
        }
        _ => {
            return Err(RpcError::invalid_params(
                "Unknown completion reference type.",
            ));
        }
    };
    let values = match completer {
        Some(completer) => completer(call.context(argument_name, None, Map::new()), prefix)
            .await
            .map_err(|error| RpcError::invalid_params(error.safe_message()))?,
        None => Vec::new(),
    };
    let total = values.len();
    let values: Vec<String> = values.into_iter().take(100).collect();
    Ok(json!({ "completion": { "values": values, "total": total, "hasMore": total > 100 } }))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn canonical_json_sorts_keys_at_every_depth() {
        let left = json!({ "b": 1, "a": { "y": [1, { "d": 1, "c": 2 }], "x": null } });
        let right = json!({ "a": { "x": null, "y": [1, { "c": 2, "d": 1 }] }, "b": 1 });
        assert_eq!(canonical(&left), canonical(&right));
        assert_eq!(arguments_hash(&left), arguments_hash(&right));
        assert_ne!(arguments_hash(&left), arguments_hash(&json!({ "b": 2 })));
    }

    #[test]
    fn merge_and_error_results() {
        let merged = merge(json!({ "a": 1 }), Some(json!({ "b": 2 })));
        assert_eq!(merged, json!({ "a": 1, "b": 2 }));
        assert_eq!(error_result("nope")["isError"], true);
    }
}
