//! What a tool handler knows about the call: the user, progress, cancellation and elicitation.

use std::any::Any;
use std::sync::{Arc, Mutex};

use serde_json::{Map, Value, json};
use tokio::sync::mpsc::UnboundedSender;
use tokio_util::sync::CancellationToken;

use crate::auth::Principal;
use crate::error::{ToolError, ToolResult};

/// What the client said about itself.
#[derive(Debug, Clone, Default)]
#[non_exhaustive]
pub struct ClientInfo {
    /// The name.
    pub name: Option<String>,
    /// The version.
    pub version: Option<String>,
    /// The negotiated protocol revision.
    pub protocol_version: String,
    /// The declared capabilities.
    pub capabilities: Value,
    /// Whether the request uses the stateless 2026-07-28 rules.
    pub modern: bool,
}

impl ClientInfo {
    /// Whether the client can answer form-mode elicitation.
    #[must_use]
    pub fn elicits_forms(&self) -> bool {
        self.modern
            && self
                .capabilities
                .get("elicitation")
                .is_some_and(|elicitation| {
                    elicitation.get("form").is_some()
                        || elicitation.as_object().is_some_and(Map::is_empty)
                })
    }

    /// Whether the client can open URL-mode elicitation.
    #[must_use]
    pub fn elicits_urls(&self) -> bool {
        self.modern
            && self
                .capabilities
                .get("elicitation")
                .and_then(|elicitation| elicitation.get("url"))
                .is_some()
    }

    /// Whether the client declared the tasks extension.
    #[must_use]
    pub fn supports_tasks(&self) -> bool {
        self.capabilities
            .get("extensions")
            .and_then(|extensions| extensions.get(crate::protocol::TASKS_EXTENSION))
            .is_some()
    }
}

/// The user's answer to an elicitation.
#[derive(Debug, Clone, PartialEq)]
#[non_exhaustive]
pub struct Elicited {
    /// `accept`, `decline` or `cancel`.
    pub action: String,
    /// The submitted form, for `accept`.
    pub content: Map<String, Value>,
}

impl Elicited {
    /// Whether the user accepted.
    #[must_use]
    pub fn accepted(&self) -> bool {
        self.action == "accept"
    }
}

pub(crate) struct Progress {
    pub(crate) token: Value,
    pub(crate) sender: UnboundedSender<Value>,
    pub(crate) last: Mutex<f64>,
}

pub(crate) struct Inner {
    pub(crate) principal: Arc<Principal>,
    pub(crate) user: Option<Arc<dyn Any + Send + Sync>>,
    pub(crate) server: String,
    pub(crate) tool: String,
    pub(crate) client: ClientInfo,
    pub(crate) progress: Option<Progress>,
    pub(crate) cancel: CancellationToken,
    pub(crate) approval_id: Option<String>,
    pub(crate) input_responses: Map<String, Value>,
    pub(crate) service: Option<Arc<crate::service::Mcp>>,
    pub(crate) base_url: String,
}

/// The context of one tool, resource or prompt call.
#[derive(Clone)]
pub struct ToolContext {
    pub(crate) inner: Arc<Inner>,
}

impl std::fmt::Debug for ToolContext {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("ToolContext")
            .field("tool", &self.inner.tool)
            .field("user", &self.inner.principal.user_id)
            .finish_non_exhaustive()
    }
}

impl ToolContext {
    /// The caller: user, token and scope.
    #[must_use]
    pub fn principal(&self) -> &Principal {
        &self.inner.principal
    }

    /// The calling user as the application's type, loaded for this request.
    #[must_use]
    pub fn user<U: Send + Sync + 'static>(&self) -> Option<&U> {
        self.inner.user.as_ref()?.downcast_ref::<U>()
    }

    /// The calling user's id.
    #[must_use]
    pub fn user_id(&self) -> &str {
        &self.inner.principal.user_id
    }

    /// The tenant of the call (`""` centrally).
    #[must_use]
    pub fn tenant(&self) -> &str {
        &self.inner.principal.tenant_id
    }

    /// The server name.
    #[must_use]
    pub fn server(&self) -> &str {
        &self.inner.server
    }

    /// The tool, resource or prompt being called.
    #[must_use]
    pub fn name(&self) -> &str {
        &self.inner.tool
    }

    /// What the client declared.
    #[must_use]
    pub fn client(&self) -> &ClientInfo {
        &self.inner.client
    }

    /// The approval this call runs under, when the user approved it in the app.
    #[must_use]
    pub fn approval_id(&self) -> Option<&str> {
        self.inner.approval_id.as_deref()
    }

    /// Report progress. Sent only when the client asked for progress; values that don't increase
    /// are dropped, as the protocol requires.
    pub fn progress(&self, progress: f64, total: Option<f64>, message: Option<&str>) {
        let Some(state) = &self.inner.progress else {
            return;
        };
        let Ok(mut last) = state.last.lock() else {
            return;
        };
        if progress <= *last {
            return;
        }
        *last = progress;
        let mut params = json!({ "progressToken": state.token, "progress": progress });
        if let Some(total) = total {
            params["total"] = json!(total);
        }
        if let Some(message) = message {
            params["message"] = json!(message);
        }
        let _ = state.sender.send(crate::protocol::notification(
            "notifications/progress",
            params,
        ));
    }

    /// Whether the client cancelled the call (closed the stream or sent a cancellation).
    #[must_use]
    pub fn is_cancelled(&self) -> bool {
        self.inner.cancel.is_cancelled()
    }

    /// Resolves when the call is cancelled, for `tokio::select!`.
    pub async fn cancelled(&self) {
        self.inner.cancel.cancelled().await;
    }

    /// Return an error when the call was cancelled, for loops that should stop early.
    ///
    /// # Errors
    ///
    /// [`ToolError::Message`] when cancelled.
    pub fn check_cancelled(&self) -> ToolResult<()> {
        if self.is_cancelled() {
            Err(ToolError::message("The call was cancelled."))
        } else {
            Ok(())
        }
    }

    /// Ask the user for input through a form (multi round-trip request).
    ///
    /// The first call returns an error that makes the server answer `input_required`; the client
    /// asks the user and calls the tool again with the answers, and this time `elicit` returns
    /// them. So code before `elicit` runs twice: keep it free of side effects.
    ///
    /// Returns `Ok(None)` when the client can't show forms; continue without the answer or refuse.
    /// Never ask for passwords or other secrets this way.
    ///
    /// # Errors
    ///
    /// The [`ToolError::InputRequired`] that carries the question.
    pub fn elicit(&self, key: &str, message: &str, schema: Value) -> ToolResult<Option<Elicited>> {
        if let Some(response) = self.inner.input_responses.get(key) {
            let action = response
                .get("action")
                .and_then(Value::as_str)
                .unwrap_or("cancel")
                .to_owned();
            let content = response
                .get("content")
                .and_then(Value::as_object)
                .cloned()
                .unwrap_or_default();
            return Ok(Some(Elicited { action, content }));
        }
        if !self.inner.client.elicits_forms() {
            return Ok(None);
        }
        let mut requests = Map::new();
        requests.insert(
            key.to_owned(),
            json!({
                "method": "elicitation/create",
                "params": { "mode": "form", "message": message, "requestedSchema": schema }
            }),
        );
        Err(ToolError::InputRequired(requests))
    }

    /// Ask the user a yes/no question. `Ok(None)` when the client can't ask.
    ///
    /// # Errors
    ///
    /// As [`elicit`](Self::elicit).
    pub fn confirm(&self, key: &str, message: &str) -> ToolResult<Option<bool>> {
        let schema = json!({
            "type": "object",
            "properties": { "confirm": { "type": "boolean", "title": "Confirm" } },
            "required": ["confirm"]
        });
        Ok(self.elicit(key, message, schema)?.map(|answer| {
            answer.accepted()
                && answer
                    .content
                    .get("confirm")
                    .and_then(Value::as_bool)
                    .unwrap_or(false)
        }))
    }

    /// Whether the caller may use something that requires `permission`: the user holds it now and
    /// the token's scope lists it (or is full).
    ///
    /// # Errors
    ///
    /// Fails when the permission gate fails.
    pub async fn can(&self, permission: &str) -> laravel::Result<bool> {
        let Some(service) = &self.inner.service else {
            return Ok(false);
        };
        service
            .principal_can(&self.inner.principal, permission)
            .await
    }

    /// File helpers bound to this call's user and tenant.
    #[must_use]
    pub fn files(&self) -> crate::files::Files {
        crate::files::Files::new(self.clone())
    }

    pub(crate) fn service(&self) -> Option<&Arc<crate::service::Mcp>> {
        self.inner.service.as_ref()
    }

    /// The application's base URL (scheme, host and port) as the client reached it, for links.
    #[must_use]
    pub fn base_url(&self) -> &str {
        &self.inner.base_url
    }
}

/// Builds contexts (the dispatcher's side).
pub(crate) struct ContextBuilder {
    pub(crate) principal: Arc<Principal>,
    pub(crate) user: Option<Arc<dyn Any + Send + Sync>>,
    pub(crate) server: String,
    pub(crate) client: ClientInfo,
    pub(crate) progress: Option<(Value, UnboundedSender<Value>)>,
    pub(crate) cancel: CancellationToken,
    pub(crate) approval_id: Option<String>,
    pub(crate) input_responses: Map<String, Value>,
    pub(crate) service: Option<Arc<crate::service::Mcp>>,
    pub(crate) base_url: String,
}

impl ContextBuilder {
    pub(crate) fn build(&self, tool: &str) -> ToolContext {
        ToolContext {
            inner: Arc::new(Inner {
                principal: Arc::clone(&self.principal),
                user: self.user.clone(),
                server: self.server.clone(),
                tool: tool.to_owned(),
                client: self.client.clone(),
                progress: self.progress.as_ref().map(|(token, sender)| Progress {
                    token: token.clone(),
                    sender: sender.clone(),
                    last: Mutex::new(f64::NEG_INFINITY),
                }),
                cancel: self.cancel.clone(),
                approval_id: self.approval_id.clone(),
                input_responses: self.input_responses.clone(),
                service: self.service.clone(),
                base_url: self.base_url.clone(),
            }),
        }
    }
}

impl ToolContext {
    /// A context for tests and for calling handlers outside a request.
    #[must_use]
    pub fn for_principal(principal: Principal) -> Self {
        ContextBuilder {
            principal: Arc::new(principal),
            user: None,
            server: "default".into(),
            client: ClientInfo::default(),
            progress: None,
            cancel: CancellationToken::new(),
            approval_id: None,
            input_responses: Map::new(),
            service: None,
            base_url: String::new(),
        }
        .build("")
    }
}
