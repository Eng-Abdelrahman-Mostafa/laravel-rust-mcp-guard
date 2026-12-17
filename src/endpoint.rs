//! The Streamable HTTP endpoint of a server.
//!
//! One POST endpoint serves both protocol eras:
//!
//! * 2026-07-28 (stateless): every request carries `_meta` with the protocol version and the
//!   client's capabilities, mirrored in the `MCP-Protocol-Version`, `Mcp-Method` and `Mcp-Name`
//!   headers, which must match.
//! * 2025-11-25, 2025-06-18 and 2025-03-26: an `initialize` handshake opens a session
//!   (`Mcp-Session-Id`), bound to the token that opened it. `DELETE` ends it.
//!
//! Responses are JSON, or an SSE stream when the client asked for progress or opened
//! `subscriptions/listen`. Closing the stream cancels the call.

use std::sync::Arc;

use laravel::http::sse::{Event, EventStream};
use laravel::http::{IntoResponse, Json, Request, Response};
use serde_json::{Map, Value, json};

use crate::audit::Recorder;
use crate::audit::recorder::ClientDetails;
use crate::context::ClientInfo;
use crate::dispatch::{self, Call};
use crate::protocol::{self, Incoming, RpcError, code};
use crate::server::ServerRuntime;
use crate::service::{AuthFailure, Mcp};

fn rpc_error(id: Option<&Value>, error: &RpcError) -> Response {
    Json(protocol::error_response(id, error)).with_status(error.status)
}

fn header<'a>(request: &'a Request, name: &str) -> Option<&'a str> {
    request
        .header(name)
        .map(str::trim)
        .filter(|value| !value.is_empty())
}

/// Whether the request's `Origin`, when present, is the endpoint's own or an allowed one.
fn origin_allowed(service: &Mcp, request: &Request) -> bool {
    let Some(origin) = header(request, "origin") else {
        return true;
    };
    if origin == "null" {
        return false;
    }
    let own = request.origin();
    origin.eq_ignore_ascii_case(&own)
        || service
            .config
            .allowed_origins
            .iter()
            .any(|allowed| allowed == "*" || allowed.eq_ignore_ascii_case(origin))
}

fn accepts_json(request: &Request) -> bool {
    match header(request, "accept") {
        None => true,
        Some(accept) => {
            let accept = accept.to_ascii_lowercase();
            accept.contains("application/json")
                || accept.contains("*/*")
                || accept.contains("application/*")
        }
    }
}

fn accepts_sse(request: &Request) -> bool {
    header(request, "accept").is_some_and(|accept| {
        let accept = accept.to_ascii_lowercase();
        accept.contains("text/event-stream") || accept.contains("*/*")
    })
}

fn unauthorized(request: &Request, server: &ServerRuntime, failure: AuthFailure) -> Response {
    let metadata = format!(
        "{}/.well-known/oauth-protected-resource{}",
        request.origin(),
        server.path
    );
    let challenge = match failure {
        AuthFailure::Missing => {
            format!("Bearer resource_metadata=\"{metadata}\", scope=\"mcp\"")
        }
        AuthFailure::Invalid => format!(
            "Bearer error=\"invalid_token\", error_description=\"The token is invalid, expired or revoked\", resource_metadata=\"{metadata}\", scope=\"mcp\""
        ),
    };
    Json(protocol::error_response(
        None,
        &RpcError::new(
            code::INVALID_REQUEST,
            "Authentication required: send a valid MCP token as a Bearer token.",
        ),
    ))
    .with_status(401)
    .with_header("www-authenticate", challenge)
}

fn served_here(server: &ServerRuntime) -> bool {
    let central = crate::tenant::current().is_empty();
    !(server.tenant_only && central || server.central_only && !central)
}

async fn resolve(name: &str) -> laravel::Result<(Arc<Mcp>, Arc<ServerRuntime>)> {
    let service: Arc<Mcp> = Arc::from(laravel::resolve::<Mcp>().await?);
    let server = service
        .server(name)
        .cloned()
        .ok_or_else(|| laravel::abort(404))?;
    if !served_here(&server) {
        return Err(laravel::abort(404));
    }
    Ok((service, server))
}

/// The era-specific facts of one request.
struct Era {
    modern: bool,
    version: String,
    session: Option<crate::audit::recorder::Session>,
}

fn client_from_meta(meta: &Map<String, Value>, version: &str) -> ClientInfo {
    let info = meta.get(protocol::META_CLIENT_INFO);
    ClientInfo {
        name: info
            .and_then(|info| info.get("name"))
            .and_then(Value::as_str)
            .map(str::to_owned),
        version: info
            .and_then(|info| info.get("version"))
            .and_then(Value::as_str)
            .map(str::to_owned),
        protocol_version: version.to_owned(),
        capabilities: meta
            .get(protocol::META_CLIENT_CAPABILITIES)
            .cloned()
            .unwrap_or_else(|| json!({})),
        modern: true,
    }
}

/// Validate the 2026-07-28 rules for one message.
fn check_modern(
    request: &Request,
    method: &str,
    params: &Map<String, Value>,
    meta: &Map<String, Value>,
) -> Result<String, RpcError> {
    let version = meta
        .get(protocol::META_PROTOCOL_VERSION)
        .and_then(Value::as_str)
        .ok_or_else(|| {
            RpcError::invalid_params("_meta must carry the protocol version.").status(400)
        })?;
    let supported: Vec<&str> = protocol::MODERN_VERSIONS
        .iter()
        .chain(protocol::LEGACY_VERSIONS)
        .copied()
        .collect();
    if !protocol::MODERN_VERSIONS.contains(&version) {
        return Err(RpcError::unsupported_version(version, &supported));
    }
    match header(request, "mcp-protocol-version") {
        None => {
            return Err(RpcError::header_mismatch(
                "The MCP-Protocol-Version header is missing.",
            ));
        }
        Some(header) if header != version => {
            return Err(RpcError::header_mismatch(format!(
                "Header mismatch: MCP-Protocol-Version header value '{header}' does not match body value '{version}'"
            )));
        }
        Some(_) => {}
    }
    match header(request, "mcp-method") {
        None => {
            return Err(RpcError::header_mismatch(
                "The Mcp-Method header is missing.",
            ));
        }
        Some(header) if header != method => {
            return Err(RpcError::header_mismatch(format!(
                "Header mismatch: Mcp-Method header value '{header}' does not match body value '{method}'"
            )));
        }
        Some(_) => {}
    }
    if let Some(target) = protocol::target_name(method, params) {
        match header(request, "mcp-name").and_then(protocol::decode_header_value) {
            None => return Err(RpcError::header_mismatch("The Mcp-Name header is missing.")),
            Some(name) if name != target => {
                return Err(RpcError::header_mismatch(format!(
                    "Header mismatch: Mcp-Name header value '{name}' does not match body value '{target}'"
                )));
            }
            Some(_) => {}
        }
    }
    if !meta
        .get(protocol::META_CLIENT_CAPABILITIES)
        .is_some_and(Value::is_object)
    {
        return Err(
            RpcError::invalid_params("_meta must carry the client's capabilities.").status(400),
        );
    }
    Ok(version.to_owned())
}

fn negotiate_legacy(requested: Option<&str>) -> &'static str {
    protocol::LEGACY_VERSIONS
        .iter()
        .find(|version| Some(**version) == requested)
        .copied()
        .unwrap_or(protocol::LEGACY_VERSIONS[0])
}

/// Echo an allowed browser `Origin` so browser-based clients can read the response.
fn with_cors(request: &Request, response: Response) -> Response {
    match header(request, "origin") {
        Some(origin) => response
            .with_header("access-control-allow-origin", origin)
            .with_header(
                "access-control-expose-headers",
                "www-authenticate, mcp-session-id",
            )
            .with_header("vary", "origin"),
        None => response,
    }
}

/// `POST {endpoint}`.
pub(crate) async fn post(name: String, request: Request) -> laravel::Result<Response> {
    let (service, server) = resolve(&name).await?;
    if !origin_allowed(&service, &request) {
        return Ok(rpc_error(
            None,
            &RpcError::invalid_request("Origin not allowed.").status(403),
        ));
    }
    let response = handle_post(&service, &server, &request).await?;
    Ok(with_cors(&request, response))
}

#[allow(clippy::too_many_lines)]
async fn handle_post(
    service: &Arc<Mcp>,
    server: &Arc<ServerRuntime>,
    request: &Request,
) -> laravel::Result<Response> {
    if !accepts_json(request) {
        return Ok(rpc_error(
            None,
            &RpcError::invalid_request(
                "The Accept header must allow application/json and text/event-stream.",
            )
            .status(406),
        ));
    }
    let ip = request.ip().to_string();
    let ip_limit = service.config.ip_rate_limit_per_minute;
    if let Some(seconds) = crate::limit::auth_blocked(&ip, ip_limit).await? {
        return Ok(rpc_error(
            None,
            &RpcError::invalid_request("Too many failed authentications.").status(429),
        )
        .with_header("retry-after", seconds.to_string()));
    }
    let resource = format!("{}{}", request.origin(), server.path);
    let authenticated = match service
        .authenticate(request.bearer_token(), &resource)
        .await?
    {
        Ok(authenticated) => authenticated,
        Err(failure) => {
            crate::limit::failed_auth(&ip, ip_limit).await?;
            return Ok(unauthorized(request, server, failure));
        }
    };

    let body = request.content().cloned().unwrap_or_default();
    let message = match Incoming::parse(&body) {
        Ok(message) => message,
        Err(error) => return Ok(rpc_error(None, &error.status(400))),
    };
    let (id, method, params) = match message {
        Incoming::Request { id, method, params } => (Some(id), method, params),
        Incoming::Notification { method, params } => (None, method, params),
        Incoming::Response => return Ok(().with_status(202)),
    };
    let meta = params
        .get("_meta")
        .and_then(Value::as_object)
        .cloned()
        .unwrap_or_default();

    let era = if meta.contains_key(protocol::META_PROTOCOL_VERSION) {
        match check_modern(request, &method, &params, &meta) {
            Ok(version) => Era {
                modern: true,
                version,
                session: None,
            },
            Err(error) => return Ok(rpc_error(id.as_ref(), &error)),
        }
    } else if header(request, "mcp-protocol-version")
        .is_some_and(|version| protocol::MODERN_VERSIONS.contains(&version))
    {
        let error = RpcError::invalid_params(
            "_meta must carry the protocol version and the client's capabilities.",
        )
        .status(400);
        return Ok(rpc_error(id.as_ref(), &error));
    } else if method == "initialize" {
        Era {
            modern: false,
            version: String::new(),
            session: None,
        }
    } else {
        if let Some(version) = header(request, "mcp-protocol-version")
            && !protocol::LEGACY_VERSIONS.contains(&version)
        {
            let supported: Vec<&str> = protocol::MODERN_VERSIONS
                .iter()
                .chain(protocol::LEGACY_VERSIONS)
                .copied()
                .collect();
            return Ok(rpc_error(
                id.as_ref(),
                &RpcError::unsupported_version(version, &supported),
            ));
        }
        let Some(session_id) = header(request, "mcp-session-id") else {
            return Ok(rpc_error(
                id.as_ref(),
                &RpcError::invalid_request(
                    "Bad Request: the Mcp-Session-Id header is required. Send initialize first, or use protocol 2026-07-28.",
                )
                .status(400),
            ));
        };
        match Recorder::find_session(&server.name, session_id).await? {
            Some(session)
                if !session.ended && session.token_id == Some(authenticated.principal.token_id) =>
            {
                Era {
                    modern: false,
                    version: session.protocol_version.clone(),
                    session: Some(session),
                }
            }
            _ => {
                return Ok(rpc_error(
                    id.as_ref(),
                    &RpcError::invalid_request("Session not found.").status(404),
                ));
            }
        }
    };

    let Some(id) = id else {
        // Notifications need no answer. In a legacy session, `notifications/cancelled` stops the
        // request it names.
        if method == "notifications/cancelled"
            && let (Some(session), Some(request_id)) = (&era.session, params.get("requestId"))
        {
            service.inflight.cancel(session.id, request_id);
        }
        return Ok(().with_status(202));
    };

    let client = if era.modern {
        client_from_meta(&meta, &era.version)
    } else if method == "initialize" {
        let info = params.get("clientInfo");
        ClientInfo {
            name: info
                .and_then(|info| info.get("name"))
                .and_then(Value::as_str)
                .map(str::to_owned),
            version: info
                .and_then(|info| info.get("version"))
                .and_then(Value::as_str)
                .map(str::to_owned),
            protocol_version: negotiate_legacy(
                params.get("protocolVersion").and_then(Value::as_str),
            )
            .to_owned(),
            capabilities: params
                .get("capabilities")
                .cloned()
                .unwrap_or_else(|| json!({})),
            modern: false,
        }
    } else {
        let session = era.session.as_ref();
        ClientInfo {
            name: session.and_then(|session| session.client_name.clone()),
            version: session.and_then(|session| session.client_version.clone()),
            protocol_version: era.version.clone(),
            capabilities: json!({}),
            modern: false,
        }
    };

    let toolset = crate::approval::routes::query(request)
        .get("toolset")
        .cloned()
        .filter(|toolset| !toolset.is_empty());
    let details = ClientDetails {
        name: client.name.clone(),
        version: client.version.clone(),
        protocol_version: client.protocol_version.clone(),
        ip_address: Some(ip.clone()),
        user_agent: header(request, "user-agent").map(str::to_owned),
    };
    let mut call = Call::new(
        Arc::clone(service),
        Arc::clone(server),
        authenticated.principal,
        authenticated.user,
        client,
        toolset,
        Some(ip.clone()),
        request.origin(),
    );
    let tool = protocol::target_name(&method, &params)
        .filter(|_| method == "tools/call")
        .map(str::to_owned);

    if method == "initialize" && !era.modern {
        let session = Recorder::open_session(&server.name, &call.principal, &details).await?;
        let result = json!({
            "protocolVersion": call.client.protocol_version,
            "capabilities": dispatch::capabilities(&call),
            "serverInfo": server.info(),
            "instructions": server.instructions,
        });
        return Ok(Json(protocol::response(&id, result))
            .into_response()
            .with_header("mcp-session-id", session));
    }

    call.connection_id = match &era.session {
        Some(session) => {
            Recorder::touch_session(session.id, tool.as_deref(), Some(&ip)).await;
            Some(session.id)
        }
        None => {
            Recorder::touch_connection(&server.name, &call.principal, &details, tool.as_deref())
                .await
        }
    };

    if method == "subscriptions/listen" && era.modern {
        return Ok(listen(id).into_response());
    }

    let progress_token = meta
        .get("progressToken")
        .cloned()
        .filter(|token| token.is_string() || token.is_i64() || token.is_u64());
    if let Some(token) = progress_token
        && method == "tools/call"
        && accepts_sse(request)
    {
        return Ok(stream(call, id, method, params, token).into_response());
    }

    let _tracked = era
        .session
        .as_ref()
        .map(|session| service.inflight.track(session.id, &id, call.cancel.clone()));
    Ok(match dispatch::handle(&call, &method, &params).await {
        Ok(result) => Json(protocol::response(&id, result)).into_response(),
        // Before 2026-07-28 a JSON-RPC error travels in a 200 response.
        Err(error) if !era.modern => {
            Json(protocol::error_response(Some(&id), &error)).into_response()
        }
        Err(error) => rpc_error(Some(&id), &error),
    })
}

fn listen(id: Value) -> EventStream {
    EventStream::channel(move |sse| async move {
        let ack = protocol::notification(
            "notifications/subscriptions/acknowledged",
            json!({ "_meta": { protocol::META_SUBSCRIPTION_ID: id }, "notifications": {} }),
        );
        sse.send(Event::message(ack.to_string())).await?;
        // The catalogue doesn't change at runtime, so nothing else is ever sent; the stream stays
        // open with keep-alive comments until the client closes it.
        sse.closed().await;
        Ok(())
    })
    .without_end_event()
}

fn stream(
    mut call: Call,
    id: Value,
    method: String,
    params: Map<String, Value>,
    token: Value,
) -> EventStream {
    EventStream::channel(move |sse| async move {
        let (sender, mut receiver) = tokio::sync::mpsc::unbounded_channel::<Value>();
        call.progress = Some((token, sender));
        let _cancel_on_drop = call.cancel.clone().drop_guard();
        let tenant = call.principal.tenant_id.clone();
        let work = crate::tenant::within(&tenant, async {
            Ok::<_, laravel::Error>(dispatch::handle(&call, &method, &params).await)
        });
        tokio::pin!(work);
        let outcome = loop {
            tokio::select! {
                Some(notification) = receiver.recv() => {
                    sse.send(Event::message(notification.to_string())).await?;
                }
                outcome = &mut work => break outcome,
            }
        };
        while let Ok(notification) = receiver.try_recv() {
            sse.send(Event::message(notification.to_string())).await?;
        }
        let message = match outcome? {
            Ok(result) => protocol::response(&id, result),
            Err(error) => protocol::error_response(Some(&id), &error),
        };
        sse.send(Event::message(message.to_string())).await?;
        Ok(())
    })
    .without_end_event()
}

/// `GET {endpoint}`: no standalone stream is offered.
pub(crate) async fn get(name: String) -> laravel::Result<Response> {
    resolve(&name).await?;
    Ok(Json(protocol::error_response(
        None,
        &RpcError::invalid_request("Method Not Allowed: use POST."),
    ))
    .with_status(405)
    .with_header("allow", "POST, DELETE"))
}

/// `DELETE {endpoint}`: end a legacy session.
pub(crate) async fn delete(name: String, request: Request) -> laravel::Result<Response> {
    let response = delete_session(name, &request).await?;
    Ok(with_cors(&request, response))
}

async fn delete_session(name: String, request: &Request) -> laravel::Result<Response> {
    let (service, server) = resolve(&name).await?;
    if !origin_allowed(&service, request) {
        return Ok(rpc_error(
            None,
            &RpcError::invalid_request("Origin not allowed.").status(403),
        ));
    }
    let resource = format!("{}{}", request.origin(), server.path);
    let authenticated = match service
        .authenticate(request.bearer_token(), &resource)
        .await?
    {
        Ok(authenticated) => authenticated,
        Err(failure) => return Ok(unauthorized(request, &server, failure)),
    };
    let Some(session_id) = header(request, "mcp-session-id") else {
        return Ok(rpc_error(
            None,
            &RpcError::invalid_request("The Mcp-Session-Id header is required.").status(400),
        ));
    };
    match Recorder::find_session(&server.name, session_id).await? {
        Some(session)
            if !session.ended && session.token_id == Some(authenticated.principal.token_id) =>
        {
            Recorder::end_session(session.id).await?;
            Ok(().with_status(204))
        }
        _ => Ok(rpc_error(
            None,
            &RpcError::invalid_request("Session not found.").status(404),
        )),
    }
}
