//! An OAuth 2.1 authorization server for MCP clients that connect with a browser login.
//!
//! * Protected resource metadata (RFC 9728) at `/.well-known/oauth-protected-resource{endpoint}`.
//! * Authorization server metadata (RFC 8414) at `/.well-known/oauth-authorization-server`.
//! * Client ID metadata documents: an `https` `client_id` is fetched (through the SSRF-safe
//!   fetcher) and must list the `redirect_uri`.
//! * Dynamic client registration (RFC 7591) for public clients, for older clients.
//! * Authorization code with PKCE S256 only, single-use codes, a consent page where the user
//!   picks full access or a narrower scope, refresh token rotation with reuse detection, and
//!   revocation (RFC 7009).
//!
//! Tokens are bound to the endpoint (`resource`) they were requested for.

use std::collections::HashMap;

use base64::Engine;
use laravel::auth::Auth;
use laravel::db;
use laravel::http::{IntoResponse, Json, Request, Response};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};

use crate::approval::routes::{query, service};
use crate::auth::token::Refreshed;
use crate::auth::{McpUser, NewToken, PermissionSubject, Scope, TokenSource, TokenStore};
use crate::db::{now, opt};
use crate::service::Mcp;

fn cors(response: Response) -> Response {
    response
        .with_header("access-control-allow-origin", "*")
        .with_header(
            "access-control-expose-headers",
            "www-authenticate, mcp-session-id",
        )
}

fn no_store(response: Response) -> Response {
    cors(
        response
            .with_header("cache-control", "no-store")
            .with_header("pragma", "no-cache"),
    )
}

/// `OPTIONS` on the metadata, OAuth and MCP endpoints: CORS preflight for browser-based clients.
/// The MCP endpoint itself still validates `Origin` on every real request.
pub async fn preflight() -> Response {
    cors(().with_status(204))
        .with_header("access-control-allow-methods", "GET, POST, DELETE, OPTIONS")
        .with_header(
            "access-control-allow-headers",
            "authorization, content-type, accept, mcp-protocol-version, mcp-method, mcp-name, mcp-session-id, last-event-id",
        )
        .with_header("access-control-max-age", "86400")
}

fn oauth_error(status: u16, error: &str, description: &str) -> Response {
    no_store(Json(json!({ "error": error, "error_description": description })).with_status(status))
}

fn scopes_supported(service: &Mcp) -> Vec<String> {
    let mut scopes = vec!["mcp".to_owned()];
    for group in crate::admin::catalogue_groups(service).keys() {
        scopes.push(format!("{group}:ro"));
        scopes.push(format!("{group}:rw"));
    }
    scopes
}

/// `GET /.well-known/oauth-protected-resource{path}`.
pub async fn protected_resource(request: Request) -> laravel::Result<Response> {
    let service = service().await?;
    let origin = request.origin();
    let suffix = request
        .path()
        .strip_prefix("/.well-known/oauth-protected-resource")
        .unwrap_or_default();
    let server = if suffix.is_empty() || suffix == "/" {
        service.servers().first()
    } else {
        service
            .servers()
            .iter()
            .find(|server| server.path == suffix)
    }
    .ok_or_else(|| laravel::abort(404))?;
    Ok(Json(json!({
        "resource": format!("{origin}{}", server.path),
        "authorization_servers": [origin],
        "bearer_methods_supported": ["header"],
        "scopes_supported": scopes_supported(&service),
        "resource_name": server.title.clone().unwrap_or_else(|| server.name.clone()),
    }))
    .into_response()
    .with_header("cache-control", "public, max-age=3600")
    .with_header("access-control-allow-origin", "*"))
}

/// `GET /.well-known/oauth-authorization-server`.
pub async fn authorization_server(request: Request) -> laravel::Result<Response> {
    let service = service().await?;
    let origin = request.origin();
    let prefix = service.config.prefix();
    Ok(Json(json!({
        "issuer": origin,
        "authorization_endpoint": format!("{origin}{prefix}/oauth/authorize"),
        "token_endpoint": format!("{origin}{prefix}/oauth/token"),
        "registration_endpoint": format!("{origin}{prefix}/oauth/register"),
        "revocation_endpoint": format!("{origin}{prefix}/oauth/revoke"),
        "response_types_supported": ["code"],
        "response_modes_supported": ["query"],
        "grant_types_supported": ["authorization_code", "refresh_token"],
        "code_challenge_methods_supported": ["S256"],
        "token_endpoint_auth_methods_supported": ["none"],
        "revocation_endpoint_auth_methods_supported": ["none"],
        "scopes_supported": scopes_supported(&service),
        "client_id_metadata_document_supported": true,
        "authorization_response_iss_parameter_supported": true,
    }))
    .into_response()
    .with_header("cache-control", "public, max-age=3600")
    .with_header("access-control-allow-origin", "*"))
}

/// Whether a redirect URI may be registered: `https`, `http` on a loopback host, or a private-use
/// scheme of a native app; never with a fragment or a dangerous scheme.
#[must_use]
pub fn valid_redirect_uri(uri: &str) -> bool {
    let Ok(parsed) = url::Url::parse(uri) else {
        return false;
    };
    if parsed.fragment().is_some() {
        return false;
    }
    match parsed.scheme() {
        "https" => parsed.host_str().is_some(),
        "http" => matches!(parsed.host_str(), Some("localhost" | "127.0.0.1" | "[::1]")),
        "javascript" | "data" | "file" | "vbscript" | "about" | "blob" | "ftp" | "ws" | "wss" => {
            false
        }
        scheme => scheme.contains('.') || scheme.len() > 2,
    }
}

/// Loopback redirect URIs match on any port (RFC 8252); others match exactly.
fn redirect_matches(registered: &str, given: &str) -> bool {
    if registered == given {
        return true;
    }
    let (Ok(registered), Ok(given)) = (url::Url::parse(registered), url::Url::parse(given)) else {
        return false;
    };
    registered.scheme() == "http"
        && given.scheme() == "http"
        && matches!(
            registered.host_str(),
            Some("localhost" | "127.0.0.1" | "[::1]")
        )
        && registered.host_str() == given.host_str()
        && registered.path() == given.path()
        && registered.query() == given.query()
}

/// A registered or fetched client.
#[derive(Debug, Clone)]
pub struct Client {
    /// The client id.
    pub client_id: String,
    /// The name shown on the consent page.
    pub name: String,
    /// The allowed redirect URIs.
    pub redirect_uris: Vec<String>,
}

fn body_params(request: &Request) -> HashMap<String, String> {
    let Some(body) = request.content() else {
        return HashMap::new();
    };
    if let Ok(Value::Object(object)) = serde_json::from_slice::<Value>(body) {
        return object
            .into_iter()
            .map(|(key, value)| {
                let text = value
                    .as_str()
                    .map_or_else(|| value.to_string(), str::to_owned);
                (key, text)
            })
            .collect();
    }
    url::form_urlencoded::parse(body).into_owned().collect()
}

/// `POST /mcp/oauth/register`: dynamic client registration for public clients.
pub async fn register(request: Request) -> laravel::Result<Response> {
    let service = service().await?;
    let ip = request.ip().to_string();
    if let Some(seconds) = crate::limit::failed_auth(&format!("register:{ip}"), 20).await? {
        return Ok(oauth_error(
            429,
            "slow_down",
            &format!("Too many registrations. Retry in {seconds} seconds."),
        ));
    }
    let body: Value = request
        .content()
        .and_then(|body| serde_json::from_slice(body).ok())
        .unwrap_or(Value::Null);
    let redirect_uris: Vec<String> = body
        .get("redirect_uris")
        .and_then(|uris| serde_json::from_value(uris.clone()).ok())
        .unwrap_or_default();
    if redirect_uris.is_empty()
        || redirect_uris.len() > 5
        || !redirect_uris.iter().all(|uri| valid_redirect_uri(uri))
    {
        return Ok(oauth_error(
            400,
            "invalid_redirect_uri",
            "Give 1 to 5 redirect URIs: https, http on localhost, or an app scheme.",
        ));
    }
    if let Some(method) = body
        .get("token_endpoint_auth_method")
        .and_then(Value::as_str)
        && method != "none"
    {
        return Ok(oauth_error(
            400,
            "invalid_client_metadata",
            "Only public clients (token_endpoint_auth_method none) are supported.",
        ));
    }
    let name: String = body
        .get("client_name")
        .and_then(Value::as_str)
        .unwrap_or("MCP client")
        .chars()
        .filter(|character| !character.is_control())
        .take(100)
        .collect();
    let client_id = format!("mcp_client_{}", crate::crypto::random_token(18));
    let tenant = crate::tenant::current();
    let uris = serde_json::to_string(&redirect_uris)?;
    let at = now();
    db::query!(crate::db::CENTRAL, "INSERT INTO mcp_oauth_clients (tenant_id, client_id, client_name, redirect_uris, kind, created_at) VALUES ({tenant}, {client_id}, {name}, {uris}, 'dcr', {at})"
    )
    .insert()
    .await?;
    let _ = service;
    Ok(no_store(
        Json(json!({
            "client_id": client_id,
            "client_name": name,
            "redirect_uris": redirect_uris,
            "token_endpoint_auth_method": "none",
            "grant_types": ["authorization_code", "refresh_token"],
            "response_types": ["code"],
            "client_id_issued_at": at,
        }))
        .with_status(201),
    ))
}

async fn stored_client(client_id: &str) -> laravel::Result<Option<(Client, String, Option<i64>)>> {
    let tenant = crate::tenant::current();
    let Some(row) = db::query!(
        crate::db::CENTRAL,
        "SELECT * FROM mcp_oauth_clients WHERE client_id = {client_id} AND tenant_id = {tenant}"
    )
    .select_one()
    .await?
    else {
        return Ok(None);
    };
    let uris: String = row.try_get("redirect_uris")?;
    Ok(Some((
        Client {
            client_id: client_id.to_owned(),
            name: row.try_get("client_name")?,
            redirect_uris: serde_json::from_str(&uris).unwrap_or_default(),
        },
        row.try_get("kind")?,
        opt(&row, "fetched_at"),
    )))
}

/// Find a client: a registered one, or a client ID metadata document fetched from its `https`
/// URL (cached for a day).
///
/// # Errors
///
/// Fails when the database fails.
pub async fn find_client(service: &Mcp, client_id: &str) -> laravel::Result<Option<Client>> {
    let stored = stored_client(client_id).await?;
    let is_url = client_id.starts_with("https://");
    if let Some((client, kind, fetched_at)) = &stored
        && (kind != "cimd" || fetched_at.is_some_and(|fetched| fetched > now() - 86_400))
    {
        return Ok(Some(client.clone()));
    }
    if !is_url {
        return Ok(None);
    }
    let Ok(fetched) = crate::files::fetch::fetch(client_id, 64 * 1024, &service.fetch).await else {
        return Ok(stored.map(|(client, _, _)| client));
    };
    let Ok(document) = serde_json::from_slice::<Value>(&fetched.bytes) else {
        return Ok(None);
    };
    if document.get("client_id").and_then(Value::as_str) != Some(client_id) {
        return Ok(None);
    }
    let redirect_uris: Vec<String> = document
        .get("redirect_uris")
        .and_then(|uris| serde_json::from_value(uris.clone()).ok())
        .unwrap_or_default();
    if redirect_uris.is_empty() || !redirect_uris.iter().all(|uri| valid_redirect_uri(uri)) {
        return Ok(None);
    }
    let name: String = document
        .get("client_name")
        .and_then(Value::as_str)
        .unwrap_or(client_id)
        .chars()
        .filter(|character| !character.is_control())
        .take(100)
        .collect();
    let tenant = crate::tenant::current();
    let uris = serde_json::to_string(&redirect_uris)?;
    let at = now();
    if stored.is_some() {
        db::query!(crate::db::CENTRAL, "UPDATE mcp_oauth_clients SET client_name = {name}, redirect_uris = {uris}, fetched_at = {at} WHERE client_id = {client_id} AND tenant_id = {tenant}")
            .update()
            .await?;
    } else {
        db::query!(crate::db::CENTRAL, "INSERT INTO mcp_oauth_clients (tenant_id, client_id, client_name, redirect_uris, kind, fetched_at, created_at) VALUES ({tenant}, {client_id}, {name}, {uris}, 'cimd', {at}, {at})")
            .insert()
            .await?;
    }
    Ok(Some(Client {
        client_id: client_id.to_owned(),
        name,
        redirect_uris,
    }))
}

struct AuthorizeRequest {
    client: Client,
    redirect_uri: String,
    state: Option<String>,
    challenge: String,
    scope: String,
    resource: String,
}

fn redirect_with(uri: &str, params: &[(&str, &str)]) -> Response {
    let mut url = url::Url::parse(uri).expect("redirect URIs are validated");
    {
        let mut pairs = url.query_pairs_mut();
        for (key, value) in params {
            pairs.append_pair(key, value);
        }
    }
    laravel::http::Redirect::to(url.as_str()).into_response()
}

fn error_page(message: &str) -> Response {
    let page = format!(
        "<!doctype html><html lang=\"en\"><head><meta charset=\"utf-8\"><title>Can't connect</title></head><body style=\"font-family:system-ui;max-width:36rem;margin:3rem auto\"><h1>This connection request isn't valid</h1><p>{}</p></body></html>",
        escape(message)
    );
    page.with_status(400)
        .with_header("content-type", "text/html; charset=utf-8")
}

fn escape(text: &str) -> String {
    text.replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('"', "&quot;")
        .replace('\'', "&#39;")
}

async fn read_authorize(
    service: &Mcp,
    params: &HashMap<String, String>,
    origin: &str,
) -> laravel::Result<Result<AuthorizeRequest, Response>> {
    let get = |key: &str| {
        params
            .get(key)
            .map(String::as_str)
            .filter(|value| !value.is_empty())
    };
    let Some(client_id) = get("client_id") else {
        return Ok(Err(error_page("The client_id is missing.")));
    };
    let Some(client) = find_client(service, client_id).await? else {
        return Ok(Err(error_page(
            "The client isn't registered and its metadata document can't be used.",
        )));
    };
    let redirect_uri = match get("redirect_uri") {
        Some(uri) => uri.to_owned(),
        None if client.redirect_uris.len() == 1 => client.redirect_uris[0].clone(),
        None => return Ok(Err(error_page("The redirect_uri is missing."))),
    };
    if !client
        .redirect_uris
        .iter()
        .any(|registered| redirect_matches(registered, &redirect_uri))
    {
        return Ok(Err(error_page(
            "The redirect_uri isn't registered for this client.",
        )));
    }
    let state = get("state").map(str::to_owned);
    let fail = |error: &str, description: &str| {
        let mut params = vec![
            ("error", error),
            ("error_description", description),
            ("iss", origin),
        ];
        if let Some(state) = &state {
            params.push(("state", state.as_str()));
        }
        redirect_with(&redirect_uri, &params)
    };
    if get("response_type") != Some("code") {
        return Ok(Err(fail(
            "unsupported_response_type",
            "Only the code flow is supported.",
        )));
    }
    let Some(challenge) =
        get("code_challenge").filter(|challenge| (43..=128).contains(&challenge.len()))
    else {
        return Ok(Err(fail(
            "invalid_request",
            "A PKCE code_challenge is required.",
        )));
    };
    if get("code_challenge_method") != Some("S256") {
        return Ok(Err(fail(
            "invalid_request",
            "The code_challenge_method must be S256.",
        )));
    }
    let resource = match get("resource") {
        Some(resource) => {
            let known = service.servers().iter().any(|server| {
                crate::service::same_resource(resource, &format!("{origin}{}", server.path))
            });
            if !known {
                return Ok(Err(fail(
                    "invalid_target",
                    "The resource isn't an MCP endpoint of this application.",
                )));
            }
            resource.to_owned()
        }
        None => format!(
            "{origin}{}",
            service
                .servers()
                .first()
                .map_or("/mcp", |server| server.path.as_str())
        ),
    };
    Ok(Ok(AuthorizeRequest {
        challenge: challenge.to_owned(),
        scope: get("scope").unwrap_or("mcp").to_owned(),
        redirect_uri,
        state,
        client,
        resource,
    }))
}

fn login_redirect(service: &Mcp, request: &Request) -> Response {
    let intended: String =
        url::form_urlencoded::byte_serialize(request.full_url().as_bytes()).collect();
    laravel::http::Redirect::to(service.config.login_url.replace("{intended}", &intended))
        .into_response()
}

/// `GET /mcp/oauth/authorize`: the consent page.
pub async fn authorize<U: McpUser>(auth: Auth<U>, request: Request) -> laravel::Result<Response> {
    let service = service().await?;
    let params = query(&request);
    let origin = request.origin();
    let authorize = match read_authorize(&service, &params, &origin).await? {
        Ok(authorize) => authorize,
        Err(response) => return Ok(response),
    };
    let Some(user) = auth.user().await? else {
        return Ok(login_redirect(&service, &request));
    };
    let requested = Scope::from_oauth(&authorize.scope);
    let groups = crate::admin::catalogue_groups(&service);
    let token = laravel::session::csrf_token().unwrap_or_default();
    let hidden: String = params
        .iter()
        .filter(|(key, _)| {
            !matches!(
                key.as_str(),
                "_token" | "decision" | "access" | "groups" | "days"
            )
        })
        .map(|(key, value)| {
            format!(
                "<input type=\"hidden\" name=\"{}\" value=\"{}\">",
                escape(key),
                escape(value)
            )
        })
        .collect();
    let group_boxes: String = groups
        .iter()
        .map(|(group, (_, read, write))| {
            let preselected = match &requested {
                Scope::Limited { groups, .. } => groups.get(group).map(|access| access.as_scope()),
                Scope::Full => None,
            };
            format!(
                "<label><select name=\"group:{g}\"><option value=\"\">No access</option><option value=\"ro\"{ro}>Read</option><option value=\"rw\"{rw}>Read and change</option></select> {g} <small>({read} read, {write} write tools)</small></label><br>",
                g = escape(group),
                ro = if preselected == Some("ro") { " selected" } else { "" },
                rw = if preselected == Some("rw") { " selected" } else { "" },
            )
        })
        .collect();
    let config = &service.config;
    let settings = service.current_settings().await?;
    let page = format!(
        r#"<!doctype html><html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1"><title>Connect {client}</title>
<style>body{{font-family:system-ui,sans-serif;max-width:38rem;margin:3rem auto;padding:0 1rem;color:#1f2933}}fieldset{{border:1px solid #cbd2d9;border-radius:6px;margin:1rem 0}}button{{padding:.55rem 1.1rem;border-radius:6px;border:1px solid #9aa5b1;background:#fff;cursor:pointer;margin-right:.5rem}}button.allow{{background:#0b6e4f;color:#fff;border-color:#0b6e4f}}</style></head>
<body><h1>Connect {client}?</h1><p><strong>{client}</strong> wants to act as <strong>{user}</strong> through MCP. It will never be able to do more than you can, and actions that change important data wait for your approval in the app.</p><p>It will return to <code>{redirect}</code>.</p>
<form method="post" action="{prefix}/oauth/authorize"><input type="hidden" name="_token" value="{token}">{hidden}
<fieldset><legend>Access</legend><label><input type="radio" name="access" value="full"{full}> Everything I can do</label><br><label><input type="radio" name="access" value="limited"{limited}> Only these areas:</label><div style="margin:.5rem 0 0 1.5rem">{group_boxes}</div></fieldset>
<p><label>Keep the connection for <input type="number" name="days" min="1" max="{max_days}" value="{default_days}" style="width:5rem"> days</label></p>
<button class="allow" type="submit" name="decision" value="allow">Allow</button><button type="submit" name="decision" value="deny">Deny</button></form></body></html>"#,
        client = escape(&authorize.client.name),
        user = escape(&user.mcp_name()),
        redirect = escape(&authorize.redirect_uri),
        prefix = config.prefix(),
        token = escape(&token),
        full = if requested == Scope::Full {
            " checked"
        } else {
            ""
        },
        limited = if requested == Scope::Full {
            ""
        } else {
            " checked"
        },
        max_days = settings.token_max_days,
        default_days = settings.token_default_days,
    );
    Ok(page
        .with_header("content-type", "text/html; charset=utf-8")
        .with_header("cache-control", "no-store")
        .with_header("x-frame-options", "DENY")
        .with_header("content-security-policy", "frame-ancestors 'none'"))
}

/// `POST /mcp/oauth/authorize`: the user's decision.
pub async fn decide<U: McpUser>(auth: Auth<U>, request: Request) -> laravel::Result<Response> {
    let service = service().await?;
    let params = body_params(&request);
    let origin = request.origin();
    let authorize = match read_authorize(&service, &params, &origin).await? {
        Ok(authorize) => authorize,
        Err(response) => return Ok(response),
    };
    let Some(user) = auth.user().await? else {
        return Ok(login_redirect(&service, &request));
    };
    let with_state = |mut extra: Vec<(&'static str, String)>| {
        extra.push(("iss", origin.clone()));
        if let Some(state) = &authorize.state {
            extra.push(("state", state.clone()));
        }
        extra
    };
    if params.get("decision").map(String::as_str) != Some("allow") {
        let pairs = with_state(vec![
            ("error", "access_denied".into()),
            ("error_description", "The user denied the request.".into()),
        ]);
        let borrowed: Vec<(&str, &str)> = pairs
            .iter()
            .map(|(key, value)| (*key, value.as_str()))
            .collect();
        return Ok(redirect_with(&authorize.redirect_uri, &borrowed));
    }
    let scope = if params.get("access").map(String::as_str) == Some("limited") {
        let groups: Vec<(String, crate::tool::Access)> = params
            .iter()
            .filter_map(|(key, value)| {
                let group = key.strip_prefix("group:")?;
                let access = match value.as_str() {
                    "ro" => crate::tool::Access::Read,
                    "rw" => crate::tool::Access::Write,
                    _ => return None,
                };
                Some((group.to_owned(), access))
            })
            .collect();
        let requested_permissions: Vec<String> = match Scope::from_oauth(&authorize.scope) {
            Scope::Limited { permissions, .. } => permissions.into_iter().collect(),
            Scope::Full => Vec::new(),
        };
        Scope::limited(requested_permissions, groups)
    } else {
        Scope::Full
    };
    let subject = PermissionSubject::new(user.mcp_id(), U::MORPH, crate::tenant::current());
    if let Err(message) = crate::admin::validate_scope(&service, &subject, &scope).await? {
        return Ok(error_page(&message));
    }
    let settings = service.current_settings().await?;
    let days: i64 = params
        .get("days")
        .and_then(|days| days.parse().ok())
        .unwrap_or(settings.token_default_days)
        .clamp(1, settings.token_max_days);
    let code = crate::crypto::random_token(32);
    let code_hash = crate::crypto::sha256_hex(code.as_bytes());
    let tenant = crate::tenant::current();
    let at = now();
    let expires = at + service.config.oauth_code_ttl_seconds.max(10);
    let scope_json = serde_json::to_string(&scope)?;
    let user_id = user.mcp_id();
    let user_type = U::MORPH;
    let (client_id, redirect_uri, challenge, resource) = (
        &authorize.client.client_id,
        &authorize.redirect_uri,
        &authorize.challenge,
        &authorize.resource,
    );
    db::query!(crate::db::CENTRAL, "INSERT INTO mcp_oauth_codes (tenant_id, code_hash, client_id, redirect_uri, code_challenge, resource, scope, user_id, user_type, token_days, expires_at, created_at)
         VALUES ({tenant}, {code_hash}, {client_id}, {redirect_uri}, {challenge}, {resource}, {scope_json}, {user_id}, {user_type}, {days}, {expires}, {at})"
    )
    .insert()
    .await?;
    let pairs = with_state(vec![("code", code)]);
    let borrowed: Vec<(&str, &str)> = pairs
        .iter()
        .map(|(key, value)| (*key, value.as_str()))
        .collect();
    Ok(redirect_with(&authorize.redirect_uri, &borrowed))
}

/// Whether a PKCE verifier matches its S256 challenge.
#[must_use]
pub fn pkce_matches(verifier: &str, challenge: &str) -> bool {
    if !(43..=128).contains(&verifier.len()) {
        return false;
    }
    let digest = Sha256::digest(verifier.as_bytes());
    let computed = base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(digest);
    crate::crypto::constant_eq(computed.as_bytes(), challenge.as_bytes())
}

fn token_response(issued: &crate::auth::IssuedToken) -> Response {
    let expires_in = issued
        .record
        .expires_at
        .map_or(0, |expires| (expires - now()).max(0));
    no_store(
        Json(json!({
            "access_token": issued.plain,
            "token_type": "Bearer",
            "expires_in": expires_in,
            "refresh_token": issued.refresh,
            "scope": issued.record.scope.to_oauth(),
        }))
        .into_response(),
    )
}

/// `POST /mcp/oauth/token`.
pub async fn token(request: Request) -> laravel::Result<Response> {
    let service = service().await?;
    let params = body_params(&request);
    let get = |key: &str| {
        params
            .get(key)
            .map(String::as_str)
            .filter(|value| !value.is_empty())
    };
    match get("grant_type") {
        Some("authorization_code") => {
            let (Some(code), Some(verifier), Some(client_id)) =
                (get("code"), get("code_verifier"), get("client_id"))
            else {
                return Ok(oauth_error(
                    400,
                    "invalid_request",
                    "code, code_verifier and client_id are required.",
                ));
            };
            let code_hash = crate::crypto::sha256_hex(code.as_bytes());
            let tenant = crate::tenant::current();
            let Some(row) = db::query!(crate::db::CENTRAL, "SELECT * FROM mcp_oauth_codes WHERE code_hash = {code_hash} AND tenant_id = {tenant}")
                .select_one()
                .await?
            else {
                return Ok(oauth_error(400, "invalid_grant", "The code is invalid."));
            };
            let id: i64 = row.try_get("id")?;
            let at = now();
            let spent = db::query!(
                crate::db::CENTRAL,
                "UPDATE mcp_oauth_codes SET used_at = {at} WHERE id = {id} AND used_at IS NULL"
            )
            .update()
            .await?;
            if spent != 1 {
                if let Some(token_id) = opt::<i64>(&row, "token_id") {
                    TokenStore::revoke(token_id).await?;
                }
                return Ok(oauth_error(
                    400,
                    "invalid_grant",
                    "The code was already used; the tokens it issued are revoked.",
                ));
            }
            let expires: i64 = row.try_get("expires_at")?;
            let stored_client: String = row.try_get("client_id")?;
            let stored_redirect: String = row.try_get("redirect_uri")?;
            let challenge: String = row.try_get("code_challenge")?;
            let resource: String = row.try_get("resource")?;
            if expires <= at
                || stored_client != client_id
                || get("redirect_uri").is_some_and(|uri| uri != stored_redirect)
                || get("resource")
                    .is_some_and(|given| !crate::service::same_resource(given, &resource))
                || !pkce_matches(verifier, &challenge)
            {
                return Ok(oauth_error(
                    400,
                    "invalid_grant",
                    "The code, client, redirect URI, resource or verifier doesn't match.",
                ));
            }
            let code_user: String = row.try_get("user_id")?;
            let code_user_type: String = row.try_get("user_type")?;
            let active = service
                .loader
                .load(&code_user)
                .await?
                .is_some_and(|user| user.active && user.user_type == code_user_type);
            if !active {
                return Ok(oauth_error(
                    400,
                    "invalid_grant",
                    "The user who granted access can no longer use the application.",
                ));
            }
            let scope_json: String = row.try_get("scope")?;
            let scope: Scope = serde_json::from_str(&scope_json).unwrap_or(Scope::Limited {
                permissions: Default::default(),
                groups: Default::default(),
            });
            let settings = service.current_settings().await?;
            let days: i64 = opt(&row, "token_days").unwrap_or(settings.token_default_days);
            let client_name = find_client(&service, client_id)
                .await?
                .map_or_else(|| client_id.to_owned(), |client| client.name);
            let mut new = NewToken::manual(
                row.try_get::<String>("user_id")?,
                row.try_get::<String>("user_type")?,
                client_name,
                scope,
                Some(at + settings.oauth_access_ttl_seconds.max(60)),
            );
            new.source = TokenSource::OAuth;
            new.client_id = Some(client_id.to_owned());
            new.resource = Some(resource);
            new.refresh_expires_at = Some(Some(at + days * 86_400));
            let issued = TokenStore::issue(new).await?;
            let token_id = issued.record.id;
            db::query!(
                crate::db::CENTRAL,
                "UPDATE mcp_oauth_codes SET token_id = {token_id} WHERE id = {id}"
            )
            .update()
            .await?;
            db::query!(crate::db::CENTRAL, "UPDATE mcp_oauth_clients SET last_used_at = {at} WHERE client_id = {client_id} AND tenant_id = {tenant}")
                .update()
                .await?;
            Ok(token_response(&issued))
        }
        Some("refresh_token") => {
            let (Some(refresh), Some(client_id)) = (get("refresh_token"), get("client_id")) else {
                return Ok(oauth_error(
                    400,
                    "invalid_request",
                    "refresh_token and client_id are required.",
                ));
            };
            let ttl = service.current_settings().await?.oauth_access_ttl_seconds;
            match TokenStore::refresh(refresh, ttl.max(60)).await? {
                Refreshed::Rotated(issued)
                    if issued.record.client_id.as_deref() == Some(client_id) =>
                {
                    // The user is checked again: a deactivated or deleted user's connection ends.
                    if service
                        .principal_of_token(issued.record.id)
                        .await?
                        .is_none()
                    {
                        TokenStore::revoke(issued.record.id).await?;
                        return Ok(oauth_error(
                            400,
                            "invalid_grant",
                            "The user who granted access can no longer use the application.",
                        ));
                    }
                    Ok(token_response(&issued))
                }
                Refreshed::Rotated(issued) => {
                    TokenStore::revoke(issued.record.id).await?;
                    Ok(oauth_error(
                        400,
                        "invalid_grant",
                        "The refresh token belongs to another client.",
                    ))
                }
                Refreshed::ReuseDetected => Ok(oauth_error(
                    400,
                    "invalid_grant",
                    "The refresh token was already used; the connection is revoked.",
                )),
                Refreshed::Invalid => Ok(oauth_error(
                    400,
                    "invalid_grant",
                    "The refresh token is invalid or expired.",
                )),
            }
        }
        _ => Ok(oauth_error(
            400,
            "unsupported_grant_type",
            "Use authorization_code or refresh_token.",
        )),
    }
}

/// `POST /mcp/oauth/revoke`.
pub async fn revoke(request: Request) -> laravel::Result<Response> {
    let params = body_params(&request);
    if let Some(token) = params.get("token").filter(|token| !token.is_empty()) {
        TokenStore::revoke_plain(token).await?;
    }
    Ok(no_store(Json(json!({})).into_response()))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn redirect_uris_are_checked() {
        assert!(valid_redirect_uri("https://app.example.com/callback"));
        assert!(valid_redirect_uri("http://localhost:33418/callback"));
        assert!(valid_redirect_uri("http://127.0.0.1/cb"));
        assert!(valid_redirect_uri(
            "cursor://anysphere.cursor-retrieval/oauth/callback"
        ));
        assert!(!valid_redirect_uri("http://example.com/cb"));
        assert!(!valid_redirect_uri("javascript:alert(1)"));
        assert!(!valid_redirect_uri("https://app.example.com/cb#x"));
        assert!(!valid_redirect_uri("data:text/html,hi"));
        assert!(!valid_redirect_uri("not a url"));
    }

    #[test]
    fn loopback_redirects_match_any_port() {
        assert!(redirect_matches(
            "http://127.0.0.1/cb",
            "http://127.0.0.1:5555/cb"
        ));
        assert!(!redirect_matches(
            "http://127.0.0.1/cb",
            "http://127.0.0.1:5555/other"
        ));
        assert!(!redirect_matches("https://a.test/cb", "https://a.test/cb2"));
        assert!(redirect_matches("https://a.test/cb", "https://a.test/cb"));
    }

    #[test]
    fn pkce_s256() {
        let verifier = "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk";
        assert!(pkce_matches(
            verifier,
            "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM"
        ));
        assert!(!pkce_matches(
            verifier,
            "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cX"
        ));
        assert!(!pkce_matches(
            "short",
            "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM"
        ));
    }
}
