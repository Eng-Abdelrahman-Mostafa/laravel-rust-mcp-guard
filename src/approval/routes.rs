//! The approval endpoints of the application's UI, in the `web` group with the session user.
//!
//! | Method | Path | |
//! | - | - | - |
//! | GET | `/mcp/approvals?status=pending` | The user's approvals (everyone's with the approve-others permission) |
//! | GET | `/mcp/approvals/{id}` | One approval, as JSON or as a page with approve and reject buttons |
//! | POST | `/mcp/approvals/{id}/approve` | Approve; the call runs once and the result is returned |
//! | POST | `/mcp/approvals/{id}/reject` | Reject, with an optional `reason` |
//! | GET | `/mcp/notifications?unread=1` | The user's in-app notifications |
//! | POST | `/mcp/notifications/read` | Mark `ids` (or all) read |

use laravel::auth::Authenticated;
use laravel::http::{IntoResponse, Json, Request, Response};
use laravel::routing::Params;
use serde_json::{Value, json};

use super::{ApprovalStore, DecideError, NotificationStore, approval_url, decide};
use crate::auth::{McpUser, PermissionSubject};
use crate::service::Mcp;

pub(crate) async fn service() -> laravel::Result<std::sync::Arc<Mcp>> {
    Ok(std::sync::Arc::from(laravel::resolve::<Mcp>().await?))
}

pub(crate) fn query(request: &Request) -> std::collections::HashMap<String, String> {
    request
        .uri()
        .query()
        .map(|query| {
            url::form_urlencoded::parse(query.as_bytes())
                .into_owned()
                .collect()
        })
        .unwrap_or_default()
}

pub(crate) fn base_url(request: &Request) -> String {
    request.origin()
}

async fn may_see_all<U: McpUser>(service: &Mcp, user: &U) -> laravel::Result<bool> {
    let Some(permission) = service.current_settings().await?.approve_others_permission else {
        return Ok(false);
    };
    let subject = PermissionSubject::new(user.mcp_id(), U::MORPH, crate::tenant::current());
    service.user_can(&subject, &permission).await
}

/// `GET /mcp/approvals`.
pub async fn index<U: McpUser>(
    Authenticated(user): Authenticated<U>,
    request: Request,
) -> laravel::Result<Json<Value>> {
    let service = service().await?;
    let query = query(&request);
    let status = match query.get("status").map(String::as_str) {
        None => Some("pending"),
        Some("all") => None,
        Some(other) => Some(other),
    };
    let everyone = query.get("scope").map(String::as_str) == Some("all")
        && may_see_all(&service, &user).await?;
    let id = user.mcp_id();
    let owner = (!everyone).then_some((id.as_str(), U::MORPH));
    let approvals = ApprovalStore::list(owner, status, 100).await?;
    let base = base_url(&request);
    let data: Vec<Value> = approvals
        .iter()
        .map(|approval| approval.to_json(&approval_url(&service, &base, &approval.id)))
        .collect();
    Ok(Json(json!({ "data": data })))
}

async fn find_visible<U: McpUser>(
    service: &Mcp,
    user: &U,
    id: &str,
) -> laravel::Result<super::Approval> {
    let approval = ApprovalStore::find(id)
        .await?
        .ok_or_else(|| laravel::abort(404))?;
    let own = approval.user_id == user.mcp_id() && approval.user_type == U::MORPH;
    if !own && !may_see_all(service, user).await? {
        return Err(laravel::abort(404));
    }
    Ok(approval)
}

/// Whether the request asks for the HTML page: a browser navigation names `text/html` in Accept.
/// API clients (`fetch` defaults to `*/*`) get JSON.
fn wants_html(request: &Request) -> bool {
    !request.wants_json()
        && request
            .header("accept")
            .is_some_and(|accept| accept.to_ascii_lowercase().contains("text/html"))
}

fn escape(text: &str) -> String {
    text.replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('"', "&quot;")
        .replace('\'', "&#39;")
}

/// `GET /mcp/approvals/{id}`: JSON, or a small page with approve and reject buttons for browsers.
pub async fn show<U: McpUser>(
    Authenticated(user): Authenticated<U>,
    Params(id): Params<String>,
    request: Request,
) -> laravel::Result<Response> {
    let service = service().await?;
    let approval = find_visible(&service, &user, &id).await?;
    let base = base_url(&request);
    let url = approval_url(&service, &base, &approval.id);
    let json = approval.to_json(&url);
    if !wants_html(&request) {
        return Ok(Json(json).into_response());
    }
    let prefix = service.config.prefix();
    let token = laravel::session::csrf_token().unwrap_or_default();
    let status = json["status"].as_str().unwrap_or_default().to_owned();
    let arguments = serde_json::to_string_pretty(&approval.arguments_redacted).unwrap_or_default();
    let buttons = if status == "pending" {
        format!(
            r#"<form method="post" action="{prefix}/approvals/{id}/approve"><input type="hidden" name="_token" value="{token}"><button class="approve" type="submit">Approve and run</button></form>
<form method="post" action="{prefix}/approvals/{id}/reject"><input type="hidden" name="_token" value="{token}"><input name="reason" placeholder="Reason (optional)"><button type="submit">Reject</button></form>"#,
            id = escape(&approval.id),
            token = escape(&token),
        )
    } else {
        format!(
            "<p>This request is <strong>{}</strong>.</p>",
            escape(&status)
        )
    };
    let page = format!(
        r#"<!doctype html><html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1"><title>Approve action</title>
<style>body{{font-family:system-ui,sans-serif;max-width:40rem;margin:3rem auto;padding:0 1rem;color:#1f2933}}pre{{background:#f4f5f7;padding:1rem;overflow:auto;border-radius:6px}}form{{display:inline-block;margin:.5rem .5rem 0 0}}button{{padding:.5rem 1rem;border-radius:6px;border:1px solid #9aa5b1;background:#fff;cursor:pointer}}button.approve{{background:#0b6e4f;color:#fff;border-color:#0b6e4f}}input[name=reason]{{padding:.45rem;margin-right:.5rem}}</style></head>
<body><h1>An MCP client wants to run an action</h1><p>{summary}</p><p><strong>Tool:</strong> {tool}<br><strong>Expires:</strong> {expires}</p><h2>Arguments</h2><pre>{arguments}</pre>{buttons}</body></html>"#,
        summary = escape(&approval.summary),
        tool = escape(&approval.tool),
        expires = escape(json["expires_at"].as_str().unwrap_or_default()),
        arguments = escape(&arguments),
    );
    Ok(axum_html(page))
}

fn axum_html(page: String) -> Response {
    page.with_header("content-type", "text/html; charset=utf-8")
        .with_header("cache-control", "no-store")
}

async fn decide_route<U: McpUser>(
    user: U,
    id: String,
    request: Request,
    approve: bool,
) -> laravel::Result<Response> {
    let service = service().await?;
    let reason = request.content().and_then(|body| {
        serde_json::from_slice::<Value>(body)
            .ok()
            .and_then(|value| {
                value
                    .get("reason")
                    .and_then(Value::as_str)
                    .map(str::to_owned)
            })
            .or_else(|| {
                url::form_urlencoded::parse(body)
                    .find(|(key, _)| key == "reason")
                    .map(|(_, value)| value.into_owned())
            })
    });
    let base = base_url(&request);
    let outcome = decide(
        &service,
        &id,
        &user.mcp_id(),
        U::MORPH,
        approve,
        reason.as_deref(),
        &base,
    )
    .await?;
    match outcome {
        Ok(approval) => {
            let url = approval_url(&service, &base, &approval.id);
            if !wants_html(&request) {
                Ok(Json(json!({ "data": approval.to_json(&url) })).into_response())
            } else {
                Ok(laravel::http::Redirect::to(format!(
                    "{}/approvals/{}",
                    service.config.prefix(),
                    approval.id
                ))
                .into_response())
            }
        }
        Err(DecideError::NotFound) => Err(laravel::abort(404)),
        Err(DecideError::Conflict) => Err(laravel::abort_with(
            409,
            "This request was already decided.",
        )),
        Err(DecideError::Expired) => Err(laravel::abort_with(
            410,
            "This request expired before it was approved. Nothing was changed.",
        )),
    }
}

/// `POST /mcp/approvals/{id}/approve`.
pub async fn approve<U: McpUser>(
    Authenticated(user): Authenticated<U>,
    Params(id): Params<String>,
    request: Request,
) -> laravel::Result<Response> {
    decide_route(user, id, request, true).await
}

/// `POST /mcp/approvals/{id}/reject`.
pub async fn reject<U: McpUser>(
    Authenticated(user): Authenticated<U>,
    Params(id): Params<String>,
    request: Request,
) -> laravel::Result<Response> {
    decide_route(user, id, request, false).await
}

/// `GET /mcp/notifications`.
pub async fn notifications<U: McpUser>(
    Authenticated(user): Authenticated<U>,
    request: Request,
) -> laravel::Result<Json<Value>> {
    let unread = query(&request)
        .get("unread")
        .is_some_and(|value| value == "1" || value == "true");
    let items = NotificationStore::for_user(U::MORPH, &user.mcp_id(), unread, 100).await?;
    let data: Vec<Value> = items
        .iter()
        .map(super::StoredNotification::to_json)
        .collect();
    Ok(Json(json!({ "data": data })))
}

/// `POST /mcp/notifications/read` with `{ "ids": [...] }`, or no body for all.
pub async fn mark_read<U: McpUser>(
    Authenticated(user): Authenticated<U>,
    request: Request,
) -> laravel::Result<Json<Value>> {
    let ids: Vec<String> = request
        .content()
        .and_then(|body| serde_json::from_slice::<Value>(body).ok())
        .and_then(|value| value.get("ids").cloned())
        .and_then(|ids| serde_json::from_value(ids).ok())
        .unwrap_or_default();
    let count = NotificationStore::mark_read(U::MORPH, &user.mcp_id(), &ids).await?;
    Ok(Json(json!({ "marked": count })))
}
