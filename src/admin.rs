//! The console API: tokens, the scope catalogue, connections and activity.
//!
//! Every route is in the `web` group and uses the session user. A user sees and revokes their own
//! tokens; with the manage permission (`mcp.manage` by default) they also see everyone's tokens,
//! connections and activity, and may revoke any token.
//!
//! | Method | Path | |
//! | - | - | - |
//! | GET | `/mcp/tokens` | Tokens (`?scope=all` for everyone's) |
//! | POST | `/mcp/tokens` | Issue a token; the only response that contains it |
//! | DELETE | `/mcp/tokens/{id}` | Revoke |
//! | GET | `/mcp/catalogue` | Groups and permissions for the scope picker |
//! | GET | `/mcp/admin/connections` | Connections: `active`, `token_id`, `client`, paged |
//! | GET | `/mcp/admin/activity` | The audit log: `status`, `tool`, `token_id`, `user_id`, `problems`, `from`, `to`, `search`, paged |
//! | GET | `/mcp/admin/activity/{id}` | One audit row |
//! | GET | `/mcp/admin/summary?days=7` | Totals, statuses, top tools and users, calls per day |

use std::collections::{BTreeMap, BTreeSet};

use laravel::auth::Authenticated;
use laravel::db;
use laravel::http::{IntoResponse, Json, Request, Response};
use laravel::routing::Params;
use serde_json::{Value, json};

use crate::approval::routes::{query, service};
use crate::auth::{McpUser, NewToken, PermissionSubject, Scope, TokenStore};
use crate::db::{escape_like, iso, iso_opt, now, opt};
use crate::service::Mcp;
use crate::tool::Access;

fn subject_of<U: McpUser>(user: &U) -> PermissionSubject {
    PermissionSubject::new(user.mcp_id(), U::MORPH, crate::tenant::current())
}

async fn manages<U: McpUser>(service: &Mcp, user: &U) -> laravel::Result<bool> {
    let permission = service.current_settings().await?.manage_permission;
    service.user_can(&subject_of(user), &permission).await
}

/// Every capability group of every server, with the permissions their items require.
#[must_use]
pub fn catalogue_groups(service: &Mcp) -> BTreeMap<String, (BTreeSet<String>, usize, usize)> {
    let mut groups: BTreeMap<String, (BTreeSet<String>, usize, usize)> = BTreeMap::new();
    for server in service.servers() {
        for tool in server.catalogue.tools() {
            if crate::meta_tools::is_builtin(tool.name()) {
                continue;
            }
            let entry = groups.entry(tool.group_name().to_owned()).or_default();
            entry.0.extend(tool.permissions.iter().cloned());
            match tool.access() {
                Access::Read => entry.1 += 1,
                Access::Write => entry.2 += 1,
            }
        }
        for resource in server.catalogue.resources() {
            let entry = groups.entry(resource.group_name().to_owned()).or_default();
            entry.0.extend(resource.permissions.iter().cloned());
            entry.1 += 1;
        }
        for prompt in server.catalogue.prompts() {
            let entry = groups.entry(prompt.group_name().to_owned()).or_default();
            entry.0.extend(prompt.permissions.iter().cloned());
            entry.1 += 1;
        }
    }
    groups
}

/// Check that a scope can be issued to a user: not empty, only known groups, and only permissions
/// the user holds now. Returns a message for the user when it can't.
///
/// # Errors
///
/// Fails when the gate fails.
pub async fn validate_scope(
    service: &Mcp,
    subject: &PermissionSubject,
    scope: &Scope,
) -> laravel::Result<Result<(), String>> {
    let Scope::Limited {
        permissions,
        groups,
    } = scope
    else {
        return Ok(Ok(()));
    };
    if permissions.is_empty() && groups.is_empty() {
        return Ok(Err(
            "Choose at least one permission or group, or full access.".into(),
        ));
    }
    let known = catalogue_groups(service);
    if let Some(unknown) = groups.keys().find(|group| !known.contains_key(*group)) {
        return Ok(Err(format!("Unknown group: {unknown}.")));
    }
    for permission in permissions {
        if !service.user_can(subject, permission).await? {
            return Ok(Err(format!(
                "You can't give a token the permission {permission}, because you don't have it."
            )));
        }
    }
    Ok(Ok(()))
}

/// `GET /mcp/tokens`.
pub async fn tokens<U: McpUser>(
    Authenticated(user): Authenticated<U>,
    request: Request,
) -> laravel::Result<Json<Value>> {
    let service = service().await?;
    let everyone = query(&request).get("scope").map(String::as_str) == Some("all")
        && manages(&service, &user).await?;
    let id = user.mcp_id();
    let tokens = TokenStore::list((!everyone).then_some(id.as_str())).await?;
    let data: Vec<Value> = tokens
        .iter()
        .filter(|token| everyone || token.user_type == U::MORPH)
        .map(|token| {
            let mut json = token.to_json();
            json["active"] = json!(token.usable_at(now()));
            json
        })
        .collect();
    Ok(Json(json!({ "data": data })))
}

/// `POST /mcp/tokens` with `{ name, scope, expires_in_days }`. `scope` is
/// `{ "mode": "full" }` or `{ "mode": "limited", "permissions": [...], "groups": { "posts": "write" } }`;
/// `expires_in_days` may be `null` for a token that never expires when the configuration allows.
pub async fn create_token<U: McpUser>(
    Authenticated(user): Authenticated<U>,
    request: Request,
) -> laravel::Result<Response> {
    let service = service().await?;
    let body: Value = request
        .content()
        .and_then(|body| serde_json::from_slice(body).ok())
        .unwrap_or(Value::Null);
    let name = body
        .get("name")
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|name| !name.is_empty() && name.chars().count() <= 100)
        .ok_or_else(|| laravel::abort_with(422, "A name of 1 to 100 characters is required."))?
        .to_owned();
    let scope: Scope = match body.get("scope") {
        None | Some(Value::Null) => Scope::Full,
        Some(scope) => serde_json::from_value(scope.clone())
            .map_err(|_| laravel::abort_with(422, "The scope is invalid."))?,
    };
    let config = service.current_settings().await?;
    let days = match body.get("expires_in_days") {
        None => Some(config.token_default_days),
        Some(Value::Null) if config.allow_never_expiring_tokens => None,
        Some(Value::Null) => {
            return Err(laravel::abort_with(422, "Tokens must expire."));
        }
        Some(value) => Some(
            value
                .as_i64()
                .filter(|days| (1..=config.token_max_days).contains(days))
                .ok_or_else(|| {
                    laravel::abort_with(422, format!("Choose 1 to {} days.", config.token_max_days))
                })?,
        ),
    };
    let subject = subject_of(&user);
    if let Err(message) = validate_scope(&service, &subject, &scope).await? {
        return Err(laravel::abort_with(422, message));
    }
    let expires = days.map(|days| now() + days * 86_400);
    let issued = TokenStore::issue(NewToken::manual(
        user.mcp_id(),
        U::MORPH,
        name,
        scope,
        expires,
    ))
    .await?;
    let mut json = issued.record.to_json();
    json["token"] = json!(issued.plain);
    json["endpoints"] = service
        .servers()
        .iter()
        .map(|server| json!({ "server": server.name, "url": format!("{}{}", request.origin(), server.path) }))
        .collect();
    Ok(Json(json!({ "data": json })).with_status(201))
}

/// `DELETE /mcp/tokens/{id}`.
pub async fn revoke_token<U: McpUser>(
    Authenticated(user): Authenticated<U>,
    Params(id): Params<i64>,
) -> laravel::Result<Json<Value>> {
    let service = service().await?;
    let token = TokenStore::find(id)
        .await?
        .ok_or_else(|| laravel::abort(404))?;
    let own = token.user_id == user.mcp_id() && token.user_type == U::MORPH;
    if !own && !manages(&service, &user).await? {
        return Err(laravel::abort(404));
    }
    let revoked = TokenStore::revoke(id).await?;
    Ok(Json(json!({ "revoked": revoked })))
}

/// `GET /mcp/catalogue`: groups with their tool counts and permissions, and the permissions the
/// user holds (when the gate can list them), for the scope picker.
pub async fn catalogue<U: McpUser>(
    Authenticated(user): Authenticated<U>,
) -> laravel::Result<Json<Value>> {
    let service = service().await?;
    let subject = subject_of(&user);
    let held = match &service.gate {
        Some(gate) => gate.all(&subject).await?,
        None => Some(BTreeSet::new()),
    };
    let mut groups = Vec::new();
    for (group, (permissions, read, write)) in catalogue_groups(&service) {
        let mut allowed = Vec::new();
        for permission in &permissions {
            let holds = match &held {
                Some(held) => held.contains(permission),
                None => service.user_can(&subject, permission).await?,
            };
            if holds {
                allowed.push(permission.clone());
            }
        }
        groups.push(json!({
            "group": group,
            "read_tools": read,
            "write_tools": write,
            "permissions": permissions,
            "held_permissions": allowed,
        }));
    }
    let config = service.current_settings().await?;
    Ok(Json(json!({
        "groups": groups,
        "token_default_days": config.token_default_days,
        "token_max_days": config.token_max_days,
        "allow_never_expiring": config.allow_never_expiring_tokens,
        "servers": service.servers().iter().map(|server| json!({ "name": server.name, "path": server.path })).collect::<Vec<_>>(),
    })))
}

/// The statuses an audit row can have.
pub const STATUSES: &[&str] = &[
    "ok",
    "error",
    "denied",
    "invalid",
    "rate_limited",
    "needs_confirmation",
    "input_required",
    "pending_approval",
    "approval_result",
    "rejected",
    "expired",
];

/// Statuses that aren't problems: a successful call, or one still waiting on the user.
const FINE: &[&str] = &[
    "ok",
    "pending_approval",
    "approval_result",
    "input_required",
];

fn invalid(message: impl Into<String>) -> laravel::Error {
    laravel::abort_with(422, message.into())
}

fn whole_number(
    query: &std::collections::HashMap<String, String>,
    key: &str,
    default: i64,
    range: std::ops::RangeInclusive<i64>,
) -> laravel::Result<i64> {
    match query.get(key).map(|value| value.trim()) {
        None | Some("") => Ok(default),
        Some(value) => value
            .parse::<i64>()
            .ok()
            .filter(|value| range.contains(value))
            .ok_or_else(|| {
                invalid(format!(
                    "{key} must be a whole number from {} to {}.",
                    range.start(),
                    range.end()
                ))
            }),
    }
}

fn page_params(query: &std::collections::HashMap<String, String>) -> laravel::Result<(i64, i64)> {
    let per_page = whole_number(query, "per_page", 50, 1..=200)?;
    let page = whole_number(query, "page", 1, 1..=1_000_000)?;
    Ok((page, per_page))
}

/// Days since 1970-01-01 for a proleptic Gregorian date.
fn days_from_civil(year: i64, month: i64, day: i64) -> i64 {
    let year = if month <= 2 { year - 1 } else { year };
    let era = year.div_euclid(400);
    let year_of_era = year - era * 400;
    let month_index = (month + 9) % 12;
    let day_of_year = (153 * month_index + 2) / 5 + day - 1;
    let day_of_era = year_of_era * 365 + year_of_era / 4 - year_of_era / 100 + day_of_year;
    era * 146_097 + day_of_era - 719_468
}

/// A `from`/`to` filter: `YYYY-MM-DD` (UTC; `to` includes the whole day) or epoch seconds.
fn date_bound(
    query: &std::collections::HashMap<String, String>,
    key: &str,
    end_of_day: bool,
) -> laravel::Result<Option<i64>> {
    let Some(value) = query
        .get(key)
        .map(|value| value.trim())
        .filter(|value| !value.is_empty())
    else {
        return Ok(None);
    };
    if let Ok(seconds) = value.parse::<i64>() {
        return Ok(Some(seconds));
    }
    let parts: Vec<&str> = value.split('-').collect();
    let parsed = match parts.as_slice() {
        [year, month, day] if year.len() == 4 && month.len() == 2 && day.len() == 2 => {
            match (
                year.parse::<i64>(),
                month.parse::<i64>(),
                day.parse::<i64>(),
            ) {
                (Ok(year), Ok(month), Ok(day))
                    if (1..=12).contains(&month) && (1..=31).contains(&day) =>
                {
                    Some(days_from_civil(year, month, day) * 86_400)
                }
                _ => None,
            }
        }
        _ => None,
    };
    let start = parsed.ok_or_else(|| invalid(format!("{key} must be a date (YYYY-MM-DD).")))?;
    Ok(Some(if end_of_day { start + 86_399 } else { start }))
}

/// `GET /mcp/admin/connections`: `active`, `token_id`, `client`, `page`, `per_page`.
pub async fn connections<U: McpUser>(
    Authenticated(user): Authenticated<U>,
    request: Request,
) -> laravel::Result<Json<Value>> {
    let service = service().await?;
    let everyone = manages(&service, &user).await?;
    let query = query(&request);
    let tenant = crate::tenant::current();
    let (page, per_page) = page_params(&query)?;
    let offset = (page - 1) * per_page;
    let since = if query
        .get("active")
        .is_some_and(|value| value == "1" || value == "true")
    {
        now() - service.config.active_window_minutes * 60
    } else {
        0
    };
    let token = whole_number(&query, "token_id", 0, 0..=i64::MAX)?;
    let client = query
        .get("client")
        .map(|client| format!("%{}%", escape_like(&client.trim().to_lowercase())))
        .filter(|pattern| pattern != "%%")
        .unwrap_or_default();
    let (user_id, user_type) = if everyone {
        (String::new(), String::new())
    } else {
        (user.mcp_id(), U::MORPH.to_owned())
    };
    let rows = db::query!(
        crate::db::CENTRAL,
        "SELECT * FROM mcp_connections WHERE tenant_id = {tenant} AND last_seen_at >= {since}
           AND ({user_id} = '' OR (user_id = {user_id} AND user_type = {user_type}))
           AND ({token} = 0 OR token_id = {token})
           AND ({client} = '' OR LOWER(COALESCE(client_name, '')) LIKE {client} ESCAPE '!')
         ORDER BY last_seen_at DESC, id DESC LIMIT {per_page} OFFSET {offset}"
    )
    .select()
    .await?;
    let total: i64 = db::query!(crate::db::CENTRAL, "SELECT COUNT(*) AS total FROM mcp_connections WHERE tenant_id = {tenant} AND last_seen_at >= {since}
           AND ({user_id} = '' OR (user_id = {user_id} AND user_type = {user_type}))
           AND ({token} = 0 OR token_id = {token})
           AND ({client} = '' OR LOWER(COALESCE(client_name, '')) LIKE {client} ESCAPE '!')")
        .scalar::<i64>()
        .await?
        .unwrap_or(0);
    let active_after = now() - service.config.active_window_minutes * 60;
    let mut data = Vec::new();
    for row in &rows {
        let last_seen: i64 = row.try_get("last_seen_at")?;
        let ended: Option<i64> = opt(row, "ended_at");
        data.push(json!({
            "id": row.try_get::<i64>("id")?,
            "server": row.try_get::<String>("server")?,
            "session": opt::<String>(row, "session_id").is_some(),
            "protocol_version": row.try_get::<String>("protocol_version")?,
            "client_name": opt::<String>(row, "client_name"),
            "client_version": opt::<String>(row, "client_version"),
            "token_id": opt::<i64>(row, "token_id"),
            "token_name": opt::<String>(row, "token_name"),
            "user_id": opt::<String>(row, "user_id"),
            "user_name": opt::<String>(row, "user_name"),
            "ip_address": opt::<String>(row, "ip_address"),
            "calls_count": row.try_get::<i64>("calls_count")?,
            "last_tool": opt::<String>(row, "last_tool"),
            "active": ended.is_none() && last_seen >= active_after,
            "ended_at": iso_opt(ended),
            "last_seen_at": iso(last_seen),
            "created_at": iso(row.try_get::<i64>("created_at")?),
        }));
    }
    Ok(Json(json!({
        "data": data,
        "meta": { "page": page, "per_page": per_page, "total": total, "last_page": ((total + per_page - 1) / per_page).max(1) },
    })))
}

fn call_json(row: &laravel::db::Row, full: bool) -> laravel::Result<Value> {
    let mut value = json!({
        "id": row.try_get::<i64>("id")?,
        "server": row.try_get::<String>("server")?,
        "kind": row.try_get::<String>("kind")?,
        "tool": row.try_get::<String>("tool")?,
        "status": row.try_get::<String>("status")?,
        "error_message": opt::<String>(row, "error_message"),
        "error_reference": opt::<String>(row, "error_reference"),
        "duration_ms": row.try_get::<i64>("duration_ms")?,
        "token_id": opt::<i64>(row, "token_id"),
        "token_name": opt::<String>(row, "token_name"),
        "user_id": opt::<String>(row, "user_id"),
        "user_type": opt::<String>(row, "user_type"),
        "user_name": opt::<String>(row, "user_name"),
        "client_name": opt::<String>(row, "client_name"),
        "ip_address": opt::<String>(row, "ip_address"),
        "approval_id": opt::<String>(row, "approval_id"),
        "created_at": iso(row.try_get::<i64>("created_at")?),
    });
    if full {
        value["arguments"] = crate::db::json(opt::<String>(row, "arguments").as_deref());
        value["result"] = crate::db::json(opt::<String>(row, "result").as_deref());
        value["user_email"] = json!(opt::<String>(row, "user_email"));
        value["client_version"] = json!(opt::<String>(row, "client_version"));
        value["connection_id"] = json!(opt::<i64>(row, "connection_id"));
    }
    Ok(value)
}

/// `GET /mcp/admin/activity`: `status`, `tool`, `token_id`, `user_id` (with the manage
/// permission), `problems`, `from`, `to`, `search`, `page`, `per_page`. A bad value is a 422.
pub async fn activity<U: McpUser>(
    Authenticated(user): Authenticated<U>,
    request: Request,
) -> laravel::Result<Json<Value>> {
    let service = service().await?;
    let everyone = manages(&service, &user).await?;
    let query = query(&request);
    let (page, per_page) = page_params(&query)?;
    let offset = (page - 1) * per_page;
    let tenant = crate::tenant::current();
    let (user_filter, user_type) = if everyone {
        (
            query
                .get("user_id")
                .map(|value| value.trim().to_owned())
                .unwrap_or_default(),
            String::new(),
        )
    } else {
        (user.mcp_id(), U::MORPH.to_owned())
    };
    let tool = query
        .get("tool")
        .map(|value| value.trim().to_owned())
        .unwrap_or_default();
    if tool.len() > 128 {
        return Err(invalid("tool is too long."));
    }
    let status = query
        .get("status")
        .map(|value| value.trim().to_owned())
        .unwrap_or_default();
    if !status.is_empty() && !STATUSES.contains(&status.as_str()) {
        return Err(invalid(format!(
            "status must be one of: {}.",
            STATUSES.join(", ")
        )));
    }
    let token = whole_number(&query, "token_id", 0, 0..=i64::MAX)?;
    let problems = match query.get("problems").map(|value| value.trim()) {
        None | Some("" | "0" | "false") => 0_i64,
        Some("1" | "true") => 1,
        Some(_) => return Err(invalid("problems must be true or false.")),
    };
    let from = date_bound(&query, "from", false)?.unwrap_or(0);
    let to = date_bound(&query, "to", true)?.unwrap_or(i64::MAX);
    if from > to {
        return Err(invalid("from must be on or before to."));
    }
    let search = query
        .get("search")
        .map(|search| format!("%{}%", escape_like(&search.trim().to_lowercase())))
        .filter(|pattern| pattern != "%%")
        .unwrap_or_default();
    let (fine_a, fine_b, fine_c, fine_d) = (FINE[0], FINE[1], FINE[2], FINE[3]);
    let rows = db::query!(crate::db::CENTRAL, "SELECT * FROM mcp_tool_calls WHERE tenant_id = {tenant}
           AND ({user_filter} = '' OR user_id = {user_filter})
           AND ({user_type} = '' OR user_type = {user_type})
           AND ({tool} = '' OR tool = {tool})
           AND ({status} = '' OR status = {status})
           AND ({token} = 0 OR token_id = {token})
           AND ({problems} = 0 OR status NOT IN ({fine_a}, {fine_b}, {fine_c}, {fine_d}))
           AND created_at >= {from} AND created_at <= {to}
           AND ({search} = '' OR LOWER(tool) LIKE {search} ESCAPE '!' OR LOWER(COALESCE(error_message, '')) LIKE {search} ESCAPE '!')
         ORDER BY id DESC LIMIT {per_page} OFFSET {offset}"
    )
    .select()
    .await?;
    let total: i64 = db::query!(crate::db::CENTRAL, "SELECT COUNT(*) AS total FROM mcp_tool_calls WHERE tenant_id = {tenant}
           AND ({user_filter} = '' OR user_id = {user_filter})
           AND ({user_type} = '' OR user_type = {user_type})
           AND ({tool} = '' OR tool = {tool})
           AND ({status} = '' OR status = {status})
           AND ({token} = 0 OR token_id = {token})
           AND ({problems} = 0 OR status NOT IN ({fine_a}, {fine_b}, {fine_c}, {fine_d}))
           AND created_at >= {from} AND created_at <= {to}
           AND ({search} = '' OR LOWER(tool) LIKE {search} ESCAPE '!' OR LOWER(COALESCE(error_message, '')) LIKE {search} ESCAPE '!')"
    )
    .scalar::<i64>()
    .await?
    .unwrap_or(0);
    let data = rows
        .iter()
        .map(|row| call_json(row, false))
        .collect::<laravel::Result<Vec<_>>>()?;
    Ok(Json(json!({
        "data": data,
        "meta": { "page": page, "per_page": per_page, "total": total, "last_page": ((total + per_page - 1) / per_page).max(1) },
    })))
}

/// `GET /mcp/admin/activity/{id}`.
pub async fn activity_show<U: McpUser>(
    Authenticated(user): Authenticated<U>,
    Params(id): Params<i64>,
) -> laravel::Result<Json<Value>> {
    let service = service().await?;
    let everyone = manages(&service, &user).await?;
    let tenant = crate::tenant::current();
    let row = db::query!(
        crate::db::CENTRAL,
        "SELECT * FROM mcp_tool_calls WHERE id = {id} AND tenant_id = {tenant}"
    )
    .select_one()
    .await?
    .ok_or_else(|| laravel::abort(404))?;
    if !everyone && opt::<String>(&row, "user_id").as_deref() != Some(user.mcp_id().as_str()) {
        return Err(laravel::abort(404));
    }
    Ok(Json(json!({ "data": call_json(&row, true)? })))
}

/// `GET /mcp/admin/summary?days=7`.
pub async fn summary<U: McpUser>(
    Authenticated(user): Authenticated<U>,
    request: Request,
) -> laravel::Result<Json<Value>> {
    let service = service().await?;
    let everyone = manages(&service, &user).await?;
    let days = whole_number(&query(&request), "days", 7, 1..=90)?;
    let tenant = crate::tenant::current();
    let since = now() - days * 86_400;
    let user_filter = if everyone {
        String::new()
    } else {
        user.mcp_id()
    };
    let rows = db::query!(crate::db::CENTRAL, "SELECT tool, status, user_id, user_name, created_at FROM mcp_tool_calls
         WHERE tenant_id = {tenant} AND created_at >= {since} AND ({user_filter} = '' OR user_id = {user_filter})"
    )
    .select()
    .await?;
    let mut statuses: BTreeMap<String, i64> = BTreeMap::new();
    let mut tools: BTreeMap<String, i64> = BTreeMap::new();
    let mut users: BTreeMap<(String, String), i64> = BTreeMap::new();
    let mut per_day: BTreeMap<String, i64> = BTreeMap::new();
    for row in &rows {
        let status: String = row.try_get("status")?;
        let tool: String = row.try_get("tool")?;
        let created: i64 = row.try_get("created_at")?;
        *statuses.entry(status).or_default() += 1;
        *tools.entry(tool).or_default() += 1;
        if let Some(user_id) = opt::<String>(row, "user_id") {
            let name = opt::<String>(row, "user_name").unwrap_or_default();
            *users.entry((user_id, name)).or_default() += 1;
        }
        let day: String = iso(created).chars().take(10).collect();
        *per_day.entry(day).or_default() += 1;
    }
    let mut top_tools: Vec<(String, i64)> = tools.into_iter().collect();
    top_tools.sort_by(|left, right| right.1.cmp(&left.1).then(left.0.cmp(&right.0)));
    let mut top_users: Vec<((String, String), i64)> = users.into_iter().collect();
    top_users.sort_by_key(|entry| std::cmp::Reverse(entry.1));
    let active_after = now() - service.config.active_window_minutes * 60;
    let active: i64 = db::query!(crate::db::CENTRAL, "SELECT COUNT(*) AS total FROM mcp_connections WHERE tenant_id = {tenant} AND ended_at IS NULL AND last_seen_at >= {active_after} AND ({user_filter} = '' OR user_id = {user_filter})"
    )
    .scalar::<i64>()
    .await?
    .unwrap_or(0);
    let refused = ["denied", "rate_limited", "needs_confirmation", "invalid"]
        .iter()
        .map(|status| statuses.get(*status).copied().unwrap_or(0))
        .sum::<i64>();
    Ok(Json(json!({
        "days": days,
        "total_calls": rows.len(),
        "refused_calls": refused,
        "error_calls": statuses.get("error").copied().unwrap_or(0),
        "pending_approvals": statuses.get("pending_approval").copied().unwrap_or(0),
        "active_connections": active,
        "by_status": statuses,
        "top_tools": top_tools.into_iter().take(10).map(|(tool, count)| json!({ "tool": tool, "count": count })).collect::<Vec<_>>(),
        "top_users": top_users.into_iter().take(10).map(|((id, name), count)| json!({ "user_id": id, "user_name": name, "count": count })).collect::<Vec<_>>(),
        "per_day": per_day.into_iter().map(|(day, count)| json!({ "day": day, "count": count })).collect::<Vec<_>>(),
    })))
}
