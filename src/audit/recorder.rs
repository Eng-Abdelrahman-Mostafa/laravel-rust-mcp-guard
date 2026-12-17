//! Writes `mcp_tool_calls` and `mcp_connections`.
//!
//! Writes are best effort: a failure is logged with `tracing::error!` and never fails the call
//! the row describes.

use laravel::db;
use serde_json::Value;

use crate::auth::Principal;
use crate::crypto;
use crate::db::now;

/// One audit row.
#[derive(Debug, Clone, Default)]
#[non_exhaustive]
pub struct AuditEntry {
    /// The server name.
    pub server: String,
    /// `tool`, `resource` or `prompt`.
    pub kind: &'static str,
    /// The tool name, resource URI or prompt name.
    pub name: String,
    /// `ok`, `error`, `denied`, `rate_limited`, `pending_approval`, `rejected`, `expired`.
    pub status: &'static str,
    /// Redacted arguments.
    pub arguments: Option<Value>,
    /// Redacted result.
    pub result: Option<Value>,
    /// A safe error message.
    pub error_message: Option<String>,
    /// The reference of an internal error.
    pub error_reference: Option<String>,
    /// Duration in milliseconds.
    pub duration_ms: i64,
    /// The caller.
    pub principal: Option<Principal>,
    /// The client's name.
    pub client_name: Option<String>,
    /// The client's version.
    pub client_version: Option<String>,
    /// The connection row.
    pub connection_id: Option<i64>,
    /// The caller's IP address.
    pub ip_address: Option<String>,
    /// The approval this row belongs to.
    pub approval_id: Option<String>,
}

/// Client details of one request.
#[derive(Debug, Clone, Default)]
#[non_exhaustive]
pub struct ClientDetails {
    /// The client's name.
    pub name: Option<String>,
    /// The client's version.
    pub version: Option<String>,
    /// The protocol revision.
    pub protocol_version: String,
    /// The IP address.
    pub ip_address: Option<String>,
    /// The user agent.
    pub user_agent: Option<String>,
}

/// The audit writer.
#[derive(Debug, Clone, Copy, Default)]
pub struct Recorder;

impl Recorder {
    /// Write an audit row. Never fails.
    pub async fn record(entry: AuditEntry) {
        if let Err(error) = Self::try_record(&entry).await {
            tracing::error!(error = %error, tool = %entry.name, status = entry.status, "couldn't write the MCP audit row");
        }
    }

    async fn try_record(entry: &AuditEntry) -> laravel::Result<()> {
        let tenant = crate::tenant::current();
        let arguments = entry.arguments.as_ref().map(Value::to_string);
        let result = entry.result.as_ref().map(Value::to_string);
        let principal = entry.principal.as_ref();
        let token_id = principal.map(|principal| principal.token_id);
        let token_name = principal.map(|principal| principal.token_name.clone());
        let user_id = principal.map(|principal| principal.user_id.clone());
        let user_type = principal.map(|principal| principal.user_type.clone());
        let user_name = principal.map(|principal| principal.name.clone());
        let user_email = principal.and_then(|principal| principal.email.clone());
        let created = now();
        let (server, kind, name, status) = (&entry.server, entry.kind, &entry.name, entry.status);
        let (error_message, error_reference, duration) = (
            &entry.error_message,
            &entry.error_reference,
            entry.duration_ms,
        );
        let (client_name, client_version, connection_id, ip, approval_id) = (
            &entry.client_name,
            &entry.client_version,
            entry.connection_id,
            &entry.ip_address,
            &entry.approval_id,
        );
        db::query!(crate::db::CENTRAL, "INSERT INTO mcp_tool_calls (tenant_id, server, kind, tool, status, arguments, result, error_message, error_reference, duration_ms, token_id, token_name, user_id, user_type, user_name, user_email, client_name, client_version, connection_id, ip_address, approval_id, created_at)
             VALUES ({tenant}, {server}, {kind}, {name}, {status}, {arguments}, {result}, {error_message}, {error_reference}, {duration}, {token_id}, {token_name}, {user_id}, {user_type}, {user_name}, {user_email}, {client_name}, {client_version}, {connection_id}, {ip}, {approval_id}, {created})"
        )
        .insert()
        .await?;
        Ok(())
    }

    /// Record a request on the connection identified by the token and the client (modern,
    /// stateless revisions), creating the row on first sight. Returns the connection id.
    pub async fn touch_connection(
        server: &str,
        principal: &Principal,
        client: &ClientDetails,
        tool: Option<&str>,
    ) -> Option<i64> {
        match Self::try_touch(server, principal, client, tool).await {
            Ok(id) => Some(id),
            Err(error) => {
                tracing::error!(error = %error, "couldn't record the MCP connection");
                None
            }
        }
    }

    async fn try_touch(
        server: &str,
        principal: &Principal,
        client: &ClientDetails,
        tool: Option<&str>,
    ) -> laravel::Result<i64> {
        let tenant = crate::tenant::current();
        let key = crypto::sha256_hex(
            format!(
                "{tenant}|{server}|{}|{}|{}",
                principal.token_id,
                client.name.as_deref().unwrap_or_default(),
                client.version.as_deref().unwrap_or_default()
            )
            .as_bytes(),
        );
        let at = now();
        let calls = i64::from(tool.is_some());
        let updated = db::query!(crate::db::CENTRAL, "UPDATE mcp_connections SET last_seen_at = {at}, calls_count = calls_count + {calls}, last_tool = COALESCE({tool}, last_tool), ip_address = {client.ip_address}, protocol_version = {client.protocol_version}
             WHERE connection_key = {key}"
        )
        .update()
        .await?;
        if updated == 0 {
            let (token_id, token_name, user_id, user_type, user_name) = (
                principal.token_id,
                &principal.token_name,
                &principal.user_id,
                &principal.user_type,
                &principal.name,
            );
            let inserted = db::query!(crate::db::CENTRAL, "INSERT INTO mcp_connections (tenant_id, connection_key, server, protocol_version, client_name, client_version, token_id, token_name, user_id, user_type, user_name, ip_address, user_agent, calls_count, last_tool, last_seen_at, created_at)
                 VALUES ({tenant}, {key}, {server}, {client.protocol_version}, {client.name}, {client.version}, {token_id}, {token_name}, {user_id}, {user_type}, {user_name}, {client.ip_address}, {client.user_agent}, {calls}, {tool}, {at}, {at})"
            )
            .insert()
            .await;
            if inserted.is_err() {
                // Another request created it first.
                db::query!(crate::db::CENTRAL, "UPDATE mcp_connections SET last_seen_at = {at}, calls_count = calls_count + {calls} WHERE connection_key = {key}"
                )
                .update()
                .await?;
            }
        }
        let row = db::query!(
            crate::db::CENTRAL,
            "SELECT id FROM mcp_connections WHERE connection_key = {key}"
        )
        .select_one()
        .await?
        .ok_or_else(|| laravel::Error::msg("connection row missing"))?;
        row.try_get("id")
    }

    /// Open a legacy session: a connection row with a fresh session id. Returns the session id.
    ///
    /// # Errors
    ///
    /// Fails when the database fails.
    pub async fn open_session(
        server: &str,
        principal: &Principal,
        client: &ClientDetails,
    ) -> laravel::Result<String> {
        let tenant = crate::tenant::current();
        let session = crypto::random_token(24);
        let key = crypto::sha256_hex(format!("session|{session}").as_bytes());
        let at = now();
        let (token_id, token_name, user_id, user_type, user_name) = (
            principal.token_id,
            &principal.token_name,
            &principal.user_id,
            &principal.user_type,
            &principal.name,
        );
        db::query!(crate::db::CENTRAL, "INSERT INTO mcp_connections (tenant_id, connection_key, session_id, server, protocol_version, client_name, client_version, token_id, token_name, user_id, user_type, user_name, ip_address, user_agent, calls_count, last_seen_at, created_at)
             VALUES ({tenant}, {key}, {session}, {server}, {client.protocol_version}, {client.name}, {client.version}, {token_id}, {token_name}, {user_id}, {user_type}, {user_name}, {client.ip_address}, {client.user_agent}, 0, {at}, {at})"
        )
        .insert()
        .await?;
        Ok(session)
    }

    /// Look up a live legacy session of the current tenant on `server`.
    ///
    /// # Errors
    ///
    /// Fails when the database fails.
    pub async fn find_session(server: &str, session: &str) -> laravel::Result<Option<Session>> {
        let tenant = crate::tenant::current();
        let Some(row) = db::query!(crate::db::CENTRAL, "SELECT id, token_id, protocol_version, client_name, client_version, ended_at FROM mcp_connections WHERE session_id = {session} AND tenant_id = {tenant} AND server = {server}"
        )
        .select_one()
        .await?
        else {
            return Ok(None);
        };
        Ok(Some(Session {
            id: row.try_get("id")?,
            token_id: crate::db::opt(&row, "token_id"),
            protocol_version: row.try_get("protocol_version")?,
            client_name: crate::db::opt(&row, "client_name"),
            client_version: crate::db::opt(&row, "client_version"),
            ended: crate::db::opt::<i64>(&row, "ended_at").is_some(),
        }))
    }

    /// Record a request on a legacy session.
    pub async fn touch_session(id: i64, tool: Option<&str>, ip: Option<&str>) {
        let at = now();
        let calls = i64::from(tool.is_some());
        if let Err(error) = db::query!(crate::db::CENTRAL, "UPDATE mcp_connections SET last_seen_at = {at}, calls_count = calls_count + {calls}, last_tool = COALESCE({tool}, last_tool), ip_address = COALESCE({ip}, ip_address) WHERE id = {id}"
        )
        .update()
        .await
        {
            tracing::error!(error = %error, "couldn't record the MCP session");
        }
    }

    /// End a legacy session.
    ///
    /// # Errors
    ///
    /// Fails when the database fails.
    pub async fn end_session(id: i64) -> laravel::Result<()> {
        let at = now();
        db::query!(
            crate::db::CENTRAL,
            "UPDATE mcp_connections SET ended_at = {at} WHERE id = {id}"
        )
        .update()
        .await?;
        Ok(())
    }
}

/// A legacy session.
#[derive(Debug, Clone)]
#[non_exhaustive]
pub struct Session {
    /// The connection row id.
    pub id: i64,
    /// The token that opened it.
    pub token_id: Option<i64>,
    /// The negotiated revision.
    pub protocol_version: String,
    /// The client's name.
    pub client_name: Option<String>,
    /// The client's version.
    pub client_version: Option<String>,
    /// Whether it was ended.
    pub ended: bool,
}
