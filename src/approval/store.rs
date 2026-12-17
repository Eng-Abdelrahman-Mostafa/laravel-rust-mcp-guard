//! The `mcp_approvals` and `mcp_notifications` tables.

use laravel::db::{self, Row};
use serde_json::{Value, json};

use crate::db::{iso, iso_opt, now, opt};

/// Where an approval stands.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum Status {
    /// Waiting for the user.
    Pending,
    /// Approved, about to run.
    Approved,
    /// Running.
    Executing,
    /// Ran; the result is stored.
    Executed,
    /// Approved but couldn't run (token revoked, permission lost, arguments tampered with).
    Failed,
    /// Rejected by the user.
    Rejected,
    /// Not decided in time.
    Expired,
    /// Cancelled by the client.
    Cancelled,
}

impl Status {
    /// The stored name.
    #[must_use]
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Pending => "pending",
            Self::Approved => "approved",
            Self::Executing => "executing",
            Self::Executed => "executed",
            Self::Failed => "failed",
            Self::Rejected => "rejected",
            Self::Expired => "expired",
            Self::Cancelled => "cancelled",
        }
    }

    /// Parse a stored name.
    #[must_use]
    pub fn parse(text: &str) -> Self {
        match text {
            "approved" => Self::Approved,
            "executing" => Self::Executing,
            "executed" => Self::Executed,
            "failed" => Self::Failed,
            "rejected" => Self::Rejected,
            "expired" => Self::Expired,
            "cancelled" => Self::Cancelled,
            _ => Self::Pending,
        }
    }

    /// Whether the approval can't change any more.
    #[must_use]
    pub fn is_final(self) -> bool {
        matches!(
            self,
            Self::Executed | Self::Failed | Self::Rejected | Self::Expired | Self::Cancelled
        )
    }
}

/// A stored approval.
#[derive(Debug, Clone)]
#[non_exhaustive]
pub struct Approval {
    /// The id (a UUID).
    pub id: String,
    /// The tenant.
    pub tenant_id: String,
    /// The server.
    pub server: String,
    /// The tool.
    pub tool: String,
    /// The user who must decide.
    pub user_id: String,
    /// The user's morph type.
    pub user_type: String,
    /// The token that made the call.
    pub token_id: i64,
    /// The encrypted arguments.
    pub arguments_encrypted: String,
    /// The SHA-256 of the canonical arguments.
    pub arguments_hash: String,
    /// The redacted arguments, for display.
    pub arguments_redacted: Value,
    /// A one-line description.
    pub summary: String,
    /// The approval categories that applied.
    pub categories: Vec<String>,
    /// The status.
    pub status: Status,
    /// How the client is told: `task`, `url` or `poll`.
    pub client_mode: String,
    /// The reason given with the decision.
    pub reason: Option<String>,
    /// The HMAC binding the row's fields.
    pub signature: String,
    /// Who decided.
    pub decided_by: Option<String>,
    /// When it was decided.
    pub decided_at: Option<i64>,
    /// When it ran.
    pub executed_at: Option<i64>,
    /// The encrypted result.
    pub result_encrypted: Option<String>,
    /// The redacted result.
    pub result_redacted: Option<Value>,
    /// Whether the result is an error.
    pub result_is_error: Option<bool>,
    /// When it expires.
    pub expires_at: i64,
    /// When it was created.
    pub created_at: i64,
    /// When it last changed.
    pub updated_at: i64,
}

impl Approval {
    fn from_row(row: &Row) -> laravel::Result<Self> {
        let categories: String = row.try_get("categories")?;
        let status: String = row.try_get("status")?;
        let redacted: String = row.try_get("arguments_redacted")?;
        let result_redacted: Option<String> = opt(row, "result_redacted");
        Ok(Self {
            id: row.try_get("id")?,
            tenant_id: row.try_get("tenant_id")?,
            server: row.try_get("server")?,
            tool: row.try_get("tool")?,
            user_id: row.try_get("user_id")?,
            user_type: row.try_get("user_type")?,
            token_id: row.try_get("token_id")?,
            arguments_encrypted: row.try_get("arguments_encrypted")?,
            arguments_hash: row.try_get("arguments_hash")?,
            arguments_redacted: serde_json::from_str(&redacted).unwrap_or(Value::Null),
            summary: row.try_get("summary")?,
            categories: serde_json::from_str(&categories).unwrap_or_default(),
            status: Status::parse(&status),
            client_mode: row.try_get("client_mode")?,
            reason: opt(row, "reason"),
            signature: row.try_get("signature")?,
            decided_by: opt(row, "decided_by"),
            decided_at: opt(row, "decided_at"),
            executed_at: opt(row, "executed_at"),
            result_encrypted: opt(row, "result_encrypted"),
            result_redacted: result_redacted.and_then(|text| serde_json::from_str(&text).ok()),
            result_is_error: opt(row, "result_is_error"),
            expires_at: row.try_get("expires_at")?,
            created_at: row.try_get("created_at")?,
            updated_at: row.try_get("updated_at")?,
        })
    }

    /// The status as of `now`: a pending approval past its expiry counts as expired.
    #[must_use]
    pub fn effective_status(&self, now: i64) -> Status {
        if self.status == Status::Pending && self.expires_at <= now {
            Status::Expired
        } else {
            self.status
        }
    }

    /// The text the HMAC signs.
    #[must_use]
    pub fn signed_text(&self) -> String {
        signed_text(
            &self.id,
            &self.tenant_id,
            &self.server,
            &self.tool,
            &self.user_id,
            &self.user_type,
            self.token_id,
            &self.arguments_hash,
            self.expires_at,
        )
    }

    /// The JSON the application's UI shows. Arguments and result are redacted.
    #[must_use]
    pub fn to_json(&self, url: &str) -> Value {
        let at = now();
        json!({
            "id": self.id,
            "server": self.server,
            "tool": self.tool,
            "summary": self.summary,
            "arguments": self.arguments_redacted,
            "categories": self.categories,
            "status": self.effective_status(at).as_str(),
            "user": { "id": self.user_id, "type": self.user_type },
            "token_id": self.token_id,
            "reason": self.reason,
            "decided_by": self.decided_by,
            "decided_at": iso_opt(self.decided_at),
            "executed_at": iso_opt(self.executed_at),
            "result": self.result_redacted,
            "result_is_error": self.result_is_error,
            "expires_at": iso(self.expires_at),
            "created_at": iso(self.created_at),
            "url": url,
        })
    }
}

/// The text an approval's HMAC signs.
#[allow(clippy::too_many_arguments)]
#[must_use]
pub fn signed_text(
    id: &str,
    tenant: &str,
    server: &str,
    tool: &str,
    user_id: &str,
    user_type: &str,
    token_id: i64,
    arguments_hash: &str,
    expires_at: i64,
) -> String {
    format!(
        "{id}\n{tenant}\n{server}\n{tool}\n{user_id}\n{user_type}\n{token_id}\n{arguments_hash}\n{expires_at}"
    )
}

/// What to store for a new approval.
#[derive(Debug, Clone)]
pub(crate) struct NewApproval {
    pub(crate) server: String,
    pub(crate) tool: String,
    pub(crate) user_id: String,
    pub(crate) user_type: String,
    pub(crate) token_id: i64,
    pub(crate) arguments: Value,
    pub(crate) arguments_redacted: Value,
    pub(crate) summary: String,
    pub(crate) categories: Vec<String>,
    pub(crate) client_mode: &'static str,
    pub(crate) ttl_seconds: i64,
}

/// Reads and writes approvals of the current tenant.
#[derive(Debug, Clone, Copy, Default)]
pub struct ApprovalStore;

impl ApprovalStore {
    pub(crate) async fn create(new: NewApproval) -> laravel::Result<Approval> {
        let id = uuid::Uuid::now_v7().to_string();
        let tenant = crate::tenant::current();
        let created = now();
        let expires = created + new.ttl_seconds.max(1);
        let hash = crate::crypto::sha256_hex(crate::dispatch::canonical(&new.arguments).as_bytes());
        let encrypted = laravel::crypt::encrypt(&new.arguments)?;
        let signature = crate::crypto::sign(
            "approval",
            signed_text(
                &id,
                &tenant,
                &new.server,
                &new.tool,
                &new.user_id,
                &new.user_type,
                new.token_id,
                &hash,
                expires,
            )
            .as_bytes(),
        )?;
        let redacted = new.arguments_redacted.to_string();
        let categories = serde_json::to_string(&new.categories)?;
        let (server, tool, user_id, user_type, token_id, summary, mode) = (
            &new.server,
            &new.tool,
            &new.user_id,
            &new.user_type,
            new.token_id,
            &new.summary,
            new.client_mode,
        );
        db::query!(crate::db::CENTRAL, "INSERT INTO mcp_approvals (id, tenant_id, server, tool, user_id, user_type, token_id, arguments_encrypted, arguments_hash, arguments_redacted, summary, categories, status, client_mode, signature, expires_at, created_at, updated_at)
             VALUES ({id}, {tenant}, {server}, {tool}, {user_id}, {user_type}, {token_id}, {encrypted}, {hash}, {redacted}, {summary}, {categories}, 'pending', {mode}, {signature}, {expires}, {created}, {created})"
        )
        .insert()
        .await?;
        Self::find(&id)
            .await?
            .ok_or_else(|| laravel::Error::msg("the approval just stored can't be read back"))
    }

    /// An approval of the current tenant.
    ///
    /// # Errors
    ///
    /// Fails when the database fails.
    pub async fn find(id: &str) -> laravel::Result<Option<Approval>> {
        let tenant = crate::tenant::current();
        db::query!(
            crate::db::CENTRAL,
            "SELECT * FROM mcp_approvals WHERE id = {id} AND tenant_id = {tenant}"
        )
        .select_one()
        .await?
        .map(|row| Approval::from_row(&row))
        .transpose()
    }

    /// Approvals of the current tenant, newest first, optionally one user's and one status's.
    ///
    /// # Errors
    ///
    /// Fails when the database fails.
    pub async fn list(
        user: Option<(&str, &str)>,
        status: Option<&str>,
        limit: i64,
    ) -> laravel::Result<Vec<Approval>> {
        let tenant = crate::tenant::current();
        let at = now();
        let rows = match (user, status) {
            (Some((id, kind)), Some("pending")) => {
                db::query!(crate::db::CENTRAL, "SELECT * FROM mcp_approvals WHERE tenant_id = {tenant} AND user_id = {id} AND user_type = {kind} AND status = 'pending' AND expires_at > {at} ORDER BY created_at DESC LIMIT {limit}")
                    .select()
                    .await?
            }
            (Some((id, kind)), Some(status)) => {
                db::query!(crate::db::CENTRAL, "SELECT * FROM mcp_approvals WHERE tenant_id = {tenant} AND user_id = {id} AND user_type = {kind} AND status = {status} ORDER BY created_at DESC LIMIT {limit}")
                    .select()
                    .await?
            }
            (Some((id, kind)), None) => {
                db::query!(crate::db::CENTRAL, "SELECT * FROM mcp_approvals WHERE tenant_id = {tenant} AND user_id = {id} AND user_type = {kind} ORDER BY created_at DESC LIMIT {limit}")
                    .select()
                    .await?
            }
            (None, Some("pending")) => {
                db::query!(crate::db::CENTRAL, "SELECT * FROM mcp_approvals WHERE tenant_id = {tenant} AND status = 'pending' AND expires_at > {at} ORDER BY created_at DESC LIMIT {limit}")
                    .select()
                    .await?
            }
            (None, Some(status)) => {
                db::query!(crate::db::CENTRAL, "SELECT * FROM mcp_approvals WHERE tenant_id = {tenant} AND status = {status} ORDER BY created_at DESC LIMIT {limit}")
                    .select()
                    .await?
            }
            (None, None) => {
                db::query!(crate::db::CENTRAL, "SELECT * FROM mcp_approvals WHERE tenant_id = {tenant} ORDER BY created_at DESC LIMIT {limit}")
                    .select()
                    .await?
            }
        };
        rows.iter().map(Approval::from_row).collect()
    }

    /// Move a pending, unexpired approval to `approved` or `rejected`. Returns whether this call
    /// made the change (only one decision wins).
    pub(crate) async fn decide(
        id: &str,
        approve: bool,
        decided_by: &str,
        reason: Option<&str>,
    ) -> laravel::Result<bool> {
        let at = now();
        let status = if approve { "approved" } else { "rejected" };
        let changed = db::query!(crate::db::CENTRAL, "UPDATE mcp_approvals SET status = {status}, decided_by = {decided_by}, decided_at = {at}, reason = {reason}, updated_at = {at}
             WHERE id = {id} AND status = 'pending' AND expires_at > {at}"
        )
        .update()
        .await?;
        Ok(changed == 1)
    }

    /// Claim an approved approval for execution. Only one caller ever gets `true`.
    pub(crate) async fn claim(id: &str) -> laravel::Result<bool> {
        let at = now();
        let changed = db::query!(crate::db::CENTRAL, "UPDATE mcp_approvals SET status = 'executing', claimed_at = {at}, updated_at = {at} WHERE id = {id} AND status = 'approved'"
        )
        .update()
        .await?;
        Ok(changed == 1)
    }

    /// Store the result of an execution.
    pub(crate) async fn finish(
        id: &str,
        status: Status,
        result: &Value,
        redacted: &Value,
        is_error: bool,
    ) -> laravel::Result<()> {
        let at = now();
        let encrypted = laravel::crypt::encrypt(result)?;
        let redacted = redacted.to_string();
        let status = status.as_str();
        db::query!(crate::db::CENTRAL, "UPDATE mcp_approvals SET status = {status}, result_encrypted = {encrypted}, result_redacted = {redacted}, result_is_error = {is_error}, executed_at = {at}, updated_at = {at} WHERE id = {id}"
        )
        .update()
        .await?;
        Ok(())
    }

    /// Cancel a pending approval. Returns whether it was pending.
    pub(crate) async fn cancel(id: &str) -> laravel::Result<bool> {
        let at = now();
        let changed = db::query!(crate::db::CENTRAL, "UPDATE mcp_approvals SET status = 'cancelled', updated_at = {at} WHERE id = {id} AND status = 'pending'"
        )
        .update()
        .await?;
        Ok(changed == 1)
    }

    /// Mark pending approvals past their expiry as expired, in every tenant. Returns the ones this
    /// call expired.
    ///
    /// # Errors
    ///
    /// Fails when the database fails.
    pub async fn expire_stale() -> laravel::Result<Vec<Approval>> {
        Self::expire_stale_of(None).await
    }

    /// [`expire_stale`](Self::expire_stale) limited to one owner's rows (`Some("")` for the
    /// central application's, `None` for every owner's) on the current package connection.
    ///
    /// # Errors
    ///
    /// Fails when the database fails.
    pub async fn expire_stale_of(tenant: Option<&str>) -> laravel::Result<Vec<Approval>> {
        let at = now();
        let every = i64::from(tenant.is_none());
        let tenant = tenant.unwrap_or_default().to_owned();
        let rows = db::query!(
            crate::db::CENTRAL,
            "SELECT * FROM mcp_approvals WHERE status = 'pending' AND expires_at <= {at} AND ({every} = 1 OR tenant_id = {tenant})"
        )
        .select()
        .await?;
        let mut expired = Vec::new();
        for row in &rows {
            let approval = Approval::from_row(row)?;
            let id = approval.id.clone();
            let changed = db::query!(crate::db::CENTRAL, "UPDATE mcp_approvals SET status = 'expired', updated_at = {at} WHERE id = {id} AND status = 'pending' AND expires_at <= {at}"
            )
            .update()
            .await?;
            if changed == 1 {
                expired.push(approval);
            }
        }
        Ok(expired)
    }
}

/// An in-app notification row.
#[derive(Debug, Clone)]
#[non_exhaustive]
pub struct StoredNotification {
    /// The id.
    pub id: String,
    /// The kind, such as `mcp.approval_requested`.
    pub kind: String,
    /// The payload.
    pub data: Value,
    /// When it was read.
    pub read_at: Option<i64>,
    /// When it was created.
    pub created_at: i64,
}

impl StoredNotification {
    /// The JSON the UI shows.
    #[must_use]
    pub fn to_json(&self) -> Value {
        json!({
            "id": self.id,
            "type": self.kind,
            "data": self.data,
            "read_at": iso_opt(self.read_at),
            "created_at": iso(self.created_at),
        })
    }
}

/// The `mcp_notifications` table: the database channel of approval notifications.
#[derive(Debug, Clone, Copy, Default)]
pub struct NotificationStore;

impl NotificationStore {
    /// Store a notification for a user.
    ///
    /// # Errors
    ///
    /// Fails when the database fails.
    pub async fn push(
        user_type: &str,
        user_id: &str,
        kind: &str,
        data: &Value,
    ) -> laravel::Result<String> {
        let id = uuid::Uuid::now_v7().to_string();
        let tenant = crate::tenant::current();
        let at = now();
        let data = data.to_string();
        db::query!(crate::db::CENTRAL, "INSERT INTO mcp_notifications (id, tenant_id, notifiable_type, notifiable_id, type, data, created_at)
             VALUES ({id}, {tenant}, {user_type}, {user_id}, {kind}, {data}, {at})"
        )
        .insert()
        .await?;
        Ok(id)
    }

    /// A user's notifications, newest first.
    ///
    /// # Errors
    ///
    /// Fails when the database fails.
    pub async fn for_user(
        user_type: &str,
        user_id: &str,
        unread_only: bool,
        limit: i64,
    ) -> laravel::Result<Vec<StoredNotification>> {
        let tenant = crate::tenant::current();
        let rows = if unread_only {
            db::query!(crate::db::CENTRAL, "SELECT * FROM mcp_notifications WHERE tenant_id = {tenant} AND notifiable_type = {user_type} AND notifiable_id = {user_id} AND read_at IS NULL ORDER BY created_at DESC LIMIT {limit}")
                .select()
                .await?
        } else {
            db::query!(crate::db::CENTRAL, "SELECT * FROM mcp_notifications WHERE tenant_id = {tenant} AND notifiable_type = {user_type} AND notifiable_id = {user_id} ORDER BY created_at DESC LIMIT {limit}")
                .select()
                .await?
        };
        rows.iter()
            .map(|row| {
                let data: String = row.try_get("data")?;
                Ok(StoredNotification {
                    id: row.try_get("id")?,
                    kind: row.try_get("type")?,
                    data: serde_json::from_str(&data).unwrap_or(Value::Null),
                    read_at: opt(row, "read_at"),
                    created_at: row.try_get("created_at")?,
                })
            })
            .collect()
    }

    /// Mark a user's notifications read: these ids, or all for an empty list. Returns how many.
    ///
    /// # Errors
    ///
    /// Fails when the database fails.
    pub async fn mark_read(user_type: &str, user_id: &str, ids: &[String]) -> laravel::Result<u64> {
        let tenant = crate::tenant::current();
        let at = now();
        if ids.is_empty() {
            return db::query!(crate::db::CENTRAL, "UPDATE mcp_notifications SET read_at = {at} WHERE tenant_id = {tenant} AND notifiable_type = {user_type} AND notifiable_id = {user_id} AND read_at IS NULL")
                .update()
                .await;
        }
        db::query!(crate::db::CENTRAL, "UPDATE mcp_notifications SET read_at = {at} WHERE tenant_id = {tenant} AND notifiable_type = {user_type} AND notifiable_id = {user_id} AND read_at IS NULL AND id IN ({...ids})")
            .update()
            .await
    }
}
