//! `mcp:prune`: delete what the package no longer needs.
//!
//! The provider schedules it daily. It removes, across every tenant:
//!
//! * audit rows and connections older than `retention_days`;
//! * approvals that were decided or expired more than `retention_days` ago (pending ones past
//!   their expiry are first marked expired and audited as `expired`);
//! * read notifications older than `retention_days`;
//! * spent request states, used or expired authorization codes, and revoked or expired tokens
//!   older than `retention_days`;
//! * registered OAuth clients that haven't been used for `retention_days` and have no token left;
//! * uploads that expired more than a day ago, with their stored bytes.
//!
//! `--dry-run` counts instead of deleting. A retention below one day is refused.

use laravel::console::{Console, clap, command};
use laravel::db;

use crate::db::now;

/// How many rows `mcp:prune` removed (or, in a dry run, would remove) from each table.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
#[non_exhaustive]
pub struct Pruned {
    /// Approvals marked expired.
    pub expired_approvals: u64,
    /// Audit rows.
    pub tool_calls: u64,
    /// Connection rows.
    pub connections: u64,
    /// Approval rows.
    pub approvals: u64,
    /// Notification rows.
    pub notifications: u64,
    /// Spent request states.
    pub states: u64,
    /// Authorization codes.
    pub codes: u64,
    /// Token rows.
    pub tokens: u64,
    /// Registered OAuth clients.
    pub clients: u64,
    /// Upload rows (and their files).
    pub uploads: u64,
}

fn count(value: Option<i64>) -> u64 {
    u64::try_from(value.unwrap_or(0)).unwrap_or(0)
}

/// Prune, keeping `retention_days` days. With `dry_run`, count what would go and change nothing.
///
/// # Errors
///
/// Fails for a retention below one day, or when the database fails.
pub async fn prune(
    retention_days: i64,
    disk: Option<&str>,
    dry_run: bool,
) -> laravel::Result<Pruned> {
    if retention_days < 1 {
        return Err(laravel::Error::msg(
            "the retention must be at least one day",
        ));
    }
    let at = now();
    let cutoff = at - retention_days * 86_400;
    let stale_upload = at - 86_400;
    if dry_run {
        return Ok(Pruned {
            expired_approvals: count(
                db::query!(crate::db::CENTRAL, "SELECT COUNT(*) AS total FROM mcp_approvals WHERE status = 'pending' AND expires_at <= {at}")
                    .scalar::<i64>()
                    .await?,
            ),
            tool_calls: count(
                db::query!(crate::db::CENTRAL, "SELECT COUNT(*) AS total FROM mcp_tool_calls WHERE created_at < {cutoff}")
                    .scalar::<i64>()
                    .await?,
            ),
            connections: count(
                db::query!(crate::db::CENTRAL, "SELECT COUNT(*) AS total FROM mcp_connections WHERE last_seen_at < {cutoff}")
                    .scalar::<i64>()
                    .await?,
            ),
            approvals: count(
                db::query!(crate::db::CENTRAL, "SELECT COUNT(*) AS total FROM mcp_approvals WHERE status IN ('executed', 'failed', 'rejected', 'expired', 'cancelled') AND updated_at < {cutoff}")
                    .scalar::<i64>()
                    .await?,
            ),
            notifications: count(
                db::query!(crate::db::CENTRAL, "SELECT COUNT(*) AS total FROM mcp_notifications WHERE read_at IS NOT NULL AND read_at < {cutoff}")
                    .scalar::<i64>()
                    .await?,
            ),
            states: count(
                db::query!(crate::db::CENTRAL, "SELECT COUNT(*) AS total FROM mcp_used_states WHERE expires_at < {at}")
                    .scalar::<i64>()
                    .await?,
            ),
            codes: count(
                db::query!(crate::db::CENTRAL, "SELECT COUNT(*) AS total FROM mcp_oauth_codes WHERE expires_at < {cutoff} OR (used_at IS NOT NULL AND used_at < {cutoff})")
                    .scalar::<i64>()
                    .await?,
            ),
            tokens: count(
                db::query!(crate::db::CENTRAL, "SELECT COUNT(*) AS total FROM mcp_tokens WHERE (revoked_at IS NOT NULL AND revoked_at < {cutoff})
                    OR (expires_at IS NOT NULL AND expires_at < {cutoff} AND (refresh_expires_at IS NULL OR refresh_expires_at < {cutoff}))")
                    .scalar::<i64>()
                    .await?,
            ),
            clients: count(
                db::query!(crate::db::CENTRAL, "SELECT COUNT(*) AS total FROM mcp_oauth_clients c WHERE COALESCE(c.last_used_at, c.created_at) < {cutoff}
                    AND NOT EXISTS (SELECT 1 FROM mcp_tokens t WHERE t.client_id = c.client_id AND t.tenant_id = c.tenant_id AND t.revoked_at IS NULL)")
                    .scalar::<i64>()
                    .await?,
            ),
            uploads: count(
                db::query!(crate::db::CENTRAL, "SELECT COUNT(*) AS total FROM mcp_uploads WHERE expires_at < {stale_upload}")
                    .scalar::<i64>()
                    .await?,
            ),
        });
    }
    let mut pruned = Pruned {
        expired_approvals: crate::approval::expire_stale().await?,
        ..Pruned::default()
    };
    pruned.tool_calls = db::query!(
        crate::db::CENTRAL,
        "DELETE FROM mcp_tool_calls WHERE created_at < {cutoff}"
    )
    .update()
    .await?;
    pruned.connections = db::query!(
        crate::db::CENTRAL,
        "DELETE FROM mcp_connections WHERE last_seen_at < {cutoff}"
    )
    .update()
    .await?;
    pruned.approvals = db::query!(crate::db::CENTRAL, "DELETE FROM mcp_approvals WHERE status IN ('executed', 'failed', 'rejected', 'expired', 'cancelled') AND updated_at < {cutoff}"
    )
    .update()
    .await?;
    pruned.notifications = db::query!(
        crate::db::CENTRAL,
        "DELETE FROM mcp_notifications WHERE read_at IS NOT NULL AND read_at < {cutoff}"
    )
    .update()
    .await?;
    pruned.states = db::query!(
        crate::db::CENTRAL,
        "DELETE FROM mcp_used_states WHERE expires_at < {at}"
    )
    .update()
    .await?;
    pruned.codes = db::query!(crate::db::CENTRAL, "DELETE FROM mcp_oauth_codes WHERE expires_at < {cutoff} OR (used_at IS NOT NULL AND used_at < {cutoff})")
        .update()
        .await?;
    pruned.tokens = db::query!(crate::db::CENTRAL, "DELETE FROM mcp_tokens WHERE (revoked_at IS NOT NULL AND revoked_at < {cutoff})
            OR (expires_at IS NOT NULL AND expires_at < {cutoff} AND (refresh_expires_at IS NULL OR refresh_expires_at < {cutoff}))"
    )
    .update()
    .await?;
    pruned.clients = db::query!(crate::db::CENTRAL, "DELETE FROM mcp_oauth_clients WHERE COALESCE(last_used_at, created_at) < {cutoff}
            AND NOT EXISTS (SELECT 1 FROM mcp_tokens WHERE mcp_tokens.client_id = mcp_oauth_clients.client_id AND mcp_tokens.tenant_id = mcp_oauth_clients.tenant_id AND mcp_tokens.revoked_at IS NULL)"
    )
    .update()
    .await?;
    let uploads = db::query!(
        crate::db::CENTRAL,
        "SELECT id, path FROM mcp_uploads WHERE expires_at < {stale_upload}"
    )
    .select()
    .await?;
    if !uploads.is_empty() {
        let disk = crate::files::disk(disk)?;
        for row in &uploads {
            let id: String = row.try_get("id")?;
            let path: String = row.try_get("path")?;
            if disk.exists(&path).await.unwrap_or(false) {
                let _ = disk.delete(&path).await;
            }
            pruned.uploads += db::query!(
                crate::db::CENTRAL,
                "DELETE FROM mcp_uploads WHERE id = {id}"
            )
            .update()
            .await?;
        }
    }
    Ok(pruned)
}

/// Delete expired MCP data: old audit rows, connections, decided approvals, read notifications,
/// spent states and codes, dead tokens, unused OAuth clients and stale uploads.
#[derive(Debug, clap::Parser)]
#[command(name = "mcp:prune")]
pub struct Prune {
    /// Keep this many days instead of the configured retention (at least 1).
    #[arg(long)]
    days: Option<i64>,
    /// Count what would be deleted, and delete nothing.
    #[arg(long)]
    dry_run: bool,
}

#[command]
impl Prune {
    async fn handle(self, console: &mut Console) -> laravel::Result<()> {
        let service = crate::approval::routes::service().await?;
        let days = self.days.unwrap_or(service.config.retention_days);
        if days < 1 {
            console.error("The retention must be at least one day.");
            return Err(laravel::Error::msg(
                "the retention must be at least one day",
            ));
        }
        let pruned = prune(days, service.config.disk.as_deref(), self.dry_run).await?;
        console.info(format!(
            "{} {} calls, {} connections, {} approvals ({} {}expired), {} notifications, {} states, {} codes, {} tokens, {} clients, {} uploads.",
            if self.dry_run { "Would prune" } else { "Pruned" },
            pruned.tool_calls,
            pruned.connections,
            pruned.approvals,
            pruned.expired_approvals,
            if self.dry_run { "to mark " } else { "newly " },
            pruned.notifications,
            pruned.states,
            pruned.codes,
            pruned.tokens,
            pruned.clients,
            pruned.uploads,
        ));
        Ok(())
    }
}
