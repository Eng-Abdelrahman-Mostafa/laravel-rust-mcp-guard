//! `mcp:prune`: delete what the package no longer needs.
//!
//! The provider schedules it daily. It removes, across every tenant:
//!
//! * audit rows and connections older than `retention_days`;
//! * approvals that were decided or expired more than `retention_days` ago (pending ones past
//!   their expiry are first marked expired);
//! * read notifications older than `retention_days`;
//! * spent request states, used or expired authorization codes, and revoked or expired tokens
//!   older than `retention_days`;
//! * uploads that expired more than a day ago, with their stored bytes.

use laravel::console::{Console, clap, command};
use laravel::db;

use crate::db::now;

/// How many rows `mcp:prune` removed from each table.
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
    /// Upload rows (and their files).
    pub uploads: u64,
}

/// Prune with the retention in the configuration.
///
/// # Errors
///
/// Fails when the database fails.
pub async fn prune(retention_days: i64, disk: Option<&str>) -> laravel::Result<Pruned> {
    let at = now();
    let cutoff = at - retention_days.max(1) * 86_400;
    let mut pruned = Pruned {
        expired_approvals: crate::approval::ApprovalStore::expire_stale().await?,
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
    let stale = at - 86_400;
    let uploads = db::query!(
        crate::db::CENTRAL,
        "SELECT id, path FROM mcp_uploads WHERE expires_at < {stale}"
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
/// spent states and codes, dead tokens and stale uploads.
#[derive(Debug, clap::Parser)]
#[command(name = "mcp:prune")]
pub struct Prune {
    /// Keep this many days instead of the configured retention.
    #[arg(long)]
    days: Option<i64>,
}

#[command]
impl Prune {
    async fn handle(self, console: &mut Console) -> laravel::Result<()> {
        let service = crate::approval::routes::service().await?;
        let days = self.days.unwrap_or(service.config.retention_days);
        let pruned = prune(days, service.config.disk.as_deref()).await?;
        console.info(format!(
            "Pruned {} calls, {} connections, {} approvals ({} newly expired), {} notifications, {} states, {} codes, {} tokens, {} uploads.",
            pruned.tool_calls,
            pruned.connections,
            pruned.approvals,
            pruned.expired_approvals,
            pruned.notifications,
            pruned.states,
            pruned.codes,
            pruned.tokens,
            pruned.uploads,
        ));
        Ok(())
    }
}
