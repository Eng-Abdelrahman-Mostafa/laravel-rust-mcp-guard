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
//!
//! Each owner (the central application and every tenant) keeps its own `retention_days`
//! [setting](crate::McpSettings); `--days` overrides them all and `--scope central|tenant:<id>`
//! prunes one owner. With [`Storage::Scoped`](crate::Storage::Scoped) every tenant's database is
//! visited.

use laravel::console::{Console, clap, command};
use laravel::db;

use crate::db::now;
use crate::scope::{Owner, Scope};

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

impl Pruned {
    /// Add another run's counts.
    pub fn add(&mut self, other: &Pruned) {
        self.expired_approvals += other.expired_approvals;
        self.tool_calls += other.tool_calls;
        self.connections += other.connections;
        self.approvals += other.approvals;
        self.notifications += other.notifications;
        self.states += other.states;
        self.codes += other.codes;
        self.tokens += other.tokens;
        self.clients += other.clients;
        self.uploads += other.uploads;
    }
}

fn count(value: Option<i64>) -> u64 {
    u64::try_from(value.unwrap_or(0)).unwrap_or(0)
}

/// Prune every owner's rows on the package's connection, keeping `retention_days` days. With
/// `dry_run`, count what would go and change nothing. See [`prune_owner`] and [`prune_all`] for
/// per-owner retention and [`Storage::Scoped`](crate::Storage::Scoped).
///
/// # Errors
///
/// Fails for a retention below one day, or when the database fails.
pub async fn prune(
    retention_days: i64,
    disk: Option<&str>,
    dry_run: bool,
) -> laravel::Result<Pruned> {
    prune_rows(None, retention_days, disk, dry_run).await
}

/// Prune one owner's rows, keeping `retention_days` days, where they live (the central database
/// with [`Storage::Central`](crate::Storage::Central), the owner's own with
/// [`Storage::Scoped`](crate::Storage::Scoped)).
///
/// # Errors
///
/// Fails for a retention below one day, an unknown tenant, or when the database fails.
pub async fn prune_owner(
    owner: &Owner,
    retention_days: i64,
    disk: Option<&str>,
    dry_run: bool,
) -> laravel::Result<Pruned> {
    let key = owner.key().to_owned();
    let place = if crate::db::scoped_storage() {
        Scope::from(owner.clone())
    } else {
        Scope::Current
    };
    place
        .run(prune_rows(Some(key), retention_days, disk, dry_run))
        .await?
}

/// Every owner that may have rows: the central application, then each tenant (the tenants of the
/// tenancy service with [`Storage::Scoped`](crate::Storage::Scoped); every `tenant_id` found in
/// the central tables with [`Storage::Central`](crate::Storage::Central)).
///
/// # Errors
///
/// Fails when the database or the tenant store fails.
pub async fn owners() -> laravel::Result<Vec<Owner>> {
    let mut owners = vec![Owner::Central];
    let mut add = |id: String| {
        let owner = Owner::from_key(&id);
        if !owners.contains(&owner) {
            owners.push(owner);
        }
    };
    if crate::db::scoped_storage() {
        #[cfg(feature = "tenancy")]
        if let Ok(tenancy) = tenancy::Tenancy::current_instance().await {
            for tenant in tenancy.store().all(None).await? {
                add(tenant.id.to_string());
            }
        }
        return Ok(owners);
    }
    let rows = Scope::Central
        .run(
            db::query!(crate::db::CENTRAL, "SELECT tenant_id FROM mcp_tokens UNION SELECT tenant_id FROM mcp_tool_calls
                UNION SELECT tenant_id FROM mcp_connections UNION SELECT tenant_id FROM mcp_approvals
                UNION SELECT tenant_id FROM mcp_notifications UNION SELECT tenant_id FROM mcp_oauth_clients
                UNION SELECT tenant_id FROM mcp_oauth_codes UNION SELECT tenant_id FROM mcp_uploads")
            .select(),
        )
        .await??;
    for row in rows {
        add(row.try_get::<String>("tenant_id")?);
    }
    Ok(owners)
}

/// Prune every owner ([`owners`]), each keeping its own `retention_days` setting
/// ([`McpSettings`](crate::McpSettings)) unless `days` is given. An owner that fails (a tenant
/// database without the tables, an invalid setting) is reported in its slot and the others are
/// still pruned.
///
/// # Errors
///
/// Fails when the owners can't be listed.
pub async fn prune_all(
    service: &crate::Mcp,
    days: Option<i64>,
    dry_run: bool,
) -> laravel::Result<Vec<(Owner, laravel::Result<Pruned>)>> {
    let mut out = Vec::new();
    for owner in owners().await? {
        let result = prune_one(service, &owner, days, dry_run).await;
        out.push((owner, result));
    }
    Ok(out)
}

async fn prune_one(
    service: &crate::Mcp,
    owner: &Owner,
    days: Option<i64>,
    dry_run: bool,
) -> laravel::Result<Pruned> {
    let retention = match days {
        Some(days) => days,
        None => {
            service
                .settings_for(&Scope::from(owner.clone()))
                .await?
                .retention_days
        }
    };
    prune_owner(owner, retention, service.config.disk.as_deref(), dry_run).await
}

async fn prune_rows(
    tenant: Option<String>,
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
    // `every = 1` matches every owner's rows; otherwise only `tenant_id = tenant`. Spent states
    // carry no owner: they are pruned once per database.
    let every = i64::from(tenant.is_none());
    let states_too = tenant.as_deref().is_none_or(str::is_empty) || crate::db::scoped_storage();
    let tenant = tenant.unwrap_or_default();
    if dry_run {
        return Ok(Pruned {
            expired_approvals: count(
                db::query!(crate::db::CENTRAL, "SELECT COUNT(*) AS total FROM mcp_approvals WHERE status = 'pending' AND expires_at <= {at} AND ({every} = 1 OR tenant_id = {tenant})")
                    .scalar::<i64>()
                    .await?,
            ),
            tool_calls: count(
                db::query!(crate::db::CENTRAL, "SELECT COUNT(*) AS total FROM mcp_tool_calls WHERE created_at < {cutoff} AND ({every} = 1 OR tenant_id = {tenant})")
                    .scalar::<i64>()
                    .await?,
            ),
            connections: count(
                db::query!(crate::db::CENTRAL, "SELECT COUNT(*) AS total FROM mcp_connections WHERE last_seen_at < {cutoff} AND ({every} = 1 OR tenant_id = {tenant})")
                    .scalar::<i64>()
                    .await?,
            ),
            approvals: count(
                db::query!(crate::db::CENTRAL, "SELECT COUNT(*) AS total FROM mcp_approvals WHERE status IN ('executed', 'failed', 'rejected', 'expired', 'cancelled') AND updated_at < {cutoff} AND ({every} = 1 OR tenant_id = {tenant})")
                    .scalar::<i64>()
                    .await?,
            ),
            notifications: count(
                db::query!(crate::db::CENTRAL, "SELECT COUNT(*) AS total FROM mcp_notifications WHERE read_at IS NOT NULL AND read_at < {cutoff} AND ({every} = 1 OR tenant_id = {tenant})")
                    .scalar::<i64>()
                    .await?,
            ),
            states: if states_too {
                count(
                    db::query!(crate::db::CENTRAL, "SELECT COUNT(*) AS total FROM mcp_used_states WHERE expires_at < {at}")
                        .scalar::<i64>()
                        .await?,
                )
            } else {
                0
            },
            codes: count(
                db::query!(crate::db::CENTRAL, "SELECT COUNT(*) AS total FROM mcp_oauth_codes WHERE (expires_at < {cutoff} OR (used_at IS NOT NULL AND used_at < {cutoff})) AND ({every} = 1 OR tenant_id = {tenant})")
                    .scalar::<i64>()
                    .await?,
            ),
            tokens: count(
                db::query!(crate::db::CENTRAL, "SELECT COUNT(*) AS total FROM mcp_tokens WHERE ((revoked_at IS NOT NULL AND revoked_at < {cutoff})
                    OR (expires_at IS NOT NULL AND expires_at < {cutoff} AND (refresh_expires_at IS NULL OR refresh_expires_at < {cutoff}))) AND ({every} = 1 OR tenant_id = {tenant})")
                    .scalar::<i64>()
                    .await?,
            ),
            clients: count(
                db::query!(crate::db::CENTRAL, "SELECT COUNT(*) AS total FROM mcp_oauth_clients c WHERE COALESCE(c.last_used_at, c.created_at) < {cutoff}
                    AND NOT EXISTS (SELECT 1 FROM mcp_tokens t WHERE t.client_id = c.client_id AND t.tenant_id = c.tenant_id AND t.revoked_at IS NULL) AND ({every} = 1 OR c.tenant_id = {tenant})")
                    .scalar::<i64>()
                    .await?,
            ),
            uploads: count(
                db::query!(crate::db::CENTRAL, "SELECT COUNT(*) AS total FROM mcp_uploads WHERE expires_at < {stale_upload} AND ({every} = 1 OR tenant_id = {tenant})")
                    .scalar::<i64>()
                    .await?,
            ),
        });
    }
    let mut pruned = Pruned {
        expired_approvals: crate::approval::expire_stale_of(
            (every == 0).then_some(tenant.as_str()),
        )
        .await?,
        ..Pruned::default()
    };
    pruned.tool_calls = db::query!(
        crate::db::CENTRAL,
        "DELETE FROM mcp_tool_calls WHERE created_at < {cutoff} AND ({every} = 1 OR tenant_id = {tenant})"
    )
    .update()
    .await?;
    pruned.connections = db::query!(
        crate::db::CENTRAL,
        "DELETE FROM mcp_connections WHERE last_seen_at < {cutoff} AND ({every} = 1 OR tenant_id = {tenant})"
    )
    .update()
    .await?;
    pruned.approvals = db::query!(crate::db::CENTRAL, "DELETE FROM mcp_approvals WHERE status IN ('executed', 'failed', 'rejected', 'expired', 'cancelled') AND updated_at < {cutoff} AND ({every} = 1 OR tenant_id = {tenant})"
    )
    .update()
    .await?;
    pruned.notifications = db::query!(
        crate::db::CENTRAL,
        "DELETE FROM mcp_notifications WHERE read_at IS NOT NULL AND read_at < {cutoff} AND ({every} = 1 OR tenant_id = {tenant})"
    )
    .update()
    .await?;
    if states_too {
        pruned.states = db::query!(
            crate::db::CENTRAL,
            "DELETE FROM mcp_used_states WHERE expires_at < {at}"
        )
        .update()
        .await?;
    }
    pruned.codes = db::query!(crate::db::CENTRAL, "DELETE FROM mcp_oauth_codes WHERE (expires_at < {cutoff} OR (used_at IS NOT NULL AND used_at < {cutoff})) AND ({every} = 1 OR tenant_id = {tenant})")
        .update()
        .await?;
    pruned.tokens = db::query!(crate::db::CENTRAL, "DELETE FROM mcp_tokens WHERE ((revoked_at IS NOT NULL AND revoked_at < {cutoff})
            OR (expires_at IS NOT NULL AND expires_at < {cutoff} AND (refresh_expires_at IS NULL OR refresh_expires_at < {cutoff}))) AND ({every} = 1 OR tenant_id = {tenant})"
    )
    .update()
    .await?;
    pruned.clients = db::query!(crate::db::CENTRAL, "DELETE FROM mcp_oauth_clients WHERE COALESCE(last_used_at, created_at) < {cutoff}
            AND NOT EXISTS (SELECT 1 FROM mcp_tokens WHERE mcp_tokens.client_id = mcp_oauth_clients.client_id AND mcp_tokens.tenant_id = mcp_oauth_clients.tenant_id AND mcp_tokens.revoked_at IS NULL) AND ({every} = 1 OR tenant_id = {tenant})"
    )
    .update()
    .await?;
    let uploads = db::query!(
        crate::db::CENTRAL,
        "SELECT id, path FROM mcp_uploads WHERE expires_at < {stale_upload} AND ({every} = 1 OR tenant_id = {tenant})"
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
    /// Whose rows: `all` (default; every owner with its own retention), `central` or
    /// `tenant:<id>`.
    #[arg(long, default_value = "all")]
    scope: String,
}

#[command]
impl Prune {
    async fn handle(self, console: &mut Console) -> laravel::Result<()> {
        let service = crate::approval::routes::service().await?;
        if self.days.is_some_and(|days| days < 1) {
            console.error("The retention must be at least one day.");
            return Err(laravel::Error::msg(
                "the retention must be at least one day",
            ));
        }
        let runs = if self.scope.trim() == "all" {
            prune_all(&service, self.days, self.dry_run).await?
        } else {
            let owner = Scope::parse(&self.scope)?.owner();
            let result = prune_one(&service, &owner, self.days, self.dry_run).await;
            vec![(owner, result)]
        };
        let mut pruned = Pruned::default();
        let mut failed = 0;
        for (owner, run) in &runs {
            match run {
                Ok(run) => pruned.add(run),
                Err(error) => {
                    failed += 1;
                    let owner = match owner {
                        Owner::Central => "central".to_owned(),
                        Owner::Tenant(id) => format!("tenant {id}"),
                    };
                    console.error(format!("Couldn't prune {owner}: {error}"));
                }
            }
        }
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
        if failed > 0 {
            return Err(laravel::Error::msg(format!(
                "{failed} of {} owners couldn't be pruned",
                runs.len()
            )));
        }
        Ok(())
    }
}
