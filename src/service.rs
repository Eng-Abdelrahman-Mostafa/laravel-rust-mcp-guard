//! The `Mcp` singleton: configuration, servers and the application's hooks.

use std::sync::Arc;

use crate::approval::ApprovalNotifier;
use crate::audit::Redactor;
use crate::auth::gate::holds_all;
use crate::auth::{
    LoadedUser, PermissionGate, PermissionSubject, Principal, Scope, TokenStore, UserLoader,
};
use crate::config::McpConfig;
use crate::files::{FetchPolicy, Scanner};
use crate::server::ServerRuntime;
use crate::tool::Access;

/// Why a bearer token was refused.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum AuthFailure {
    /// No token was sent.
    Missing,
    /// The token is unknown, revoked, expired, for another tenant or another endpoint, or its user
    /// can't use MCP.
    Invalid,
}

/// The caller of a request and its user.
#[derive(Debug, Clone)]
pub struct Authenticated {
    /// The caller.
    pub principal: Principal,
    /// The user.
    pub user: LoadedUser,
}

/// The package's runtime state, a container singleton.
pub struct Mcp {
    pub(crate) config: McpConfig,
    pub(crate) servers: Vec<Arc<ServerRuntime>>,
    pub(crate) gate: Option<Arc<dyn PermissionGate>>,
    pub(crate) loader: Arc<dyn UserLoader>,
    pub(crate) notifier: Option<Arc<dyn ApprovalNotifier>>,
    pub(crate) scanner: Option<Arc<dyn Scanner>>,
    pub(crate) redactor: Redactor,
    pub(crate) fetch: FetchPolicy,
    pub(crate) inflight: Inflight,
    pub(crate) settings: crate::overrides::SettingsProviders,
}

impl Mcp {
    /// The settings in effect for `scope`: [`McpConfig`], then the registered settings
    /// providers' values for the scope's owner (no lookup when there are none).
    ///
    /// # Errors
    ///
    /// Fails when a provider fails or a value is invalid.
    pub async fn settings_for(
        &self,
        scope: &crate::scope::Scope,
    ) -> laravel::Result<crate::settings::McpSettings> {
        let mut settings = crate::settings::McpSettings::from_config(&self.config);
        if self.settings.is_empty() {
            return Ok(settings);
        }
        let owner = scope.owner();
        let overrides = self
            .settings
            .resolve(&owner, crate::settings::GROUP)
            .await?;
        settings.apply_lenient(&overrides)?;
        Ok(settings)
    }

    /// The settings in effect for the current owner.
    ///
    /// # Errors
    ///
    /// As [`settings_for`](Self::settings_for).
    pub async fn current_settings(&self) -> laravel::Result<crate::settings::McpSettings> {
        self.settings_for(&crate::scope::Scope::Current).await
    }
}

/// Requests running in legacy sessions, so `notifications/cancelled` can stop them.
#[derive(Debug, Default)]
pub(crate) struct Inflight {
    calls: std::sync::Mutex<
        std::collections::HashMap<(i64, String), tokio_util::sync::CancellationToken>,
    >,
}

/// Removes a request from [`Inflight`] when it finishes.
pub(crate) struct InflightGuard<'a> {
    inflight: &'a Inflight,
    key: (i64, String),
}

impl Drop for InflightGuard<'_> {
    fn drop(&mut self) {
        if let Ok(mut calls) = self.inflight.calls.lock() {
            calls.remove(&self.key);
        }
    }
}

impl Inflight {
    /// Track a request of a session until the guard drops.
    pub(crate) fn track(
        &self,
        session: i64,
        id: &serde_json::Value,
        token: tokio_util::sync::CancellationToken,
    ) -> InflightGuard<'_> {
        let key = (session, id.to_string());
        if let Ok(mut calls) = self.calls.lock() {
            calls.insert(key.clone(), token);
        }
        InflightGuard {
            inflight: self,
            key,
        }
    }

    /// Cancel a request of a session; whether it was running.
    pub(crate) fn cancel(&self, session: i64, id: &serde_json::Value) -> bool {
        let token = self
            .calls
            .lock()
            .ok()
            .and_then(|calls| calls.get(&(session, id.to_string())).cloned());
        token.map(|token| token.cancel()).is_some()
    }
}

impl std::fmt::Debug for Mcp {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("Mcp")
            .field("servers", &self.servers)
            .field("gate", &self.gate.is_some())
            .finish_non_exhaustive()
    }
}

impl Mcp {
    /// The configuration.
    #[must_use]
    pub fn config(&self) -> &McpConfig {
        &self.config
    }

    /// The servers.
    #[must_use]
    pub fn servers(&self) -> &[Arc<ServerRuntime>] {
        &self.servers
    }

    /// A server by name.
    #[must_use]
    pub fn server(&self, name: &str) -> Option<&Arc<ServerRuntime>> {
        self.servers.iter().find(|server| server.name == name)
    }

    /// The redactor of the audit log.
    #[must_use]
    pub fn redactor(&self) -> &Redactor {
        &self.redactor
    }

    /// The permission subject of a caller.
    #[must_use]
    pub fn subject(principal: &Principal) -> PermissionSubject {
        PermissionSubject::new(
            &principal.user_id,
            &principal.user_type,
            &principal.tenant_id,
        )
    }

    /// Whether the user holds `permission` right now. Without a gate, `false`.
    ///
    /// # Errors
    ///
    /// Fails when the gate fails.
    pub async fn user_can(
        &self,
        subject: &PermissionSubject,
        permission: &str,
    ) -> laravel::Result<bool> {
        match &self.gate {
            Some(gate) => gate.allows(subject, permission).await,
            None => Ok(false),
        }
    }

    /// Whether the caller may use something requiring `permission`: the scope lists it (or is
    /// full) and the user holds it now.
    ///
    /// # Errors
    ///
    /// Fails when the gate fails.
    pub async fn principal_can(
        &self,
        principal: &Principal,
        permission: &str,
    ) -> laravel::Result<bool> {
        let in_scope = match &principal.scope {
            Scope::Full => true,
            Scope::Limited { permissions, .. } => permissions.contains(permission),
        };
        Ok(in_scope && self.user_can(&Self::subject(principal), permission).await?)
    }

    /// Whether the caller may use a capability of `group` at `access` requiring `permissions`:
    /// the token's scope covers it and the user holds every permission now.
    ///
    /// # Errors
    ///
    /// Fails when the gate fails.
    pub async fn allows(
        &self,
        principal: &Principal,
        group: &str,
        access: Access,
        permissions: &std::collections::BTreeSet<String>,
    ) -> laravel::Result<bool> {
        if !principal.scope.covers(group, access, permissions) {
            return Ok(false);
        }
        holds_all(self.gate.as_ref(), &Self::subject(principal), permissions).await
    }

    /// Check a bearer token for the current tenant and the endpoint at `resource`.
    ///
    /// # Errors
    ///
    /// Fails when the database or the user loader fails.
    pub async fn authenticate(
        &self,
        bearer: Option<&str>,
        resource: &str,
    ) -> laravel::Result<Result<Authenticated, AuthFailure>> {
        let Some(bearer) = bearer.map(str::trim).filter(|bearer| !bearer.is_empty()) else {
            return Ok(Err(AuthFailure::Missing));
        };
        let Some(record) = TokenStore::find_by_plain(bearer).await? else {
            return Ok(Err(AuthFailure::Invalid));
        };
        if !record.usable_at(crate::db::now()) || record.tenant_id != crate::tenant::current() {
            return Ok(Err(AuthFailure::Invalid));
        }
        if let Some(bound) = &record.resource
            && !same_resource(bound, resource)
        {
            return Ok(Err(AuthFailure::Invalid));
        }
        if record.scope.is_empty() {
            return Ok(Err(AuthFailure::Invalid));
        }
        let Some(user) = self.loader.load(&record.user_id).await? else {
            return Ok(Err(AuthFailure::Invalid));
        };
        if !user.active || user.user_type != record.user_type {
            return Ok(Err(AuthFailure::Invalid));
        }
        TokenStore::touch(record.id).await?;
        let principal = Principal {
            user_id: record.user_id.clone(),
            user_type: record.user_type.clone(),
            name: user.name.clone(),
            email: user.email.clone(),
            token_id: record.id,
            token_name: record.name.clone(),
            source: record.source,
            client_id: record.client_id.clone(),
            scope: record.scope.clone(),
            tenant_id: record.tenant_id.clone(),
        };
        Ok(Ok(Authenticated { principal, user }))
    }

    /// Rebuild the caller of a stored token (for approved calls). `None` when the token or its
    /// user no longer works.
    ///
    /// # Errors
    ///
    /// Fails when the database or the user loader fails.
    pub async fn principal_of_token(
        &self,
        token_id: i64,
    ) -> laravel::Result<Option<Authenticated>> {
        let Some(record) = TokenStore::find(token_id).await? else {
            return Ok(None);
        };
        if !record.usable_at(crate::db::now()) {
            return Ok(None);
        }
        let Some(user) = self.loader.load(&record.user_id).await? else {
            return Ok(None);
        };
        if !user.active {
            return Ok(None);
        }
        Ok(Some(Authenticated {
            principal: Principal {
                user_id: record.user_id.clone(),
                user_type: record.user_type.clone(),
                name: user.name.clone(),
                email: user.email.clone(),
                token_id: record.id,
                token_name: record.name.clone(),
                source: record.source,
                client_id: record.client_id.clone(),
                scope: record.scope.clone(),
                tenant_id: record.tenant_id.clone(),
            },
            user,
        }))
    }
}

/// Compare two endpoint URLs, ignoring a trailing slash and the case of the scheme and host.
#[must_use]
pub fn same_resource(left: &str, right: &str) -> bool {
    fn normalize(value: &str) -> Option<String> {
        let url = url::Url::parse(value).ok()?;
        let mut text = format!(
            "{}://{}{}",
            url.scheme(),
            url.host_str()?.to_ascii_lowercase(),
            url.port()
                .map(|port| format!(":{port}"))
                .unwrap_or_default()
        );
        text.push_str(url.path().trim_end_matches('/'));
        Some(text)
    }
    match (normalize(left), normalize(right)) {
        (Some(left), Some(right)) => left == right,
        _ => false,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn resources_compare_loosely() {
        assert!(same_resource(
            "https://App.test/mcp/",
            "https://app.test/mcp"
        ));
        assert!(!same_resource(
            "https://app.test/mcp",
            "https://app.test/mcp/central"
        ));
        assert!(!same_resource(
            "https://app.test/mcp",
            "https://evil.test/mcp"
        ));
        assert!(!same_resource("not a url", "https://app.test/mcp"));
    }
}
