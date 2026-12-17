//! `McpServiceProvider`: one line in the application's provider list mounts everything.
//!
//! ```ignore
//! fn providers(providers: &mut Providers) {
//!     providers.add(
//!         mcp::McpServiceProvider::<User>::new()
//!             .server(mcp::Server::new("default").title("Shop").discover())
//!             .gate(std::sync::Arc::new(mcp::SpatieGate::<Role>::new("web"))),
//!     );
//! }
//! ```
//!
//! It registers the [`McpConfig`] section from the environment, the [`Mcp`] singleton, the
//! package's migrations, the `mcp:prune` command (scheduled daily) and these routes:
//!
//! * each server's endpoint (`POST`, `GET`, `DELETE`), the protected-resource and
//!   authorization-server metadata, the OAuth token, registration and revocation endpoints, and the
//!   signed file routes, without a route group (no session, no CSRF);
//! * the approval, notification, token and console endpoints and the OAuth consent page in the
//!   `web` group, with the session user.

use std::marker::PhantomData;
use std::sync::Arc;

use laravel::config::{Config, Env};
use laravel::container::{Container, Registrar};
use laravel::foundation::ServiceProvider;
use laravel::http::middleware::LimitBody;
use laravel::http::{IntoMiddleware, Method, MiddlewareGroup};

use crate::approval::ApprovalNotifier;
use crate::audit::Redactor;
use crate::auth::user::LoaderOf;
use crate::auth::{McpUser, PermissionGate};
use crate::config::McpConfig;
use crate::files::Scanner;
use crate::files::fetch::FetchPolicy;
use crate::server::{Server, ServerRuntime};
use crate::service::Mcp;

/// The package's migrations, for applications that register them themselves after
/// [`McpServiceProvider::without_migrations`]. Same as [`crate::migrations::all`].
#[must_use]
pub fn migrations() -> laravel::db::Migrations {
    crate::migrations::all()
}

/// Last path segments a server may not use, because the package's routes live there.
const RESERVED: &[&str] = &[
    "approvals",
    "notifications",
    "tokens",
    "catalogue",
    "admin",
    "oauth",
    "files",
];

/// Mounts MCP in a Laravel Rust application for the user type `U`.
pub struct McpServiceProvider<U: McpUser> {
    servers: Vec<Arc<ServerRuntime>>,
    errors: Vec<String>,
    gate: Option<Arc<dyn PermissionGate>>,
    notifier: Option<Arc<dyn ApprovalNotifier>>,
    scanner: Option<Arc<dyn Scanner>>,
    fetch: FetchPolicy,
    migrations: bool,
    console_routes: bool,
    schedule: bool,
    middleware: MiddlewareGroup,
    console_middleware: MiddlewareGroup,
    settings: Option<crate::overrides::SettingsProviders>,
    _user: PhantomData<fn() -> U>,
}

impl<U: McpUser> std::fmt::Debug for McpServiceProvider<U> {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("McpServiceProvider")
            .field(
                "servers",
                &self
                    .servers
                    .iter()
                    .map(|server| server.name.as_str())
                    .collect::<Vec<_>>(),
            )
            .field("gate", &self.gate.is_some())
            .finish_non_exhaustive()
    }
}

impl<U: McpUser> Default for McpServiceProvider<U> {
    fn default() -> Self {
        Self::new()
    }
}

impl<U: McpUser> McpServiceProvider<U> {
    /// A provider with no servers yet.
    #[must_use]
    pub fn new() -> Self {
        Self {
            servers: Vec::new(),
            errors: Vec::new(),
            gate: None,
            notifier: None,
            scanner: None,
            fetch: FetchPolicy::default(),
            migrations: true,
            console_routes: true,
            schedule: true,
            middleware: MiddlewareGroup::new(),
            console_middleware: MiddlewareGroup::new(),
            settings: None,
            _user: PhantomData,
        }
    }

    /// Add a server. A server that can't be built (a duplicate tool name, an invalid name, a path
    /// that collides with the package's own routes) makes the application fail to boot with the
    /// reason.
    #[must_use]
    pub fn server(mut self, server: Server) -> Self {
        match server.build() {
            Ok(runtime)
                if RESERVED
                    .iter()
                    .any(|reserved| runtime.path.ends_with(&format!("/{reserved}"))) =>
            {
                self.errors.push(format!(
                    "MCP server '{}' uses the path {}, which the package's own routes use",
                    runtime.name, runtime.path
                ));
            }
            Ok(runtime) => {
                if self
                    .servers
                    .iter()
                    .any(|existing| existing.name == runtime.name || existing.path == runtime.path)
                {
                    self.errors.push(format!(
                        "MCP server '{}' is registered twice or shares a path",
                        runtime.name
                    ));
                } else {
                    self.servers.push(Arc::new(runtime));
                }
            }
            Err(error) => self.errors.push(error),
        }
        self
    }

    /// Check permissions with this gate. Without one, every tool that requires a permission is
    /// refused.
    #[must_use]
    pub fn gate(mut self, gate: Arc<dyn PermissionGate>) -> Self {
        self.gate = Some(gate);
        self
    }

    /// Check permissions with `spatie-laravel-permission` in `guard`.
    #[cfg(feature = "permission")]
    #[must_use]
    pub fn spatie(self, guard: impl Into<String>) -> Self {
        self.gate(Arc::new(
            crate::auth::SpatieGate::<spatie_permission::Role>::new(guard),
        ))
    }

    /// Also tell the application when an approval is requested (push, email, Slack...). The
    /// database notification and the broadcast happen either way.
    #[must_use]
    pub fn notifier(mut self, notifier: Arc<dyn ApprovalNotifier>) -> Self {
        self.notifier = Some(notifier);
        self
    }

    /// Scan every received file (a virus scanner, a content filter).
    #[must_use]
    pub fn scanner(mut self, scanner: Arc<dyn Scanner>) -> Self {
        self.scanner = Some(scanner);
        self
    }

    /// Which URLs file arguments and client metadata documents may be fetched from.
    #[must_use]
    pub fn fetch_policy(mut self, policy: FetchPolicy) -> Self {
        self.fetch = policy;
        self
    }

    /// Don't register the package's migrations (copy them with [`migrations`] instead).
    #[must_use]
    pub fn without_migrations(mut self) -> Self {
        self.migrations = false;
        self
    }

    /// Don't register the approval, token and console routes in the `web` group, for applications
    /// that mount the handlers themselves behind their own middleware.
    #[must_use]
    pub fn without_console_routes(mut self) -> Self {
        self.console_routes = false;
        self
    }

    /// Run this middleware on the MCP endpoints, the OAuth endpoints, the metadata and the file
    /// routes, such as `tenancy::middleware::InitializeTenancy` for tenant servers. Call it again
    /// to add more.
    #[must_use]
    pub fn middleware(mut self, middleware: impl IntoMiddleware) -> Self {
        self.middleware = self.middleware.with(middleware);
        self
    }

    /// Run this middleware on the console and approval routes and the consent page (on top of the
    /// `web` group), such as tenant initialization or an admin check.
    #[must_use]
    pub fn console_middleware(mut self, middleware: impl IntoMiddleware) -> Self {
        self.console_middleware = self.console_middleware.with(middleware);
        self
    }

    /// Read per-owner settings (approval TTL and rules, rate limits, token lifetimes, retention)
    /// from this provider, after the ones added before. Without any, the `tenancy` feature reads
    /// a tenant's `data.mcp` object ([`TenantDataSettings`](crate::overrides::TenantDataSettings)).
    /// See [`McpSettings`](crate::McpSettings).
    #[must_use]
    pub fn settings(mut self, provider: impl crate::overrides::SettingsProvider) -> Self {
        self.settings = Some(self.settings.take().unwrap_or_default().with(provider));
        self
    }

    /// Don't schedule `mcp:prune`.
    #[must_use]
    pub fn without_schedule(mut self) -> Self {
        self.schedule = false;
        self
    }

    fn register_routes(&self, app: &mut Registrar, config: &McpConfig) {
        let prefix = config.prefix().to_owned();
        let request_limit = config.max_request_bytes;
        let upload_limit = usize::try_from(config.upload_max_bytes).unwrap_or(usize::MAX);
        let servers: Vec<(String, String)> = self
            .servers
            .iter()
            .map(|server| (server.name.clone(), server.path.clone()))
            .collect();
        let open_prefix = prefix.clone();
        let middleware = self.middleware.clone();
        app.routing().routes(move |route| {
            route.middleware(middleware).group(move |route| {
                for (name, path) in servers {
                    let post_name = name.clone();
                    route
                        .post(&path, move |request: laravel::http::Request| {
                            crate::endpoint::post(post_name.clone(), request)
                        })
                        .middleware(LimitBody::bytes(request_limit));
                    let get_name = name.clone();
                    route.get(&path, move || crate::endpoint::get(get_name.clone()));
                    let delete_name = name.clone();
                    route.delete(&path, move |request: laravel::http::Request| {
                        crate::endpoint::delete(delete_name.clone(), request)
                    });
                    route.on(&[Method::OPTIONS], &path, crate::oauth::preflight);
                    let metadata = format!("/.well-known/oauth-protected-resource{path}");
                    route.get(&metadata, crate::oauth::protected_resource);
                    route.on(&[Method::OPTIONS], &metadata, crate::oauth::preflight);
                }
                route.get(
                    "/.well-known/oauth-protected-resource",
                    crate::oauth::protected_resource,
                );
                for path in [
                    "/.well-known/oauth-authorization-server".to_owned(),
                    format!("/.well-known/oauth-authorization-server{open_prefix}"),
                ] {
                    route.get(&path, crate::oauth::authorization_server);
                    route.on(&[Method::OPTIONS], &path, crate::oauth::preflight);
                }
                route.post(&format!("{open_prefix}/oauth/token"), crate::oauth::token);
                route.post(
                    &format!("{open_prefix}/oauth/register"),
                    crate::oauth::register,
                );
                route.post(&format!("{open_prefix}/oauth/revoke"), crate::oauth::revoke);
                for endpoint in ["token", "register", "revoke"] {
                    route.on(
                        &[Method::OPTIONS],
                        &format!("{open_prefix}/oauth/{endpoint}"),
                        crate::oauth::preflight,
                    );
                }
                route.get(
                    &format!("{open_prefix}/files/download"),
                    crate::files::routes::download,
                );
                route
                    .put(
                        &format!("{open_prefix}/files/upload/{{id}}"),
                        crate::files::routes::upload,
                    )
                    .middleware(LimitBody::bytes(upload_limit));
            })
        });
        let web_prefix = prefix;
        let console_routes = self.console_routes;
        let console_middleware = self.console_middleware.clone();
        app.routing().web(move |route| {
            route.middleware(console_middleware).group(move |route| {
                let p = web_prefix;
                route.get(
                    &format!("{p}/oauth/authorize"),
                    crate::oauth::authorize::<U>,
                );
                route.post(&format!("{p}/oauth/authorize"), crate::oauth::decide::<U>);
                if !console_routes {
                    return;
                }
                route.get(
                    &format!("{p}/approvals"),
                    crate::approval::routes::index::<U>,
                );
                route.get(
                    &format!("{p}/approvals/{{id}}"),
                    crate::approval::routes::show::<U>,
                );
                route.post(
                    &format!("{p}/approvals/{{id}}/approve"),
                    crate::approval::routes::approve::<U>,
                );
                route.post(
                    &format!("{p}/approvals/{{id}}/reject"),
                    crate::approval::routes::reject::<U>,
                );
                route.get(
                    &format!("{p}/notifications"),
                    crate::approval::routes::notifications::<U>,
                );
                route.post(
                    &format!("{p}/notifications/read"),
                    crate::approval::routes::mark_read::<U>,
                );
                route.get(&format!("{p}/tokens"), crate::admin::tokens::<U>);
                route.post(&format!("{p}/tokens"), crate::admin::create_token::<U>);
                route.delete(
                    &format!("{p}/tokens/{{id}}"),
                    crate::admin::revoke_token::<U>,
                );
                route.get(&format!("{p}/catalogue"), crate::admin::catalogue::<U>);
                route.get(
                    &format!("{p}/admin/connections"),
                    crate::admin::connections::<U>,
                );
                route.get(&format!("{p}/admin/activity"), crate::admin::activity::<U>);
                route.get(
                    &format!("{p}/admin/activity/{{id}}"),
                    crate::admin::activity_show::<U>,
                );
                route.get(&format!("{p}/admin/summary"), crate::admin::summary::<U>);
            })
        });
    }
}

impl<U: McpUser> ServiceProvider for McpServiceProvider<U> {
    fn config(&self, config: &mut Config, env: &Env) {
        if config.get::<McpConfig>().is_none() {
            config.set(McpConfig::from_env(env));
        }
    }

    fn register(&self, app: &mut Registrar) {
        let config = app.config().get::<McpConfig>().cloned().unwrap_or_default();
        let servers = self.servers.clone();
        let gate = self.gate.clone();
        let notifier = self.notifier.clone();
        let scanner = self.scanner.clone();
        let fetch = self.fetch;
        let settings = self
            .settings
            .clone()
            .unwrap_or_else(crate::overrides::SettingsProviders::defaults);
        app.singleton(move |container: Container| {
            let servers = servers.clone();
            let gate = gate.clone();
            let notifier = notifier.clone();
            let scanner = scanner.clone();
            let settings = settings.clone();
            async move {
                let config = container.config().section::<McpConfig>().clone();
                Ok(Mcp {
                    redactor: Redactor::new(config.redact_keys.clone()),
                    config,
                    servers,
                    gate,
                    loader: Arc::new(LoaderOf::<U>::default()),
                    notifier,
                    scanner,
                    fetch,
                    inflight: crate::service::Inflight::default(),
                    settings,
                })
            }
        });
        if self.migrations {
            app.migrations().add(crate::migrations::all());
        }
        app.commands().add::<crate::commands::Prune>();
        if self.schedule {
            app.schedule().command("mcp:prune").daily();
        }
        self.register_routes(app, &config);
    }

    async fn boot(&self, app: &Container) -> laravel::Result<()> {
        if let Some(error) = self.errors.first() {
            return Err(laravel::Error::msg(format!("MCP: {error}")));
        }
        if let Some(error) = &app.config().section::<McpConfig>().storage_error {
            return Err(laravel::Error::msg(format!("MCP: {error}")));
        }
        crate::db::remember_central_connection(app).await;
        if self.servers.is_empty() {
            return Err(laravel::Error::msg(
                "MCP: McpServiceProvider has no servers; add one with .server(mcp::Server::new(\"default\").discover())",
            ));
        }
        Ok(())
    }
}
