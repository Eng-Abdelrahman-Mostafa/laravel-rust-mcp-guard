//! Owners, storage modes and server scopes under `laravel-rust-tenants`, in every layout:
//! one shared database (`TENANCY_ISOLATION=none`) and a database per tenant, each with
//! `MCP_STORAGE=central` and `scoped`, on every available engine.
#![cfg(feature = "tenancy")]

mod common;

use common::*;
use laravel::Application;
use laravel::testing::MakesHttpRequests;
use mcp::overrides::StaticSettings;
use mcp::scope::{Owner, Scope};
use mcp::{McpServiceProvider, McpSettings, Server, TokenStore};
use serde_json::{Value, json};
use tenancy::{DomainKind, Tenancy, TenancyConfig, TenancyServiceProvider, Tenant, TenantId};

fn connection(backend: Backend) -> &'static str {
    match backend {
        Backend::Sqlite => "sqlite",
        Backend::Postgres => "pgsql",
        Backend::Mysql => "mysql",
    }
}

fn url(backend: Backend, database: &str) -> String {
    match backend {
        Backend::Sqlite => {
            let dir = std::env::temp_dir().join(format!("mcp_lrt_{}", tenancy::testing::run_id()));
            std::fs::create_dir_all(&dir).unwrap();
            format!("sqlite://{}/{database}.sqlite?mode=rwc", dir.display())
        }
        Backend::Postgres => format!(
            "{}/{database}",
            env("MCP_TEST_POSTGRES_URL")
                .unwrap_or_else(|| "postgres://postgres@127.0.0.1:5432".into())
                .trim_end_matches('/')
        ),
        Backend::Mysql => format!(
            "{}/{database}",
            env("MCP_TEST_MYSQL_URL").unwrap().trim_end_matches('/')
        ),
    }
}

/// A platform server for the central application only.
fn platform() -> Server {
    Server::new("platform")
        .path("/mcp/platform")
        .scope(Scope::Central)
        .tool(raw_tool())
}

/// A server for tenant `foo` only.
fn foo_only() -> Server {
    Server::new("foo_desk")
        .path("/mcp/foo-desk")
        .scope(Scope::tenant("foo"))
        .tool(raw_tool())
}

struct Harness {
    app: Application,
    central: String,
    per_tenant: bool,
    scoped: bool,
}

/// An application on `backend` with `isolation` and `storage`, tenants `foo` and `bar` on
/// `foo.localhost` and `bar.localhost`, the central application on `localhost`.
async fn harness(
    backend: Backend,
    isolation: &'static str,
    storage: &'static str,
    label: &str,
    settings: Option<StaticSettings>,
) -> Harness {
    eprintln!("{label}: {backend:?}, TENANCY_ISOLATION={isolation}, MCP_STORAGE={storage}");
    let label = format!("{label}_{}", connection(backend));
    let central = tenancy::testing::database_name(&label);
    let per_tenant = isolation != "none";
    let scoped = storage == "scoped";
    let provider = std::sync::Mutex::new(Some({
        let mut provider = McpServiceProvider::<Account>::new()
            .server(server().tenant_only())
            .server(platform())
            .server(foo_only())
            .gate(table_gate())
            .without_migrations()
            .without_schedule()
            .middleware(tenancy::middleware::InitializeTenancy::new().universal())
            .console_middleware(tenancy::middleware::InitializeTenancy::new().universal());
        if let Some(settings) = settings {
            provider = provider.settings(settings);
        }
        provider
    }));
    let app = Application::configure()
        .for_testing(env!("CARGO_MANIFEST_DIR"))
        .with_env("DB_CONNECTION", connection(backend))
        .with_env("DATABASE_URL", url(backend, &central))
        .with_env("CACHE_STORE", "memory")
        .with_env("SESSION_DRIVER", "memory")
        .with_env("QUEUE_CONNECTION", "sync")
        .with_env("BROADCAST_CONNECTION", "log")
        .with_env("TENANCY_ISOLATION", isolation)
        .with_env("TENANCY_ID_KIND", "string")
        .with_env("TENANCY_CENTRAL_DOMAINS", "localhost")
        .with_env("MCP_STORAGE", storage)
        .with_config({
            let label = label.clone();
            move |config, _| {
                tenancy::testing::configure(config.section_mut::<TenancyConfig>(), &label);
            }
        })
        .with_providers(move |providers| {
            if let Some(provider) = provider.lock().unwrap().take() {
                providers.add(provider);
            }
            providers.add(TenancyServiceProvider::new().bootstrappers(move |builder| {
                let builder = builder.default_bootstrappers();
                if !per_tenant {
                    return builder;
                }
                let mut migrations = fixture_migrations();
                if scoped {
                    migrations.add(mcp::migrations::tenant());
                }
                builder.tenant_migrations(migrations)
            }));
        })
        .with_auth(|auth, _| {
            auth.session::<laravel::model::Users<Account>>();
        })
        .create();
    app.scope({
        let central = central.clone();
        async move || {
            let tenancy = Tenancy::current_instance().await.unwrap();
            let admin = tenancy.admin();
            admin.drop_database(&central).await.unwrap();
            admin.create_database(&central).await.unwrap();
            let mut migrations = tenancy::migrations::central();
            migrations.add(fixture_migrations());
            migrations.add(mcp::migrations::central());
            tenancy::testing::fresh_central(&tenancy, &migrations)
                .await
                .unwrap();
            for name in ["foo", "bar"] {
                let tenant = tenancy::provision::Provisioner::new(tenancy.clone())
                    .provision(Tenant::new(TenantId::Str(name.into())))
                    .await
                    .unwrap();
                tenancy
                    .store()
                    .add_domain(
                        &tenant.id,
                        &format!("{name}.localhost"),
                        DomainKind::Frontend,
                        true,
                    )
                    .await
                    .unwrap();
            }
        }
    })
    .await;
    Harness {
        app,
        central,
        per_tenant,
        scoped,
    }
}

async fn teardown(harness: Harness) {
    let central = harness.central.clone();
    harness
        .app
        .scope(async move || {
            let tenancy = Tenancy::current_instance().await.unwrap();
            tenancy.registry().flush_idle();
            for tenant in tenancy.store().all(None).await.unwrap_or_default() {
                let _ = tenancy::testing::teardown(&tenancy, &tenant).await;
            }
            laravel::db::manager().disconnect(&tenancy.central_connection());
            tenancy.admin().drop_database(&central).await.unwrap();
        })
        .await;
}

/// Run `future` in the app as `scope`'s owner.
async fn as_owner<T: Send + 'static>(
    app: &Application,
    scope: Scope,
    future: impl Future<Output = T> + Send + 'static,
) -> T {
    app.scope(async move || scope.run(future).await.unwrap())
        .await
}

/// An account and a full-access token for the owner of `scope`.
async fn owner_token(app: &Application, scope: Scope, email: &'static str) -> (Account, String) {
    as_owner(app, scope, async move {
        let account = account(email).await;
        let token = common::token(&account).await;
        (account, token)
    })
    .await
}

async fn host_rpc(
    app: &Application,
    host: &str,
    path: &str,
    token: &str,
    method: &str,
    params: Value,
) -> laravel::testing::TestResponse {
    let payload = body(1, method, params, json!({}));
    let mut request = app
        .post(path)
        .header("host", host)
        .header("accept", "application/json, text/event-stream")
        .header("content-type", "application/json")
        .header("mcp-protocol-version", MODERN)
        .header("mcp-method", method)
        .token(token)
        .body(payload.to_string());
    if let Some(name) = payload["params"]["name"].as_str() {
        request = request.header("mcp-name", name);
    }
    request.await
}

async fn host_call(
    app: &Application,
    host: &str,
    path: &str,
    token: &str,
    tool: &str,
    arguments: Value,
) -> Value {
    let response = host_rpc(
        app,
        host,
        path,
        token,
        "tools/call",
        json!({ "name": tool, "arguments": arguments }),
    )
    .await;
    response.assert_status(200);
    response.json()["result"].clone()
}

/// How many `mcp_tokens` rows of `tenant_id` the owner's default connection holds; `None` when
/// the table doesn't exist there.
async fn tokens_on(app: &Application, scope: Scope, tenant_id: &'static str) -> Option<i64> {
    as_owner(app, scope, async move {
        laravel::db::query!(
            "SELECT COUNT(*) AS total FROM mcp_tokens WHERE tenant_id = {tenant_id}"
        )
        .scalar::<i64>()
        .await
        .ok()
        .map(Option::unwrap_or_default)
    })
    .await
}

async fn exercise(harness: &Harness) {
    let app = &harness.app;
    let (_, central_token) = owner_token(app, Scope::Central, "root@example.com").await;
    let (_, foo_token) = owner_token(app, Scope::tenant("foo"), "ada@example.com").await;
    let (_, bar_token) = owner_token(app, Scope::tenant("bar"), "bob@example.com").await;

    // Each owner's server answers its own owner only.
    let echoed = host_call(
        app,
        "foo.localhost",
        "/mcp",
        &foo_token,
        "echo",
        json!({ "text": "hi foo" }),
    )
    .await;
    assert_eq!(text(&echoed), "hi foo");
    host_rpc(
        app,
        "bar.localhost",
        "/mcp",
        &foo_token,
        "tools/list",
        json!({}),
    )
    .await
    .assert_status(401);
    host_rpc(
        app,
        "localhost",
        "/mcp",
        &central_token,
        "tools/list",
        json!({}),
    )
    .await
    .assert_status(404);
    let summed = host_call(
        app,
        "localhost",
        "/mcp/platform",
        &central_token,
        "sum_numbers",
        json!({ "numbers": [1, 2] }),
    )
    .await;
    assert_eq!(text(&summed), "3");
    host_rpc(
        app,
        "foo.localhost",
        "/mcp/platform",
        &foo_token,
        "tools/list",
        json!({}),
    )
    .await
    .assert_status(404);
    host_rpc(
        app,
        "foo.localhost",
        "/mcp/foo-desk",
        &foo_token,
        "tools/list",
        json!({}),
    )
    .await
    .assert_status(200);
    host_rpc(
        app,
        "bar.localhost",
        "/mcp/foo-desk",
        &bar_token,
        "tools/list",
        json!({}),
    )
    .await
    .assert_status(404);

    // Where the rows live.
    let central_view = tokens_on(app, Scope::Central, "foo").await;
    let foo_view = tokens_on(app, Scope::tenant("foo"), "foo").await;
    match (harness.per_tenant, harness.scoped) {
        (true, true) => {
            assert_eq!(central_view, Some(0), "scoped: foo's token isn't central");
            assert_eq!(
                foo_view,
                Some(1),
                "scoped: foo's token is in foo's database"
            );
        }
        (true, false) => {
            assert_eq!(
                central_view,
                Some(1),
                "central storage: foo's token is central"
            );
            assert_eq!(
                foo_view, None,
                "central storage: no MCP tables in foo's database"
            );
        }
        (false, _) => {
            assert_eq!(central_view, Some(1));
            assert_eq!(foo_view, Some(1), "one shared database");
        }
    }
    assert_eq!(tokens_on(app, Scope::Central, "").await, Some(1));

    // A platform console lists and revokes a tenant's tokens from central context.
    let listed = app
        .scope(async || {
            TokenStore::list_in(&Scope::tenant("foo"), None)
                .await
                .unwrap()
        })
        .await;
    assert_eq!(listed.len(), 1);
    assert_eq!(listed[0].tenant_id, "foo");
    let central_listed = app
        .scope(async || TokenStore::list_in(&Scope::Central, None).await.unwrap())
        .await;
    assert_eq!(central_listed.len(), 1);
    assert_eq!(central_listed[0].tenant_id, "");

    // Concurrent owners on one task, and a spawned task, each see only their own rows.
    let (central, foo, bar, spawned) = app
        .scope(async || {
            let (central, foo, bar) = (Scope::Central, Scope::tenant("foo"), Scope::tenant("bar"));
            tokio::join!(
                central.run(TokenStore::list(None)),
                foo.run(TokenStore::list(None)),
                bar.run(TokenStore::list(None)),
                bar.run(async {
                    tenancy::spawn(async { (mcp::tenant::current(), TokenStore::list(None).await) })
                        .await
                        .unwrap()
                }),
            )
        })
        .await;
    let tenants = |records: &[mcp::auth::TokenRecord]| {
        records
            .iter()
            .map(|record| record.tenant_id.clone())
            .collect::<Vec<_>>()
    };
    assert_eq!(tenants(&central.unwrap().unwrap()), [""]);
    assert_eq!(tenants(&foo.unwrap().unwrap()), ["foo"]);
    assert_eq!(tenants(&bar.unwrap().unwrap()), ["bar"]);
    let (spawned_tenant, spawned_tokens) = spawned.unwrap();
    assert_eq!(spawned_tenant, "bar");
    assert_eq!(tenants(&spawned_tokens.unwrap()), ["bar"]);

    // Revoking from the platform ends foo's token on foo's domain.
    let id = listed[0].id;
    let revoked = app
        .scope(async move || {
            TokenStore::revoke_in(&Scope::tenant("foo"), id)
                .await
                .unwrap()
        })
        .await;
    assert!(revoked);
    host_rpc(
        app,
        "foo.localhost",
        "/mcp",
        &foo_token,
        "tools/list",
        json!({}),
    )
    .await
    .assert_status(401);
    host_rpc(
        app,
        "bar.localhost",
        "/mcp",
        &bar_token,
        "tools/list",
        json!({}),
    )
    .await
    .assert_status(200);

    // Pruning visits every owner where its rows live.
    let pruned = app
        .scope(async || {
            let service = laravel::resolve::<mcp::Mcp>().await.unwrap();
            mcp::commands::prune_all(&service, None, true)
                .await
                .unwrap()
        })
        .await;
    let owners = pruned
        .iter()
        .map(|(owner, result)| {
            assert!(result.is_ok(), "{owner:?}: {result:?}");
            owner.clone()
        })
        .collect::<Vec<_>>();
    assert!(owners.contains(&Owner::Central));
    assert!(owners.contains(&Owner::Tenant("foo".into())));
    assert!(owners.contains(&Owner::Tenant("bar".into())));
}

#[laravel::test]
async fn owners_stay_apart_in_one_shared_database() {
    for backend in Backend::available() {
        for storage in ["central", "scoped"] {
            let harness =
                harness(backend, "none", storage, &format!("shared_{storage}"), None).await;
            exercise(&harness).await;
            teardown(harness).await;
        }
    }
}

#[laravel::test]
async fn owners_stay_apart_with_a_database_per_tenant() {
    for backend in Backend::available() {
        for storage in ["central", "scoped"] {
            let harness = harness(
                backend,
                "database",
                storage,
                &format!("pertenant_{storage}"),
                None,
            )
            .await;
            exercise(&harness).await;
            teardown(harness).await;
        }
    }
}

fn tenant(id: &str) -> Owner {
    Owner::Tenant(id.into())
}

/// Per-owner settings: foo makes every `echo` wait for approval, keeps approvals for 1234
/// seconds and allows two calls a minute; bar lets `delete_post` run without approval.
fn policy() -> StaticSettings {
    StaticSettings::new()
        .set(tenant("foo"), "mcp", "approval_always", json!(["echo"]))
        .set(tenant("foo"), "mcp", "approval_ttl_seconds", json!(1234))
        .set(tenant("foo"), "mcp", "rate_limit_per_minute", json!(2))
        .set(tenant("bar"), "mcp", "approval_never", json!(["delete_*"]))
        .set(Owner::Central, "mcp", "retention_days", json!(30))
}

async fn approval_ttl(app: &Application, scope: Scope) -> i64 {
    as_owner(app, scope, async {
        laravel::db::query!(
            "SELECT expires_at - created_at AS total FROM mcp_approvals ORDER BY created_at DESC"
        )
        .scalar::<i64>()
        .await
        .unwrap()
        .unwrap()
    })
    .await
}

async fn exercise_policy(harness: &Harness) {
    let app = &harness.app;
    let (foo_ada, foo_token) = owner_token(app, Scope::tenant("foo"), "ada@example.com").await;
    let (bar_bob, bar_token) = owner_token(app, Scope::tenant("bar"), "bob@example.com").await;
    as_owner(app, Scope::tenant("foo"), async move {
        grant(&foo_ada, "posts.delete").await;
    })
    .await;
    as_owner(app, Scope::tenant("bar"), async move {
        grant(&bar_bob, "posts.delete").await;
    })
    .await;

    let resolved = app
        .scope(async || {
            (
                McpSettings::resolve(&Scope::tenant("foo")).await.unwrap(),
                McpSettings::resolve(&Scope::tenant("bar")).await.unwrap(),
                McpSettings::resolve(&Scope::Central).await.unwrap(),
            )
        })
        .await;
    assert_eq!(resolved.0.approval_ttl_seconds, 1234);
    assert_eq!(
        resolved.1.approval_ttl_seconds, 900,
        "the configured default"
    );
    assert_eq!(resolved.2.retention_days, 30);
    assert_eq!(
        resolved.0.retention_days, 30,
        "tenants inherit central values"
    );

    // foo: `echo` waits, with foo's approval lifetime.
    let waiting = host_call(
        app,
        "foo.localhost",
        "/mcp",
        &foo_token,
        "echo",
        json!({ "text": "x" }),
    )
    .await;
    assert_eq!(
        waiting["structuredContent"]["status"], "pending_approval",
        "{waiting}"
    );
    assert_eq!(approval_ttl(app, Scope::tenant("foo")).await, 1234);
    // bar: `echo` runs.
    let ran = host_call(
        app,
        "bar.localhost",
        "/mcp",
        &bar_token,
        "echo",
        json!({ "text": "x" }),
    )
    .await;
    assert_eq!(text(&ran), "x");

    // bar: `delete_post` runs without approval; foo: it still waits (the server's policy).
    let deleted = host_call(
        app,
        "bar.localhost",
        "/mcp",
        &bar_token,
        "delete_post",
        json!({ "id": 7 }),
    )
    .await;
    assert_eq!(text(&deleted), "deleted 7 (approval none)", "{deleted}");
    let waits = host_call(
        app,
        "foo.localhost",
        "/mcp",
        &foo_token,
        "delete_post",
        json!({ "id": 7 }),
    )
    .await;
    assert_eq!(waits["structuredContent"]["status"], "pending_approval");

    // foo allows two calls a minute (two already made); bar keeps the default.
    let limited = host_call(app, "foo.localhost", "/mcp", &foo_token, "hello", json!({})).await;
    assert_eq!(limited["isError"], true, "{limited}");
    assert!(text(&limited).contains("Too many calls"));
    for _ in 0..3 {
        let fine = host_call(app, "bar.localhost", "/mcp", &bar_token, "hello", json!({})).await;
        assert_eq!(text(&fine), "hi");
    }
}

#[laravel::test]
async fn each_tenant_gets_its_own_approval_policy_and_limits() {
    for backend in Backend::available() {
        let harness = harness(backend, "none", "central", "policy_shared", Some(policy())).await;
        exercise_policy(&harness).await;
        teardown(harness).await;
        let harness = harness_scoped_per_tenant(backend).await;
        exercise_policy(&harness).await;
        teardown(harness).await;
    }
}

async fn harness_scoped_per_tenant(backend: Backend) -> Harness {
    harness(
        backend,
        "database",
        "scoped",
        "policy_pertenant",
        Some(policy()),
    )
    .await
}

#[laravel::test]
async fn pruning_one_owner_leaves_the_others() {
    let harness = harness(Backend::Sqlite, "none", "central", "prune_owner", None).await;
    let app = &harness.app;
    owner_token(app, Scope::tenant("foo"), "ada@example.com").await;
    owner_token(app, Scope::tenant("bar"), "bob@example.com").await;
    // Both tokens are long revoked.
    app.scope(async || {
        laravel::db::query!("UPDATE mcp_tokens SET revoked_at = 1")
            .update()
            .await
            .unwrap();
    })
    .await;
    let pruned = app
        .scope(async || {
            mcp::commands::prune_owner(&tenant("foo"), 1, None, false)
                .await
                .unwrap()
        })
        .await;
    assert_eq!(pruned.tokens, 1);
    assert_eq!(tokens_on(app, Scope::Central, "foo").await, Some(0));
    assert_eq!(tokens_on(app, Scope::Central, "bar").await, Some(1));
    teardown(harness).await;
}
