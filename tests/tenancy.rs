//! The `tenancy` feature: tokens, audit rows, approvals and files belong to the tenant that
//! created them and never work on another tenant's domain.
#![cfg(feature = "tenancy")]

mod common;

use common::*;
use laravel::Application;
use laravel::testing::MakesHttpRequests;
use mcp::McpServiceProvider;
use serde_json::{Value, json};
use tenancy::{DomainKind, Tenancy, Tenant, TenantId};

/// The tenant the call runs in.
#[mcp::tool(group = "util", read_only)]
async fn which_tenant(ctx: mcp::ToolContext) -> mcp::ToolResult<String> {
    Ok(format!("{}|{}", ctx.tenant(), mcp::tenant::current()))
}

/// Clear the tenant's cache.
#[mcp::tool(group = "util", dangerous)]
async fn clear_tenant_cache() -> mcp::ToolResult<String> {
    record("clear_tenant_cache", &mcp::tenant::current()).await?;
    Ok(format!("cleared {}", mcp::tenant::current()))
}

struct Setup {
    app: Application,
    foo: String,
    bar: String,
    _disk: laravel::storage::FakeDisk,
}

async fn setup() -> Setup {
    let provider = McpServiceProvider::<Account>::new()
        .server(server())
        .gate(table_gate())
        .middleware(tenancy::middleware::InitializeTenancy::new().universal())
        .console_middleware(tenancy::middleware::InitializeTenancy::new().universal());
    let app = tenancy_builder(Backend::Sqlite, provider)
        .with_env("TENANCY_ISOLATION", "none")
        .with_env("TENANCY_ID_KIND", "string")
        .with_env("TENANCY_CENTRAL_DOMAINS", "localhost")
        .create();
    let disk = app
        .scope(async || laravel::storage::fake("local").unwrap())
        .await;
    app.scope(async || {
        let tenancy = laravel::resolve::<Tenancy>().await.unwrap();
        let store = tenancy.store();
        for name in ["foo", "bar"] {
            let tenant = store
                .create(Tenant::new(TenantId::Str(name.into())))
                .await
                .unwrap();
            store
                .add_domain(
                    &tenant.id,
                    &format!("{name}.localhost"),
                    DomainKind::Frontend,
                    true,
                )
                .await
                .unwrap();
        }
    })
    .await;
    Setup {
        app,
        foo: "foo".into(),
        bar: "bar".into(),
        _disk: disk,
    }
}

async fn in_tenant<T: Send + 'static>(
    app: &Application,
    id: &str,
    future: impl Future<Output = T> + Send + 'static,
) -> T {
    let id = id.to_owned();
    app.scope(async move || {
        let tenancy = laravel::resolve::<Tenancy>().await.unwrap();
        let tenant = tenancy
            .store()
            .find(&TenantId::Str(id))
            .await
            .unwrap()
            .unwrap();
        tenancy::run(tenant, future).await.unwrap()
    })
    .await
}

async fn host_rpc(
    app: &Application,
    host: &str,
    token: &str,
    method: &str,
    params: Value,
) -> laravel::testing::TestResponse {
    let payload = body(1, method, params, json!({}));
    let mut request = app
        .post("/mcp")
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
    token: &str,
    tool: &str,
    arguments: Value,
) -> Value {
    let response = host_rpc(
        app,
        host,
        token,
        "tools/call",
        json!({ "name": tool, "arguments": arguments }),
    )
    .await;
    response.assert_status(200);
    response.json()["result"].clone()
}

#[laravel::test]
async fn tokens_work_only_in_their_tenant() {
    let setup = setup().await;
    let ada = setup
        .app
        .scope(async || account("ada@example.com").await)
        .await;
    let ada_id = ada.id;
    let foo_token = in_tenant(&setup.app, &setup.foo, async move {
        let ada = Account::query().find(ada_id).await.unwrap().unwrap();
        common::token(&ada).await
    })
    .await;
    let central_token = setup.app.scope(async || common::token(&ada).await).await;

    let result = host_call(
        &setup.app,
        "foo.localhost",
        &foo_token,
        "which_tenant",
        json!({}),
    )
    .await;
    assert_eq!(text(&result), "foo|foo");
    host_rpc(
        &setup.app,
        "bar.localhost",
        &foo_token,
        "tools/list",
        json!({}),
    )
    .await
    .assert_status(401);
    host_rpc(&setup.app, "localhost", &foo_token, "tools/list", json!({}))
        .await
        .assert_status(401);

    let central = host_call(
        &setup.app,
        "localhost",
        &central_token,
        "which_tenant",
        json!({}),
    )
    .await;
    assert_eq!(text(&central), "|");
    host_rpc(
        &setup.app,
        "foo.localhost",
        &central_token,
        "tools/list",
        json!({}),
    )
    .await
    .assert_status(401);

    // The audit row belongs to the tenant.
    let tenants = setup
        .app
        .scope(async || {
            laravel::db::query!("SELECT tenant_id AS value FROM mcp_tool_calls ORDER BY id")
                .select()
                .await
                .unwrap()
                .iter()
                .map(|row| row.try_get::<String>("value").unwrap())
                .collect::<Vec<_>>()
        })
        .await;
    assert_eq!(tenants, vec!["foo".to_owned(), String::new()]);

    // The console on bar's domain shows none of foo's activity.
    let on_bar = setup
        .app
        .get("/mcp/admin/activity")
        .header("host", "bar.localhost")
        .acting_as(&ada)
        .await;
    on_bar.assert_status(200);
    assert_eq!(on_bar.json()["meta"]["total"], 0);
    let on_foo = setup
        .app
        .get("/mcp/admin/activity")
        .header("host", "foo.localhost")
        .acting_as(&ada)
        .await;
    assert_eq!(on_foo.json()["meta"]["total"], 1);
    let _ = setup.bar;
}

#[laravel::test]
async fn approvals_run_in_the_tenant_that_asked() {
    let setup = setup().await;
    let ada = setup
        .app
        .scope(async || account("ada@example.com").await)
        .await;
    let ada_id = ada.id;
    let token = in_tenant(&setup.app, &setup.foo, async move {
        let ada = Account::query().find(ada_id).await.unwrap().unwrap();
        common::token(&ada).await
    })
    .await;
    let pending = host_call(
        &setup.app,
        "foo.localhost",
        &token,
        "clear_tenant_cache",
        json!({}),
    )
    .await;
    let id = pending["structuredContent"]["approval_id"]
        .as_str()
        .unwrap()
        .to_owned();
    assert!(
        pending["structuredContent"]["approval_url"]
            .as_str()
            .unwrap()
            .starts_with("http://foo.localhost/")
    );

    // Not visible from another tenant's domain.
    setup
        .app
        .post(format!("/mcp/approvals/{id}/approve"))
        .header("host", "bar.localhost")
        .acting_as(&ada)
        .json(json!({}))
        .await
        .assert_status(404);

    let approved = setup
        .app
        .post(format!("/mcp/approvals/{id}/approve"))
        .header("host", "foo.localhost")
        .acting_as(&ada)
        .json(json!({}))
        .await;
    approved.assert_status(200);
    assert_eq!(approved.json()["data"]["status"], "executed");
    assert_eq!(
        approved.json()["data"]["result"]["content"][0]["text"],
        "cleared foo"
    );
    let runs = setup
        .app
        .scope(async || {
            laravel::db::query!(
                "SELECT detail AS value FROM tool_runs WHERE tool = 'clear_tenant_cache'"
            )
            .select()
            .await
            .unwrap()
            .iter()
            .map(|row| row.try_get::<String>("value").unwrap())
            .collect::<Vec<_>>()
        })
        .await;
    assert_eq!(runs, vec!["foo".to_owned()]);
}

#[laravel::test]
async fn files_stay_in_the_tenants_folder_and_links_stay_on_its_domain() {
    let setup = setup().await;
    let ada = setup
        .app
        .scope(async || account("ada@example.com").await)
        .await;
    let ada_id = ada.id;
    let token = in_tenant(&setup.app, &setup.foo, async move {
        let ada = Account::query().find(ada_id).await.unwrap().unwrap();
        common::token(&ada).await
    })
    .await;
    let png: &[u8] = &[
        0x89, b'P', b'N', b'G', 0x0D, 0x0A, 0x1A, 0x0A, 0, 0, 0, 13, b'I', b'H', b'D', b'R',
    ];
    use base64::Engine;
    let stored = host_call(
        &setup.app,
        "foo.localhost",
        &token,
        "set_avatar",
        json!({ "file": { "base64": base64::engine::general_purpose::STANDARD.encode(png), "filename": "a.png" } }),
    )
    .await;
    let path = stored["structuredContent"]["path"]
        .as_str()
        .unwrap()
        .to_owned();
    assert!(path.starts_with("tenants/foo/avatars/"), "{path}");

    let exported = host_call(
        &setup.app,
        "foo.localhost",
        &token,
        "export_report",
        json!({ "bytes": 400_000 }),
    )
    .await;
    let uri = url::Url::parse(exported["content"][0]["uri"].as_str().unwrap()).unwrap();
    assert_eq!(uri.host_str(), Some("foo.localhost"));
    let path_and_query = format!("{}?{}", uri.path(), uri.query().unwrap());
    setup
        .app
        .get(&path_and_query)
        .header("host", "foo.localhost")
        .await
        .assert_status(200);
    setup
        .app
        .get(&path_and_query)
        .header("host", "bar.localhost")
        .await
        .assert_status(404);
}
