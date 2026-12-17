//! `TenancyBuilder::central_connection` decides where the package's tables live. Its own test
//! binary: the name is recorded per application at boot, and this application's differs from
//! every other test's.
#![cfg(all(feature = "tenancy", feature = "sqlite"))]

mod common;

use common::*;
use laravel::Application;
use laravel::config::database::{ConnectionConfig, Database};
use mcp::McpServiceProvider;
use serde_json::json;
use tenancy::{Tenancy, TenancyServiceProvider};

#[laravel::test]
async fn the_builders_central_connection_holds_the_tables() {
    let dir = std::env::temp_dir().join(format!("mcp_lrt_{}", tenancy::testing::run_id()));
    std::fs::create_dir_all(&dir).unwrap();
    let landlord = tenancy::testing::database_name("landlord");
    let landlord_url = format!("sqlite://{}/{landlord}.sqlite?mode=rwc", dir.display());
    let app_url = format!("sqlite://{}/app.sqlite?mode=rwc", dir.display());
    let app = Application::configure()
        .for_testing(env!("CARGO_MANIFEST_DIR"))
        .with_env("DB_CONNECTION", "sqlite")
        .with_env("DATABASE_URL", app_url)
        .with_env("CACHE_STORE", "memory")
        .with_env("SESSION_DRIVER", "memory")
        .with_env("QUEUE_CONNECTION", "sync")
        .with_env("BROADCAST_CONNECTION", "log")
        .with_env("TENANCY_ISOLATION", "none")
        .with_config(move |config, _| {
            config.section_mut::<Database>().connections.insert(
                "landlord".into(),
                ConnectionConfig::new(landlord_url.clone()),
            );
        })
        .with_providers(|providers| {
            providers.add(
                McpServiceProvider::<Account>::new()
                    .server(server())
                    .gate(table_gate())
                    .without_migrations(),
            );
            providers.add(
                TenancyServiceProvider::new()
                    .without_migrations()
                    .bootstrappers(|builder| {
                        builder
                            .default_bootstrappers()
                            .central_connection("landlord")
                    }),
            );
        })
        .with_auth(|auth, _| {
            auth.session::<laravel::model::Users<Account>>();
        })
        .with_migrations(fixture_migrations())
        .refresh_database()
        .create();
    let token = app
        .scope(async || {
            let tenancy = Tenancy::current_instance().await.unwrap();
            assert_eq!(tenancy.central_connection(), "landlord");
            assert!(
                laravel::config()
                    .get::<tenancy::TenancyConfig>()
                    .unwrap()
                    .central_connection
                    .is_none(),
                "only the builder names it"
            );
            tenancy::testing::fresh_central(&tenancy, &mcp::migrations::central())
                .await
                .unwrap();
            let ada = account("ada@example.com").await;
            common::token(&ada).await
        })
        .await;

    let result = call(&app, &token, "echo", json!({ "text": "landlord" })).await;
    assert_eq!(text(&result), "landlord");

    app.scope(async || {
        let landlord = laravel::db::connection("landlord").unwrap();
        let on_landlord = laravel::db::query!(landlord, "SELECT COUNT(*) AS total FROM mcp_tokens")
            .scalar::<i64>()
            .await
            .unwrap();
        assert_eq!(on_landlord, Some(1));
        let calls = laravel::db::query!(landlord, "SELECT COUNT(*) AS total FROM mcp_tool_calls")
            .scalar::<i64>()
            .await
            .unwrap();
        assert_eq!(calls, Some(1));
        assert!(
            laravel::db::query!("SELECT COUNT(*) AS total FROM mcp_tokens")
                .scalar::<i64>()
                .await
                .is_err(),
            "the default connection has no MCP tables"
        );
        laravel::db::manager().disconnect("landlord");
    })
    .await;
    let _ = std::fs::remove_file(dir.join(format!("{landlord}.sqlite")));
}
