//! The spatie-compatible settings table on every backend, and the request path reading it.

mod common;

use common::*;
use mcp::overrides::{DatabaseSettings, SettingsProvider, SettingsProviders, TenantRows};
use mcp::scope::{Owner, Scope};
use mcp::{McpServiceProvider, McpSettings};
use serde_json::json;

#[laravel::test]
async fn the_settings_table_holds_central_and_tenant_values() {
    for backend in Backend::available() {
        let provider = McpServiceProvider::<Account>::new()
            .server(server())
            .gate(table_gate())
            .settings(DatabaseSettings::new().tenant_rows(TenantRows::CentralTable));
        let app = builder_with(backend, provider)
            .with_migrations(DatabaseSettings::migrations())
            .create();
        app.scope(async || {
            let settings = DatabaseSettings::new().tenant_rows(TenantRows::CentralTable);
            let seven = Owner::Tenant("7".into());
            settings
                .put(
                    &Owner::Central,
                    "mcp",
                    "approval_ttl_seconds",
                    &json!(600),
                    false,
                )
                .await
                .unwrap();
            settings
                .put(
                    &Owner::Central,
                    "mcp",
                    "approval_always",
                    &json!(["refund_*"]),
                    true,
                )
                .await
                .unwrap();
            settings
                .put(
                    &Owner::Central,
                    "mcp",
                    "rate_limit_per_minute",
                    &json!(30),
                    false,
                )
                .await
                .unwrap();
            settings
                .put(&seven, "mcp", "approval_ttl_seconds", &json!(1800), false)
                .await
                .unwrap();
            settings
                .put(&seven, "mcp", "approval_always", &json!([]), false)
                .await
                .unwrap();
            settings
                .put(&seven, "mcp", "approval_ttl_seconds", &json!(3600), false)
                .await
                .unwrap();

            let central = settings.load(&Owner::Central, "mcp").await.unwrap();
            assert_eq!(central["approval_ttl_seconds"].value, json!(600));
            assert!(central["approval_always"].locked);
            assert_eq!(central["rate_limit_per_minute"].value, json!(30));

            let rows = settings.load(&seven, "mcp").await.unwrap();
            assert_eq!(
                rows["approval_ttl_seconds"].value,
                json!(3600),
                "replaced, not duplicated"
            );

            let merged = SettingsProviders::new()
                .with(settings.clone())
                .resolve(&seven, "mcp")
                .await
                .unwrap();
            assert_eq!(merged["approval_ttl_seconds"], json!(3600));
            assert_eq!(
                merged["approval_always"],
                json!(["refund_*"]),
                "locked centrally"
            );

            // The service reads the same rows.
            let resolved = McpSettings::resolve(&Scope::tenant("7")).await.unwrap();
            assert_eq!(resolved.approval_ttl_seconds, 3600);
            assert_eq!(resolved.rate_limit_per_minute, 30);
            assert_eq!(resolved.approval_always, ["refund_*"]);
            let central = McpSettings::resolve(&Scope::Central).await.unwrap();
            assert_eq!(central.approval_ttl_seconds, 600);

            settings
                .forget(&seven, "mcp", "approval_ttl_seconds")
                .await
                .unwrap();
            assert!(
                !settings
                    .load(&seven, "mcp")
                    .await
                    .unwrap()
                    .contains_key("approval_ttl_seconds")
            );
            assert!(
                settings
                    .load(&Owner::Tenant("8".into()), "mcp")
                    .await
                    .unwrap()
                    .is_empty()
            );
        })
        .await;
    }
}
