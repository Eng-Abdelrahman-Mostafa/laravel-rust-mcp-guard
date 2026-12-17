//! Bearer tokens, scopes bound to the issuer's permissions, refusals, the audit log and limits.

mod common;

use common::*;
use laravel::testing::MakesHttpRequests;
use mcp::tool::Access;
use mcp::{Scope, TokenStore};
use serde_json::{Value, json};

fn names(response: &laravel::testing::TestResponse) -> Vec<String> {
    response.json()["result"]["tools"]
        .as_array()
        .unwrap()
        .iter()
        .map(|tool| tool["name"].as_str().unwrap().to_owned())
        .collect()
}

#[laravel::test]
async fn requests_without_a_valid_token_get_a_challenge() {
    let app = app();
    let missing = rpc(&app, "", "tools/list", json!({})).await;
    missing.assert_status(401);
    missing.assert_header_contains("www-authenticate", "Bearer resource_metadata=\"");
    missing.assert_header_contains(
        "www-authenticate",
        "/.well-known/oauth-protected-resource/mcp\"",
    );
    missing.assert_header_contains("www-authenticate", "scope=\"mcp\"");

    let invalid = rpc(&app, "mcp_not-a-real-token", "tools/list", json!({})).await;
    invalid.assert_status(401);
    invalid.assert_header_contains("www-authenticate", "error=\"invalid_token\"");
}

#[laravel::test]
async fn expired_revoked_and_inactive() {
    let app = app();
    let (expired, revoked, inactive) = app
        .scope(async || {
            let ada = account("ada@example.com").await;
            let expired = TokenStore::issue(mcp::auth::NewToken::manual(
                ada.id.to_string(),
                "accounts",
                "old",
                Scope::Full,
                Some(mcp::db::now() - 10),
            ))
            .await
            .unwrap()
            .plain;
            let issued = TokenStore::issue(mcp::auth::NewToken::manual(
                ada.id.to_string(),
                "accounts",
                "soon revoked",
                Scope::Full,
                None,
            ))
            .await
            .unwrap();
            assert!(TokenStore::revoke(issued.record.id).await.unwrap());
            let bob = account("bob@example.com").await;
            let inactive = token(&bob).await;
            let id = bob.id;
            let inactive_flag = false;
            laravel::db::query!("UPDATE accounts SET active = {inactive_flag} WHERE id = {id}")
                .update()
                .await
                .unwrap();
            (expired, issued.plain, inactive)
        })
        .await;
    for token in [expired, revoked, inactive] {
        rpc(&app, &token, "tools/list", json!({}))
            .await
            .assert_status(401);
    }
}

#[laravel::test]
async fn a_deleted_user_loses_access_at_once() {
    let app = app();
    let (token, id) = app
        .scope(async || {
            let ada = account("ada@example.com").await;
            (common::token(&ada).await, ada.id)
        })
        .await;
    rpc(&app, &token, "tools/list", json!({}))
        .await
        .assert_status(200);
    app.scope(async || {
        laravel::db::query!("DELETE FROM accounts WHERE id = {id}")
            .update()
            .await
            .unwrap();
    })
    .await;
    rpc(&app, &token, "tools/list", json!({}))
        .await
        .assert_status(401);
}

#[laravel::test]
async fn permissions_are_checked_on_every_call() {
    let app = app();
    let (token, ada) = app
        .scope(async || {
            let ada = account("ada@example.com").await;
            grant(&ada, "posts.view").await;
            (common::token(&ada).await, ada)
        })
        .await;
    assert!(
        names(&rpc(&app, &token, "tools/list", json!({})).await).contains(&"get_post".to_owned())
    );
    assert_eq!(
        call(&app, &token, "get_post", json!({ "id": 1 })).await["isError"],
        false
    );

    app.scope(async || revoke(&ada, "posts.view").await).await;
    assert!(
        !names(&rpc(&app, &token, "tools/list", json!({})).await).contains(&"get_post".to_owned())
    );
    let denied = call(&app, &token, "get_post", json!({ "id": 1 })).await;
    assert_eq!(denied["isError"], true);
}

#[laravel::test]
async fn a_limited_scope_narrows_but_never_widens() {
    let app = app();
    let (by_group, by_permission, wider) = app
        .scope(async || {
            let ada = account("ada@example.com").await;
            grant(&ada, "posts.view").await;
            let by_group = token_with(
                &ada,
                Scope::limited(Vec::<String>::new(), [("util".to_owned(), Access::Read)]),
            )
            .await;
            let by_permission = token_with(
                &ada,
                Scope::limited(["posts.view".to_owned()], Vec::<(String, Access)>::new()),
            )
            .await;
            // posts.delete is in the scope, but the user doesn't hold it.
            let wider = token_with(
                &ada,
                Scope::limited(["posts.delete".to_owned()], Vec::<(String, Access)>::new()),
            )
            .await;
            (by_group, by_permission, wider)
        })
        .await;

    let listed = names(&rpc(&app, &by_group, "tools/list", json!({})).await);
    assert!(listed.contains(&"echo".to_owned()));
    assert!(!listed.contains(&"get_post".to_owned()));
    assert_eq!(
        call(&app, &by_group, "get_post", json!({ "id": 1 })).await["isError"],
        true
    );
    assert_eq!(
        text(&call(&app, &by_group, "echo", json!({ "text": "ok" })).await),
        "ok"
    );

    let listed = names(&rpc(&app, &by_permission, "tools/list", json!({})).await);
    assert!(listed.contains(&"get_post".to_owned()));
    assert!(
        !listed.contains(&"echo".to_owned()),
        "util isn't in the scope"
    );

    let listed = names(&rpc(&app, &wider, "tools/list", json!({})).await);
    assert!(!listed.contains(&"delete_post".to_owned()));
    assert_eq!(
        call(&app, &wider, "delete_post", json!({ "id": 1 })).await["isError"],
        true
    );
}

#[laravel::test]
async fn refusals_are_audited_without_secrets() {
    let app = builder_with(Backend::Sqlite, provider())
        .with_env("MCP_REDACT_KEYS", "Nickname")
        .create();
    let token = app
        .scope(async || common::token(&account("ada@example.com").await).await)
        .await;
    call(
        &app,
        &token,
        "delete_post",
        json!({ "id": 1, "password": "hunter2" }),
    )
    .await;
    call(
        &app,
        &token,
        "echo",
        json!({ "text": "fine", "api_key": "sk_live_123", "nickname": "Shadow" }),
    )
    .await;
    let rows = app
        .scope(async || {
            laravel::db::query!("SELECT tool, status, arguments, user_name, token_name FROM mcp_tool_calls ORDER BY id")
                .select()
                .await
                .unwrap()
                .iter()
                .map(|row| {
                    (
                        row.try_get::<String>("tool").unwrap(),
                        row.try_get::<String>("status").unwrap(),
                        row.try_get::<Option<String>>("arguments").unwrap().unwrap_or_default(),
                        row.try_get::<Option<String>>("user_name").unwrap(),
                    )
                })
                .collect::<Vec<_>>()
        })
        .await;
    let denied = rows.iter().find(|row| row.0 == "delete_post").unwrap();
    assert_eq!(denied.1, "denied");
    assert!(!denied.2.contains("hunter2"));
    let ok = rows.iter().find(|row| row.0 == "echo").unwrap();
    assert_eq!(ok.1, "ok");
    assert!(!ok.2.contains("sk_live_123"));
    assert!(!ok.2.contains("Shadow"), "configured keys are redacted too");
    assert!(ok.2.contains("fine"));
    assert_eq!(ok.3.as_deref(), Some("ada"));
}

#[laravel::test]
async fn calls_are_rate_limited_per_token() {
    let app = builder_with(Backend::Sqlite, provider())
        .with_env("MCP_RATE_LIMIT", "3")
        .create();
    let (first, second) = app
        .scope(async || {
            let ada = account("ada@example.com").await;
            (common::token(&ada).await, common::token(&ada).await)
        })
        .await;
    for _ in 0..3 {
        assert_eq!(
            call(&app, &first, "hello", json!({})).await["isError"],
            false
        );
    }
    let limited = call(&app, &first, "hello", json!({})).await;
    assert_eq!(limited["isError"], true);
    assert!(text(&limited).contains("Too many calls"));
    assert_eq!(
        call(&app, &second, "hello", json!({})).await["isError"],
        false,
        "limits are per token"
    );
    let statuses = app
        .scope(async || {
            laravel::db::query!(
                "SELECT COUNT(*) AS total FROM mcp_tool_calls WHERE status = 'rate_limited'"
            )
            .scalar::<i64>()
            .await
            .unwrap()
            .unwrap_or(0)
        })
        .await;
    assert_eq!(statuses, 1);
}

#[laravel::test]
async fn failed_authentication_is_limited_per_ip() {
    let app = builder_with(Backend::Sqlite, provider())
        .with_env("MCP_IP_RATE_LIMIT", "3")
        .create();
    for _ in 0..3 {
        rpc(&app, "mcp_wrong", "tools/list", json!({}))
            .await
            .assert_status(401);
    }
    let blocked = rpc(&app, "mcp_wrong", "tools/list", json!({})).await;
    blocked.assert_status(429);
    blocked.assert_header_present("retry-after");
}

#[laravel::test]
async fn the_console_issues_tokens_within_the_users_permissions() {
    let app = app();
    let ada = app
        .scope(async || {
            let ada = account("ada@example.com").await;
            grant(&ada, "posts.view").await;
            ada
        })
        .await;

    app.post("/mcp/tokens")
        .acting_as(&ada)
        .json(json!({ "name": "Wider", "scope": { "mode": "limited", "permissions": ["posts.delete"] } }))
        .await
        .assert_status(422);
    app.post("/mcp/tokens")
        .acting_as(&ada)
        .json(json!({ "name": "Empty", "scope": { "mode": "limited" } }))
        .await
        .assert_status(422);
    app.post("/mcp/tokens")
        .acting_as(&ada)
        .json(json!({ "name": "Groups", "scope": { "mode": "limited", "groups": { "nope": "read" } } }))
        .await
        .assert_status(422);
    app.post("/mcp/tokens")
        .acting_as(&ada)
        .json(json!({ "name": "Forever", "expires_in_days": null }))
        .await
        .assert_status(422);
    app.post("/mcp/tokens")
        .acting_as(&ada)
        .json(json!({ "name": "" }))
        .await
        .assert_status(422);

    let created = app
        .post("/mcp/tokens")
        .acting_as(&ada)
        .json(json!({ "name": "Reader", "scope": { "mode": "limited", "permissions": ["posts.view"] }, "expires_in_days": 7 }))
        .await;
    created.assert_status(201);
    let data = created.json()["data"].clone();
    let plain = data["token"].as_str().unwrap().to_owned();
    assert!(plain.starts_with("mcp_"));
    assert_eq!(data["endpoints"][0]["server"], "default");
    let id = data["id"].as_i64().unwrap();

    assert_eq!(
        call(&app, &plain, "get_post", json!({ "id": 5 })).await["isError"],
        false
    );

    let listed = app.get("/mcp/tokens").acting_as(&ada).await;
    listed.assert_status(200);
    let tokens = listed.json()["data"].clone();
    assert_eq!(tokens.as_array().unwrap().len(), 1);
    assert!(
        tokens[0].get("token").is_none(),
        "the plain token is shown only once"
    );
    assert_eq!(tokens[0]["name"], "Reader");

    // Another user can't revoke it.
    let eve = app.scope(async || account("eve@example.com").await).await;
    app.delete(format!("/mcp/tokens/{id}"))
        .acting_as(&eve)
        .await
        .assert_status(404);

    app.delete(format!("/mcp/tokens/{id}"))
        .acting_as(&ada)
        .await
        .assert_status(200);
    rpc(&app, &plain, "tools/list", json!({}))
        .await
        .assert_status(401);

    app.get("/mcp/tokens").await.assert_status(401);
}

#[laravel::test]
async fn whoami_reports_the_principal() {
    let app = app();
    let token = app
        .scope(async || common::token(&account("ada@example.com").await).await)
        .await;
    let result = call(&app, &token, "whoami", json!({})).await;
    let who: &Value = &result["structuredContent"];
    assert_eq!(who["user"]["name"], "ada");
    assert_eq!(who["token"]["name"], "test token");
    assert_eq!(who["server"], "default");
}
