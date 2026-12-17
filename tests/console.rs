//! The admin API, the in-app inbox channel and the prune command.

mod common;

use common::*;
use laravel::notification;
use laravel::notification::Receives;
use laravel::testing::{MakesConsoleRequests, MakesHttpRequests};
use mcp::notify::{Inbox, InboxMessage, InboxRoute};
use serde_json::json;

impl Receives<Inbox> for Account {
    fn route(&self) -> Option<InboxRoute> {
        Some(InboxRoute::of(self))
    }
}

struct ReportReady {
    id: i64,
}

#[notification]
impl ReportReady {
    #[via(Inbox)]
    fn inbox(&self, _user: &Account) -> InboxMessage {
        InboxMessage::new("report.ready", json!({ "report": self.id }))
    }
}

#[laravel::test]
async fn the_inbox_channel_writes_to_the_approval_inbox() {
    let app = app();
    let ada = app
        .scope(async || {
            let ada = account("ada@example.com").await;
            notification::to(&ada)
                .send(ReportReady { id: 12 })
                .await
                .unwrap();
            ada
        })
        .await;
    let inbox = app.get("/mcp/notifications").acting_as(&ada).await;
    inbox.assert_status(200);
    assert_eq!(inbox.json()["data"][0]["type"], "report.ready");
    assert_eq!(inbox.json()["data"][0]["data"], json!({ "report": 12 }));
}

#[laravel::test]
async fn the_admin_api_shows_activity_connections_and_a_summary() {
    let app = app();
    let (token, ada, admin) = app
        .scope(async || {
            let ada = account("ada@example.com").await;
            grant(&ada, "posts.view").await;
            let admin = account("admin@example.com").await;
            grant(&admin, "mcp.manage").await;
            (common::token(&ada).await, ada, admin)
        })
        .await;
    call(&app, &token, "echo", json!({ "text": "a" })).await;
    call(&app, &token, "get_post", json!({ "id": 1 })).await;
    call(&app, &token, "delete_post", json!({ "id": 1 })).await;
    call(&app, &token, "explode", json!({})).await;

    // The catalogue for the token form.
    let catalogue = app.get("/mcp/catalogue").acting_as(&ada).await;
    catalogue.assert_status(200);
    let groups = catalogue.json()["groups"].clone();
    let posts = groups
        .as_array()
        .unwrap()
        .iter()
        .find(|group| group["group"] == "posts")
        .unwrap()
        .clone();
    assert!(
        posts["permissions"]
            .as_array()
            .unwrap()
            .contains(&json!("posts.view"))
    );
    assert_eq!(catalogue.json()["servers"][0]["path"], "/mcp");

    // A user sees only their own activity.
    let own = app.get("/mcp/admin/activity").acting_as(&ada).await;
    own.assert_status(200);
    assert_eq!(own.json()["meta"]["total"], 4);
    let first = own.json()["data"][0].clone();
    assert_eq!(first["tool"], "explode");
    assert_eq!(first["status"], "error");
    assert!(first["error_reference"].as_str().is_some());

    let filtered = app
        .get("/mcp/admin/activity?status=denied")
        .acting_as(&ada)
        .await;
    assert_eq!(filtered.json()["meta"]["total"], 1);
    assert_eq!(filtered.json()["data"][0]["tool"], "delete_post");
    let searched = app
        .get("/mcp/admin/activity?search=ECH")
        .acting_as(&ada)
        .await;
    assert_eq!(searched.json()["meta"]["total"], 1);
    let underscore = app
        .get("/mcp/admin/activity?search=_")
        .acting_as(&ada)
        .await;
    assert_eq!(
        underscore.json()["meta"]["total"],
        2,
        "LIKE wildcards are escaped"
    );
    let paged = app
        .get("/mcp/admin/activity?per_page=2&page=2")
        .acting_as(&ada)
        .await;
    assert_eq!(paged.json()["data"].as_array().unwrap().len(), 2);
    assert_eq!(paged.json()["meta"]["last_page"], 2);

    let id = first["id"].as_i64().unwrap();
    let detail = app
        .get(format!("/mcp/admin/activity/{id}"))
        .acting_as(&ada)
        .await;
    detail.assert_status(200);
    assert_eq!(detail.json()["data"]["tool"], "explode");

    // Another user without mcp.manage sees nothing of Ada's.
    let eve = app.scope(async || account("eve@example.com").await).await;
    assert_eq!(
        app.get("/mcp/admin/activity").acting_as(&eve).await.json()["meta"]["total"],
        0
    );
    app.get(format!("/mcp/admin/activity/{id}"))
        .acting_as(&eve)
        .await
        .assert_status(404);

    // An admin sees everyone, and can filter by user.
    let all = app.get("/mcp/admin/activity").acting_as(&admin).await;
    assert_eq!(all.json()["meta"]["total"], 4);
    let by_user = app
        .get(format!("/mcp/admin/activity?user_id={}", eve.id))
        .acting_as(&admin)
        .await;
    assert_eq!(by_user.json()["meta"]["total"], 0);
    let total = |path: &'static str| {
        let app = &app;
        let admin = &admin;
        async move {
            let response = app.get(path).acting_as(admin).await;
            response.assert_status(200);
            response.json()["meta"]["total"].clone()
        }
    };
    assert_eq!(total("/mcp/admin/activity?problems=1").await, 2);
    assert_eq!(
        total("/mcp/admin/activity?from=2000-01-01&to=2999-12-31").await,
        4
    );
    assert_eq!(total("/mcp/admin/activity?to=2000-01-01").await, 0);
    assert_eq!(total("/mcp/admin/activity?from=2999-01-01").await, 0);
    for bad in [
        "/mcp/admin/activity?status=bogus",
        "/mcp/admin/activity?token_id=abc",
        "/mcp/admin/activity?per_page=0",
        "/mcp/admin/activity?from=yesterday",
        "/mcp/admin/activity?from=2026-02-01&to=2026-01-01",
        "/mcp/admin/activity?problems=maybe",
        "/mcp/admin/connections?page=-1",
        "/mcp/admin/summary?days=1000",
    ] {
        app.get(bad).acting_as(&admin).await.assert_status(422);
    }

    let connections = app
        .get("/mcp/admin/connections?active=1")
        .acting_as(&admin)
        .await;
    connections.assert_status(200);
    let connection = connections.json()["data"][0].clone();
    assert_eq!(connection["client_name"], "test-client");
    assert_eq!(connection["user_id"], ada.id.to_string());
    assert_eq!(connection["protocol_version"], MODERN);
    assert_eq!(connections.json()["meta"]["total"], 1);
    assert_eq!(total("/mcp/admin/connections?client=TEST").await, 1);
    assert_eq!(total("/mcp/admin/connections?client=other").await, 0);
    assert_eq!(total("/mcp/admin/connections?token_id=999999").await, 0);

    let summary = app.get("/mcp/admin/summary?days=7").acting_as(&admin).await;
    summary.assert_status(200);
    let summary = summary.json();
    assert_eq!(summary["total_calls"], 4);
    assert_eq!(summary["refused_calls"], 1);
    assert_eq!(summary["error_calls"], 1);
    assert_eq!(summary["by_status"]["ok"], 2);
    assert_eq!(summary["top_users"][0]["user_name"], "ada");
    assert_eq!(summary["per_day"].as_array().unwrap().len(), 1);

    // An admin can revoke anyone's token; the token stops working.
    let tokens = app.get("/mcp/tokens?scope=all").acting_as(&admin).await;
    let token_id = tokens.json()["data"][0]["id"].as_i64().unwrap();
    app.delete(format!("/mcp/tokens/{token_id}"))
        .acting_as(&admin)
        .await
        .assert_status(200);
    rpc(&app, &token, "tools/list", json!({}))
        .await
        .assert_status(401);
}

#[laravel::test]
async fn console_routes_need_a_session() {
    let app = app();
    for path in [
        "/mcp/admin/activity",
        "/mcp/admin/summary",
        "/mcp/admin/connections",
        "/mcp/catalogue",
        "/mcp/approvals",
        "/mcp/notifications",
    ] {
        app.get(path).await.assert_status(401);
    }
}

#[laravel::test]
async fn prune_removes_old_records_and_keeps_recent_ones() {
    let app = app();
    let token = app
        .scope(async || common::token(&account("ada@example.com").await).await)
        .await;
    call(&app, &token, "echo", json!({ "text": "keep" })).await;
    app.scope(async || {
        let old = mcp::db::now() - 200 * 86_400;
        laravel::db::query!(
            "INSERT INTO mcp_tool_calls (tenant_id, server, kind, tool, status, duration_ms, created_at) VALUES ('', 'default', 'tool', 'old_tool', 'ok', 1, {old})"
        )
        .insert()
        .await
        .unwrap();
        let expired = mcp::db::now() - 100 * 86_400;
        let issued = mcp::TokenStore::issue(mcp::auth::NewToken::manual("1", "accounts", "old", mcp::Scope::Full, Some(expired)))
            .await
            .unwrap();
        assert!(issued.record.id > 0);
    })
    .await;

    // A dry run counts and deletes nothing; a retention below a day is refused.
    let counted = app
        .scope(async || mcp::commands::prune(90, None, true).await.unwrap())
        .await;
    assert_eq!(counted.tool_calls, 1);
    assert_eq!(counted.tokens, 1);
    assert!(
        app.scope(async || mcp::commands::prune(0, None, false).await)
            .await
            .is_err()
    );
    let pruned = app
        .scope(async || mcp::commands::prune(90, None, false).await.unwrap())
        .await;
    assert_eq!(pruned.tool_calls, 1);
    assert_eq!(pruned.tokens, 1);
    let remaining = app
        .scope(async || {
            laravel::db::query!("SELECT tool AS value FROM mcp_tool_calls")
                .select()
                .await
                .unwrap()
                .iter()
                .map(|row| row.try_get::<String>("value").unwrap())
                .collect::<Vec<_>>()
        })
        .await;
    assert_eq!(remaining, vec!["echo".to_owned()]);
    rpc(&app, &token, "tools/list", json!({}))
        .await
        .assert_status(200);

    app.command("mcp:prune --days 30 --dry-run")
        .await
        .assert_successful();
    let output = app.command("mcp:prune --days 30").await;
    output.assert_successful();
    app.command("mcp:prune --days 0").await.assert_failed();
}
