//! Dangerous actions wait for the user's approval in the app, then run exactly once.

mod common;

use common::*;
use laravel::Application;
use laravel::testing::MakesHttpRequests;
use mcp::{ApprovalMode, McpServiceProvider, Server};
use serde_json::{Value, json};

struct Setup {
    app: Application,
    token: String,
    ada: Account,
}

fn notifying_provider(server: Server) -> McpServiceProvider<Account> {
    McpServiceProvider::<Account>::new()
        .server(server)
        .gate(table_gate())
        .notifier(mcp::notifier_fn(
            |approval: mcp::Approval, url: String| async move {
                record("notified", &format!("{}|{url}", approval.id)).await
            },
        ))
}

async fn setup_with(server: Server) -> Setup {
    let app = builder_with(Backend::Sqlite, notifying_provider(server)).create();
    let (token, ada) = app
        .scope(async || {
            let ada = account("ada@example.com").await;
            for permission in ["posts.view", "posts.delete", "posts.edit", "billing.refund"] {
                grant(&ada, permission).await;
            }
            (common::token(&ada).await, ada)
        })
        .await;
    Setup { app, token, ada }
}

async fn setup() -> Setup {
    setup_with(server()).await
}

async fn runs_in(app: &Application, tool: &str) -> i64 {
    let tool = tool.to_owned();
    app.scope(async move || runs(&tool).await).await
}

async fn request_delete(setup: &Setup) -> (String, Value) {
    let result = call(&setup.app, &setup.token, "delete_post", json!({ "id": 7 })).await;
    let id = result["structuredContent"]["approval_id"]
        .as_str()
        .unwrap()
        .to_owned();
    (id, result)
}

#[laravel::test]
async fn a_dangerous_call_waits_notifies_and_runs_once_after_approval() {
    let setup = setup().await;
    let (id, result) = request_delete(&setup).await;
    assert_eq!(result["isError"], false);
    assert_eq!(result["structuredContent"]["status"], "pending_approval");
    assert!(text(&result).contains("Nothing has been changed yet"));
    let url = result["structuredContent"]["approval_url"]
        .as_str()
        .unwrap();
    assert!(url.ends_with(&format!("/mcp/approvals/{id}")), "{url}");
    assert_eq!(
        runs_in(&setup.app, "delete_post").await,
        0,
        "nothing runs before approval"
    );
    assert_eq!(
        runs_in(&setup.app, "notified").await,
        1,
        "the app's notifier was called"
    );

    // The in-app inbox has it.
    let inbox = setup
        .app
        .get("/mcp/notifications")
        .acting_as(&setup.ada)
        .await;
    inbox.assert_status(200);
    let notification = inbox.json()["data"][0].clone();
    assert_eq!(notification["type"], "mcp.approval_requested");
    assert_eq!(notification["data"]["approval_id"], id.as_str());
    assert!(notification["read_at"].is_null());

    // The approvals list and the approval itself.
    let pending = setup.app.get("/mcp/approvals").acting_as(&setup.ada).await;
    assert_eq!(pending.json()["data"][0]["id"], id.as_str());
    let shown = setup
        .app
        .get(format!("/mcp/approvals/{id}"))
        .acting_as(&setup.ada)
        .await;
    shown.assert_status(200);
    assert_eq!(shown.json()["tool"], "delete_post");
    assert_eq!(shown.json()["status"], "pending");
    assert_eq!(shown.json()["arguments"], json!({ "id": 7 }));

    let status = call(
        &setup.app,
        &setup.token,
        "get_approval_status",
        json!({ "approval_id": id }),
    )
    .await;
    assert_eq!(status["structuredContent"]["status"], "pending");

    let approved = setup
        .app
        .post(format!("/mcp/approvals/{id}/approve"))
        .acting_as(&setup.ada)
        .json(json!({}))
        .await;
    approved.assert_status(200);
    let data = approved.json()["data"].clone();
    assert_eq!(data["status"], "executed");
    assert_eq!(data["decided_by"], format!("accounts:{}", setup.ada.id));
    assert_eq!(runs_in(&setup.app, "delete_post").await, 1);

    let finished = call(
        &setup.app,
        &setup.token,
        "get_approval_status",
        json!({ "approval_id": id }),
    )
    .await;
    assert_eq!(finished["structuredContent"]["status"], "completed");
    assert_eq!(
        text(&finished["structuredContent"]["result"]),
        format!("deleted 7 (approval {id})")
    );

    // A second decision is refused and nothing runs again.
    setup
        .app
        .post(format!("/mcp/approvals/{id}/approve"))
        .acting_as(&setup.ada)
        .json(json!({}))
        .await
        .assert_status(409);
    assert_eq!(runs_in(&setup.app, "delete_post").await, 1);

    // Marking the inbox read.
    let marked = setup
        .app
        .post("/mcp/notifications/read")
        .acting_as(&setup.ada)
        .json(json!({}))
        .await;
    assert_eq!(marked.json()["marked"], 1);
    let unread = setup
        .app
        .get("/mcp/notifications?unread=1")
        .acting_as(&setup.ada)
        .await;
    assert_eq!(unread.json()["data"], json!([]));

    // The audit log has the pending call and the execution.
    let statuses = setup
        .app
        .scope(async || {
            laravel::db::query!(
                "SELECT status AS value FROM mcp_tool_calls WHERE tool = 'delete_post' ORDER BY id"
            )
            .select()
            .await
            .unwrap()
            .iter()
            .map(|row| row.try_get::<String>("value").unwrap())
            .collect::<Vec<_>>()
        })
        .await;
    assert_eq!(
        statuses,
        vec!["pending_approval".to_owned(), "ok".to_owned()]
    );
}

#[laravel::test]
async fn concurrent_approvals_run_the_call_once() {
    let setup = setup().await;
    let (id, _) = request_delete(&setup).await;
    let first = setup
        .app
        .post(format!("/mcp/approvals/{id}/approve"))
        .acting_as(&setup.ada)
        .json(json!({}));
    let second = setup
        .app
        .post(format!("/mcp/approvals/{id}/approve"))
        .acting_as(&setup.ada)
        .json(json!({}));
    let (first, second) = futures::join!(first.into_future(), second.into_future());
    let mut statuses = [first.status().as_u16(), second.status().as_u16()];
    statuses.sort_unstable();
    assert_eq!(statuses, [200, 409]);
    assert_eq!(runs_in(&setup.app, "delete_post").await, 1);
}

#[laravel::test]
async fn a_rejection_runs_nothing_and_tells_the_model_why() {
    let setup = setup().await;
    let (id, _) = request_delete(&setup).await;
    let rejected = setup
        .app
        .post(format!("/mcp/approvals/{id}/reject"))
        .acting_as(&setup.ada)
        .json(json!({ "reason": "wrong post" }))
        .await;
    rejected.assert_status(200);
    assert_eq!(rejected.json()["data"]["status"], "rejected");
    assert_eq!(runs_in(&setup.app, "delete_post").await, 0);
    let status = call(
        &setup.app,
        &setup.token,
        "get_approval_status",
        json!({ "approval_id": id }),
    )
    .await;
    assert_eq!(status["structuredContent"]["status"], "rejected");
    let result = &status["structuredContent"]["result"];
    assert_eq!(result["isError"], true);
    assert!(text(result).contains("wrong post"));
}

#[laravel::test]
async fn other_users_cannot_see_or_decide() {
    let setup = setup().await;
    let (id, _) = request_delete(&setup).await;
    let eve = setup
        .app
        .scope(async || account("eve@example.com").await)
        .await;
    setup
        .app
        .get(format!("/mcp/approvals/{id}"))
        .acting_as(&eve)
        .await
        .assert_status(404);
    setup
        .app
        .post(format!("/mcp/approvals/{id}/approve"))
        .acting_as(&eve)
        .json(json!({}))
        .await
        .assert_status(404);
    let listed = setup
        .app
        .get("/mcp/approvals?scope=all")
        .acting_as(&eve)
        .await;
    assert_eq!(
        listed.json()["data"],
        json!([]),
        "scope=all needs mcp.manage"
    );
    let eve_token = setup.app.scope(async || common::token(&eve).await).await;
    let status = rpc(
        &setup.app,
        &eve_token,
        "tools/call",
        json!({ "name": "get_approval_status", "arguments": { "approval_id": id } }),
    )
    .await;
    let json = status.json();
    assert!(
        json["error"].is_object() || json["result"]["isError"] == true,
        "{json}"
    );
    setup
        .app
        .get(format!("/mcp/approvals/{id}"))
        .await
        .assert_status(401);
    assert_eq!(runs_in(&setup.app, "delete_post").await, 0);
}

#[laravel::test]
async fn an_admin_with_the_permission_can_approve_for_others() {
    let app = builder_with(Backend::Sqlite, notifying_provider(server()))
        .with_env("MCP_APPROVE_PERMISSION", "mcp.approve_others")
        .create();
    let (token, boss) = app
        .scope(async || {
            let ada = account("ada@example.com").await;
            grant(&ada, "posts.delete").await;
            let boss = account("boss@example.com").await;
            grant(&boss, "mcp.approve_others").await;
            grant(&boss, "mcp.manage").await;
            (common::token(&ada).await, boss)
        })
        .await;
    let result = call(&app, &token, "delete_post", json!({ "id": 3 })).await;
    let id = result["structuredContent"]["approval_id"]
        .as_str()
        .unwrap()
        .to_owned();
    let all = app.get("/mcp/approvals?scope=all").acting_as(&boss).await;
    assert_eq!(all.json()["data"][0]["id"], id.as_str());
    app.post(format!("/mcp/approvals/{id}/approve"))
        .acting_as(&boss)
        .json(json!({}))
        .await
        .assert_status(200);
    assert_eq!(runs_in(&app, "delete_post").await, 1);
}

#[laravel::test]
async fn losing_the_permission_before_approval_refuses_execution() {
    let setup = setup().await;
    let (id, _) = request_delete(&setup).await;
    setup
        .app
        .scope(async || revoke(&setup.ada, "posts.delete").await)
        .await;
    let approved = setup
        .app
        .post(format!("/mcp/approvals/{id}/approve"))
        .acting_as(&setup.ada)
        .json(json!({}))
        .await;
    approved.assert_status(200);
    assert_eq!(approved.json()["data"]["status"], "failed");
    assert_eq!(approved.json()["data"]["result_is_error"], true);
    assert_eq!(runs_in(&setup.app, "delete_post").await, 0);
}

#[laravel::test]
async fn revoking_the_token_before_approval_refuses_execution() {
    let setup = setup().await;
    let (id, _) = request_delete(&setup).await;
    let token = setup.token.clone();
    setup
        .app
        .scope(async move || {
            let record = mcp::TokenStore::find_by_plain(&token)
                .await
                .unwrap()
                .unwrap();
            mcp::TokenStore::revoke(record.id).await.unwrap();
        })
        .await;
    let approved = setup
        .app
        .post(format!("/mcp/approvals/{id}/approve"))
        .acting_as(&setup.ada)
        .json(json!({}))
        .await;
    assert_eq!(approved.json()["data"]["status"], "failed");
    assert!(
        approved.json()["data"]["result"]["content"][0]["text"]
            .as_str()
            .unwrap()
            .contains("revoked")
    );
    assert_eq!(runs_in(&setup.app, "delete_post").await, 0);
}

#[laravel::test]
async fn approvals_expire() {
    let app = builder_with(Backend::Sqlite, notifying_provider(server()))
        .with_env("MCP_APPROVAL_TTL", "1")
        .create();
    let (token, ada) = app
        .scope(async || {
            let ada = account("ada@example.com").await;
            grant(&ada, "posts.delete").await;
            (common::token(&ada).await, ada)
        })
        .await;
    let result = call(&app, &token, "delete_post", json!({ "id": 3 })).await;
    let id = result["structuredContent"]["approval_id"]
        .as_str()
        .unwrap()
        .to_owned();
    tokio::time::sleep(std::time::Duration::from_millis(2100)).await;
    app.post(format!("/mcp/approvals/{id}/approve"))
        .acting_as(&ada)
        .json(json!({}))
        .await
        .assert_status(410);
    // A second attempt finds it decided as expired.
    app.post(format!("/mcp/approvals/{id}/approve"))
        .acting_as(&ada)
        .json(json!({}))
        .await
        .assert_status(410);
    let status = call(
        &app,
        &token,
        "get_approval_status",
        json!({ "approval_id": id }),
    )
    .await;
    assert_eq!(status["structuredContent"]["status"], "expired");
    assert_eq!(runs_in(&app, "delete_post").await, 0);
    // The expiry is in the audit log, once.
    let expired = app
        .scope(async || {
            let tool = "delete_post";
            laravel::db::query!("SELECT COUNT(*) AS total FROM mcp_tool_calls WHERE tool = {tool} AND status = 'expired'")
                .scalar::<i64>()
                .await
                .unwrap()
                .unwrap_or(0)
        })
        .await;
    assert_eq!(expired, 1);
}

#[laravel::test]
async fn a_tasks_client_gets_a_task_it_can_poll_and_cancel() {
    let setup = setup().await;
    let capabilities = json!({ "extensions": { "io.modelcontextprotocol/tasks": {} } });
    let rpc_tasks = |method: &'static str, params: Value| {
        let capabilities = capabilities.clone();
        let app = &setup.app;
        let token = setup.token.clone();
        async move { rpc_with(app, "/mcp", &token, method, params, capabilities).await }
    };

    let created = rpc_tasks(
        "tools/call",
        json!({ "name": "delete_post", "arguments": { "id": 9 } }),
    )
    .await;
    let task = created.json()["result"].clone();
    assert_eq!(task["resultType"], "task");
    assert_eq!(task["status"], "working");
    let id = task["taskId"].as_str().unwrap().to_owned();

    let polled = rpc_tasks("tasks/get", json!({ "taskId": id })).await;
    assert_eq!(polled.json()["result"]["status"], "working");

    setup
        .app
        .post(format!("/mcp/approvals/{id}/approve"))
        .acting_as(&setup.ada)
        .json(json!({}))
        .await
        .assert_status(200);
    let done = rpc_tasks("tasks/get", json!({ "taskId": id })).await;
    let done = done.json()["result"].clone();
    assert_eq!(done["status"], "completed");
    assert_eq!(text(&done["result"]), format!("deleted 9 (approval {id})"));

    let second = rpc_tasks(
        "tools/call",
        json!({ "name": "delete_post", "arguments": { "id": 10 } }),
    )
    .await;
    let second_id = second.json()["result"]["taskId"]
        .as_str()
        .unwrap()
        .to_owned();
    let cancelled = rpc_tasks("tasks/cancel", json!({ "taskId": second_id })).await;
    assert_eq!(cancelled.json()["result"]["status"], "cancelled");
    setup
        .app
        .post(format!("/mcp/approvals/{second_id}/approve"))
        .acting_as(&setup.ada)
        .json(json!({}))
        .await
        .assert_status(409);
    assert_eq!(runs_in(&setup.app, "delete_post").await, 1);

    // Someone else's task is unknown.
    let eve_token = setup
        .app
        .scope(async || common::token(&account("eve@example.com").await).await)
        .await;
    let foreign = rpc_with(
        &setup.app,
        "/mcp",
        &eve_token,
        "tasks/get",
        json!({ "taskId": id }),
        capabilities.clone(),
    )
    .await;
    assert!(foreign.json()["error"].is_object());
}

#[laravel::test]
async fn a_url_elicitation_client_retries_with_the_state() {
    let setup = setup().await;
    let capabilities = json!({ "elicitation": { "url": {} } });
    let asked = rpc_with(
        &setup.app,
        "/mcp",
        &setup.token,
        "tools/call",
        json!({ "name": "delete_post", "arguments": { "id": 4 } }),
        capabilities.clone(),
    )
    .await;
    let result = asked.json()["result"].clone();
    assert_eq!(result["resultType"], "input_required");
    let request = &result["inputRequests"]["approval"];
    assert_eq!(request["method"], "elicitation/create");
    assert_eq!(request["params"]["mode"], "url");
    let id = request["params"]["elicitationId"]
        .as_str()
        .unwrap()
        .to_owned();
    let state = result["requestState"].as_str().unwrap().to_owned();

    let retry = json!({ "name": "delete_post", "arguments": { "id": 4 }, "requestState": state, "inputResponses": { "approval": { "action": "accept" } } });
    let early = rpc_with(
        &setup.app,
        "/mcp",
        &setup.token,
        "tools/call",
        retry.clone(),
        capabilities.clone(),
    )
    .await;
    assert_eq!(
        early.json()["result"]["resultType"],
        "input_required",
        "still waiting"
    );

    setup
        .app
        .post(format!("/mcp/approvals/{id}/approve"))
        .acting_as(&setup.ada)
        .json(json!({}))
        .await
        .assert_status(200);
    let early_state = early.json()["result"]["requestState"]
        .as_str()
        .unwrap()
        .to_owned();
    let mut retry = retry;
    retry["requestState"] = json!(early_state);
    let done = rpc_with(
        &setup.app,
        "/mcp",
        &setup.token,
        "tools/call",
        retry,
        capabilities.clone(),
    )
    .await;
    assert_eq!(
        text(&done.json()["result"]),
        format!("deleted 4 (approval {id})")
    );
    assert_eq!(runs_in(&setup.app, "delete_post").await, 1);

    // The state can't be moved to other arguments.
    let other = rpc_with(
        &setup.app,
        "/mcp",
        &setup.token,
        "tools/call",
        json!({ "name": "delete_post", "arguments": { "id": 5 }, "requestState": early_state, "inputResponses": {} }),
        capabilities,
    )
    .await;
    assert!(other.json()["error"].is_object(), "{}", other.text());
}

#[laravel::test]
async fn categories_and_predicates_decide_what_needs_approval() {
    let setup = setup_with(server().approve_when(|tool, arguments| {
        tool.name() == "update_post" && arguments["id"].as_i64().unwrap_or(0) > 100
    }))
    .await;
    // Money needs approval by category.
    let refund = call(&setup.app, &setup.token, "refund_order", json!({ "id": 1 })).await;
    assert_eq!(refund["structuredContent"]["status"], "pending_approval");
    // The predicate decides per call.
    let small = call(&setup.app, &setup.token, "update_post", json!({ "id": 5 })).await;
    assert_eq!(text(&small), "updated 5");
    let large = call(
        &setup.app,
        &setup.token,
        "update_post",
        json!({ "id": 500 }),
    )
    .await;
    assert_eq!(large["structuredContent"]["status"], "pending_approval");
    // Reads never do.
    assert_eq!(
        call(&setup.app, &setup.token, "get_post", json!({ "id": 1 })).await["isError"],
        false
    );
}

#[laravel::test]
async fn confirm_flag_mode_needs_confirm_true() {
    let setup = setup_with(server().approval_mode(ApprovalMode::ConfirmFlag)).await;
    let listed = rpc(&setup.app, &setup.token, "tools/list", json!({})).await;
    let delete = listed.json()["result"]["tools"]
        .as_array()
        .unwrap()
        .iter()
        .find(|tool| tool["name"] == "delete_post")
        .cloned()
        .unwrap();
    assert_eq!(
        delete["inputSchema"]["properties"]["confirm"]["type"],
        "boolean"
    );

    let refused = call(&setup.app, &setup.token, "delete_post", json!({ "id": 2 })).await;
    assert_eq!(refused["isError"], true);
    assert!(text(&refused).contains("\"confirm\": true"));
    assert_eq!(runs_in(&setup.app, "delete_post").await, 0);

    let done = call(
        &setup.app,
        &setup.token,
        "delete_post",
        json!({ "id": 2, "confirm": true }),
    )
    .await;
    assert_eq!(text(&done), "deleted 2 (approval none)");
    assert_eq!(runs_in(&setup.app, "delete_post").await, 1);
}

#[laravel::test]
async fn off_mode_runs_directly() {
    let setup = setup_with(server().approval_mode(ApprovalMode::Off)).await;
    let done = call(&setup.app, &setup.token, "delete_post", json!({ "id": 2 })).await;
    assert_eq!(text(&done), "deleted 2 (approval none)");
}

#[laravel::test]
async fn meta_tools_go_through_the_same_checks() {
    let setup = setup().await;
    let bob_token = setup
        .app
        .scope(async || common::token(&account("bob@example.com").await).await)
        .await;

    // call_tool on a tool the user may not use is refused and audited under the inner tool.
    let denied = call(
        &setup.app,
        &bob_token,
        "call_tool",
        json!({ "name": "delete_post", "arguments": { "id": 1 } }),
    )
    .await;
    assert_eq!(denied["isError"], true);
    assert!(text(&denied).contains("permission"));

    // call_tool on a dangerous tool creates an approval instead of running it.
    let pending = call(
        &setup.app,
        &setup.token,
        "call_tool",
        json!({ "name": "delete_post", "arguments": { "id": 1 } }),
    )
    .await;
    assert_eq!(pending["structuredContent"]["status"], "pending_approval");
    assert_eq!(runs_in(&setup.app, "delete_post").await, 0);

    // get_tool_result refuses tools that change data.
    let refused = call(
        &setup.app,
        &setup.token,
        "get_tool_result",
        json!({ "name": "update_post", "arguments": { "id": 1 } }),
    )
    .await;
    assert_eq!(refused["isError"], true);
    assert_eq!(runs_in(&setup.app, "update_post").await, 0);

    // And runs read tools.
    let read = call(
        &setup.app,
        &setup.token,
        "get_tool_result",
        json!({ "name": "get_post", "arguments": { "id": 8 } }),
    )
    .await;
    assert_eq!(read["structuredContent"]["title"], "Post 8");

    // Meta-tools can't reach themselves.
    let nested = call(
        &setup.app,
        &setup.token,
        "call_tool",
        json!({ "name": "call_tool", "arguments": { "name": "echo" } }),
    )
    .await;
    assert_eq!(nested["isError"], true);

    let audited = setup
        .app
        .scope(async || {
            laravel::db::query!("SELECT tool AS value, status FROM mcp_tool_calls ORDER BY id")
                .select()
                .await
                .unwrap()
                .iter()
                .map(|row| {
                    (
                        row.try_get::<String>("value").unwrap(),
                        row.try_get::<String>("status").unwrap(),
                    )
                })
                .collect::<Vec<_>>()
        })
        .await;
    assert!(
        audited.contains(&("delete_post".into(), "denied".into())),
        "{audited:?}"
    );
    assert!(
        audited.contains(&("delete_post".into(), "pending_approval".into())),
        "{audited:?}"
    );
    assert!(
        audited.contains(&("get_post".into(), "ok".into())),
        "{audited:?}"
    );

    // Discovery.
    let groups = call(&setup.app, &setup.token, "list_available_tools", json!({})).await;
    assert!(
        groups["structuredContent"]["groups"]
            .as_array()
            .unwrap()
            .iter()
            .any(|group| group["group"] == "posts")
    );
    let found = call(
        &setup.app,
        &setup.token,
        "list_available_tools",
        json!({ "search": "delete post" }),
    )
    .await;
    assert_eq!(
        found["structuredContent"]["tools"][0]["name"],
        "delete_post"
    );
    let described = call(
        &setup.app,
        &setup.token,
        "list_available_tools",
        json!({ "tools": ["get_post"] }),
    )
    .await;
    assert_eq!(
        described["structuredContent"]["tools"][0]["inputSchema"]["required"],
        json!(["id"])
    );
    let hidden = call(
        &setup.app,
        &bob_token,
        "list_available_tools",
        json!({ "tools": ["delete_post"] }),
    )
    .await;
    assert_eq!(hidden["structuredContent"]["tools"], json!([]));
}

#[laravel::test]
async fn meta_tool_calls_count_against_the_inner_tools_rate_limit() {
    let app = builder_with(Backend::Sqlite, notifying_provider(server()))
        .with_env("MCP_RATE_LIMIT", "2")
        .create();
    let token = app
        .scope(async || common::token(&account("ada@example.com").await).await)
        .await;
    call(&app, &token, "hello", json!({})).await;
    call(&app, &token, "get_tool_result", json!({ "name": "hello" })).await;
    let limited = call(&app, &token, "get_tool_result", json!({ "name": "hello" })).await;
    assert_eq!(limited["isError"], true);
    assert!(text(&limited).contains("Too many calls"));
}

#[laravel::test]
async fn the_approval_page_escapes_what_the_model_sent() {
    let setup = setup().await;
    let result = call(
        &setup.app,
        &setup.token,
        "refund_order",
        json!({ "id": 1, "note": "<script>alert(1)</script>" }),
    )
    .await;
    let id = result["structuredContent"]["approval_id"]
        .as_str()
        .unwrap()
        .to_owned();
    let page = setup
        .app
        .get(format!("/mcp/approvals/{id}"))
        .header("accept", "text/html")
        .acting_as(&setup.ada)
        .await;
    page.assert_status(200);
    page.assert_header_contains("content-type", "text/html");
    let html = page.text();
    assert!(!html.contains("<script>alert(1)"));
    assert!(html.contains("Approve and run"));
    assert!(html.contains(&format!("/mcp/approvals/{id}/approve")));
}
