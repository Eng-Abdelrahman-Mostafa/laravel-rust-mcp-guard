//! The package's SQL on PostgreSQL: audit filters, approvals, tasks, OAuth codes, uploads and
//! pruning. Skipped when PostgreSQL isn't reachable, unless `MCP_TEST_STRICT=1`.

mod common;

use common::*;
use laravel::testing::MakesHttpRequests;
use serde_json::json;

#[laravel::test]
async fn the_whole_flow_runs_on_every_backend() {
    for backend in Backend::available() {
        run(backend).await;
    }
}

async fn run(backend: Backend) {
    let app = builder_with(backend, provider()).create();
    let _disk = app
        .scope(async || laravel::storage::fake("local").unwrap())
        .await;
    let (token, ada, admin) = app
        .scope(async || {
            let ada = account("ada@example.com").await;
            grant(&ada, "posts.view").await;
            grant(&ada, "posts.delete").await;
            let admin = account("admin@example.com").await;
            grant(&admin, "mcp.manage").await;
            (common::token(&ada).await, ada, admin)
        })
        .await;

    // Calls, refusals, errors.
    assert_eq!(
        text(&call(&app, &token, "echo", json!({ "text": "pg" })).await),
        "pg",
        "{backend:?}"
    );
    assert_eq!(
        call(&app, &token, "get_post", json!({ "id": 2 })).await["structuredContent"]["id"],
        2
    );
    assert_eq!(
        call(&app, &token, "refund_order", json!({ "id": 2 })).await["isError"],
        true
    );
    assert_eq!(
        call(&app, &token, "explode", json!({})).await["isError"],
        true
    );

    // Audit filters with escaped LIKE and the token filter.
    let token_id = app
        .scope(async || {
            let plain = token.clone();
            mcp::TokenStore::find_by_plain(&plain)
                .await
                .unwrap()
                .unwrap()
                .id
        })
        .await;
    let filtered = app
        .get(format!(
            "/mcp/admin/activity?search=_&token_id={token_id}&per_page=2"
        ))
        .acting_as(&admin)
        .await;
    filtered.assert_status(200);
    assert_eq!(
        filtered.json()["meta"]["total"],
        2,
        "{backend:?}: get_post and refund_order"
    );
    let denied = app
        .get("/mcp/admin/activity?status=denied")
        .acting_as(&ada)
        .await;
    assert_eq!(denied.json()["meta"]["total"], 1);
    let summary = app.get("/mcp/admin/summary").acting_as(&admin).await;
    assert_eq!(summary.json()["total_calls"], 4);
    let connections = app.get("/mcp/admin/connections").acting_as(&admin).await;
    assert_eq!(connections.json()["data"].as_array().unwrap().len(), 1);

    // Approvals: concurrent decisions run the call once; tasks.
    let pending = call(&app, &token, "delete_post", json!({ "id": 5 })).await;
    let id = pending["structuredContent"]["approval_id"]
        .as_str()
        .unwrap()
        .to_owned();
    let first = app
        .post(format!("/mcp/approvals/{id}/approve"))
        .acting_as(&ada)
        .json(json!({}));
    let second = app
        .post(format!("/mcp/approvals/{id}/approve"))
        .acting_as(&ada)
        .json(json!({}));
    let (first, second) = futures::join!(first.into_future(), second.into_future());
    let mut statuses = [first.status().as_u16(), second.status().as_u16()];
    statuses.sort_unstable();
    assert_eq!(statuses, [200, 409], "{backend:?}");
    assert_eq!(app.scope(async || runs("delete_post").await).await, 1);

    let capabilities = json!({ "extensions": { "io.modelcontextprotocol/tasks": {} } });
    let task = rpc_with(
        &app,
        "/mcp",
        &token,
        "tools/call",
        json!({ "name": "delete_post", "arguments": { "id": 6 } }),
        capabilities.clone(),
    )
    .await;
    let task_id = task.json()["result"]["taskId"].as_str().unwrap().to_owned();
    let cancelled = rpc_with(
        &app,
        "/mcp",
        &token,
        "tasks/cancel",
        json!({ "taskId": task_id }),
        capabilities,
    )
    .await;
    assert_eq!(cancelled.json()["result"]["status"], "cancelled");

    // Inbox.
    let inbox = app.get("/mcp/notifications?unread=1").acting_as(&ada).await;
    assert_eq!(inbox.json()["data"].as_array().unwrap().len(), 2);
    app.post("/mcp/notifications/read")
        .acting_as(&ada)
        .json(json!({}))
        .await
        .assert_status(200);

    // Presigned upload.
    let requested = call(
        &app,
        &token,
        "request_upload",
        json!({ "filename": "a.png" }),
    )
    .await;
    let url = url::Url::parse(requested["structuredContent"]["url"].as_str().unwrap()).unwrap();
    let png: &[u8] = &[
        0x89, b'P', b'N', b'G', 0x0D, 0x0A, 0x1A, 0x0A, 0, 0, 0, 13, b'I', b'H', b'D', b'R',
    ];
    app.put(format!("{}?{}", url.path(), url.query().unwrap()))
        .body(png.to_vec())
        .await
        .assert_status(200);
    let upload_id = requested["structuredContent"]["upload_id"]
        .as_str()
        .unwrap();
    let stored = call(
        &app,
        &token,
        "set_avatar",
        json!({ "file": { "upload_id": upload_id } }),
    )
    .await;
    assert_eq!(stored["isError"], false, "{backend:?}: {stored}");

    // Legacy session and elicitation state bookkeeping.
    let init = app
        .post("/mcp")
        .header("accept", "application/json, text/event-stream")
        .token(&token)
        .body(json!({ "jsonrpc": "2.0", "id": 0, "method": "initialize", "params": { "protocolVersion": "2025-11-25", "capabilities": {} } }).to_string())
        .await;
    init.assert_status(200);
    let elicit = rpc_with(
        &app,
        "/mcp",
        &token,
        "tools/call",
        json!({ "name": "greet", "arguments": {} }),
        json!({ "elicitation": {} }),
    )
    .await;
    let state = elicit.json()["result"]["requestState"]
        .as_str()
        .unwrap()
        .to_owned();
    let answer = json!({ "name": "greet", "arguments": {}, "requestState": state, "inputResponses": { "name": { "action": "accept", "content": { "name": "Pg" } } } });
    let answered = rpc_with(
        &app,
        "/mcp",
        &token,
        "tools/call",
        answer.clone(),
        json!({ "elicitation": {} }),
    )
    .await;
    assert_eq!(text(&answered.json()["result"]), "Hello, Pg!");
    let replay = rpc_with(
        &app,
        "/mcp",
        &token,
        "tools/call",
        answer,
        json!({ "elicitation": {} }),
    )
    .await;
    assert!(replay.json()["error"].is_object());

    // Token console.
    let created = app
        .post("/mcp/tokens")
        .acting_as(&ada)
        .json(json!({ "name": "pg", "expires_in_days": 3 }))
        .await;
    created.assert_status(201);

    // Pruning runs every statement.
    let pruned = app
        .scope(async || {
            let shift = 3 * 86_400_i64;
            laravel::db::query!("UPDATE mcp_tool_calls SET created_at = created_at - {shift}")
                .update()
                .await
                .unwrap();
            laravel::db::query!("UPDATE mcp_notifications SET read_at = read_at - {shift}")
                .update()
                .await
                .unwrap();
            laravel::db::query!("UPDATE mcp_approvals SET updated_at = updated_at - {shift}")
                .update()
                .await
                .unwrap();
            laravel::db::query!("UPDATE mcp_connections SET last_seen_at = last_seen_at - {shift}")
                .update()
                .await
                .unwrap();
            // A registered client nobody has used for a long time, with no token left.
            let old = mcp::db::now() - 10 * 86_400;
            laravel::db::query!("INSERT INTO mcp_oauth_clients (tenant_id, client_id, client_name, redirect_uris, kind, created_at) VALUES ('', 'stale-client', 'Stale', '[]', 'dcr', {old})")
                .insert()
                .await
                .unwrap();
            // The dry run counts exactly what the real run then deletes.
            let counted = mcp::commands::prune(1, None, true).await.unwrap();
            let pruned = mcp::commands::prune(1, None, false).await.unwrap();
            assert_eq!(counted, pruned, "{backend:?}");
            pruned
        })
        .await;
    assert_eq!(pruned.clients, 1, "{backend:?}: {pruned:?}");
    assert!(pruned.tool_calls >= 4, "{backend:?}: {pruned:?}");
    assert!(pruned.notifications >= 2, "{backend:?}: {pruned:?}");
    assert!(pruned.approvals >= 2, "{backend:?}: {pruned:?}");
    assert!(pruned.connections >= 1, "{backend:?}: {pruned:?}");
}
