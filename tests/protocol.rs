//! The Streamable HTTP transport and the MCP methods, on both protocol eras.

mod common;

use common::*;
use laravel::Application;
use laravel::testing::MakesHttpRequests;
use serde_json::{Value, json};

async fn setup() -> (Application, String) {
    let app = app();
    let token = app
        .scope(async || {
            let account = account("ada@example.com").await;
            grant(&account, "posts.view").await;
            token(&account).await
        })
        .await;
    (app, token)
}

#[laravel::test]
async fn discover_describes_the_server() {
    let (app, token) = setup().await;
    let response = rpc(&app, &token, "server/discover", json!({})).await;
    response.assert_status(200);
    let result = &response.json()["result"];
    assert_eq!(result["resultType"], "complete");
    assert_eq!(result["supportedVersions"], json!([MODERN]));
    assert_eq!(result["instructions"], "Use the tools.");
    assert_eq!(result["cacheScope"], "private");
    assert!(result["ttlMs"].as_u64().unwrap() > 0);
    assert_eq!(result["capabilities"]["tools"]["listChanged"], false);
    assert!(result["capabilities"]["extensions"]["io.modelcontextprotocol/tasks"].is_object());
    let info = &result["_meta"]["io.modelcontextprotocol/serverInfo"];
    assert_eq!(info["name"], "default");
    assert_eq!(info["title"], "Test shop");
}

#[laravel::test]
async fn headers_must_match_the_body() {
    let (app, token) = setup().await;
    let payload = body(7, "tools/list", json!({}), json!({}));

    let mismatch = app
        .post("/mcp")
        .header("accept", "application/json, text/event-stream")
        .header("content-type", "application/json")
        .header("mcp-protocol-version", MODERN)
        .header("mcp-method", "tools/call")
        .token(&token)
        .body(payload.to_string())
        .await;
    mismatch.assert_status(400);
    assert_eq!(mismatch.json()["error"]["code"], -32020);
    assert_eq!(mismatch.json()["id"], 7);

    let missing = app
        .post("/mcp")
        .header("accept", "application/json, text/event-stream")
        .header("mcp-protocol-version", MODERN)
        .token(&token)
        .body(payload.to_string())
        .await;
    missing.assert_status(400);
    assert_eq!(missing.json()["error"]["code"], -32020);

    let version = app
        .post("/mcp")
        .header("accept", "application/json, text/event-stream")
        .header("mcp-protocol-version", "2025-11-25")
        .header("mcp-method", "tools/list")
        .token(&token)
        .body(payload.to_string())
        .await;
    version.assert_status(400);
    assert_eq!(version.json()["error"]["code"], -32020);

    // Mcp-Name must repeat the tool name, plain or in the base64 form.
    let call = body(
        8,
        "tools/call",
        json!({ "name": "echo", "arguments": { "text": "x" } }),
        json!({}),
    );
    let wrong_name = app
        .post("/mcp")
        .header("accept", "application/json, text/event-stream")
        .header("mcp-protocol-version", MODERN)
        .header("mcp-method", "tools/call")
        .header("mcp-name", "hello")
        .token(&token)
        .body(call.to_string())
        .await;
    wrong_name.assert_status(400);
    assert_eq!(wrong_name.json()["error"]["code"], -32020);
    let encoded = app
        .post("/mcp")
        .header("accept", "application/json, text/event-stream")
        .header("mcp-protocol-version", MODERN)
        .header("mcp-method", "tools/call")
        .header("mcp-name", "=?base64?ZWNobw==?=")
        .token(&token)
        .body(call.to_string())
        .await;
    encoded.assert_status(200);
    assert_eq!(text(&encoded.json()["result"]), "x");
}

#[laravel::test]
async fn unsupported_versions_and_missing_meta_are_rejected() {
    let (app, token) = setup().await;
    let mut payload = body(3, "tools/list", json!({}), json!({}));
    payload["params"]["_meta"]["io.modelcontextprotocol/protocolVersion"] = json!("2099-01-01");
    let response = app
        .post("/mcp")
        .header("accept", "application/json, text/event-stream")
        .header("mcp-protocol-version", "2099-01-01")
        .header("mcp-method", "tools/list")
        .token(&token)
        .body(payload.to_string())
        .await;
    response.assert_status(400);
    let error = &response.json()["error"];
    assert_eq!(error["code"], -32022);
    assert_eq!(error["data"]["requested"], "2099-01-01");
    assert!(
        error["data"]["supported"]
            .as_array()
            .unwrap()
            .contains(&json!(MODERN))
    );

    let mut no_capabilities = body(4, "tools/list", json!({}), json!({}));
    no_capabilities["params"]["_meta"]
        .as_object_mut()
        .unwrap()
        .remove("io.modelcontextprotocol/clientCapabilities");
    let response = send(&app, "/mcp", &token, &no_capabilities).await;
    response.assert_status(400);
    assert_eq!(response.json()["error"]["code"], -32602);

    // A modern header without `_meta` in the body.
    let bare = json!({ "jsonrpc": "2.0", "id": 5, "method": "tools/list", "params": {} });
    let response = send(&app, "/mcp", &token, &bare).await;
    response.assert_status(400);
    assert_eq!(response.json()["error"]["code"], -32602);
}

#[laravel::test]
async fn transport_rules() {
    let (app, token) = setup().await;

    let unknown = rpc(&app, &token, "sampling/createMessage", json!({})).await;
    unknown.assert_status(404);
    assert_eq!(unknown.json()["error"]["code"], -32601);

    let foreign = app
        .post("/mcp")
        .header("origin", "https://evil.example")
        .header("accept", "application/json, text/event-stream")
        .token(&token)
        .body(body(1, "tools/list", json!({}), json!({})).to_string())
        .await;
    foreign.assert_status(403);

    let html_only = app
        .post("/mcp")
        .header("accept", "text/html")
        .token(&token)
        .body(body(1, "tools/list", json!({}), json!({})).to_string())
        .await;
    html_only.assert_status(406);

    let batch = app
        .post("/mcp")
        .header("accept", "application/json, text/event-stream")
        .token(&token)
        .body("[]")
        .await;
    batch.assert_status(400);
    assert_eq!(batch.json()["error"]["code"], -32600);

    let garbage = app
        .post("/mcp")
        .header("accept", "application/json, text/event-stream")
        .header("content-type", "text/plain")
        .token(&token)
        .body("{not json")
        .await;
    garbage.assert_status(400);

    let mut notification = body(1, "notifications/initialized", json!({}), json!({}));
    notification.as_object_mut().unwrap().remove("id");
    send(&app, "/mcp", &token, &notification)
        .await
        .assert_status(202);

    app.get("/mcp").token(&token).await.assert_status(405);
}

#[laravel::test]
async fn an_allowed_browser_origin_gets_cors_headers() {
    let app = builder_with(Backend::Sqlite, provider())
        .with_env("MCP_ALLOWED_ORIGINS", "https://console.example")
        .create();
    let token = app
        .scope(async || token(&account("ada@example.com").await).await)
        .await;
    let response = app
        .post("/mcp")
        .header("origin", "https://console.example")
        .header("accept", "application/json, text/event-stream")
        .header("mcp-protocol-version", MODERN)
        .header("mcp-method", "tools/list")
        .token(&token)
        .body(body(1, "tools/list", json!({}), json!({})).to_string())
        .await;
    response.assert_status(200);
    response.assert_header("access-control-allow-origin", "https://console.example");
    app.request(laravel::http::Method::OPTIONS, "/mcp")
        .header("origin", "https://console.example")
        .await
        .assert_status(204)
        .assert_header_contains("access-control-allow-headers", "mcp-protocol-version");
}

#[laravel::test]
async fn tools_list_shows_only_allowed_tools_with_schemas_and_hints() {
    let (app, token) = setup().await;
    let response = rpc(&app, &token, "tools/list", json!({})).await;
    response.assert_status(200);
    let result = response.json()["result"].clone();
    assert_eq!(result["cacheScope"], "private");
    let tools = result["tools"].as_array().unwrap();
    let names: Vec<&str> = tools
        .iter()
        .map(|tool| tool["name"].as_str().unwrap())
        .collect();
    assert!(names.contains(&"echo"));
    assert!(names.contains(&"get_post"), "posts.view was granted");
    assert!(
        !names.contains(&"delete_post"),
        "posts.delete wasn't granted"
    );
    assert!(
        !names.contains(&"hidden"),
        "register = false keeps it out of discover"
    );
    assert!(names.contains(&"list_available_tools"));
    let mut sorted = names.clone();
    sorted.sort_unstable();
    assert_eq!(names, sorted, "tools are sorted by name");

    let echo = tools.iter().find(|tool| tool["name"] == "echo").unwrap();
    assert_eq!(echo["description"], "Send the text back.");
    assert_eq!(echo["inputSchema"]["type"], "object");
    assert_eq!(echo["inputSchema"]["required"], json!(["text"]));
    assert_eq!(echo["annotations"]["readOnlyHint"], true);

    let get_post = tools
        .iter()
        .find(|tool| tool["name"] == "get_post")
        .unwrap();
    assert_eq!(get_post["outputSchema"]["type"], "object");

    let hello = tools.iter().find(|tool| tool["name"] == "hello").unwrap();
    assert_eq!(
        hello["inputSchema"],
        json!({ "type": "object", "additionalProperties": false })
    );
}

#[laravel::test]
async fn tools_list_pages_with_sealed_cursors() {
    let app = builder_with(Backend::Sqlite, provider())
        .with_config(|config, _| {
            let mut mcp = config.get::<mcp::McpConfig>().cloned().unwrap_or_default();
            mcp.page_size = 4;
            config.set(mcp);
        })
        .create();
    let token = app
        .scope(async || token(&account("ada@example.com").await).await)
        .await;
    let mut seen = Vec::new();
    let mut cursor: Option<String> = None;
    loop {
        let params = cursor
            .as_ref()
            .map_or_else(|| json!({}), |cursor| json!({ "cursor": cursor }));
        let response = rpc(&app, &token, "tools/list", params).await;
        response.assert_status(200);
        let result = response.json()["result"].clone();
        let page = result["tools"].as_array().unwrap();
        assert!(page.len() <= 4);
        seen.extend(
            page.iter()
                .map(|tool| tool["name"].as_str().unwrap().to_owned()),
        );
        match result["nextCursor"].as_str() {
            Some(next) => cursor = Some(next.to_owned()),
            None => break,
        }
    }
    let mut unique = seen.clone();
    unique.dedup();
    assert_eq!(seen, unique);
    assert!(seen.len() > 4);

    let forged = rpc(
        &app,
        &token,
        "tools/list",
        json!({ "cursor": "b2Zmc2V0OjQ" }),
    )
    .await;
    forged.assert_status(200);
    assert_eq!(forged.json()["error"]["code"], -32602);
}

#[laravel::test]
async fn a_toolset_narrows_the_list() {
    let (app, token) = setup().await;
    let payload = body(1, "tools/list", json!({}), json!({}));
    let response = send(&app, "/mcp?toolset=core", &token, &payload).await;
    let names: Vec<String> = response.json()["result"]["tools"]
        .as_array()
        .unwrap()
        .iter()
        .map(|tool| tool["name"].as_str().unwrap().to_owned())
        .collect();
    assert!(names.contains(&"echo".to_owned()));
    assert!(names.contains(&"call_tool".to_owned()));
    assert!(!names.contains(&"get_post".to_owned()));
}

#[laravel::test]
async fn tool_results_structured_output_and_errors() {
    let (app, token) = setup().await;

    let post = call(&app, &token, "get_post", json!({ "id": 3 })).await;
    assert_eq!(
        post["structuredContent"],
        json!({ "id": 3, "title": "Post 3" })
    );
    assert_eq!(post["isError"], false);
    assert_eq!(post["resultType"], "complete");
    let text_json: Value = serde_json::from_str(&text(&post)).unwrap();
    assert_eq!(text_json["title"], "Post 3");

    let who = call(&app, &token, "who_called", json!({})).await;
    assert!(text(&who).ends_with("|ada@example.com"));

    let sum = call(
        &app,
        &token,
        "sum_numbers",
        json!({ "numbers": [1, 2, 3.5] }),
    )
    .await;
    assert_eq!(text(&sum), "6.5");

    let invalid = call(&app, &token, "sum_numbers", json!({ "numbers": "nope" })).await;
    assert_eq!(invalid["isError"], true);

    let missing = call(&app, &token, "echo", json!({})).await;
    assert_eq!(missing["isError"], true);
    assert!(text(&missing).contains("text"));

    let exploded = call(&app, &token, "explode", json!({})).await;
    assert_eq!(exploded["isError"], true);
    let message = text(&exploded);
    assert!(
        !message.contains("hunter2"),
        "internal details stay out of results: {message}"
    );
    assert!(!message.contains("10.0.0.5"));
    assert!(message.to_lowercase().contains("reference"));

    let unknown = rpc(
        &app,
        &token,
        "tools/call",
        json!({ "name": "no_such_tool", "arguments": {} }),
    )
    .await;
    assert_eq!(unknown.json()["error"]["code"], -32602);

    let forbidden = call(&app, &token, "delete_post", json!({ "id": 1 })).await;
    assert_eq!(forbidden["isError"], true);
    assert!(text(&forbidden).contains("permission"));
}

#[laravel::test]
async fn resources_and_templates() {
    let (app, token) = setup().await;
    let list = rpc(&app, &token, "resources/list", json!({})).await;
    let resources = list.json()["result"]["resources"].clone();
    assert_eq!(resources.as_array().unwrap().len(), 1);
    assert_eq!(resources[0]["uri"], "app://about");

    let templates = rpc(&app, &token, "resources/templates/list", json!({})).await;
    assert_eq!(
        templates.json()["result"]["resourceTemplates"][0]["uriTemplate"],
        "app://posts/{id}"
    );

    let read = rpc(
        &app,
        &token,
        "resources/read",
        json!({ "uri": "app://posts/42" }),
    )
    .await;
    read.assert_status(200);
    assert_eq!(read.json()["result"]["contents"][0]["text"], "post 42");

    let missing = rpc(
        &app,
        &token,
        "resources/read",
        json!({ "uri": "app://nothing" }),
    )
    .await;
    assert!(missing.json()["error"]["code"].as_i64().is_some());

    let completion = rpc(
        &app,
        &token,
        "completion/complete",
        json!({ "ref": { "type": "ref/resource", "uri": "app://posts/{id}" }, "argument": { "name": "id", "value": "1" } }),
    )
    .await;
    assert_eq!(
        completion.json()["result"]["completion"]["values"],
        json!(["1", "10"])
    );
}

#[laravel::test]
async fn resources_respect_permissions() {
    let app = app();
    let token = app
        .scope(async || token(&account("bob@example.com").await).await)
        .await;
    let templates = rpc(&app, &token, "resources/templates/list", json!({})).await;
    assert_eq!(templates.json()["result"]["resourceTemplates"], json!([]));
    let read = rpc(
        &app,
        &token,
        "resources/read",
        json!({ "uri": "app://posts/42" }),
    )
    .await;
    assert!(read.json()["error"].is_object(), "{}", read.text());
}

#[laravel::test]
async fn prompts() {
    let (app, token) = setup().await;
    let list = rpc(&app, &token, "prompts/list", json!({})).await;
    let prompts = list.json()["result"]["prompts"].clone();
    let names: Vec<&str> = prompts
        .as_array()
        .unwrap()
        .iter()
        .map(|prompt| prompt["name"].as_str().unwrap())
        .collect();
    assert_eq!(
        names,
        vec!["summarize"],
        "secret_prompt needs admin.prompts"
    );
    assert_eq!(prompts[0]["arguments"][0]["required"], true);

    let get = rpc(
        &app,
        &token,
        "prompts/get",
        json!({ "name": "summarize", "arguments": { "post": "2" } }),
    )
    .await;
    assert_eq!(
        get.json()["result"]["messages"][0]["content"]["text"],
        "Summarize post 2"
    );

    let missing = rpc(
        &app,
        &token,
        "prompts/get",
        json!({ "name": "summarize", "arguments": {} }),
    )
    .await;
    assert_eq!(missing.json()["error"]["code"], -32602);

    let hidden = rpc(
        &app,
        &token,
        "prompts/get",
        json!({ "name": "secret_prompt" }),
    )
    .await;
    assert!(hidden.json()["error"].is_object());

    let completion = rpc(
        &app,
        &token,
        "completion/complete",
        json!({ "ref": { "type": "ref/prompt", "name": "summarize" }, "argument": { "name": "post", "value": "" } }),
    )
    .await;
    assert_eq!(
        completion.json()["result"]["completion"]["values"],
        json!(["1", "2"])
    );
}

#[laravel::test]
async fn progress_streams_over_sse() {
    let (app, token) = setup().await;
    let mut payload = body(
        9,
        "tools/call",
        json!({ "name": "count_slowly", "arguments": { "steps": 3 } }),
        json!({}),
    );
    payload["params"]["_meta"]["progressToken"] = json!("p-1");
    let response = send(&app, "/mcp", &token, &payload).await;
    response.assert_status(200);
    response.assert_header_contains("content-type", "text/event-stream");
    response.assert_header("x-accel-buffering", "no");
    let messages = sse_messages(&response.text());
    let progress: Vec<&Value> = messages
        .iter()
        .filter(|message| message["method"] == "notifications/progress")
        .collect();
    assert_eq!(progress.len(), 3);
    assert_eq!(progress[0]["params"]["progressToken"], "p-1");
    assert_eq!(progress[2]["params"]["progress"], 3.0);
    assert_eq!(progress[2]["params"]["total"], 3.0);
    let last = messages.last().unwrap();
    assert_eq!(last["id"], 9);
    assert_eq!(text(&last["result"]), "counted 3");
}

#[laravel::test]
async fn elicitation_round_trips_with_a_single_use_sealed_state() {
    let (app, token) = setup().await;
    let capabilities = json!({ "elicitation": { "form": {} } });
    let first = rpc_with(
        &app,
        "/mcp",
        &token,
        "tools/call",
        json!({ "name": "greet", "arguments": {} }),
        capabilities.clone(),
    )
    .await;
    first.assert_status(200);
    let result = first.json()["result"].clone();
    assert_eq!(result["resultType"], "input_required");
    assert_eq!(
        result["inputRequests"]["name"]["method"],
        "elicitation/create"
    );
    assert_eq!(result["inputRequests"]["name"]["params"]["mode"], "form");
    let state = result["requestState"].as_str().unwrap().to_owned();

    let answer = json!({
        "name": "greet",
        "arguments": {},
        "requestState": state,
        "inputResponses": { "name": { "action": "accept", "content": { "name": "Ada" } } }
    });
    let second = rpc_with(
        &app,
        "/mcp",
        &token,
        "tools/call",
        answer.clone(),
        capabilities.clone(),
    )
    .await;
    assert_eq!(text(&second.json()["result"]), "Hello, Ada!");

    let replay = rpc_with(
        &app,
        "/mcp",
        &token,
        "tools/call",
        answer,
        capabilities.clone(),
    )
    .await;
    assert!(
        replay.json()["error"].is_object(),
        "a state is single use: {}",
        replay.text()
    );

    let mut tampered = state.clone();
    tampered.push('x');
    let forged = rpc_with(
        &app,
        "/mcp",
        &token,
        "tools/call",
        json!({ "name": "greet", "arguments": {}, "requestState": tampered, "inputResponses": {} }),
        capabilities.clone(),
    )
    .await;
    assert!(forged.json()["error"].is_object());

    // Without the capability the tool continues without asking.
    let plain = call(&app, &token, "greet", json!({})).await;
    assert_eq!(text(&plain), "Hello, stranger!");
}

#[laravel::test]
async fn a_state_is_bound_to_its_token() {
    let app = app();
    let (first, second) = app
        .scope(async || {
            let ada = account("ada@example.com").await;
            let bob = account("bob@example.com").await;
            (token(&ada).await, token(&bob).await)
        })
        .await;
    let capabilities = json!({ "elicitation": {} });
    let asked = rpc_with(
        &app,
        "/mcp",
        &first,
        "tools/call",
        json!({ "name": "greet", "arguments": {} }),
        capabilities.clone(),
    )
    .await;
    let state = asked.json()["result"]["requestState"]
        .as_str()
        .unwrap()
        .to_owned();
    let stolen = rpc_with(
        &app,
        "/mcp",
        &second,
        "tools/call",
        json!({ "name": "greet", "arguments": {}, "requestState": state, "inputResponses": { "name": { "action": "accept", "content": { "name": "Eve" } } } }),
        capabilities,
    )
    .await;
    assert!(stolen.json()["error"].is_object(), "{}", stolen.text());
}

async fn legacy(
    app: &Application,
    token: &str,
    session: Option<&str>,
    payload: Value,
) -> laravel::testing::TestResponse {
    let mut request = app
        .post("/mcp")
        .header("accept", "application/json, text/event-stream")
        .header("content-type", "application/json")
        .header("mcp-protocol-version", "2025-11-25")
        .token(token)
        .body(payload.to_string());
    if let Some(session) = session {
        request = request.header("mcp-session-id", session);
    }
    request.await
}

#[laravel::test]
async fn legacy_sessions() {
    let (app, token) = setup().await;
    let init = app
        .post("/mcp")
        .header("accept", "application/json, text/event-stream")
        .token(&token)
        .body(
            json!({ "jsonrpc": "2.0", "id": 0, "method": "initialize", "params": {
                "protocolVersion": "2025-06-18", "capabilities": {}, "clientInfo": { "name": "old", "version": "0.1" } } })
            .to_string(),
        )
        .await;
    init.assert_status(200);
    assert_eq!(init.json()["result"]["protocolVersion"], "2025-06-18");
    assert_eq!(init.json()["result"]["serverInfo"]["name"], "default");
    let session = init.header("mcp-session-id").unwrap().to_owned();

    let list = legacy(
        &app,
        &token,
        Some(&session),
        json!({ "jsonrpc": "2.0", "id": 1, "method": "tools/list" }),
    )
    .await;
    list.assert_status(200);
    assert!(list.json()["result"]["tools"].as_array().unwrap().len() > 3);
    assert!(
        list.json()["result"].get("resultType").is_none(),
        "legacy results carry no resultType"
    );

    let echo = legacy(
        &app,
        &token,
        Some(&session),
        json!({ "jsonrpc": "2.0", "id": 2, "method": "tools/call", "params": { "name": "echo", "arguments": { "text": "old" } } }),
    )
    .await;
    assert_eq!(text(&echo.json()["result"]), "old");

    // Errors travel in a 200 before 2026-07-28.
    let unknown = legacy(
        &app,
        &token,
        Some(&session),
        json!({ "jsonrpc": "2.0", "id": 3, "method": "nope/nope" }),
    )
    .await;
    unknown.assert_status(200);
    assert_eq!(unknown.json()["error"]["code"], -32601);

    let cancelled = legacy(
        &app,
        &token,
        Some(&session),
        json!({ "jsonrpc": "2.0", "method": "notifications/cancelled", "params": { "requestId": 99 } }),
    )
    .await;
    cancelled.assert_status(202);

    let no_session = legacy(
        &app,
        &token,
        None,
        json!({ "jsonrpc": "2.0", "id": 4, "method": "tools/list" }),
    )
    .await;
    no_session.assert_status(400);
    let unknown_session = legacy(
        &app,
        &token,
        Some("nope"),
        json!({ "jsonrpc": "2.0", "id": 5, "method": "tools/list" }),
    )
    .await;
    unknown_session.assert_status(404);

    // Another token can't use the session.
    let other = app
        .scope(async || common::token(&account("eve@example.com").await).await)
        .await;
    legacy(
        &app,
        &other,
        Some(&session),
        json!({ "jsonrpc": "2.0", "id": 6, "method": "tools/list" }),
    )
    .await
    .assert_status(404);

    app.delete("/mcp")
        .header("mcp-session-id", &session)
        .token(&token)
        .await
        .assert_status(204);
    legacy(
        &app,
        &token,
        Some(&session),
        json!({ "jsonrpc": "2.0", "id": 7, "method": "tools/list" }),
    )
    .await
    .assert_status(404);
}

#[laravel::test]
async fn an_unknown_initialize_version_negotiates_the_latest_legacy_one() {
    let (app, token) = setup().await;
    let init = app
        .post("/mcp")
        .header("accept", "application/json, text/event-stream")
        .token(&token)
        .body(json!({ "jsonrpc": "2.0", "id": 0, "method": "initialize", "params": { "protocolVersion": "1999-01-01", "capabilities": {} } }).to_string())
        .await;
    assert_eq!(init.json()["result"]["protocolVersion"], "2025-11-25");
}

#[laravel::test]
async fn ping() {
    let (app, token) = setup().await;
    let response = rpc(&app, &token, "ping", json!({})).await;
    response.assert_status(200);
    assert_eq!(response.json()["result"]["resultType"], "complete");
}

#[laravel::test]
async fn a_legacy_cancellation_stops_the_running_call() {
    let (app, token) = setup().await;
    let init = app
        .post("/mcp")
        .header("accept", "application/json, text/event-stream")
        .token(&token)
        .body(json!({ "jsonrpc": "2.0", "id": 0, "method": "initialize", "params": { "protocolVersion": "2025-11-25", "capabilities": {} } }).to_string())
        .await;
    let session = init.header("mcp-session-id").unwrap().to_owned();
    let slow = legacy(
        &app,
        &token,
        Some(&session),
        json!({ "jsonrpc": "2.0", "id": 41, "method": "tools/call", "params": { "name": "count_slowly", "arguments": { "steps": 50, "delay_ms": 100 } } }),
    );
    let cancel = async {
        tokio::time::sleep(std::time::Duration::from_millis(300)).await;
        legacy(
            &app,
            &token,
            Some(&session),
            json!({ "jsonrpc": "2.0", "method": "notifications/cancelled", "params": { "requestId": 41, "reason": "user stopped it" } }),
        )
        .await
    };
    let started = std::time::Instant::now();
    let (slow, cancelled) = futures::join!(slow, cancel);
    cancelled.assert_status(202);
    assert!(
        started.elapsed() < std::time::Duration::from_secs(3),
        "the call stopped early"
    );
    let result = slow.json();
    assert_eq!(result["result"]["isError"], true, "{result}");
    assert!(text(&result["result"]).contains("cancelled"));
}
