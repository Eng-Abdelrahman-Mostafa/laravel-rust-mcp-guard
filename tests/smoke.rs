mod common;

use common::*;
use serde_json::json;

#[laravel::test]
async fn a_tool_runs_over_http() {
    let app = app();
    let token = app
        .scope(async || {
            let account = account("ada@example.com").await;
            token(&account).await
        })
        .await;
    let result = call(&app, &token, "echo", json!({ "text": "hello" })).await;
    assert_eq!(text(&result), "hello");
}
