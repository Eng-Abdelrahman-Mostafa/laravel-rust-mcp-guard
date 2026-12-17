//! The `permission` feature: tokens act within the issuer's spatie-laravel-permission roles and
//! permissions, checked on every call.
#![cfg(feature = "permission")]

mod common;

use common::*;
use laravel::testing::MakesHttpRequests;
use mcp::McpServiceProvider;
use serde_json::json;
use spatie_permission::{Registrar, Role, Subject};

fn spatie_app() -> laravel::Application {
    builder_with(
        Backend::Sqlite,
        McpServiceProvider::<Account>::new()
            .server(server())
            .spatie("web"),
    )
    .create()
}

async fn registrar() -> std::sync::Arc<Registrar<Role>> {
    std::sync::Arc::from(laravel::resolve::<Registrar<Role>>().await.unwrap())
}

fn names(response: &laravel::testing::TestResponse) -> Vec<String> {
    response.json()["result"]["tools"]
        .as_array()
        .unwrap()
        .iter()
        .map(|tool| tool["name"].as_str().unwrap().to_owned())
        .collect()
}

#[laravel::test]
async fn roles_and_direct_permissions_decide_what_a_token_can_do() {
    let app = spatie_app();
    let (editor_token, viewer_token, editor, viewer) = app
        .scope(async || {
            let registrar = registrar().await;
            let view = registrar
                .create_permission("posts.view", "web")
                .await
                .unwrap();
            let delete = registrar
                .create_permission("posts.delete", "web")
                .await
                .unwrap();
            registrar
                .create_permission("billing.refund", "web")
                .await
                .unwrap();
            let editor_role = registrar.create_role("editor", "web", None).await.unwrap();
            editor_role.give_permission_to(&view).await.unwrap();
            editor_role.give_permission_to(&delete).await.unwrap();

            let editor = account("editor@example.com").await;
            registrar
                .user(Subject::new("accounts", editor.id.to_string(), "web"))
                .unwrap()
                .assign_role(&editor_role)
                .await
                .unwrap();
            let viewer = account("viewer@example.com").await;
            registrar
                .user(Subject::new("accounts", viewer.id.to_string(), "web"))
                .unwrap()
                .give_permission_to(&view)
                .await
                .unwrap();
            (
                common::token(&editor).await,
                common::token(&viewer).await,
                editor,
                viewer,
            )
        })
        .await;

    let editor_tools = names(&rpc(&app, &editor_token, "tools/list", json!({})).await);
    assert!(editor_tools.contains(&"get_post".to_owned()));
    assert!(editor_tools.contains(&"delete_post".to_owned()));
    assert!(!editor_tools.contains(&"refund_order".to_owned()));

    let viewer_tools = names(&rpc(&app, &viewer_token, "tools/list", json!({})).await);
    assert!(viewer_tools.contains(&"get_post".to_owned()));
    assert!(!viewer_tools.contains(&"delete_post".to_owned()));
    assert_eq!(
        call(&app, &viewer_token, "delete_post", json!({ "id": 1 })).await["isError"],
        true
    );

    // Removing the role takes effect on the next call.
    app.scope(async || {
        let registrar = registrar().await;
        let role = registrar.find_role("editor", "web", None).await.unwrap();
        registrar
            .user(Subject::new("accounts", editor.id.to_string(), "web"))
            .unwrap()
            .remove_role(&role)
            .await
            .unwrap();
    })
    .await;
    let after = names(&rpc(&app, &editor_token, "tools/list", json!({})).await);
    assert!(!after.contains(&"get_post".to_owned()));

    // The console only lets a user issue what they hold.
    app.post("/mcp/tokens")
        .acting_as(&viewer)
        .json(
            json!({ "name": "x", "scope": { "mode": "limited", "permissions": ["posts.delete"] } }),
        )
        .await
        .assert_status(422);
    let catalogue = app.get("/mcp/catalogue").acting_as(&viewer).await;
    let posts = catalogue.json()["groups"]
        .as_array()
        .unwrap()
        .iter()
        .find(|group| group["group"] == "posts")
        .cloned()
        .unwrap();
    assert_eq!(posts["held_permissions"], json!(["posts.view"]));
}
