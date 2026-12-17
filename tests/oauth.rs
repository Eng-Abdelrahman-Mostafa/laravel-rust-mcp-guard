//! The OAuth 2.1 authorization server: metadata, registration, consent, PKCE, refresh rotation.

mod common;

use base64::Engine;
use common::*;
use laravel::Application;
use laravel::testing::MakesHttpRequests;
use serde_json::{Value, json};
use sha2::Digest;

const VERIFIER: &str = "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk-extra-entropy";
const REDIRECT: &str = "http://127.0.0.1:33418/callback";

fn challenge(verifier: &str) -> String {
    base64::engine::general_purpose::URL_SAFE_NO_PAD
        .encode(sha2::Sha256::digest(verifier.as_bytes()))
}

fn form(pairs: &[(&str, &str)]) -> String {
    url::form_urlencoded::Serializer::new(String::new())
        .extend_pairs(pairs)
        .finish()
}

async fn register(app: &Application) -> String {
    let response = app
        .post("/mcp/oauth/register")
        .json(json!({ "client_name": "Desk <b>client</b>", "redirect_uris": [REDIRECT], "token_endpoint_auth_method": "none" }))
        .await;
    response.assert_status(201);
    let body = response.json();
    assert_eq!(body["token_endpoint_auth_method"], "none");
    body["client_id"].as_str().unwrap().to_owned()
}

fn query_of(location: &str) -> std::collections::HashMap<String, String> {
    url::Url::parse(location)
        .unwrap()
        .query_pairs()
        .into_owned()
        .collect()
}

async fn consent(
    app: &Application,
    user: &Account,
    client: &str,
    extra: &[(&str, &str)],
) -> laravel::testing::TestResponse {
    let challenge = challenge(VERIFIER);
    let mut pairs = vec![
        ("response_type", "code"),
        ("client_id", client),
        ("redirect_uri", REDIRECT),
        ("code_challenge", challenge.as_str()),
        ("code_challenge_method", "S256"),
        ("state", "xyz"),
        ("resource", "http://localhost/mcp"),
    ];
    pairs.extend_from_slice(extra);
    app.post("/mcp/oauth/authorize")
        .acting_as(user)
        .header("content-type", "application/x-www-form-urlencoded")
        .body(form(&pairs))
        .await
}

async fn exchange(
    app: &Application,
    client: &str,
    code: &str,
    verifier: &str,
) -> laravel::testing::TestResponse {
    app.post("/mcp/oauth/token")
        .header("content-type", "application/x-www-form-urlencoded")
        .body(form(&[
            ("grant_type", "authorization_code"),
            ("code", code),
            ("code_verifier", verifier),
            ("client_id", client),
            ("redirect_uri", REDIRECT),
        ]))
        .await
}

async fn authorized_code(
    app: &Application,
    user: &Account,
    client: &str,
    extra: &[(&str, &str)],
) -> String {
    let mut extra = extra.to_vec();
    extra.push(("decision", "allow"));
    let response = consent(app, user, client, &extra).await;
    response.assert_status(302);
    let location = response.header("location").unwrap().to_owned();
    assert!(location.starts_with(REDIRECT), "{location}");
    let query = query_of(&location);
    assert_eq!(query["state"], "xyz");
    assert_eq!(query["iss"], "http://localhost");
    query["code"].clone()
}

#[laravel::test]
async fn metadata_documents() {
    let app = app();
    let resource = app.get("/.well-known/oauth-protected-resource/mcp").await;
    resource.assert_status(200);
    resource.assert_header("access-control-allow-origin", "*");
    let body = resource.json();
    assert_eq!(body["resource"], "http://localhost/mcp");
    assert_eq!(body["authorization_servers"], json!(["http://localhost"]));
    assert_eq!(body["bearer_methods_supported"], json!(["header"]));

    let server = app.get("/.well-known/oauth-authorization-server").await;
    server.assert_status(200);
    let body = server.json();
    assert_eq!(body["issuer"], "http://localhost");
    assert_eq!(body["code_challenge_methods_supported"], json!(["S256"]));
    assert_eq!(
        body["registration_endpoint"],
        "http://localhost/mcp/oauth/register"
    );
    assert_eq!(
        body["token_endpoint_auth_methods_supported"],
        json!(["none"])
    );
    assert_eq!(body["client_id_metadata_document_supported"], true);
    assert!(
        body["scopes_supported"]
            .as_array()
            .unwrap()
            .contains(&json!("mcp"))
    );
}

#[laravel::test]
async fn registration_validates_redirects() {
    let app = app();
    for uris in [
        json!([]),
        json!(["javascript:alert(1)"]),
        json!(["http://evil.example/cb"]),
        json!(["https://a.example/cb#frag"]),
        json!([
            "https://a.example/1",
            "https://a.example/2",
            "https://a.example/3",
            "https://a.example/4",
            "https://a.example/5",
            "https://a.example/6"
        ]),
    ] {
        let response = app
            .post("/mcp/oauth/register")
            .json(json!({ "redirect_uris": uris }))
            .await;
        response.assert_status(400);
        assert_eq!(response.json()["error"], "invalid_redirect_uri");
    }
    let confidential = app
        .post("/mcp/oauth/register")
        .json(json!({ "redirect_uris": [REDIRECT], "token_endpoint_auth_method": "client_secret_basic" }))
        .await;
    confidential.assert_status(400);
    assert_eq!(confidential.json()["error"], "invalid_client_metadata");
}

#[laravel::test]
async fn the_full_flow_issues_a_token_that_works_and_rotates() {
    let app = app();
    let client = register(&app).await;
    let ada = app
        .scope(async || {
            let ada = account("ada@example.com").await;
            grant(&ada, "posts.view").await;
            ada
        })
        .await;

    // Without a session the consent page sends the user to log in.
    let challenge = challenge(VERIFIER);
    let query = form(&[
        ("response_type", "code"),
        ("client_id", &client),
        ("redirect_uri", REDIRECT),
        ("code_challenge", &challenge),
        ("code_challenge_method", "S256"),
        ("state", "xyz"),
    ]);
    let anonymous = app.get(format!("/mcp/oauth/authorize?{query}")).await;
    anonymous.assert_status(302);
    assert!(
        anonymous
            .header("location")
            .unwrap()
            .starts_with("/login?intended=")
    );

    let page = app
        .get(format!("/mcp/oauth/authorize?{query}"))
        .acting_as(&ada)
        .await;
    page.assert_status(200);
    page.assert_header("x-frame-options", "DENY");
    let html = page.text();
    assert!(
        html.contains("Desk &lt;b&gt;client&lt;/b&gt;") || html.contains("Desk &amp;lt;b"),
        "the client name is escaped"
    );
    assert!(!html.contains("<b>client</b>"));
    assert!(
        html.contains("posts"),
        "the consent page lists the capability groups"
    );

    let code = authorized_code(&app, &ada, &client, &[]).await;

    // A wrong verifier fails and spends the code.
    let wrong = exchange(
        &app,
        &client,
        &code,
        "wrong-verifier-wrong-verifier-wrong-verifier-123",
    )
    .await;
    wrong.assert_status(400);
    assert_eq!(wrong.json()["error"], "invalid_grant");

    let code = authorized_code(&app, &ada, &client, &[]).await;
    let issued = exchange(&app, &client, &code, VERIFIER).await;
    issued.assert_status(200);
    issued.assert_header_contains("cache-control", "no-store");
    let body = issued.json();
    assert_eq!(body["token_type"], "Bearer");
    assert!(body["expires_in"].as_i64().unwrap() > 0);
    let access = body["access_token"].as_str().unwrap().to_owned();
    let refresh = body["refresh_token"].as_str().unwrap().to_owned();

    assert_eq!(
        call(&app, &access, "get_post", json!({ "id": 1 })).await["isError"],
        false
    );

    // The code is single use; replaying it revokes what it issued.
    let replay = exchange(&app, &client, &code, VERIFIER).await;
    replay.assert_status(400);
    rpc(&app, &access, "tools/list", json!({}))
        .await
        .assert_status(401);

    // A fresh grant, then refresh rotation.
    let code = authorized_code(&app, &ada, &client, &[]).await;
    let body = exchange(&app, &client, &code, VERIFIER).await.json();
    let refresh = body["refresh_token"]
        .as_str()
        .map(str::to_owned)
        .unwrap_or(refresh);
    let rotate = |token: String| {
        let app = &app;
        let client = client.clone();
        async move {
            app.post("/mcp/oauth/token")
                .header("content-type", "application/x-www-form-urlencoded")
                .body(form(&[
                    ("grant_type", "refresh_token"),
                    ("refresh_token", &token),
                    ("client_id", &client),
                ]))
                .await
        }
    };
    let rotated = rotate(refresh.clone()).await;
    rotated.assert_status(200);
    let new_access = rotated.json()["access_token"].as_str().unwrap().to_owned();
    let new_refresh = rotated.json()["refresh_token"].as_str().unwrap().to_owned();
    assert_ne!(new_refresh, refresh);
    rpc(&app, &new_access, "tools/list", json!({}))
        .await
        .assert_status(200);

    // Reusing the old refresh token revokes the connection.
    let reused = rotate(refresh).await;
    reused.assert_status(400);
    rpc(&app, &new_access, "tools/list", json!({}))
        .await
        .assert_status(401);
    rotate(new_refresh).await.assert_status(400);
}

#[laravel::test]
async fn denial_and_bad_requests_redirect_with_errors() {
    let app = app();
    let client = register(&app).await;
    let ada = app.scope(async || account("ada@example.com").await).await;
    let denied = consent(&app, &ada, &client, &[("decision", "deny")]).await;
    denied.assert_status(302);
    let query = query_of(denied.header("location").unwrap());
    assert_eq!(query["error"], "access_denied");
    assert_eq!(query["state"], "xyz");

    let wrong_resource = consent(
        &app,
        &ada,
        &client,
        &[
            ("decision", "allow"),
            ("resource", "https://other.example/mcp"),
        ],
    )
    .await;
    let query = query_of(wrong_resource.header("location").unwrap());
    assert_eq!(query["error"], "invalid_target");

    // An unregistered redirect is never redirected to.
    let page = app
        .get(format!(
            "/mcp/oauth/authorize?{}",
            form(&[
                ("response_type", "code"),
                ("client_id", &client),
                ("redirect_uri", "https://evil.example/cb"),
                ("code_challenge", &challenge(VERIFIER)),
                ("code_challenge_method", "S256")
            ])
        ))
        .acting_as(&ada)
        .await;
    assert_ne!(page.status().as_u16(), 302);
    assert!(
        page.text().contains("registered for this client"),
        "{}",
        page.text()
    );

    // PKCE is required.
    let no_pkce = app
        .get(format!(
            "/mcp/oauth/authorize?{}",
            form(&[
                ("response_type", "code"),
                ("client_id", &client),
                ("redirect_uri", REDIRECT)
            ])
        ))
        .acting_as(&ada)
        .await;
    no_pkce.assert_status(302);
    assert_eq!(
        query_of(no_pkce.header("location").unwrap())["error"],
        "invalid_request"
    );
}

#[laravel::test]
async fn a_limited_consent_limits_the_token() {
    let app = app();
    let client = register(&app).await;
    let ada = app
        .scope(async || {
            let ada = account("ada@example.com").await;
            grant(&ada, "posts.view").await;
            ada
        })
        .await;
    let code = authorized_code(
        &app,
        &ada,
        &client,
        &[("access", "limited"), ("group:util", "ro")],
    )
    .await;
    let access = exchange(&app, &client, &code, VERIFIER).await.json()["access_token"]
        .as_str()
        .unwrap()
        .to_owned();
    assert_eq!(
        text(&call(&app, &access, "echo", json!({ "text": "ok" })).await),
        "ok"
    );
    assert_eq!(
        call(&app, &access, "get_post", json!({ "id": 1 })).await["isError"],
        true
    );
}

#[laravel::test]
async fn revocation() {
    let app = app();
    let client = register(&app).await;
    let ada = app.scope(async || account("ada@example.com").await).await;
    let code = authorized_code(&app, &ada, &client, &[]).await;
    let access = exchange(&app, &client, &code, VERIFIER).await.json()["access_token"]
        .as_str()
        .unwrap()
        .to_owned();
    let revoked = app
        .post("/mcp/oauth/revoke")
        .header("content-type", "application/x-www-form-urlencoded")
        .body(form(&[("token", &access)]))
        .await;
    revoked.assert_status(200);
    rpc(&app, &access, "tools/list", json!({}))
        .await
        .assert_status(401);
    // Unknown tokens are answered the same way.
    app.post("/mcp/oauth/revoke")
        .header("content-type", "application/x-www-form-urlencoded")
        .body(form(&[("token", "nope")]))
        .await
        .assert_status(200);
}

#[laravel::test]
async fn the_token_endpoint_rejects_unknown_grants() {
    let app = app();
    let response = app
        .post("/mcp/oauth/token")
        .header("content-type", "application/x-www-form-urlencoded")
        .body(form(&[("grant_type", "client_credentials")]))
        .await;
    response.assert_status(400);
    let body: Value = response.json();
    assert_eq!(body["error"], "unsupported_grant_type");
    let preflight = app
        .request(laravel::http::Method::OPTIONS, "/mcp/oauth/token")
        .header("origin", "https://claude.example")
        .await;
    preflight.assert_status(204);
}

async fn deactivate(app: &Application, account: &Account) {
    let id = account.id;
    app.scope(async || {
        let inactive = false;
        laravel::db::query!("UPDATE accounts SET active = {inactive} WHERE id = {id}")
            .update()
            .await
            .unwrap();
    })
    .await;
}

#[laravel::test]
async fn a_deactivated_user_cannot_exchange_a_code_or_refresh() {
    let app = app();
    let client = register(&app).await;
    let (ada, bob) = app
        .scope(async || {
            (
                account("ada@example.com").await,
                account("bob@example.com").await,
            )
        })
        .await;

    // A code granted before the user was deactivated is refused.
    let code = authorized_code(&app, &ada, &client, &[]).await;
    deactivate(&app, &ada).await;
    let refused = exchange(&app, &client, &code, VERIFIER).await;
    refused.assert_status(400);
    assert_eq!(refused.json()["error"], "invalid_grant");

    // A refresh token issued before the user was deactivated is refused, and the
    // connection ends.
    let code = authorized_code(&app, &bob, &client, &[]).await;
    let body = exchange(&app, &client, &code, VERIFIER).await.json();
    let refresh = body["refresh_token"].as_str().unwrap().to_owned();
    deactivate(&app, &bob).await;
    let refreshed = app
        .post("/mcp/oauth/token")
        .header("content-type", "application/x-www-form-urlencoded")
        .body(form(&[
            ("grant_type", "refresh_token"),
            ("refresh_token", &refresh),
            ("client_id", &client),
        ]))
        .await;
    refreshed.assert_status(400);
    assert_eq!(refreshed.json()["error"], "invalid_grant");
    let live = app
        .scope(async || {
            let tenant = String::new();
            laravel::db::query!("SELECT COUNT(*) AS total FROM mcp_tokens WHERE revoked_at IS NULL AND tenant_id = {tenant}")
                .scalar::<i64>()
                .await
                .unwrap()
                .unwrap_or(0)
        })
        .await;
    assert_eq!(live, 0);
}
