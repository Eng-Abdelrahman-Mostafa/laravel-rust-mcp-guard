//! Files in (base64, URL, presigned upload) and out (inline or signed, short-lived links).

mod common;

use base64::Engine;
use common::*;
use laravel::Application;
use laravel::testing::MakesHttpRequests;
use mcp::{FetchPolicy, McpServiceProvider, ScanVerdict};
use serde_json::{Value, json};

const PNG: &[u8] = &[
    0x89, b'P', b'N', b'G', 0x0D, 0x0A, 0x1A, 0x0A, 0, 0, 0, 13, b'I', b'H', b'D', b'R', 0, 0, 0,
    1, 0, 0, 0, 1, 8, 6, 0, 0, 0,
];

fn b64(bytes: &[u8]) -> String {
    base64::engine::general_purpose::STANDARD.encode(bytes)
}

struct Setup {
    app: Application,
    token: String,
    _disk: laravel::storage::FakeDisk,
}

async fn setup_with(app: Application) -> Setup {
    let disk = app
        .scope(async || laravel::storage::fake("local").unwrap())
        .await;
    let token = app
        .scope(async || common::token(&account("ada@example.com").await).await)
        .await;
    Setup {
        app,
        token,
        _disk: disk,
    }
}

async fn setup() -> Setup {
    setup_with(app()).await
}

fn path_of(result: &Value) -> String {
    result["structuredContent"]["path"]
        .as_str()
        .unwrap()
        .to_owned()
}

#[laravel::test]
async fn base64_files_are_checked_and_stored() {
    let setup = setup().await;
    let stored = call(
        &setup.app,
        &setup.token,
        "set_avatar",
        json!({ "file": { "base64": b64(PNG), "filename": "../../me.png" } }),
    )
    .await;
    assert_eq!(stored["isError"], false, "{stored}");
    let path = path_of(&stored);
    assert!(path.starts_with("avatars/"), "{path}");
    assert!(
        path.ends_with("-me.png"),
        "the name loses its directories: {path}"
    );
    assert_eq!(stored["structuredContent"]["mime_type"], "image/png");
    let saved = setup
        .app
        .scope(async || laravel::storage::get(&path).await.unwrap())
        .await;
    assert_eq!(saved.as_ref(), PNG);

    // A data: URL works too.
    let data_url = format!("data:image/png;base64,{}", b64(PNG));
    let stored = call(
        &setup.app,
        &setup.token,
        "set_avatar",
        json!({ "file": { "base64": data_url, "filename": "a.png" } }),
    )
    .await;
    assert_eq!(stored["isError"], false, "{stored}");
}

#[laravel::test]
async fn wrong_types_lies_and_oversized_files_are_refused() {
    let setup = setup().await;
    // A PDF isn't accepted.
    let pdf = call(
        &setup.app,
        &setup.token,
        "set_avatar",
        json!({ "file": { "base64": b64(b"%PDF-1.7\n1 0 obj"), "filename": "a.pdf" } }),
    )
    .await;
    assert_eq!(pdf["isError"], true);
    assert!(text(&pdf).contains("application/pdf"), "{}", text(&pdf));

    // An HTML page that claims to be a PNG.
    let lie = call(
        &setup.app,
        &setup.token,
        "set_avatar",
        json!({ "file": { "base64": b64(b"<html><script>x</script>"), "filename": "a.png", "mime_type": "image/png" } }),
    )
    .await;
    assert_eq!(lie["isError"], true);

    // Larger than the tool's 1 MiB.
    let mut big = PNG.to_vec();
    big.resize(1024 * 1024 + 10, 0);
    let large = call(
        &setup.app,
        &setup.token,
        "set_avatar",
        json!({ "file": { "base64": b64(&big), "filename": "a.png" } }),
    )
    .await;
    assert_eq!(large["isError"], true);
    assert!(text(&large).contains("larger than"));

    let empty = call(
        &setup.app,
        &setup.token,
        "set_avatar",
        json!({ "file": { "base64": "", "filename": "a.png" } }),
    )
    .await;
    assert_eq!(empty["isError"], true);

    let garbage = call(
        &setup.app,
        &setup.token,
        "set_avatar",
        json!({ "file": { "base64": "!!!", "filename": "a.png" } }),
    )
    .await;
    assert_eq!(garbage["isError"], true);
}

#[laravel::test]
async fn the_scanner_can_refuse_a_file() {
    let provider = McpServiceProvider::<Account>::new()
        .server(server())
        .gate(table_gate())
        .scanner(mcp::scanner_fn(|file: mcp::ReceivedFile| async move {
            Ok(if file.filename.contains("eicar") {
                ScanVerdict::Infected("EICAR test signature".into())
            } else {
                ScanVerdict::Clean
            })
        }));
    let setup = setup_with(builder_with(Backend::Sqlite, provider).create()).await;
    let refused = call(
        &setup.app,
        &setup.token,
        "set_avatar",
        json!({ "file": { "base64": b64(PNG), "filename": "eicar.png" } }),
    )
    .await;
    assert_eq!(refused["isError"], true);
    assert!(text(&refused).contains("EICAR"));
    let clean = call(
        &setup.app,
        &setup.token,
        "set_avatar",
        json!({ "file": { "base64": b64(PNG), "filename": "clean.png" } }),
    )
    .await;
    assert_eq!(clean["isError"], false);
}

#[laravel::test]
async fn url_inputs_must_be_public_https() {
    let setup = setup().await;
    for url in [
        "http://example.com/a.png",
        "https://127.0.0.1/a.png",
        "https://169.254.169.254/latest/meta-data",
        "https://[::1]/a.png",
        "https://user:pass@example.com/a.png",
        "https://example.com:8443/a.png",
        "file:///etc/passwd",
        "not a url",
    ] {
        let result = call(
            &setup.app,
            &setup.token,
            "set_avatar",
            json!({ "file": { "url": url } }),
        )
        .await;
        assert_eq!(result["isError"], true, "{url} must be refused");
    }
}

async fn serve_once(body: &'static [u8], content_type: &'static str) -> String {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    tokio::spawn(async move {
        if let Ok((mut socket, _)) = listener.accept().await {
            let mut buffer = [0u8; 2048];
            let _ = socket.read(&mut buffer).await;
            let head = format!(
                "HTTP/1.1 200 OK\r\ncontent-type: {content_type}\r\ncontent-length: {}\r\nconnection: close\r\n\r\n",
                body.len()
            );
            let _ = socket.write_all(head.as_bytes()).await;
            let _ = socket.write_all(body).await;
        }
    });
    format!("http://{address}/files/photo.png")
}

#[laravel::test]
async fn url_inputs_are_downloaded_when_the_policy_allows() {
    let provider = McpServiceProvider::<Account>::new()
        .server(server())
        .gate(table_gate())
        .fetch_policy(
            FetchPolicy::default()
                .allow_http(true)
                .allow_private(true)
                .allow_any_port(true),
        );
    let setup = setup_with(builder_with(Backend::Sqlite, provider).create()).await;
    let url = serve_once(PNG, "image/png").await;
    let stored = call(
        &setup.app,
        &setup.token,
        "set_avatar",
        json!({ "file": { "url": url } }),
    )
    .await;
    assert_eq!(stored["isError"], false, "{stored}");
    assert!(path_of(&stored).ends_with("-photo.png"));
}

#[laravel::test]
async fn presigned_uploads() {
    let setup = setup().await;
    let requested = call(
        &setup.app,
        &setup.token,
        "request_upload",
        json!({ "filename": "big.png", "mime_type": "image/png", "size": PNG.len() }),
    )
    .await;
    assert_eq!(requested["isError"], false, "{requested}");
    let upload = requested["structuredContent"].clone();
    let id = upload["upload_id"].as_str().unwrap().to_owned();
    let url = url::Url::parse(upload["url"].as_str().unwrap()).unwrap();
    let path_and_query = format!("{}?{}", url.path(), url.query().unwrap());
    assert_eq!(upload["method"], "PUT");

    // Using it before the bytes arrive.
    let early = call(
        &setup.app,
        &setup.token,
        "set_avatar",
        json!({ "file": { "upload_id": id } }),
    )
    .await;
    assert_eq!(early["isError"], true);
    assert!(text(&early).contains("Nothing was uploaded"));

    // A forged signature.
    let forged = path_and_query.replace("signature=", "signature=00");
    setup
        .app
        .put(&forged)
        .header("content-type", "image/png")
        .body(PNG.to_vec())
        .await
        .assert_status(403);

    let put = setup
        .app
        .put(&path_and_query)
        .header("content-type", "image/png")
        .body(PNG.to_vec())
        .await;
    put.assert_status(200);
    // A second PUT to the same URL.
    let second = setup
        .app
        .put(&path_and_query)
        .header("content-type", "image/png")
        .body(PNG.to_vec())
        .await;
    assert!(
        [404, 409].contains(&second.status().as_u16()),
        "{}",
        second.status()
    );

    // Another user can't use it.
    let eve = setup
        .app
        .scope(async || common::token(&account("eve@example.com").await).await)
        .await;
    let stolen = call(
        &setup.app,
        &eve,
        "set_avatar",
        json!({ "file": { "upload_id": id } }),
    )
    .await;
    assert_eq!(stolen["isError"], true);

    let stored = call(
        &setup.app,
        &setup.token,
        "set_avatar",
        json!({ "file": { "upload_id": id } }),
    )
    .await;
    assert_eq!(stored["isError"], false, "{stored}");
    assert!(path_of(&stored).ends_with("-big.png"));

    let again = call(
        &setup.app,
        &setup.token,
        "set_avatar",
        json!({ "file": { "upload_id": id } }),
    )
    .await;
    assert_eq!(again["isError"], true);
    assert!(text(&again).contains("already used"));
}

#[laravel::test]
async fn presigned_uploads_enforce_size_and_type() {
    let app = builder_with(Backend::Sqlite, provider())
        .with_env("MCP_UPLOAD_MAX_BYTES", "64")
        .create();
    let setup = setup_with(app).await;
    let too_big = call(
        &setup.app,
        &setup.token,
        "request_upload",
        json!({ "filename": "a.bin", "size": 65 }),
    )
    .await;
    assert_eq!(too_big["isError"], true);

    let requested = call(
        &setup.app,
        &setup.token,
        "request_upload",
        json!({ "filename": "a.png" }),
    )
    .await;
    let url = url::Url::parse(requested["structuredContent"]["url"].as_str().unwrap()).unwrap();
    let path_and_query = format!("{}?{}", url.path(), url.query().unwrap());
    setup
        .app
        .put(&path_and_query)
        .body(vec![0u8; 100])
        .await
        .assert_status(413);
}

#[laravel::test]
async fn expired_upload_urls_are_refused() {
    let app = builder_with(Backend::Sqlite, provider())
        .with_env("MCP_UPLOAD_TTL", "1")
        .create();
    let setup = setup_with(app).await;
    let requested = call(
        &setup.app,
        &setup.token,
        "request_upload",
        json!({ "filename": "a.png" }),
    )
    .await;
    let url = url::Url::parse(requested["structuredContent"]["url"].as_str().unwrap()).unwrap();
    let path_and_query = format!("{}?{}", url.path(), url.query().unwrap());
    tokio::time::sleep(std::time::Duration::from_millis(2100)).await;
    let response = setup.app.put(&path_and_query).body(PNG.to_vec()).await;
    assert!(
        [403, 410].contains(&response.status().as_u16()),
        "{}",
        response.status()
    );
}

#[laravel::test]
async fn small_files_come_back_inline_and_large_ones_as_signed_links() {
    let app = builder_with(Backend::Sqlite, provider())
        .with_env("MCP_INLINE_MAX_BYTES", "100")
        .create();
    let setup = setup_with(app).await;
    let small = call(
        &setup.app,
        &setup.token,
        "export_report",
        json!({ "bytes": 10 }),
    )
    .await;
    assert_eq!(small["content"][0]["type"], "resource");
    assert!(
        small["content"][0]["resource"]["text"]
            .as_str()
            .unwrap()
            .starts_with("id,total")
    );

    let large = call(
        &setup.app,
        &setup.token,
        "export_report",
        json!({ "bytes": 5000 }),
    )
    .await;
    let link = &large["content"][0];
    assert_eq!(link["type"], "resource_link");
    assert_eq!(link["name"], "report.csv");
    let uri = url::Url::parse(link["uri"].as_str().unwrap()).unwrap();
    assert_eq!(uri.path(), "/mcp/files/download");
    let path_and_query = format!("{}?{}", uri.path(), uri.query().unwrap());

    let download = setup.app.get(&path_and_query).await;
    download.assert_status(200);
    download.assert_header_contains("content-disposition", "attachment");
    download.assert_header_contains("content-disposition", "report.csv");
    download.assert_header("x-content-type-options", "nosniff");
    download.assert_header_contains("cache-control", "no-store");
    assert!(download.text().starts_with("id,total\n"));
    assert!(download.text().len() >= 5000);

    // A tampered token.
    let tampered = path_and_query.replacen("token=", "token=x", 1);
    setup.app.get(&tampered).await.assert_status(403);
    let missing = setup.app.get("/mcp/files/download").await;
    assert!(
        [403, 404].contains(&missing.status().as_u16()),
        "{}",
        missing.status()
    );
}

#[laravel::test]
async fn download_links_expire() {
    let app = builder_with(Backend::Sqlite, provider())
        .with_env("MCP_INLINE_MAX_BYTES", "0")
        .with_env("MCP_DOWNLOAD_TTL", "1")
        .create();
    let setup = setup_with(app).await;
    let result = call(
        &setup.app,
        &setup.token,
        "export_report",
        json!({ "bytes": 10 }),
    )
    .await;
    let uri = url::Url::parse(result["content"][0]["uri"].as_str().unwrap()).unwrap();
    let path_and_query = format!("{}?{}", uri.path(), uri.query().unwrap());
    tokio::time::sleep(std::time::Duration::from_millis(2100)).await;
    setup.app.get(&path_and_query).await.assert_status(410);
}

#[test]
fn unsafe_paths_are_refused() {
    for bad in [
        "../secrets",
        "/etc/passwd",
        "a/../../b",
        "a\\b",
        "a/./b",
        "a\0b",
        "",
    ] {
        assert!(mcp::files::clean_path(bad).is_err(), "{bad:?}");
    }
    assert_eq!(
        mcp::files::clean_path("reports/2026/a.csv").unwrap(),
        "reports/2026/a.csv"
    );
    assert_eq!(mcp::files::clean_filename("../../etc/passwd"), "passwd");
    assert!(!mcp::files::clean_filename("a\r\nb\".png").contains(['\r', '\n', '"']));
}
