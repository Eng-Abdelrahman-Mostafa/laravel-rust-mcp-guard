//! A test application with an MCP server, accounts, a permission table and a set of tools.
//!
//! Tests run on SQLite. When PostgreSQL is reachable (`MCP_TEST_POSTGRES_URL`, or the local server
//! as the current user) the backend tests run on it too, and on MySQL when the `mysql` feature is
//! built and `MCP_TEST_MYSQL_URL` (`mysql://user:password@host:3306`) is set; `MCP_TEST_STRICT=1`
//! turns a skipped backend into a failure.

#![allow(dead_code)]

use std::collections::BTreeMap;
use std::process::Command;
use std::sync::Arc;

use laravel::Application;
use laravel::auth::{Authenticatable, RememberToken};
use laravel::foundation::ApplicationBuilder;
use laravel::hash::PasswordHash;
use laravel::model::{self, create, model};
use laravel::testing::{MakesHttpRequests, TestResponse};
use mcp::{
    CallToolResult, FileInput, FileRules, Json, McpServiceProvider, Prompt, PromptMessage,
    PromptResult, Resource, ResourceContents, Server, Tool, ToolContext, ToolError, ToolResult,
};
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

laravel::db::migrations!(pub fn fixture_migrations = "tests/fixtures/migrations");

pub const MODERN: &str = "2026-07-28";

#[model(table = "accounts")]
#[derive(Authenticatable)]
pub struct Account {
    pub id: i64,
    pub email: String,
    pub name: String,
    #[serde(skip)]
    pub password: PasswordHash,
    #[serde(skip)]
    pub remember_token: Option<RememberToken>,
    pub active: bool,
}

impl mcp::McpUser for Account {
    const MORPH: &'static str = "accounts";

    async fn find_for_mcp(id: &str) -> laravel::Result<Option<Self>> {
        let Ok(id) = id.parse::<i64>() else {
            return Ok(None);
        };
        Account::query().find(id).await
    }

    fn mcp_name(&self) -> String {
        self.name.clone()
    }

    fn mcp_email(&self) -> Option<String> {
        Some(self.email.clone())
    }

    fn mcp_active(&self) -> bool {
        self.active
    }
}

/// An environment variable, `None` when unset or empty.
pub fn env(name: &str) -> Option<String> {
    std::env::var(name).ok().filter(|value| !value.is_empty())
}

fn strict() -> bool {
    env("MCP_TEST_STRICT").is_some_and(|value| value != "0")
}

/// A database the tests run against.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Backend {
    Sqlite,
    Postgres,
    Mysql,
}

fn postgres_server() -> String {
    env("MCP_TEST_POSTGRES_URL").unwrap_or_else(|| {
        let user = env("USER").unwrap_or_else(|| "postgres".into());
        format!("postgres://{user}@127.0.0.1:5432")
    })
}

fn psql(database: &str, sql: &str) -> bool {
    Command::new("psql")
        .arg(format!(
            "{}/{database}",
            postgres_server().trim_end_matches('/')
        ))
        .args(["-v", "ON_ERROR_STOP=1", "-q", "-c", sql])
        .output()
        .is_ok_and(|output| output.status.success())
}

impl Backend {
    /// SQLite, and PostgreSQL when it is reachable.
    pub fn available() -> Vec<Backend> {
        let mut backends = vec![Backend::Sqlite];
        // Without the `postgres` feature there is no driver to test, so strict mode has nothing to
        // insist on; with it, an unreachable server fails a strict run.
        let wanted = cfg!(feature = "postgres") && env("MCP_TEST_SKIP_POSTGRES").is_none();
        if wanted && psql("postgres", "SELECT 1") {
            let _ = psql("postgres", "CREATE DATABASE laravel_rust_mcp_guard_test");
            backends.push(Backend::Postgres);
        } else {
            assert!(
                !(wanted && strict()),
                "MCP_TEST_STRICT is set, but PostgreSQL isn't available"
            );
            eprintln!("PostgreSQL isn't tested");
        }
        if cfg!(feature = "mysql") {
            if env("MCP_TEST_MYSQL_URL").is_some() {
                backends.push(Backend::Mysql);
            } else {
                assert!(
                    !strict(),
                    "MCP_TEST_STRICT is set, but MCP_TEST_MYSQL_URL isn't"
                );
                eprintln!("MCP_TEST_MYSQL_URL isn't set; MySQL isn't tested");
            }
        }
        backends
    }

    /// The backend the single-backend tests run on: SQLite, or the one `MCP_TEST_BACKEND`
    /// (`sqlite`, `postgres` or `mysql`) names, so the whole suite can be run on any database.
    pub fn primary() -> Backend {
        match env("MCP_TEST_BACKEND").as_deref() {
            None | Some("sqlite") => Backend::Sqlite,
            Some("postgres" | "pgsql") => {
                let _ = psql("postgres", "CREATE DATABASE laravel_rust_mcp_guard_test");
                Backend::Postgres
            }
            Some("mysql") => Backend::Mysql,
            Some(other) => panic!("MCP_TEST_BACKEND={other} isn't sqlite, postgres or mysql"),
        }
    }

    fn connection(self) -> &'static str {
        match self {
            Backend::Sqlite => "sqlite",
            Backend::Postgres => "pgsql",
            Backend::Mysql => "mysql",
        }
    }

    fn url(self) -> String {
        match self {
            Backend::Sqlite => {
                let dir = std::env::temp_dir().join("laravel_rust_mcp_guard_tests");
                std::fs::create_dir_all(&dir).expect("a temporary directory");
                format!("sqlite://{}/mcp.sqlite?mode=rwc", dir.display())
            }
            Backend::Postgres => format!(
                "{}/laravel_rust_mcp_guard_test",
                postgres_server().trim_end_matches('/')
            ),
            // The framework creates the database when it is missing.
            Backend::Mysql => format!(
                "{}/laravel_rust_mcp_guard_test",
                env("MCP_TEST_MYSQL_URL")
                    .unwrap_or_default()
                    .trim_end_matches('/')
            ),
        }
    }
}

// ---------------------------------------------------------------- tools

#[derive(Debug, Deserialize, JsonSchema)]
pub struct EchoArgs {
    /// The text to send back.
    pub text: String,
}

/// Send the text back.
#[mcp::tool(group = "util", read_only, core)]
pub async fn echo(args: EchoArgs) -> ToolResult<String> {
    Ok(args.text)
}

/// Who is calling.
#[mcp::tool(name = "who_called", group = "util", read_only)]
pub async fn who(ctx: ToolContext) -> ToolResult<String> {
    let account = ctx
        .user::<Account>()
        .map(|account| account.email.clone())
        .unwrap_or_default();
    Ok(format!("{}|{}", ctx.user_id(), account))
}

/// Say hi.
#[mcp::tool(group = "util", read_only)]
pub async fn hello() -> ToolResult<String> {
    Ok("hi".into())
}

#[derive(Debug, Deserialize, JsonSchema)]
pub struct PostArgs {
    pub id: i64,
}

#[derive(Debug, Serialize, JsonSchema)]
pub struct PostOut {
    pub id: i64,
    pub title: String,
}

/// Read a post.
#[mcp::tool(group = "posts", permission = "posts.view")]
pub async fn get_post(_ctx: ToolContext, args: PostArgs) -> ToolResult<Json<PostOut>> {
    Ok(Json(PostOut {
        id: args.id,
        title: format!("Post {}", args.id),
    }))
}

/// Delete a post for good.
#[mcp::tool(group = "posts", permission = "posts.delete")]
pub async fn delete_post(ctx: ToolContext, args: PostArgs) -> ToolResult<String> {
    record("delete_post", &args.id.to_string()).await?;
    Ok(format!(
        "deleted {} (approval {})",
        args.id,
        ctx.approval_id().unwrap_or("none")
    ))
}

/// Refund an order.
#[mcp::tool(
    group = "billing",
    permission = "billing.refund",
    category = "money",
    writes
)]
pub async fn refund_order(args: PostArgs) -> ToolResult<String> {
    record("refund_order", &args.id.to_string()).await?;
    Ok(format!("refunded {}", args.id))
}

/// Rename a post.
#[mcp::tool(group = "posts", permission = "posts.edit")]
pub async fn update_post(args: PostArgs) -> ToolResult<String> {
    record("update_post", &args.id.to_string()).await?;
    Ok(format!("updated {}", args.id))
}

/// Count slowly, reporting progress, stopping when cancelled.
#[mcp::tool(group = "util", read_only)]
pub async fn count_slowly(ctx: ToolContext, args: CountArgs) -> ToolResult<String> {
    for step in 1..=args.steps {
        ctx.check_cancelled()?;
        ctx.progress(
            f64::from(step),
            Some(f64::from(args.steps)),
            Some("counting"),
        );
        tokio::time::sleep(std::time::Duration::from_millis(args.delay_ms)).await;
    }
    Ok(format!("counted {}", args.steps))
}

#[derive(Debug, Deserialize, JsonSchema)]
pub struct CountArgs {
    pub steps: u32,
    #[serde(default)]
    pub delay_ms: u64,
}

/// Ask for a name, then greet.
#[mcp::tool(group = "util", read_only)]
pub async fn greet(ctx: ToolContext) -> ToolResult<String> {
    let schema = json!({ "type": "object", "properties": { "name": { "type": "string" } }, "required": ["name"] });
    match ctx.elicit("name", "What's your name?", schema)? {
        Some(answer) if answer.accepted() => Ok(format!(
            "Hello, {}!",
            answer
                .content
                .get("name")
                .and_then(Value::as_str)
                .unwrap_or("stranger")
        )),
        Some(_) => Ok("Maybe later.".into()),
        None => Ok("Hello, stranger!".into()),
    }
}

/// Fail with a database error.
#[mcp::tool(group = "util", read_only)]
pub async fn explode() -> ToolResult<String> {
    Err(ToolError::internal(
        "connection refused at 10.0.0.5:5432 password=hunter2",
    ))
}

/// Not registered with discover.
#[mcp::tool(register = false, group = "util", read_only)]
pub async fn hidden() -> ToolResult<String> {
    Ok("hidden".into())
}

#[derive(Debug, Deserialize, JsonSchema)]
pub struct UploadArgs {
    pub file: FileInput,
}

/// Store an avatar image.
#[mcp::tool(group = "files", writes)]
pub async fn set_avatar(ctx: ToolContext, args: UploadArgs) -> ToolResult<Json<Value>> {
    let rules = FileRules::new()
        .max_bytes(1024 * 1024)
        .allow("image/png")
        .allow("image/jpeg");
    let file = ctx.files().receive(&args.file, &rules).await?;
    let path = ctx.files().store(&file, "avatars").await?;
    Ok(Json(
        json!({ "path": path, "mime_type": file.mime_type, "size": file.size() }),
    ))
}

#[derive(Debug, Deserialize, JsonSchema)]
pub struct ExportArgs {
    pub bytes: usize,
}

/// Export a report.
#[mcp::tool(group = "files", read_only)]
pub async fn export_report(ctx: ToolContext, args: ExportArgs) -> ToolResult<mcp::FileOutput> {
    let disk = laravel::storage::default_disk()?;
    let path = format!("{}reports/report.csv", mcp::tenant::storage_prefix());
    disk.put(&path, "id,total\n".repeat(args.bytes / 9 + 1).into_bytes())
        .await?;
    ctx.files().inline_or_link(&path, Some("report.csv")).await
}

/// Record a tool run in `tool_runs`.
pub async fn record(tool: &str, detail: &str) -> laravel::Result<()> {
    laravel::db::query!("INSERT INTO tool_runs (tool, detail) VALUES ({tool}, {detail})")
        .insert()
        .await?;
    Ok(())
}

/// How many times `tool` ran.
pub async fn runs(tool: &str) -> i64 {
    laravel::db::query!("SELECT COUNT(*) AS total FROM tool_runs WHERE tool = {tool}")
        .scalar::<i64>()
        .await
        .unwrap()
        .unwrap_or(0)
}

/// A builder tool with a hand-written schema.
pub fn raw_tool() -> Tool {
    Tool::new("sum_numbers")
        .description("Add numbers.")
        .group("util")
        .read_only()
        .input_schema(json!({
            "type": "object",
            "properties": { "numbers": { "type": "array", "items": { "type": "number" } } },
            "required": ["numbers"],
            "additionalProperties": false
        }))
        .handle_raw(|_ctx, arguments| async move {
            let total: f64 = arguments["numbers"]
                .as_array()
                .into_iter()
                .flatten()
                .filter_map(Value::as_f64)
                .sum();
            Ok(CallToolResult::text(total.to_string()))
        })
}

pub fn resources() -> Vec<Resource> {
    vec![
        Resource::new("app://about", "about")
            .description("About the shop.")
            .mime_type("text/plain")
            .group("util")
            .handle(
                |_ctx: ToolContext, uri: String, _vars: BTreeMap<String, String>| async move {
                    Ok(vec![ResourceContents::text(
                        uri,
                        "text/plain",
                        "A small shop.",
                    )])
                },
            ),
        Resource::template("app://posts/{id}", "post")
            .description("A post.")
            .group("posts")
            .permission("posts.view")
            .complete_values("id", ["1", "2", "10"])
            .handle(
                |_ctx: ToolContext, uri: String, vars: BTreeMap<String, String>| async move {
                    Ok(vec![ResourceContents::text(
                        uri,
                        "text/plain",
                        format!("post {}", vars["id"]),
                    )])
                },
            ),
    ]
}

pub fn prompts() -> Vec<Prompt> {
    vec![
        Prompt::new("summarize")
            .description("Summarize a post.")
            .argument("post", "The post id", true)
            .group("posts")
            .complete_values("post", ["1", "2"])
            .handle(
                |_ctx: ToolContext, arguments: BTreeMap<String, String>| async move {
                    Ok(PromptResult::new(vec![PromptMessage::user(format!(
                        "Summarize post {}",
                        arguments["post"]
                    ))]))
                },
            ),
        Prompt::new("secret_prompt")
            .group("admin")
            .permission("admin.prompts")
            .handle(
                |_ctx: ToolContext, _arguments: BTreeMap<String, String>| async move {
                    Ok(PromptResult::new(vec![PromptMessage::user("secret")]))
                },
            ),
    ]
}

/// The default test server: every discovered tool plus the builder tool, resources and prompts.
pub fn server() -> Server {
    let mut server = Server::new("default")
        .title("Test shop")
        .instructions("Use the tools.")
        .discover()
        .tool(raw_tool());
    for resource in resources() {
        server = server.resource(resource);
    }
    for prompt in prompts() {
        server = server.prompt(prompt);
    }
    server
}

/// A gate backed by the `grants` table.
pub fn table_gate() -> Arc<dyn mcp::PermissionGate> {
    mcp::gate_fn(
        |subject: mcp::PermissionSubject, permission: String| async move {
            let id = subject.id.clone();
            let count = laravel::db::query!(
            "SELECT COUNT(*) AS total FROM grants WHERE user_id = {id} AND permission = {permission}"
        )
        .scalar::<i64>()
        .await?
        .unwrap_or(0);
            Ok(count > 0)
        },
    )
}

/// The application builder on `backend` with `provider`.
pub fn builder_with(backend: Backend, provider: McpServiceProvider<Account>) -> ApplicationBuilder {
    builder_inner(backend, provider, false)
}

/// The application builder with `laravel-rust-tenants` registered too.
#[cfg(feature = "tenancy")]
pub fn tenancy_builder(
    backend: Backend,
    provider: McpServiceProvider<Account>,
) -> ApplicationBuilder {
    builder_inner(backend, provider, true)
}

fn builder_inner(
    backend: Backend,
    provider: McpServiceProvider<Account>,
    tenancy: bool,
) -> ApplicationBuilder {
    let provider = std::sync::Mutex::new(Some(provider));
    let _ = tenancy;
    // `Sqlite` stands for "the default backend" in single-backend tests.
    let backend = if backend == Backend::Sqlite {
        Backend::primary()
    } else {
        backend
    };
    Application::configure()
        .for_testing(env!("CARGO_MANIFEST_DIR"))
        .with_env("DB_CONNECTION", backend.connection())
        .with_env("DATABASE_URL", backend.url())
        .with_env("CACHE_STORE", "memory")
        .with_env("SESSION_DRIVER", "memory")
        .with_env("QUEUE_CONNECTION", "sync")
        .with_env("BROADCAST_CONNECTION", "log")
        .with_providers(move |providers| {
            if let Some(provider) = provider.lock().unwrap().take() {
                providers.add(provider);
            }
            #[cfg(feature = "permission")]
            providers.add(spatie_permission::service_provider::<
                Account,
                spatie_permission::Role,
            >());
            #[cfg(feature = "tenancy")]
            if tenancy {
                providers.add(tenancy::TenancyServiceProvider::new());
            }
        })
        .with_auth(|auth, _| {
            auth.session::<model::Users<Account>>();
        })
        .with_migrations(fixture_migrations())
        .refresh_database()
}

/// The default provider: the test server and the table gate.
pub fn provider() -> McpServiceProvider<Account> {
    McpServiceProvider::<Account>::new()
        .server(server())
        .gate(table_gate())
}

/// The default application on SQLite.
pub fn app() -> Application {
    builder_with(Backend::Sqlite, provider()).create()
}

/// Create an account.
pub async fn account(email: &str) -> Account {
    create!(Account {
        email: email.to_owned(),
        name: email.split('@').next().unwrap_or(email).to_owned(),
        password: laravel::hash::make("secret-password").await.unwrap(),
        active: true,
    })
    .await
    .unwrap()
}

/// Grant `permission` to `account`.
pub async fn grant(account: &Account, permission: &str) {
    let id = account.id.to_string();
    laravel::db::query!("INSERT INTO grants (user_id, permission) VALUES ({id}, {permission})")
        .insert()
        .await
        .unwrap();
}

/// Take `permission` away from `account`.
pub async fn revoke(account: &Account, permission: &str) {
    let id = account.id.to_string();
    laravel::db::query!("DELETE FROM grants WHERE user_id = {id} AND permission = {permission}")
        .update()
        .await
        .unwrap();
}

/// Issue a full-access token for `account`.
pub async fn token(account: &Account) -> String {
    token_with(account, mcp::Scope::Full).await
}

/// Issue a token with `scope`.
pub async fn token_with(account: &Account, scope: mcp::Scope) -> String {
    mcp::TokenStore::issue(mcp::auth::NewToken::manual(
        account.id.to_string(),
        "accounts",
        "test token",
        scope,
        Some(mcp::db::now() + 86_400),
    ))
    .await
    .unwrap()
    .plain
}

/// The `_meta` of a modern request.
pub fn meta(capabilities: Value) -> Value {
    json!({
        "io.modelcontextprotocol/protocolVersion": MODERN,
        "io.modelcontextprotocol/clientCapabilities": capabilities,
        "io.modelcontextprotocol/clientInfo": { "name": "test-client", "version": "1.0" },
    })
}

/// A modern JSON-RPC request body.
pub fn body(id: i64, method: &str, mut params: Value, capabilities: Value) -> Value {
    if !params.is_object() {
        params = json!({});
    }
    let mut existing = params.get("_meta").cloned().unwrap_or_else(|| json!({}));
    for (key, value) in meta(capabilities).as_object().unwrap() {
        existing[key] = value.clone();
    }
    params["_meta"] = existing;
    json!({ "jsonrpc": "2.0", "id": id, "method": method, "params": params })
}

/// Send a modern request with the right headers.
pub async fn rpc(app: &Application, token: &str, method: &str, params: Value) -> TestResponse {
    rpc_with(app, "/mcp", token, method, params, json!({})).await
}

/// Send a modern request to `path` with `capabilities`.
pub async fn rpc_with(
    app: &Application,
    path: &str,
    token: &str,
    method: &str,
    params: Value,
    capabilities: Value,
) -> TestResponse {
    let payload = body(1, method, params, capabilities);
    send(app, path, token, &payload).await
}

/// Post `payload` with headers mirrored from it.
pub async fn send(app: &Application, path: &str, token: &str, payload: &Value) -> TestResponse {
    let method = payload["method"].as_str().unwrap_or_default().to_owned();
    let mut request = app
        .post(path)
        .header("accept", "application/json, text/event-stream")
        .header("content-type", "application/json")
        .header("mcp-protocol-version", MODERN)
        .header("mcp-method", &method)
        .body(payload.to_string());
    if let Some(name) = payload["params"]["name"]
        .as_str()
        .or(payload["params"]["uri"].as_str())
        && matches!(
            method.as_str(),
            "tools/call" | "prompts/get" | "resources/read"
        )
    {
        request = request.header("mcp-name", name);
    }
    if !token.is_empty() {
        request = request.token(token);
    }
    request.await
}

/// Call a tool and return the JSON-RPC result.
pub async fn call(app: &Application, token: &str, tool: &str, arguments: Value) -> Value {
    let response = rpc(
        app,
        token,
        "tools/call",
        json!({ "name": tool, "arguments": arguments }),
    )
    .await;
    response.assert_status(200);
    let json = response.json();
    assert!(json.get("error").is_none(), "unexpected error: {json}");
    json["result"].clone()
}

/// The text of the first content block.
pub fn text(result: &Value) -> String {
    result["content"][0]["text"]
        .as_str()
        .unwrap_or_default()
        .to_owned()
}

/// The SSE `data:` payloads of a response.
pub fn sse_messages(body: &str) -> Vec<Value> {
    body.lines()
        .filter_map(|line| line.strip_prefix("data:"))
        .filter_map(|data| serde_json::from_str(data.trim()).ok())
        .collect()
}
