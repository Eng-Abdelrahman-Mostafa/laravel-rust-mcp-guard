<p align="center">
  <img src="https://raw.githubusercontent.com/Eng-Abdelrahman-Mostafa/laravel-rust-mcp-guard/main/assets/cover.png" alt="laravel-rust-mcp-guard cover" width="640">
</p>

# laravel-rust-mcp-guard

[![crates.io](https://img.shields.io/crates/v/laravel-rust-mcp-guard.svg)](https://crates.io/crates/laravel-rust-mcp-guard)
[![docs.rs](https://docs.rs/laravel-rust-mcp-guard/badge.svg)](https://docs.rs/laravel-rust-mcp-guard)
[![CI](https://github.com/Eng-Abdelrahman-Mostafa/laravel-rust-mcp-guard/actions/workflows/ci.yml/badge.svg)](https://github.com/Eng-Abdelrahman-Mostafa/laravel-rust-mcp-guard/actions/workflows/ci.yml)
[![License: MIT](https://img.shields.io/badge/license-MIT-blue.svg)](LICENSE)

## Support

laravel-rust-mcp-guard is free and MIT-licensed. If it saves you time, you can support its development:

<p>
  <a href="https://mostafawave675.gumroad.com/l/egrhig"><img alt="One-time support on Gumroad" src="https://img.shields.io/badge/One--time_support-Pay_what_you_want-ff90e8?style=for-the-badge&logo=gumroad&logoColor=black"></a>
  <a href="https://mostafawave675.gumroad.com/l/rhnodz"><img alt="Monthly sponsorship on Gumroad" src="https://img.shields.io/badge/Monthly_sponsor-From_%245%2Fmonth-ff90e8?style=for-the-badge&logo=gumroad&logoColor=black"></a>
</p>

- [One-time contribution](https://mostafawave675.gumroad.com/l/egrhig): pay what you want.
- [Monthly sponsorship](https://mostafawave675.gumroad.com/l/rhnodz): Supporter $5, Backer $15 or Sponsor $50 a month.

## Overview

An MCP server for [Laravel Rust](https://crates.io/crates/laravel-rust) applications. Expose the
application's own actions to MCP clients with a few lines, and keep every call inside the
application's rules: the user's permissions, an approval step in the application's UI for
dangerous actions, safe file transfer, and an audit log.

- [Install](#install)
- [Quick start](#quick-start)
- [Tools](#tools): the attribute macro, the builder, results, errors, context
- [Resources and prompts](#resources-and-prompts)
- [Servers](#servers): several servers, toolsets, discovery tools
- [Tokens and permissions](#tokens-and-permissions)
- [OAuth 2.1](#oauth-21)
- [The `permission` feature](#the-permission-feature)
- [Dangerous actions and approvals](#dangerous-actions-and-approvals)
- [The in-app inbox](#the-in-app-inbox)
- [Files](#files)
- [Audit log and rate limits](#audit-log-and-rate-limits)
- [Admin API](#admin-api)
- [Tenancy and scopes](#tenancy-and-scopes)
- [Per-tenant settings](#per-tenant-settings)
- [Configuration](#configuration)
- [Pruning](#pruning)
- [Routes](#routes)
- [Coming from PHP](#coming-from-php)
- [Testing this crate](#testing-this-crate)

The crate is named `laravel-rust-mcp-guard`; its library is `mcp`.

Laravel Rust has an official MCP package, [`laravel-rust-mcp`](https://crates.io/crates/laravel-rust-mcp)
(library `laravel_mcp`). It is built on the official `rmcp` SDK, serves tools, resources and
prompts over stdio and stateless Streamable HTTP, and leaves authentication, authorization,
rate limiting and auditing to middleware you write; it also ships generator commands and a test
harness. This crate is a separate, independent package that targets the case where MCP clients
act for the users of a multi-user application over HTTP, so it builds those parts in:
personal access tokens and an OAuth 2.1 authorization server whose tokens are bound to the
issuing user's permissions, approval of dangerous calls by the user inside the application,
an audit log with redaction, and safe file upload and download. It does not offer a stdio
transport. Pick the official crate for local agents or when you want to assemble the security
layer yourself; pick this one when you want that layer ready-made.

- **Protocol.** Streamable HTTP on one endpoint. MCP `2026-07-28` (stateless: the version and the
  client's capabilities travel in `_meta` on every request, `Mcp-Method`/`Mcp-Name` headers are
  checked against the body) and the session-based `2025-11-25`, `2025-06-18` and `2025-03-26`.
  Tools, resources, resource templates, prompts, completion, progress, cancellation, elicitation
  (form and URL), multi round-trip requests and the tasks extension.
- **Low friction.** `#[mcp::tool]` on an `async fn` is a tool: the doc comment is its description,
  the argument type is its input schema, the return type is its output schema. One provider line
  mounts everything.
- **Tokens bound to the user.** A token gets the issuer's permissions and never more: a scope can
  only narrow them, and the user's permissions are checked again on every call, so removing a role
  takes effect at once.
- **Dangerous actions wait for the user.** A destructive, money, bulk, messaging or access call does
  not run. It becomes a pending approval, the user is told in the application (inbox row,
  broadcast, and any channel you add), and after they approve it runs on the server exactly once.
- **Files done carefully.** Size limits before decoding, MIME types sniffed from the bytes, an
  SSRF-safe URL fetcher, presigned uploads, a virus-scan hook, signed short-lived download links,
  path traversal refused, per-tenant folders.
- **Accountable.** Every call is audited, refusals included, with secrets redacted. Per-token
  rate limits, an admin API, a daily prune.

## Install

```toml
[dependencies]
laravel-rust = "0.3"
laravel-rust-mcp-guard = "0.1"
schemars = "1"
serde = { version = "1", features = ["derive"] }
```

The library is named `mcp`, so code writes `mcp::...` and `#[mcp::tool]` with the line above.
To make the dependency key match, rename it: `mcp = { package = "laravel-rust-mcp-guard", version = "0.1" }`.

Using the `permission` feature? See [the `permission` feature](#the-permission-feature) for a
one-time `cargo update` that keeps a single copy of the framework.

Features:

| Feature | Default | What it adds |
| --- | --- | --- |
| `postgres` | yes | PostgreSQL support in the framework |
| `mysql` | | MySQL support |
| `sqlite` | | SQLite support |
| `permission` | | `SpatieGate`: permissions from `spatie-laravel-permission` 0.1.5 |
| `tenancy` | | Tenant-aware servers with `laravel-rust-tenants` 0.4 |

The package's migrations are registered by the provider and run with the application's own
(`cargo run -- migrate`).

## Quick start

1. Let the user model log in to MCP:

```rust,no_run
# #[laravel::model::model(table = "users")] #[derive(laravel::auth::Authenticatable)] struct User { id: i64, name: String, #[serde(skip)] password: laravel::hash::PasswordHash, #[serde(skip)] remember_token: Option<laravel::auth::RememberToken>, banned: bool, is_admin: bool }
impl mcp::McpUser for User {
    const MORPH: &'static str = "users"; // spatie's model_type

    async fn find_for_mcp(id: &str) -> laravel::Result<Option<Self>> {
        match id.parse::<i64>() {
            Ok(id) => User::query().find(id).await,
            Err(_) => Ok(None),
        }
    }

    fn mcp_name(&self) -> String {
        self.name.clone()
    }

    fn mcp_active(&self) -> bool {
        !self.banned // tokens of a banned user stop working at once
    }
}
# fn main() {}
```

2. Write tools:

```rust,no_run
use mcp::{Json, ToolContext, ToolError, ToolResult};

#[derive(serde::Deserialize, schemars::JsonSchema)]
struct PostId {
    /// The post to delete.
    id: i64,
}

/// Delete a post for good.
#[mcp::tool(group = "posts", permission = "posts.delete")]
async fn delete_post(args: PostId) -> ToolResult<String> {
    let id = args.id;
    let deleted = laravel::db::query!("DELETE FROM posts WHERE id = {id}").update().await?;
    if deleted == 0 {
        return Err(ToolError::not_found("No such post."));
    }
    Ok(format!("Deleted post {id}."))
}
# fn main() {}
```

3. Add the provider:

```rust,no_run
# #[laravel::model::model(table = "users")] #[derive(laravel::auth::Authenticatable)] struct User { id: i64, name: String, #[serde(skip)] password: laravel::hash::PasswordHash, #[serde(skip)] remember_token: Option<laravel::auth::RememberToken>, banned: bool, is_admin: bool }
# impl mcp::McpUser for User { const MORPH: &'static str = "users"; async fn find_for_mcp(_: &str) -> laravel::Result<Option<Self>> { Ok(None) } fn mcp_name(&self) -> String { self.name.clone() } }
# use laravel::Application;
# fn main() -> std::process::ExitCode {
Application::configure()
    .with_providers(|providers| {
        providers.add(
            mcp::McpServiceProvider::<User>::new()
                .server(mcp::Server::new("default").title("Blog").discover())
                .spatie("web"), // with the `permission` feature; or .gate(mcp::gate_fn(..))
        );
    })
    // ...
    .run()
# }
```

That's all. The application now serves MCP at `/mcp`. A user creates a token in the application
(`POST /mcp/tokens`) or connects a client with OAuth (the client discovers
`/.well-known/oauth-protected-resource/mcp` on its own). `delete_post` is destructive by its name,
so a call to it waits for the user's approval in the application.

A complete runnable application is in [`examples/blog`](examples/blog/main.rs):

```text
export DB_CONNECTION=sqlite DATABASE_URL="sqlite://blog.sqlite?mode=rwc" APP_KEY=base64:...
cargo run --example blog --no-default-features --features sqlite -- migrate
cargo run --example blog --no-default-features --features sqlite
```

## Tools

### The attribute macro

```rust,no_run
# use mcp::{ToolContext, ToolResult};
# #[derive(serde::Serialize, schemars::JsonSchema)] struct PostList {}
# #[derive(serde::Deserialize, schemars::JsonSchema)] struct Import {}
/// List the newest posts.
#[mcp::tool(group = "posts", permission = "posts.view", read_only)]
async fn list_posts() -> ToolResult<mcp::Json<PostList>> { todo!() }

/// Import posts from a CSV file.
#[mcp::tool(group = "posts", permission = "posts.create", category = "bulk")]
async fn import_posts(ctx: ToolContext, args: Import) -> ToolResult<String> { todo!() }
# fn main() {}
```

The function may take a `ToolContext`, an argument struct (`Deserialize + JsonSchema`), both, or
neither. Doc comments become the description; field doc comments become the schema's property
descriptions. `Server::discover()` collects every tool the macro registered for that server.

| Attribute | Meaning |
| --- | --- |
| `name = "..."` | Tool name (default: the function name) |
| `server = "..."` | Register with this server (default: `"default"`) |
| `title = "..."` | Display title |
| `group = "..."` | Group, for scopes and `list_available_tools` (default: `general`) |
| `permission = "..."` / `permissions = [...]` | Required permissions, all of them |
| `read_only` / `writes` | Access level (default: derived from the name: `get_`, `list_`, `search_`... read) |
| `category = "..."` / `categories = [...]` | `destructive`, `money`, `bulk`, `messaging`, `access`, `external` |
| `dangerous` | Always needs approval |
| `approval = "always" \| "never" \| "policy"` | Override the server's policy for this tool |
| `toolset = "..."`, `core` | Toolsets that include it |
| `destructive`, `idempotent`, `open_world` (`= bool`) | Explicit hints (otherwise derived) |
| `rate_limit = 10` | Calls per minute per token for this tool |
| `register = false` | Don't register; call the generated `<fn>_tool()` yourself |

### The builder

Expose an existing service without the macro:

```rust,no_run
# use mcp::ToolContext;
# #[derive(serde::Deserialize, schemars::JsonSchema)] struct RefundArgs { order_id: i64 }
# #[derive(serde::Serialize, schemars::JsonSchema)] struct Refund {}
# struct OrderService;
# impl OrderService { async fn refund(_: i64, _: &str) -> laravel::Result<Refund> { Ok(Refund {}) } }
# fn demo() -> mcp::Server {
let refund = mcp::Tool::new("refund_order")
    .description("Refund an order in full.")
    .group("orders")
    .permission("orders.refund")
    .category(mcp::Category::Money)
    .handle(|ctx: ToolContext, args: RefundArgs| async move {
        let refund = OrderService::refund(args.order_id, ctx.user_id()).await?;
        Ok(mcp::Json(refund))
    });

mcp::Server::new("default").tool(refund)
# }
# fn main() {}
```

`handle_raw` takes the arguments as a `serde_json::Value` with an explicit `input_schema`.

### Results and errors

A handler returns `ToolResult<R>` where `R` is a `String`, `&'static str`, `serde_json::Value`,
`mcp::Json<T>` (adds `outputSchema` and `structuredContent`), `CallToolResult` (any content),
`FileOutput`, or `()`. Errors:

| `ToolError` | The model sees |
| --- | --- |
| `invalid(msg)` | The message, as a tool error to correct the arguments |
| `not_found(msg)` | The message |
| `denied(msg)` | The message; audited as `denied` |
| `message(msg)` | The message |
| `internal(err)` / `?` on any error | "The action failed because of an internal error (reference ABCD2345)". The full error goes only to the application log. |

Results larger than `MCP_MAX_RESULT_BYTES` become a tool error asking the model to narrow the call.

### The context

```rust,no_run
# use mcp::{ToolContext, ToolResult};
# struct User;
# #[derive(serde::Deserialize, schemars::JsonSchema)] struct Args {}
async fn export(ctx: ToolContext, args: Args) -> ToolResult<String> {
#   let schema = serde_json::json!({ "type": "object" });
    ctx.user_id();                         // the caller
    ctx.user::<User>();                    // the loaded user
    ctx.can("reports.export").await?;      // a permission check
    ctx.progress(0.5, Some(1.0), Some("half way"));
    ctx.check_cancelled()?;                // the client went away
    // Ask the user (form elicitation, through multi round-trip requests):
    if let Some(answer) = ctx.elicit("format", "Which format?", schema)? { /* ... */ }
    Ok("done".into())
}
# fn main() {}
```

## Resources and prompts

```rust,no_run
# use std::collections::BTreeMap;
# use mcp::ToolContext;
# #[laravel::model::model(table = "posts")] struct Post { id: i64, body: String }
# fn demo() {
mcp::Resource::template("app://posts/{id}", "post")
    .description("A post.")
    .group("posts")
    .permission("posts.view")
    .complete_values("id", ["1", "2", "10"])
    .handle(|_ctx: ToolContext, uri: String, vars: BTreeMap<String, String>| async move {
        let id: i64 = vars["id"].parse().map_err(|_| mcp::ToolError::not_found("No such post."))?;
        let post = Post::query().find(id).await?.ok_or_else(|| mcp::ToolError::not_found("No such post."))?;
        Ok(vec![mcp::ResourceContents::text(uri, "text/markdown", post.body)])
    });

mcp::Prompt::new("summarize")
    .description("Summarize a post.")
    .argument("post", "The post id", true)
    .handle(|_ctx: ToolContext, args: BTreeMap<String, String>| async move {
        Ok(mcp::PromptResult::new(vec![mcp::PromptMessage::user(format!(
            "Summarize post {}", args["post"]
        ))]))
    });
# }
# fn main() {}
```

Resources and prompts follow the same permission and scope rules as tools; the lists show only
what the caller may use.

## Servers

```rust,no_run
# #[laravel::model::model(table = "users")] #[derive(laravel::auth::Authenticatable)] struct User { id: i64, name: String, #[serde(skip)] password: laravel::hash::PasswordHash, #[serde(skip)] remember_token: Option<laravel::auth::RememberToken>, banned: bool, is_admin: bool }
# impl mcp::McpUser for User { const MORPH: &'static str = "users"; async fn find_for_mcp(_: &str) -> laravel::Result<Option<Self>> { Ok(None) } fn mcp_name(&self) -> String { self.name.clone() } }
# use mcp::{McpServiceProvider, Server};
# fn demo(ticket_tool: mcp::Tool) -> McpServiceProvider<User> {
McpServiceProvider::<User>::new()
    .server(Server::new("default").title("Shop").instructions("Call whoami first.").discover())
    .server(Server::new("support").path("/mcp/support").tool(ticket_tool))
# }
# fn main() {}
```

- A server's tools are sorted once at boot; `tools/list` is paginated with a signed cursor.
- `?toolset=core` (or `X-MCP-Toolset: core`) trims `tools/list` to that toolset.
- Built-in tools: `list_available_tools` (groups, search, full definitions), `call_tool` and
  `get_tool_result` (for clients that only call listed tools), `get_approval_status`,
  `request_upload`, `whoami`. Remove them with `without_meta_tools()`. They count against the
  inner tool's rate limit and permissions.
- A path ending in one of the package's route names (`approvals`, `tokens`, `files`...) or a
  duplicate tool name fails the application's boot with the reason.

## Tokens and permissions

A logged-in user issues tokens from the application:

```http
POST /mcp/tokens
{ "name": "Desktop client", "expires_in_days": 30,
  "scope": { "mode": "limited", "permissions": ["posts.view"], "groups": { "orders": "read" } } }
```

`{ "mode": "full" }` means "everything I may do now, and later only what I may do then". A limited
scope can only list permissions the user holds when issuing it. The response is the only time the
token is shown; it is stored as a SHA-256 hash.

On every request the token's user is loaded again (`mcp_active()` must be true) and a tool runs
only when the token's scope covers it **and** the gate says the user holds every permission the
tool requires. `tools/list`, `resources/list`, `prompts/list` and `list_available_tools` apply the
same checks, so a client never sees what it can't call.

Without the `permission` feature, give any gate:

```rust,no_run
# #[laravel::model::model(table = "users")] #[derive(laravel::auth::Authenticatable)] struct User { id: i64, name: String, #[serde(skip)] password: laravel::hash::PasswordHash, #[serde(skip)] remember_token: Option<laravel::auth::RememberToken>, banned: bool, is_admin: bool }
# impl mcp::McpUser for User { const MORPH: &'static str = "users"; async fn find_for_mcp(_: &str) -> laravel::Result<Option<Self>> { Ok(None) } fn mcp_name(&self) -> String { self.name.clone() } }
# fn demo() -> mcp::McpServiceProvider<User> { mcp::McpServiceProvider::<User>::new()
.gate(mcp::gate_fn(|subject: mcp::PermissionSubject, permission: String| async move {
    let user = User::query().find(subject.id.parse::<i64>()?).await?;
    Ok(user.is_some_and(|user| user.is_admin || permission.starts_with("posts.")))
}))
# }
# fn main() {}
```

Without a gate, a tool that requires a permission is refused. Expired, revoked and other-tenant
tokens get 401 with `WWW-Authenticate: Bearer resource_metadata="...", scope="mcp"`.

## OAuth 2.1

Clients that support MCP authorization connect without a token being pasted:

- `/.well-known/oauth-protected-resource{path}` (RFC 9728) and
  `/.well-known/oauth-authorization-server{path}` (RFC 8414).
- Client ID Metadata Documents (an HTTPS `client_id`, fetched through the SSRF-safe fetcher) and
  Dynamic Client Registration (RFC 7591, public clients, at most 5 redirect URIs: HTTPS, loopback
  HTTP, or a reverse-domain app scheme).
- `GET /mcp/oauth/authorize` shows a consent page to the logged-in user (or redirects to
  `MCP_LOGIN_URL`); the user may narrow the scope and the lifetime. PKCE S256 is required.
- `POST /mcp/oauth/token`: single-use codes (a replay revokes what the code issued), the
  `resource` parameter bound to the token, refresh-token rotation (reuse of an old refresh token
  revokes the family), and the user re-checked at every exchange.
- `POST /mcp/oauth/revoke` (RFC 7009). OAuth tokens are listed with the user's other tokens as
  connected apps.

## The `permission` feature

```toml
laravel-rust-mcp-guard = { version = "0.1", features = ["permission"] }
```

With the `permission` feature, run this once after adding the dependency:

```sh
cargo update -p laravel-rust@0.4.0 --precise 0.3.0
```

`spatie-laravel-permission` accepts any `laravel-rust` from 0.3 to 1.0, so in a new application
cargo also resolves a second copy of the framework (0.4) next to the 0.3 this crate uses, and that
copy doesn't compile without a database driver. The command collapses them into one; it's only
needed until the lockfile has a single `laravel-rust`.

```rust,no_run
# #[laravel::model::model(table = "users")] #[derive(laravel::auth::Authenticatable)] struct User { id: i64, name: String, #[serde(skip)] password: laravel::hash::PasswordHash, #[serde(skip)] remember_token: Option<laravel::auth::RememberToken>, banned: bool, is_admin: bool }
# impl mcp::McpUser for User { const MORPH: &'static str = "users"; async fn find_for_mcp(_: &str) -> laravel::Result<Option<Self>> { Ok(None) } fn mcp_name(&self) -> String { self.name.clone() } }
# use std::sync::Arc;
# use mcp::McpServiceProvider;
# use spatie_permission::Role;
# fn demo() -> McpServiceProvider<User> {
McpServiceProvider::<User>::new().spatie("web");
// or, with a team resolver or another role model:
McpServiceProvider::<User>::new().gate(Arc::new(mcp::SpatieGate::<Role>::new("web")))
# }
# fn main() {}
```

`SpatieGate` asks `spatie-laravel-permission` whether the user (by `McpUser::MORPH` and id) holds
each permission, through roles or directly, at call time. Revoking a role or permission takes
effect on the next call, for every token the user has.

The gate reads the permission registrar from the container, so register spatie's provider too and
create its tables (in each tenant's migrations when users live in tenant databases). The crate
re-exports the exact `spatie-laravel-permission` it is built with as `mcp::spatie_permission`, so
the types always match:

```rust,no_run
# #[laravel::model::model(table = "users")] #[derive(laravel::auth::Authenticatable)] struct User { id: i64, name: String, #[serde(skip)] password: laravel::hash::PasswordHash, #[serde(skip)] remember_token: Option<laravel::auth::RememberToken> }
# impl mcp::McpUser for User { const MORPH: &'static str = "users"; async fn find_for_mcp(_: &str) -> laravel::Result<Option<Self>> { Ok(None) } fn mcp_name(&self) -> String { self.name.clone() } }
use mcp::spatie_permission::{self, Role};

# fn demo() {
laravel::Application::configure().with_providers(|providers| {
    providers.add(spatie_permission::service_provider::<User, Role>());
    providers.add(mcp::McpServiceProvider::<User>::new().spatie("web"));
});
# }
// In a migration: spatie_permission::migrate(tx).await
# fn main() {}
```

Without spatie's provider the gate can't resolve the registrar, so every permission check returns
an error: nothing that needs a permission runs (it fails closed), but the client sees an error
rather than a "you don't have permission" result.

## Dangerous actions and approvals

A call needs approval when the tool is marked `dangerous`, its hints say it's destructive
(`delete_`, `remove_`, `destroy_`... names, or `destructive`), or it's in one of the server's
approval categories (by default `destructive`, `money`, `bulk`, `messaging`, `access`):

```rust,no_run
# use mcp::{Category, Server};
# fn demo() -> Server {
Server::new("default")
    .approval_mode(mcp::ApprovalMode::Approval)        // the default
    .approval_categories([Category::Money, Category::Destructive])
    .approve_when(|tool, args| tool.name() == "transfer" && args["amount"].as_f64() > Some(1000.0))
# }
# fn main() {}
```

What happens on such a call:

1. The handler doesn't run. The arguments are canonicalized, encrypted with the application key
   and hashed; a pending approval is stored with an HMAC over who, what and until when
   (`MCP_APPROVAL_TTL`, 15 minutes by default).
2. The user is told: a row in the in-app inbox (`GET /mcp/notifications`), a broadcast
   `mcp.approval.requested` on the private channel `mcp.approvals.{user_id}`, and your notifier:

   ```rust,no_run
   # #[laravel::model::model(table = "users")] #[derive(laravel::auth::Authenticatable)] struct User { id: i64, name: String, #[serde(skip)] password: laravel::hash::PasswordHash, #[serde(skip)] remember_token: Option<laravel::auth::RememberToken>, banned: bool, is_admin: bool }
   # impl mcp::McpUser for User { const MORPH: &'static str = "users"; async fn find_for_mcp(_: &str) -> laravel::Result<Option<Self>> { Ok(None) } fn mcp_name(&self) -> String { self.name.clone() } }
   # fn demo() -> mcp::McpServiceProvider<User> { mcp::McpServiceProvider::<User>::new()
   .notifier(mcp::notifier_fn(|approval: mcp::Approval, url: String| async move {
       // Mail, SMS, a push notification...
       tracing::info!(approval = %approval.id, %url, "an action waits for approval");
       Ok(())
   }))
   # }
   # fn main() {}
   ```

3. The client is told, by what it supports: a task (`io.modelcontextprotocol/tasks`), a URL
   elicitation to the approval page, or a `pending_approval` result telling the model to poll
   `get_approval_status`.
4. The user approves or rejects in the application: `POST /mcp/approvals/{id}/approve` or
   `/reject` (session auth; an MCP token can never approve). The package's own page at
   `/mcp/approvals/{id}` works out of the box; point `MCP_APPROVAL_URL` at your own UI instead.
5. On approval the call runs on the server **exactly once** (an atomic claim), after checking
   the HMAC and the argument hash, that the token is still valid, that the user still holds the
   permissions, and in the original tenant. The result is stored for the task, the poll tool and
   the UI. Rejected and expired approvals never run (approving an expired one gets 410).

Other modes:

- `ApprovalMode::ConfirmFlag`: covered tools get a `confirm` argument and refuse without
  `confirm: true`, telling the model to ask the user in the chat first. Simpler, but it trusts
  the model.
- `ApprovalMode::Off`: nothing needs approval.
- Per tool: `approval = "always"` or `"never"`.

With `MCP_APPROVE_PERMISSION=approvals.manage`, users holding that permission may decide other
users' approvals.

## The in-app inbox

Approvals land in the `mcp_notifications` table that `GET /mcp/notifications` reads (and
`POST /mcp/notifications/read` marks). Put the application's own notifications in the same inbox
with the `Inbox` channel:

```rust,no_run
# #[laravel::model::model(table = "users")] #[derive(laravel::auth::Authenticatable)] struct User { id: i64, name: String, #[serde(skip)] password: laravel::hash::PasswordHash, #[serde(skip)] remember_token: Option<laravel::auth::RememberToken>, banned: bool, is_admin: bool }
# impl mcp::McpUser for User { const MORPH: &'static str = "users"; async fn find_for_mcp(_: &str) -> laravel::Result<Option<Self>> { Ok(None) } fn mcp_name(&self) -> String { self.name.clone() } }
# struct ReportReady { id: i64 }
use laravel::notification;
use laravel::notification::Receives;
use mcp::notify::{Inbox, InboxMessage, InboxRoute};

impl Receives<Inbox> for User {
    fn route(&self) -> Option<InboxRoute> {
        Some(InboxRoute::of(self))
    }
}

#[notification]
impl ReportReady {
    #[via(Inbox)]
    fn inbox(&self, _user: &User) -> InboxMessage {
        InboxMessage::new("report.ready", serde_json::json!({ "report": self.id }))
    }
}

# async fn demo(user: User) -> laravel::Result<()> {
notification::to(&user).send(ReportReady { id: 7 }).await?;
# Ok(())
# }
# fn main() {}
```

## Files

### Receiving

A `FileInput` argument accepts any of:

```json
{ "base64": "iVBORw0...", "filename": "avatar.png", "mime_type": "image/png" }
{ "base64": "data:image/png;base64,iVBORw0..." }
{ "url": "https://example.com/avatar.png" }
{ "upload_id": "0193..." }
```

```rust,no_run
# use serde::Deserialize;
# use schemars::JsonSchema;
# use mcp::{ToolContext, ToolResult};
#[derive(Deserialize, JsonSchema)]
struct Avatar { file: mcp::FileInput }

#[mcp::tool(group = "profile", writes)]
async fn set_avatar(ctx: ToolContext, args: Avatar) -> ToolResult<String> {
    let rules = mcp::FileRules::new().max_bytes(1024 * 1024).allow("image/png").allow("image/jpeg");
    let file = ctx.files().receive(&args.file, &rules).await?;
    let path = ctx.files().store(&file, "avatars").await?;
    Ok(path)
}
# fn main() {}
```

`receive` returns verified bytes:

- the size is checked from the base64 length before decoding, and again after;
- the type is sniffed from the bytes and must be on the allow-list and agree with the declared
  type; SVG and HTML are refused unless allowed explicitly;
- URLs go through the SSRF-safe fetcher: `https` only, ports 443/80, every resolved address must
  be public (private, loopback, link-local, CGNAT, multicast, IPv4-mapped and NAT64 ranges
  refused), the connection is pinned to the checked address, no redirects, timeouts, and a
  streamed body capped at the limit;
- the scanner hook runs on every file:

  ```rust,no_run
  # #[laravel::model::model(table = "users")] #[derive(laravel::auth::Authenticatable)] struct User { id: i64, name: String, #[serde(skip)] password: laravel::hash::PasswordHash, #[serde(skip)] remember_token: Option<laravel::auth::RememberToken>, banned: bool, is_admin: bool }
  # impl mcp::McpUser for User { const MORPH: &'static str = "users"; async fn find_for_mcp(_: &str) -> laravel::Result<Option<Self>> { Ok(None) } fn mcp_name(&self) -> String { self.name.clone() } }
  # mod clamav { pub async fn scan(_: &[u8]) -> laravel::Result<Option<String>> { Ok(None) } }
  # fn demo() -> mcp::McpServiceProvider<User> { mcp::McpServiceProvider::<User>::new()
  .scanner(mcp::scanner_fn(|file: mcp::ReceivedFile| async move {
      clamav::scan(&file.bytes).await.map(|found| match found {
          Some(name) => mcp::ScanVerdict::Infected(name),
          None => mcp::ScanVerdict::Clean,
      })
  }))
  # }
  # fn main() {}
  ```

Large files skip the model's context: the built-in `request_upload` tool returns a short-lived
signed `PUT` URL (size and type limits enforced by the upload route, one upload per URL); the
client uploads there and passes `{ "upload_id": ... }` to the tool. An upload is bound to the user
and tenant, used once, and expires.

### Sending

```rust,no_run
# use mcp::{ToolContext, ToolResult};
#[mcp::tool(group = "posts", read_only)]
async fn export_posts(ctx: ToolContext) -> ToolResult<mcp::FileOutput> {
#   let csv = String::from("id,title\n");
    let path = format!("{}exports/posts.csv", mcp::tenant::storage_prefix());
    laravel::storage::default_disk()?.put(&path, csv.into_bytes()).await?;
    ctx.files().inline_or_link(&path, Some("posts.csv")).await
}
# fn main() {}
```

Files under `MCP_INLINE_MAX_BYTES` come back inline (text or image content); larger ones as a
`resource_link` to `/mcp/files/download?token=...`, a sealed token that expires after
`MCP_DOWNLOAD_TTL` (5 minutes), works only in its tenant, and streams the file with `no-store`,
`nosniff` and a sandbox CSP. `ctx.files().download(path, name)` always returns a link.

Paths and names are normalized; `..`, absolute paths, backslashes, NUL and control characters are
refused. Under `tenancy` every path lives under `tenants/{id}/`.

## Audit log and rate limits

Every `tools/call`, `resources/read` and `prompts/get` writes an `mcp_tool_calls` row: user, token,
tool, redacted arguments and result, status (`ok`, `error`, `denied`, `invalid`, `rate_limited`,
`needs_confirmation`, `input_required`, `pending_approval`, `approval_result`, `rejected`,
`expired`), duration, client, IP, tenant. Redaction drops values under keys such as `password`,
`token`, `secret`, `api_key`, `iban`, `card_number` (add your own with `MCP_REDACT_KEYS`), clips
long strings and lists, and drops base64 blobs. Audit writes never fail a call.

Connections (client name and version, protocol, token, user, IP, call count, last tool) are kept in
`mcp_connections`.

Rate limits run on the application's cache: `MCP_RATE_LIMIT` calls per minute per token (all
tools), `rate_limit = N` per tool, and `MCP_IP_RATE_LIMIT` per IP for unauthenticated requests.

## Admin API

All in the `web` group with the session user. A user sees their own; a user with
`MCP_MANAGE_PERMISSION` (`mcp.manage`) sees everyone's and may revoke any token.

| Method | Path | |
| --- | --- | --- |
| GET | `/mcp/tokens` | Tokens (`?scope=all` for everyone's), manual and OAuth |
| POST | `/mcp/tokens` | Issue a token |
| DELETE | `/mcp/tokens/{id}` | Revoke |
| GET | `/mcp/catalogue` | Groups, read/write tools, permissions, which ones the user holds |
| GET | `/mcp/admin/connections` | `active`, `token_id`, `client`, `page`, `per_page` |
| GET | `/mcp/admin/activity` | `status`, `tool`, `token_id`, `user_id`, `problems`, `from`, `to`, `search`, `page`, `per_page`; 422 on bad input |
| GET | `/mcp/admin/activity/{id}` | One call with its payloads |
| GET | `/mcp/admin/summary?days=7` | Totals, statuses, top tools and users, calls per day |
| GET | `/mcp/approvals` | My approvals (`?status=pending`) |
| GET | `/mcp/approvals/{id}` | One approval (JSON, or the HTML page for a browser) |
| POST | `/mcp/approvals/{id}/approve`, `/reject` | Decide |
| GET | `/mcp/notifications` | The inbox |
| POST | `/mcp/notifications/read` | Mark read |

## Tenancy and scopes

```toml
laravel-rust-mcp-guard = { version = "0.1", features = ["tenancy"] }
```

The package works for the central application, for tenants, or both at once. Every row carries
its owner in `tenant_id` (`''` for the central application), and every query filters on it.

```rust,no_run
# #[laravel::model::model(table = "users")] #[derive(laravel::auth::Authenticatable)] struct User { id: i64, name: String, #[serde(skip)] password: laravel::hash::PasswordHash, #[serde(skip)] remember_token: Option<laravel::auth::RememberToken>, banned: bool, is_admin: bool }
# impl mcp::McpUser for User { const MORPH: &'static str = "users"; async fn find_for_mcp(_: &str) -> laravel::Result<Option<Self>> { Ok(None) } fn mcp_name(&self) -> String { self.name.clone() } }
# use mcp::{McpServiceProvider, Server};
# fn demo() -> McpServiceProvider<User> {
use mcp::scope::Scope;
use tenancy::middleware::InitializeTenancy;

McpServiceProvider::<User>::new()
    // Each tenant's assistant, on the tenant's own domain.
    .server(Server::new("default").discover().tenant_only())
    // The platform's assistant, on a central domain only.
    .server(Server::new("platform").path("/mcp/platform").scope(Scope::Central))
    .middleware(InitializeTenancy::new().universal())         // the endpoint, OAuth, files
    .console_middleware(InitializeTenancy::new().universal()) // approvals, tokens, admin
# }
# fn main() {}
```

`Server::scope` says whose requests a server answers; others get 404:

| Scope | Answers |
| --- | --- |
| `Scope::Current` (default) | every context, each request working on its own owner's rows |
| `Scope::Central` | central domains only (same as `.central_only()`) |
| `Scope::tenant("acme")` | that one tenant only |

`.tenant_only()` (any tenant, not central) and `.central_only()` keep working. A token minted for
one owner gets 401 for another. Approvals run in the tenant that asked. Download links don't work
on another tenant's domain. Files live under `tenants/{id}/`. `mcp::tenant::spawn(future)` keeps
the tenant in background work.

`mcp::scope::Scope` (`Current`, `Central`, `Tenant(id)`) is the owner scope. `mcp::Scope` at the
crate root is still what a *token* may reach (`Full` or `Limited`); the names are kept for
compatibility. `mcp::Owner` is the owner a scope resolves to (`Central` or `Tenant(id)`).

### Where the rows live

`MCP_STORAGE` chooses (`McpConfig::storage`, `mcp::Storage`):

| `MCP_STORAGE` | Rows | Migrations |
| --- | --- | --- |
| `central` (default) | every owner's rows in the central database, on the `Tenancy` service's central connection | central only (the provider registers them) |
| `scoped` | each owner's rows on its own connection: a tenant's in its database, the central application's centrally | `mcp::migrations::tenant()` in each tenant's migrations too |

With one shared database (`TENANCY_ISOLATION=none`) both modes store everything in that database.
With a database per tenant, `scoped` keeps a tenant's tokens, audit rows and approvals in its own
database:

```rust,no_run
# fn demo() -> tenancy::TenancyServiceProvider {
tenancy::TenancyServiceProvider::new().bootstrappers(|builder| {
    builder
        .default_bootstrappers()
        .tenant_migrations(mcp::migrations::tenant())
})
# }
# fn main() {}
```

The central connection is the one the `Tenancy` service uses, so
`TenancyBuilder::central_connection("landlord")` is honoured as well as
`TENANCY_CENTRAL_CONNECTION`.

### Working on another owner's rows

A platform console lists and revokes a tenant's tokens from central context; `Scope::run` enters
the owner (and its database) for any other work:

```rust,no_run
use mcp::TokenStore;
use mcp::scope::Scope;

# async fn demo() -> laravel::Result<()> {
let acme = Scope::tenant("acme");
for token in TokenStore::list_in(&acme, None).await? {
    TokenStore::revoke_in(&acme, token.id).await?;
}
let central = Scope::Central.run(TokenStore::list(None)).await??;
# let _ = central;
# Ok(())
# }
# fn main() {}
```

`Scope::parse("central" | "current" | "tenant:<id>")` reads a scope from text.

## Per-tenant settings

The values below can differ per owner. Each starts from `McpConfig` (the `MCP_*` variables), then
takes the central application's values, then the tenant's (except keys the central application
locks). Nothing is read from tenants until a provider is registered:

```rust,no_run
# #[laravel::model::model(table = "users")] #[derive(laravel::auth::Authenticatable)] struct User { id: i64, name: String, #[serde(skip)] password: laravel::hash::PasswordHash, #[serde(skip)] remember_token: Option<laravel::auth::RememberToken>, banned: bool, is_admin: bool }
# impl mcp::McpUser for User { const MORPH: &'static str = "users"; async fn find_for_mcp(_: &str) -> laravel::Result<Option<Self>> { Ok(None) } fn mcp_name(&self) -> String { self.name.clone() } }
# use mcp::McpServiceProvider;
# fn demo() -> McpServiceProvider<User> {
use mcp::overrides::{DatabaseSettings, EnvSettings, TenantDataSettings};

McpServiceProvider::<User>::new()
    .settings(EnvSettings::new())        // MCP__APPROVAL_TTL_SECONDS, MCP__TENANT_7__…
    .settings(TenantDataSettings::new()) // a tenant's `data.mcp` object
    .settings(DatabaseSettings::new())   // a spatie/laravel-settings table, group `mcp`
# }
# fn main() {}
```

| Key | Overrides |
| --- | --- |
| `approval_ttl_seconds` | `MCP_APPROVAL_TTL` |
| `approve_others_permission` | `MCP_APPROVE_PERMISSION` |
| `rate_limit_per_minute`, `ip_rate_limit_per_minute` | `MCP_RATE_LIMIT`, `MCP_IP_RATE_LIMIT` |
| `token_default_days`, `token_max_days`, `allow_never_expiring_tokens` | `MCP_TOKEN_DAYS`, `MCP_TOKEN_MAX_DAYS`, `MCP_TOKEN_ALLOW_NEVER` |
| `oauth_access_ttl_seconds` | `MCP_OAUTH_ACCESS_TTL` |
| `retention_days` | `MCP_RETENTION_DAYS` (each owner is pruned with its own) |
| `approval_always` | tools that always wait for approval |
| `approval_never` | tools that never do (tools marked `dangerous` in code still do) |

Approval rules are lists of patterns: a tool name (`publish_post`), a prefix glob (`delete_*`),
`group:<group>` or `category:<category>`. They apply to servers in `ApprovalMode::Approval`; a bare
`*` is refused in `approval_never`. `MCP_MANAGE_PERMISSION` is not overridable.

Every request uses its owner's values: the rate limits, the approval decision and lifetime, token
and OAuth lifetimes, and who may decide others' approvals. An invalid value is logged and the
configured one kept, except an invalid approval rule, which fails the request rather than let a
tool run unapproved.

```rust,no_run
use mcp::McpSettings;
use mcp::scope::Scope;

# async fn demo() -> laravel::Result<()> {
let acme = McpSettings::resolve(&Scope::tenant("acme")).await?;
println!("{} seconds to approve", acme.approval_ttl_seconds);
# Ok(())
# }
# fn main() {}
```

`DatabaseSettings::migrations()` creates the `settings` table (the same shape as
`spatie/laravel-settings`); `.tenant_rows(TenantRows::CentralTable)` keeps tenants' rows in the
central table under group `tenant:<id>:mcp`.

## Configuration

Read from the environment (`McpConfig`):

| Variable | Default | |
| --- | --- | --- |
| `MCP_ROUTE_PREFIX` | `/mcp` | Prefix of the package's own routes |
| `MCP_ALLOWED_ORIGINS` | (none) | Extra browser origins allowed to call the endpoint |
| `MCP_RATE_LIMIT` | `120` | Tool calls per minute per token |
| `MCP_IP_RATE_LIMIT` | `60` | Requests per minute per IP without a token |
| `MCP_MAX_RESULT_BYTES` | `200000` | Result size cap (`0` disables) |
| `MCP_MAX_REQUEST_BYTES` | `16777216` | Request body cap |
| `MCP_INLINE_MAX_BYTES` | `262144` | Largest file returned inline |
| `MCP_UPLOAD_MAX_BYTES` | `52428800` | Largest presigned upload |
| `MCP_UPLOAD_TTL` | `900` | Upload URL lifetime, seconds |
| `MCP_DOWNLOAD_TTL` | `300` | Download link lifetime, seconds |
| `MCP_APPROVAL_TTL` | `900` | Pending approval lifetime, seconds |
| `MCP_APPROVAL_URL` | (package page) | Your approval UI; `{id}` is replaced |
| `MCP_APPROVE_PERMISSION` | (none) | Permission to decide other users' approvals |
| `MCP_MANAGE_PERMISSION` | `mcp.manage` | Permission to see and revoke everyone's tokens and activity |
| `MCP_TOKEN_DAYS` | `90` | Default token lifetime |
| `MCP_TOKEN_MAX_DAYS` | `365` | Longest lifetime a user may choose |
| `MCP_TOKEN_ALLOW_NEVER` | `false` | Allow tokens that never expire |
| `MCP_OAUTH_ACCESS_TTL` | `3600` | OAuth access token lifetime, seconds |
| `MCP_OAUTH_CODE_TTL` | `60` | Authorization code lifetime, seconds |
| `MCP_LOGIN_URL` | `/login?intended={intended}` | Where the consent page sends a guest |
| `MCP_RETENTION_DAYS` | `90` | Audit and spent-record retention |
| `MCP_DISK` | (default disk) | Storage disk for uploads and downloads |
| `MCP_REDACT_KEYS` | (none) | Comma-separated keys to redact, on top of the built-in list |
| `MCP_STORAGE` | `central` | `central` or `scoped`: where the rows live (see [Tenancy and scopes](#tenancy-and-scopes)) |

Provider options: `.gate(..)`, `.spatie(guard)`, `.notifier(..)`, `.scanner(..)`,
`.fetch_policy(..)`, `.settings(..)`, `.middleware(..)`, `.console_middleware(..)`, `.without_migrations()` (then
register `mcp::provider::migrations()` yourself), `.without_console_routes()`,
`.without_schedule()`.

## Pruning

`mcp:prune` runs daily from the scheduler. It marks pending approvals past their expiry as
expired (and audits them), then deletes audit rows, connections, decided approvals and read
notifications older than the retention, spent request states and codes, dead tokens, OAuth
clients unused for the retention with no live token, and uploads that expired more than a day ago
with their bytes.

```text
cargo run -- mcp:prune --dry-run      # count only
cargo run -- mcp:prune --days 30      # keep 30 days (at least 1)
cargo run -- mcp:prune --scope tenant:acme   # one owner (`central`, `tenant:<id>`, `all`)
```

Each owner is pruned where its rows live, with its own `retention_days`; one failing owner (a
tenant database without the tables) is reported and the others are still pruned.

## Routes

| Method | Path | Auth |
| --- | --- | --- |
| POST, GET (405), DELETE, OPTIONS | `{server path}` | Bearer token |
| GET | `/.well-known/oauth-protected-resource{path}` | none |
| GET | `/.well-known/oauth-authorization-server{path}` | none |
| POST | `/mcp/oauth/token`, `/mcp/oauth/register`, `/mcp/oauth/revoke` | none (PKCE, client id) |
| GET, POST | `/mcp/oauth/authorize` | session |
| GET | `/mcp/files/download?token=` | sealed token |
| PUT | `/mcp/files/upload/{id}?expires=&signature=` | signature |
| | the admin API above | session |

## Coming from PHP

| PHP (Laravel MCP package) | laravel-rust-mcp-guard |
| --- | --- |
| `Mcp::web('/mcp', AppServer::class)` in the routes file | `McpServiceProvider::<User>::new().server(Server::new("default").discover())` |
| `class CreatePost extends Tool` with `handle(Request $request)` | `#[mcp::tool] async fn create_post(ctx: ToolContext, args: NewPost)` |
| `schema(JsonSchema $schema)` | the argument struct's `JsonSchema` derive |
| `#[IsReadOnly]`, `#[IsDestructive]`, `#[IsIdempotent]` | `read_only`, `destructive`, `idempotent` |
| `shouldRegister()` | `register = false`, toolsets, permissions |
| `Response::text()`, `Response::error()` | `Ok(String)`, `Err(ToolError::invalid(..))` |
| `Response::structured()` | `mcp::Json<T>` |
| Resource / Prompt classes | `Resource::new` / `Resource::template` / `Prompt::new` |
| Sanctum tokens + `auth:sanctum` | `POST /mcp/tokens`, bearer auth built in |
| Passport for OAuth | the built-in OAuth 2.1 server |
| `$user->can('posts.delete')` (spatie) | `.spatie("web")`, `permission = "posts.delete"` |
| `confirm` boolean argument | `ApprovalMode::ConfirmFlag` |
| (none) | `ApprovalMode::Approval`: in-app approval, executed once on the server |
| `database` notification channel | `mcp::notify::Inbox` |
| `Storage::temporaryUrl()` | `ctx.files().download(..)`, `inline_or_link(..)` |
| `UploadedFile` validation `mimes:png,jpg|max:1024` | `FileRules::new().allow("image/png").max_bytes(..)` |
| `stancl/tenancy` middleware | `.middleware(InitializeTenancy::new().universal())` |
| `php artisan model:prune` | `mcp:prune` |

## Testing this crate

```text
cargo test --all-features
```

The integration tests run a real application on SQLite. `tests/postgres.rs` runs the whole flow on
every available backend: PostgreSQL at `MCP_TEST_POSTGRES_URL` (default: the local server as the
current user) is skipped when unreachable, and `MCP_TEST_STRICT=1` turns that skip into a failure.

## License

MIT
