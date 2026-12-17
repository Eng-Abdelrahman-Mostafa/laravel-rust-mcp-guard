//! A small blog with an MCP server.
//!
//! Run it with SQLite:
//!
//! ```text
//! DB_CONNECTION=sqlite DATABASE_URL="sqlite://blog.sqlite?mode=rwc" APP_KEY=base64:... \
//!     cargo run --example blog --no-default-features --features sqlite -- migrate
//! DB_CONNECTION=sqlite DATABASE_URL="sqlite://blog.sqlite?mode=rwc" APP_KEY=base64:... \
//!     cargo run --example blog --no-default-features --features sqlite
//! ```
//!
//! Then log in (`POST /login`), create a token (`POST /mcp/tokens`) and point an MCP client at
//! `http://localhost:8000/mcp` with `Authorization: Bearer <token>`, or let the client connect
//! with OAuth: it discovers `/.well-known/oauth-protected-resource/mcp` on its own.
//!
//! `delete_post` is destructive, so a call waits for approval: the author sees it in
//! `GET /mcp/notifications` (and on the private broadcast channel `mcp.approvals.{id}`), approves it
//! with `POST /mcp/approvals/{id}/approve`, and only then is the post deleted, once.

use std::process::ExitCode;

use laravel::Application;
use laravel::auth::{Auth, Authenticatable, Authenticate, RememberToken};
use laravel::hash::{Password, PasswordHash};
use laravel::http::Json;
use laravel::model::{self, create, model};
use mcp::{
    FileInput, FileOutput, FileRules, McpServiceProvider, PermissionSubject, Server, ToolContext,
    ToolError, ToolResult,
};
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};
use serde_json::json;

laravel::db::migrations!(fn blog_migrations = "examples/blog/migrations");

#[model(table = "users")]
#[derive(Authenticatable)]
struct User {
    id: i64,
    name: String,
    email: String,
    #[serde(skip)]
    password: PasswordHash,
    #[serde(skip)]
    remember_token: Option<RememberToken>,
    is_admin: bool,
}

impl mcp::McpUser for User {
    const MORPH: &'static str = "users";

    async fn find_for_mcp(id: &str) -> laravel::Result<Option<Self>> {
        match id.parse::<i64>() {
            Ok(id) => User::query().find(id).await,
            Err(_) => Ok(None),
        }
    }

    fn mcp_name(&self) -> String {
        self.name.clone()
    }

    fn mcp_email(&self) -> Option<String> {
        Some(self.email.clone())
    }
}

#[model(table = "posts")]
struct Post {
    id: i64,
    title: String,
    body: String,
    user_id: i64,
}

#[derive(Debug, Serialize, JsonSchema)]
struct PostSummary {
    id: i64,
    title: String,
}

#[derive(Debug, Serialize, JsonSchema)]
struct PostList {
    posts: Vec<PostSummary>,
}

/// List the newest posts.
#[mcp::tool(group = "posts", permission = "posts.view", read_only)]
async fn list_posts() -> ToolResult<mcp::Json<PostList>> {
    let posts = Post::query().latest(Post::id).limit(50).get().await?;
    Ok(mcp::Json(PostList {
        posts: posts
            .into_iter()
            .map(|post| PostSummary {
                id: post.id,
                title: post.title,
            })
            .collect(),
    }))
}

#[derive(Debug, Deserialize, JsonSchema)]
struct NewPost {
    /// The title, up to 200 characters.
    title: String,
    /// The body, in Markdown.
    body: String,
}

/// Publish a post as the connected user.
#[mcp::tool(group = "posts", permission = "posts.create")]
async fn create_post(ctx: ToolContext, post: NewPost) -> ToolResult<String> {
    if post.title.trim().is_empty() || post.title.chars().count() > 200 {
        return Err(ToolError::invalid("The title must be 1 to 200 characters."));
    }
    let user_id: i64 = ctx
        .user_id()
        .parse()
        .map_err(|_| ToolError::internal("bad user id"))?;
    let created = create!(Post {
        title: post.title,
        body: post.body,
        user_id,
    })
    .await?;
    Ok(format!("Published post {}.", created.id))
}

#[derive(Debug, Deserialize, JsonSchema)]
struct PostId {
    /// The post to delete.
    id: i64,
}

/// Delete a post for good. Waits for the user's approval in the app.
#[mcp::tool(group = "posts", permission = "posts.delete")]
async fn delete_post(args: PostId) -> ToolResult<String> {
    let id = args.id;
    let deleted = laravel::db::query!("DELETE FROM posts WHERE id = {id}")
        .update()
        .await?;
    if deleted == 0 {
        return Err(ToolError::not_found("No such post."));
    }
    Ok(format!("Deleted post {id}."))
}

#[derive(Debug, Deserialize, JsonSchema)]
struct Import {
    /// A CSV file with `title,body` rows: base64, a public URL, or an upload id.
    file: FileInput,
}

/// Import posts from a CSV file.
#[mcp::tool(group = "posts", permission = "posts.create", category = "bulk")]
async fn import_posts(ctx: ToolContext, args: Import) -> ToolResult<String> {
    let rules = FileRules::new()
        .max_bytes(2 * 1024 * 1024)
        .allow("text/csv")
        .allow("text/plain");
    let file = ctx.files().receive(&args.file, &rules).await?;
    let text = String::from_utf8(file.bytes)
        .map_err(|_| ToolError::invalid("The file isn't UTF-8 text."))?;
    let user_id: i64 = ctx
        .user_id()
        .parse()
        .map_err(|_| ToolError::internal("bad user id"))?;
    let mut count = 0;
    for line in text.lines().skip(1) {
        if let Some((title, body)) = line.split_once(',') {
            create!(Post {
                title: title.trim(),
                body: body.trim(),
                user_id,
            })
            .await?;
            count += 1;
        }
    }
    Ok(format!("Imported {count} posts."))
}

/// Export every post as CSV: inline when small, otherwise a short-lived download link.
#[mcp::tool(group = "posts", permission = "posts.view", read_only)]
async fn export_posts(ctx: ToolContext) -> ToolResult<FileOutput> {
    let posts = Post::query().get().await?;
    let mut csv = String::from("id,title\n");
    for post in posts {
        csv.push_str(&format!(
            "{},\"{}\"\n",
            post.id,
            post.title.replace('"', "\"\"")
        ));
    }
    let path = format!("{}exports/posts.csv", mcp::tenant::storage_prefix());
    laravel::storage::default_disk()?
        .put(&path, csv.into_bytes())
        .await?;
    ctx.files().inline_or_link(&path, Some("posts.csv")).await
}

/// Admins hold every permission; everyone else may read and write their own posts.
async fn allows(subject: PermissionSubject, permission: String) -> laravel::Result<bool> {
    let Ok(id) = subject.id.parse::<i64>() else {
        return Ok(false);
    };
    let Some(user) = User::query().find(id).await? else {
        return Ok(false);
    };
    Ok(user.is_admin
        || matches!(
            permission.as_str(),
            "posts.view" | "posts.create" | "posts.delete"
        ))
}

#[derive(Deserialize, laravel::validation::Validate)]
struct Login {
    email: String,
    password: Password,
}

async fn login(
    auth: Auth<User>,
    Json(login): Json<Login>,
) -> laravel::Result<Json<serde_json::Value>> {
    auth.attempt(&login.email, &login.password).await?;
    Ok(Json(json!({ "ok": true })))
}

async fn register(
    auth: Auth<User>,
    Json(login): Json<Login>,
) -> laravel::Result<Json<serde_json::Value>> {
    let user = create!(User {
        name: login.email.split('@').next().unwrap_or("user"),
        email: login.email.clone(),
        password: laravel::hash::make(login.password.as_str()).await?,
        is_admin: false,
    })
    .await?;
    auth.login(&user).await?;
    Ok(Json(json!({ "id": user.id })))
}

async fn me(auth: Auth<User>) -> laravel::Result<Json<serde_json::Value>> {
    let user = auth.user().await?.ok_or_else(|| laravel::abort(401))?;
    Ok(Json(json!({ "id": user.id, "name": user.name })))
}

fn main() -> ExitCode {
    let server = Server::new("default")
        .title("Blog")
        .instructions("Manage the blog's posts. Call whoami first. Deleting a post waits for the author's approval in the app.")
        .discover();
    Application::configure()
        .with_providers(|providers| {
            providers.add(
                McpServiceProvider::<User>::new()
                    .server(server)
                    .gate(mcp::gate_fn(allows))
                    .notifier(mcp::notifier_fn(|approval: mcp::Approval, url: String| async move {
                        tracing::info!(approval = %approval.id, %url, "an MCP action waits for approval");
                        Ok(())
                    })),
            );
        })
        .with_auth(|auth, _| {
            auth.session::<model::Users<User>>();
        })
        .with_migrations(blog_migrations())
        .with_routing(|routing, _| {
            routing.web(|route| {
                // Any web response sets the XSRF-TOKEN cookie a browser client echoes back.
                route.get("/", || async { Json(json!({ "app": "blog", "mcp": "/mcp" })) });
                route.post("/register", register);
                route.post("/login", login);
                route.middleware(Authenticate).group(|route| {
                    route.get("/me", me);
                });
            });
        })
        .run()
}
