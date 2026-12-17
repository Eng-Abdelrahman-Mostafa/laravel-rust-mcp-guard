//! MCP servers for Laravel Rust applications.
//!
//! Expose the application's actions to MCP clients with a few lines: write tools as `async fn`s
//! (or with the [`Tool`] builder), add [`McpServiceProvider`] to the providers, and the
//! application gets:
//!
//! * a Streamable HTTP endpoint that speaks MCP `2026-07-28` (stateless) and the earlier
//!   session-based revisions (`2025-11-25`, `2025-06-18`, `2025-03-26`);
//! * personal access tokens and an OAuth 2.1 authorization server (PKCE, client ID metadata
//!   documents, dynamic registration, refresh rotation), with every token bound to the permissions
//!   of the user who issued it, checked again on every call;
//! * approval of dangerous calls by the user, in the application's own UI, before they run, exactly
//!   once;
//! * safe file input (base64, URLs through an SSRF-safe fetcher, presigned uploads) and output
//!   (inline when small, signed short-lived download links otherwise);
//! * an audit log of every call, including refusals, per-token rate limits, and a console API.
//!
//! ```ignore
//! use mcp::{Json, ToolContext, ToolResult};
//!
//! #[derive(serde::Deserialize, schemars::JsonSchema)]
//! struct FindOrder { id: i64 }
//!
//! /// Look up an order by id.
//! #[mcp::tool(group = "orders", permission = "orders.view")]
//! async fn get_order(ctx: ToolContext, args: FindOrder) -> ToolResult<Json<Order>> {
//!     Order::find(args.id).await?.map(Json).ok_or_else(|| mcp::ToolError::not_found("No such order."))
//! }
//!
//! // In the application's providers:
//! providers.add(mcp::McpServiceProvider::<User>::new().server(mcp::Server::new("default").discover()));
//! ```
//!
//! See the README for every feature and the mapping from the PHP package.

#![forbid(unsafe_code)]
#![warn(missing_docs)]

pub mod admin;
pub mod approval;
pub mod audit;
pub mod auth;
pub mod catalogue;
pub mod commands;
pub mod config;
pub mod context;
pub mod crypto;
pub mod db;
mod dispatch;
mod endpoint;
pub mod error;
pub mod files;
pub mod limit;
pub mod meta_tools;
pub mod migrations;
pub mod notify;
pub mod oauth;
pub mod overrides;
pub mod prompt;
pub mod protocol;
pub mod provider;
pub mod resource;
pub mod schema;
pub mod scope;
pub mod server;
pub mod service;
pub mod settings;
pub mod tenant;
pub mod tool;

pub use approval::{Approval, ApprovalNotifier, notifier_fn};
#[cfg(feature = "permission")]
pub use auth::SpatieGate;
pub use auth::{McpUser, PermissionGate, PermissionSubject, Principal, Scope, TokenStore, gate_fn};
pub use config::{McpConfig, Storage};
pub use context::{ClientInfo, Elicited, ToolContext};
pub use error::{ToolError, ToolResult};
pub use files::{
    FetchPolicy, FileInput, FileOutput, FileRules, ReceivedFile, ScanVerdict, Scanner, scanner_fn,
};
pub use laravel_rust_mcp_guard_macros::tool;
pub use prompt::Prompt;
pub use protocol::{CallToolResult, Content, PromptMessage, PromptResult, ResourceContents, Role};
pub use provider::McpServiceProvider;
pub use resource::Resource;
pub use scope::Owner;
pub use server::{ApprovalMode, ApprovalPolicy, Server};
pub use service::Mcp;
pub use settings::McpSettings;
/// The `spatie-laravel-permission` version [`SpatieGate`] is built against (`permission`
/// feature), so the application registers its provider and creates roles with the same types:
/// `mcp::spatie_permission::service_provider::<User, mcp::spatie_permission::Role>()`.
#[cfg(feature = "permission")]
pub use spatie_permission;
pub use tool::{Access, ApprovalRule, Category, IntoToolResult, Json, Tool};

/// Items the `#[mcp::tool]` macro expands to. Not a stable API.
#[doc(hidden)]
pub mod __private {
    pub use crate::tool::ToolRegistration;
    pub use inventory;
}

/// The README's examples, compiled as doctests (they use every optional feature).
#[cfg(all(doctest, feature = "permission", feature = "tenancy"))]
#[doc = include_str!("../README.md")]
pub struct ReadmeDoctests;
