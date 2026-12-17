//! The `#[mcp::tool]` attribute: names, descriptions, schemas, hints and registration.

mod common;

use common::*;
use mcp::tool::Access;
use serde_json::json;

/// Archive a post.
///
/// The post stays readable by admins.
#[mcp::tool(
    name = "archive_post",
    title = "Archive post",
    group = "posts",
    permissions = ["posts.edit", "posts.archive"],
    category = "bulk",
    idempotent,
    open_world = false,
    rate_limit = 5,
    toolset = "editing"
)]
async fn archive(args: PostArgs) -> mcp::ToolResult<String> {
    Ok(format!("archived {}", args.id))
}

/// Wipe everything.
#[mcp::tool(dangerous, register = false)]
async fn wipe() -> mcp::ToolResult<String> {
    Ok("wiped".into())
}

/// Never asks.
#[mcp::tool(approval = "never", destructive, register = false)]
async fn delete_cache() -> mcp::ToolResult<String> {
    Ok("ok".into())
}

#[test]
fn attributes_become_the_definition() {
    let tool = archive_tool();
    assert_eq!(tool.name(), "archive_post");
    assert_eq!(tool.group_name(), "posts");
    assert_eq!(tool.access(), Access::Write);
    assert_eq!(
        tool.required_permissions()
            .iter()
            .cloned()
            .collect::<Vec<_>>(),
        vec!["posts.archive".to_owned(), "posts.edit".to_owned()]
    );
    let definition = tool.definition();
    assert_eq!(definition["title"], "Archive post");
    assert_eq!(
        definition["description"],
        "Archive a post.\n\nThe post stays readable by admins."
    );
    assert_eq!(definition["inputSchema"]["required"], json!(["id"]));
    assert_eq!(
        definition["inputSchema"]["properties"]["id"]["type"],
        "integer"
    );
    assert_eq!(definition["annotations"]["idempotentHint"], true);
    assert_eq!(definition["annotations"]["openWorldHint"], false);
    assert_eq!(definition["annotations"]["readOnlyHint"], false);
}

#[test]
fn dangerous_and_never_control_approval() {
    let server = mcp::Server::new("x")
        .tool(wipe_tool())
        .tool(delete_cache_tool())
        .tool(archive_tool());
    let policy = mcp::ApprovalPolicy::default();
    assert!(policy.requires(&wipe_tool(), &json!({})));
    assert!(!policy.requires(&delete_cache_tool(), &json!({})));
    assert!(
        policy.requires(&archive_tool(), &json!({ "id": 1 })),
        "bulk is an approval category"
    );
    assert_eq!(server.name(), "x");
}

#[test]
fn read_only_tools_are_reads_with_matching_hints() {
    let tool = echo_tool();
    assert_eq!(tool.access(), Access::Read);
    let hints = tool.effective_annotations();
    assert_eq!(hints.read_only_hint, Some(true));
    assert_eq!(hints.destructive_hint, Some(false));
    // Every signature shape compiles and registers: (), (ctx), (args), (ctx, args).
    for name in ["hello", "who_called", "echo", "get_post"] {
        assert!(
            server().into_catalogue_names().contains(&name.to_owned()),
            "{name}"
        );
    }
}

#[test]
fn discover_takes_only_registered_tools_of_the_server() {
    let names = server().into_catalogue_names();
    assert!(!names.contains(&"hidden".to_owned()));
    assert!(!names.contains(&"wipe".to_owned()));
    assert!(
        names.contains(&"archive_post".to_owned()),
        "tools of other files register too"
    );
    let other = mcp::Server::new("other").discover().into_catalogue_names();
    assert!(
        !other.contains(&"echo".to_owned()),
        "tools of the default server stay there"
    );
}

trait Names {
    fn into_catalogue_names(self) -> Vec<String>;
}

impl Names for mcp::Server {
    fn into_catalogue_names(self) -> Vec<String> {
        self.build()
            .unwrap()
            .catalogue
            .tools()
            .iter()
            .map(|tool| tool.name().to_owned())
            .collect()
    }
}
