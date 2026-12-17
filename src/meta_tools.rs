//! Built-in tools: discovery, `call_tool`, `whoami`, approvals and uploads.
//!
//! Clients that only call tools they listed (most of them) reach the whole catalogue through
//! `list_available_tools` and `call_tool`, even when connected with `?toolset=core`. The
//! dispatcher runs these tools itself; they are always allowed, and the tools they reach are
//! checked as if called directly.

use serde_json::{Value, json};

use crate::catalogue::Catalogue;
use crate::dispatch::{Call, Retry, call_tool};
use crate::error::ToolError;
use crate::protocol::CallToolResult;
use crate::tool::{Access, ApprovalRule, Tool};

/// The names of the built-in tools.
pub const BUILTIN: &[&str] = &[
    "list_available_tools",
    "call_tool",
    "get_tool_result",
    "get_approval_status",
    "request_upload",
    "whoami",
];

/// Whether `name` is a built-in tool.
#[must_use]
pub fn is_builtin(name: &str) -> bool {
    BUILTIN.contains(&name)
}

fn builtin(name: &str, description: &str, schema: Value, read_only: bool) -> Tool {
    let tool = Tool::new(name)
        .description(description)
        .group("mcp")
        .input_schema(schema)
        .toolset("core")
        .approval(ApprovalRule::Never)
        .idempotent(read_only)
        .open_world(false)
        .destructive(false);
    if read_only {
        tool.read_only()
    } else {
        tool.writes()
    }
}

/// The definitions of the built-in tools.
#[must_use]
pub fn definitions() -> Vec<Tool> {
    vec![
        builtin(
            "list_available_tools",
            "Find the tools this connection may use. Without arguments: the capability groups. With `search` (words that must all appear) and/or `group`: matching tools with their descriptions. With `tools` (names): their full definitions, including input schemas. Run what you find directly by name, or through call_tool when your client only calls listed tools.",
            json!({
                "type": "object",
                "properties": {
                    "search": { "type": "string", "description": "Words to look for in tool names and descriptions." },
                    "group": { "type": "string", "description": "Only tools of this group." },
                    "tools": { "type": "array", "items": { "type": "string" }, "maxItems": 50, "description": "Names of tools to describe in full." }
                },
                "additionalProperties": false
            }),
            true,
        ),
        builtin(
            "call_tool",
            "Call any tool this connection may use by name, with its arguments. Use list_available_tools to find tools and their input schemas. The call is checked, limited, audited and approved exactly as a direct call.",
            json!({
                "type": "object",
                "properties": {
                    "name": { "type": "string", "description": "The tool to call." },
                    "arguments": { "type": "object", "description": "The tool's arguments." }
                },
                "required": ["name"],
                "additionalProperties": false
            }),
            false,
        ),
        builtin(
            "get_tool_result",
            "Call a read-only tool by name and return its result. Refuses tools that change data; use call_tool for those.",
            json!({
                "type": "object",
                "properties": {
                    "name": { "type": "string", "description": "The read-only tool to call." },
                    "arguments": { "type": "object", "description": "The tool's arguments." }
                },
                "required": ["name"],
                "additionalProperties": false
            }),
            true,
        ),
        builtin(
            "get_approval_status",
            "Check an action that waits for the user's approval in the app. Returns pending, approved, rejected, expired or cancelled, and the action's result once it ran. Ask the user to approve it in the app; don't poll more than every few seconds.",
            json!({
                "type": "object",
                "properties": { "approval_id": { "type": "string", "description": "The id a pending call returned." } },
                "required": ["approval_id"],
                "additionalProperties": false
            }),
            true,
        ),
        builtin(
            "request_upload",
            "Get a short-lived URL to upload a file to, for files too large to send as base64. PUT the raw bytes to the URL with the returned headers, then pass {\"upload_id\": ...} as the file argument of the tool that takes it.",
            json!({
                "type": "object",
                "properties": {
                    "filename": { "type": "string", "description": "The file's name, with its extension." },
                    "mime_type": { "type": "string", "description": "The file's MIME type." },
                    "size": { "type": "integer", "minimum": 0, "description": "The file's size in bytes, when known." }
                },
                "required": ["filename"],
                "additionalProperties": false
            }),
            false,
        ),
        builtin(
            "whoami",
            "Who this connection acts as: the user, the token, its scope, and the capability groups it may use. Call it first.",
            json!({ "type": "object", "properties": {}, "additionalProperties": false }),
            true,
        ),
    ]
}

fn summary(tool: &Tool) -> Value {
    json!({
        "name": tool.name(),
        "title": tool.title,
        "description": tool.description,
        "group": tool.group_name(),
        "access": match tool.access() { Access::Read => "read", Access::Write => "write" },
        "annotations": tool.effective_annotations(),
    })
}

async fn allowed_tools(call: &Call) -> laravel::Result<Vec<std::sync::Arc<Tool>>> {
    let mut tools = Vec::new();
    for tool in call.server.catalogue.tools() {
        if !is_builtin(tool.name()) && call.tool_allowed(tool).await? {
            tools.push(std::sync::Arc::clone(tool));
        }
    }
    Ok(tools)
}

fn internal(error: laravel::Error) -> ToolError {
    ToolError::internal(error.to_string())
}

/// Run `call_tool` or `get_tool_result`: check the target and run it through the whole
/// pipeline, returning its result as is (including pending approvals and input requests).
pub(crate) async fn forward(
    call: &Call,
    name: &str,
    arguments: Value,
    retry: Retry,
) -> Result<Result<Value, crate::protocol::RpcError>, ToolError> {
    let target = arguments
        .get("name")
        .and_then(Value::as_str)
        .ok_or_else(|| ToolError::invalid("`name` is required."))?
        .to_owned();
    if matches!(target.as_str(), "call_tool" | "get_tool_result") {
        return Err(ToolError::invalid(format!(
            "{target} can't be called through {name}."
        )));
    }
    if name == "get_tool_result" {
        let tool = call
            .server
            .catalogue
            .tool(&target)
            .ok_or_else(|| ToolError::not_found(format!("Unknown tool: {target}")))?;
        if tool.access() != Access::Read {
            return Err(ToolError::invalid(format!(
                "{target} changes data; use call_tool for it."
            )));
        }
    }
    let inner = arguments
        .get("arguments")
        .cloned()
        .filter(Value::is_object)
        .unwrap_or_else(|| json!({}));
    Ok(call_tool(call, &target, inner, retry).await)
}

/// Run a built-in tool.
pub(crate) async fn run(
    call: &Call,
    name: &str,
    arguments: Value,
) -> Result<CallToolResult, ToolError> {
    match name {
        "list_available_tools" => list_available_tools(call, &arguments).await,
        "get_approval_status" => {
            let id = arguments
                .get("approval_id")
                .and_then(Value::as_str)
                .ok_or_else(|| ToolError::invalid("`approval_id` is required."))?;
            crate::approval::status_result(call, id).await
        }
        "request_upload" => {
            let filename = arguments
                .get("filename")
                .and_then(Value::as_str)
                .ok_or_else(|| ToolError::invalid("`filename` is required."))?;
            let mime_type = arguments.get("mime_type").and_then(Value::as_str);
            let size = arguments.get("size").and_then(Value::as_u64);
            let context = call.context(name, None, serde_json::Map::new());
            let upload = context
                .files()
                .request_upload(
                    filename,
                    mime_type,
                    size,
                    &crate::files::FileRules::default(),
                )
                .await?;
            Ok(CallToolResult::structured(upload))
        }
        "whoami" => {
            let mut summary = call.principal.summary();
            let tools = allowed_tools(call).await.map_err(internal)?;
            let mut groups: std::collections::BTreeMap<String, (usize, usize)> = Default::default();
            for tool in &tools {
                let counts = groups.entry(tool.group_name().to_owned()).or_default();
                match tool.access() {
                    Access::Read => counts.0 += 1,
                    Access::Write => counts.1 += 1,
                }
            }
            summary["server"] = json!(call.server.name);
            summary["approval_mode"] =
                json!(format!("{:?}", call.server.approval_mode).to_lowercase());
            summary["groups"] = groups
                .into_iter()
                .map(|(group, (read, write))| json!({ "group": group, "read_tools": read, "write_tools": write }))
                .collect();
            Ok(CallToolResult::structured(summary))
        }
        _ => Err(ToolError::not_found(format!("Unknown tool: {name}"))),
    }
}

async fn list_available_tools(call: &Call, arguments: &Value) -> Result<CallToolResult, ToolError> {
    let tools = allowed_tools(call).await.map_err(internal)?;
    if let Some(names) = arguments.get("tools").and_then(Value::as_array) {
        let definitions: Vec<Value> = names
            .iter()
            .filter_map(Value::as_str)
            .filter_map(|name| tools.iter().find(|tool| tool.name() == name))
            .map(|tool| tool.definition())
            .collect();
        return Ok(CallToolResult::structured(json!({ "tools": definitions })));
    }
    let search = arguments
        .get("search")
        .and_then(Value::as_str)
        .filter(|text| !text.trim().is_empty());
    let group = arguments.get("group").and_then(Value::as_str);
    if search.is_none() && group.is_none() {
        let mut groups: std::collections::BTreeMap<&str, (usize, usize)> = Default::default();
        for tool in &tools {
            let counts = groups.entry(tool.group_name()).or_default();
            match tool.access() {
                Access::Read => counts.0 += 1,
                Access::Write => counts.1 += 1,
            }
        }
        let groups: Vec<Value> = groups
            .into_iter()
            .map(|(group, (read, write))| json!({ "group": group, "read_tools": read, "write_tools": write }))
            .collect();
        return Ok(CallToolResult::structured(json!({
            "groups": groups,
            "total_tools": tools.len(),
            "hint": "Pass `search` and/or `group` to find tools, then `tools` for their input schemas."
        })));
    }
    let names: std::collections::BTreeSet<&str> = tools.iter().map(|tool| tool.name()).collect();
    let catalogue = &call.server.catalogue;
    let ordered: Vec<&std::sync::Arc<Tool>> = match search {
        Some(search) => catalogue
            .search(search)
            .into_iter()
            .map(|index| &catalogue.tools()[index])
            .collect(),
        None => catalogue.tools().iter().collect(),
    };
    let matches: Vec<Value> = ordered
        .into_iter()
        .filter(|tool| names.contains(tool.name()))
        .filter(|tool| group.is_none_or(|group| tool.group_name() == group))
        .filter(|tool| Catalogue::in_toolset(tool, None))
        .take(50)
        .map(|tool| summary(tool))
        .collect();
    Ok(CallToolResult::structured(json!({ "tools": matches })))
}
