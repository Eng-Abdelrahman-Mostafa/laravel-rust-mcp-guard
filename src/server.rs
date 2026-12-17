//! A server: one MCP endpoint, its tools, resources and prompts, and its approval policy.

use std::collections::BTreeSet;
use std::sync::Arc;

use serde_json::Value;

use crate::catalogue::Catalogue;
use crate::prompt::Prompt;
use crate::resource::Resource;
use crate::tool::{ApprovalRule, Category, Tool, ToolRegistration};

/// How calls that need approval are handled.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
#[non_exhaustive]
pub enum ApprovalMode {
    /// The call waits for the user to approve it in the app, then runs on the server.
    #[default]
    Approval,
    /// The tool gets a `confirm` argument and refuses without `confirm: true` (the model asks the
    /// user in the chat). Simpler, but it trusts the model.
    ConfirmFlag,
    /// Nothing needs approval.
    Off,
}

type Predicate = Arc<dyn Fn(&Tool, &Value) -> bool + Send + Sync>;

/// Which calls need the user's approval.
#[derive(Clone)]
pub struct ApprovalPolicy {
    pub(crate) categories: BTreeSet<Category>,
    pub(crate) predicate: Option<Predicate>,
}

impl std::fmt::Debug for ApprovalPolicy {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("ApprovalPolicy")
            .field("categories", &self.categories)
            .field("predicate", &self.predicate.is_some())
            .finish()
    }
}

impl Default for ApprovalPolicy {
    fn default() -> Self {
        Self {
            categories: [
                Category::Destructive,
                Category::Money,
                Category::Bulk,
                Category::Messaging,
                Category::Access,
            ]
            .into_iter()
            .collect(),
            predicate: None,
        }
    }
}

impl ApprovalPolicy {
    /// Whether the tool needs approval whatever its arguments: marked dangerous, or destructive by
    /// its hints, or in one of the policy's categories.
    #[must_use]
    pub fn statically_requires(&self, tool: &Tool) -> bool {
        match tool.approval {
            ApprovalRule::Always => true,
            ApprovalRule::Never => false,
            ApprovalRule::Policy => {
                (self.categories.contains(&Category::Destructive)
                    && tool.effective_annotations().destructive_hint == Some(true))
                    || tool
                        .categories()
                        .iter()
                        .any(|category| self.categories.contains(category))
            }
        }
    }

    /// Whether this call needs approval.
    #[must_use]
    pub fn requires(&self, tool: &Tool, arguments: &Value) -> bool {
        if tool.approval == ApprovalRule::Never {
            return false;
        }
        self.statically_requires(tool)
            || self
                .predicate
                .as_ref()
                .is_some_and(|predicate| predicate(tool, arguments))
    }
}

/// An MCP server definition.
///
/// ```ignore
/// Server::new("default")
///     .instructions("Manage the blog. Call whoami first.")
///     .discover()                    // every #[mcp::tool] of this server
///     .tool(archive_post_tool())     // and builder tools
///     .resource(post_resource())
/// ```
#[derive(Clone)]
pub struct Server {
    pub(crate) name: String,
    pub(crate) path: String,
    pub(crate) title: Option<String>,
    pub(crate) version: String,
    pub(crate) description: Option<String>,
    pub(crate) instructions: Option<String>,
    pub(crate) tools: Vec<Tool>,
    pub(crate) resources: Vec<Resource>,
    pub(crate) prompts: Vec<Prompt>,
    pub(crate) discover: bool,
    pub(crate) approval_mode: ApprovalMode,
    pub(crate) policy: ApprovalPolicy,
    pub(crate) meta_tools: bool,
    pub(crate) tenant_only: bool,
    pub(crate) central_only: bool,
    pub(crate) scope: crate::scope::Scope,
}

impl std::fmt::Debug for Server {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("Server")
            .field("name", &self.name)
            .field("path", &self.path)
            .field("tools", &self.tools.len())
            .finish_non_exhaustive()
    }
}

impl Server {
    /// A server. `default` is mounted at `/mcp`, any other name at `/mcp/{name}`.
    pub fn new(name: impl Into<String>) -> Self {
        let name = name.into();
        let path = if name == "default" {
            "/mcp".to_owned()
        } else {
            format!("/mcp/{name}")
        };
        Self {
            name,
            path,
            title: None,
            version: env!("CARGO_PKG_VERSION").to_owned(),
            description: None,
            instructions: None,
            tools: Vec::new(),
            resources: Vec::new(),
            prompts: Vec::new(),
            discover: false,
            approval_mode: ApprovalMode::default(),
            policy: ApprovalPolicy::default(),
            meta_tools: true,
            tenant_only: false,
            central_only: false,
            scope: crate::scope::Scope::Current,
        }
    }

    /// Mount at another path.
    #[must_use]
    pub fn path(mut self, path: impl Into<String>) -> Self {
        let path = path.into();
        self.path = if path.starts_with('/') {
            path
        } else {
            format!("/{path}")
        };
        self
    }

    /// The title clients show.
    #[must_use]
    pub fn title(mut self, title: impl Into<String>) -> Self {
        self.title = Some(title.into());
        self
    }

    /// The version clients see.
    #[must_use]
    pub fn version(mut self, version: impl Into<String>) -> Self {
        self.version = version.into();
        self
    }

    /// A short description.
    #[must_use]
    pub fn description(mut self, description: impl Into<String>) -> Self {
        self.description = Some(description.into());
        self
    }

    /// Instructions for the model: what the server is for and how to use it.
    #[must_use]
    pub fn instructions(mut self, instructions: impl Into<String>) -> Self {
        self.instructions = Some(instructions.into());
        self
    }

    /// Add a tool.
    #[must_use]
    pub fn tool(mut self, tool: Tool) -> Self {
        self.tools.push(tool);
        self
    }

    /// Add tools.
    #[must_use]
    pub fn tools(mut self, tools: impl IntoIterator<Item = Tool>) -> Self {
        self.tools.extend(tools);
        self
    }

    /// Add a resource.
    #[must_use]
    pub fn resource(mut self, resource: Resource) -> Self {
        self.resources.push(resource);
        self
    }

    /// Add a prompt.
    #[must_use]
    pub fn prompt(mut self, prompt: Prompt) -> Self {
        self.prompts.push(prompt);
        self
    }

    /// Include every `#[mcp::tool]` registered for this server's name.
    #[must_use]
    pub fn discover(mut self) -> Self {
        self.discover = true;
        self
    }

    /// Choose how dangerous calls are handled.
    #[must_use]
    pub fn approval_mode(mut self, mode: ApprovalMode) -> Self {
        self.approval_mode = mode;
        self
    }

    /// The categories that need approval (default: destructive, money, bulk, messaging, access).
    #[must_use]
    pub fn approval_categories(mut self, categories: impl IntoIterator<Item = Category>) -> Self {
        self.policy.categories = categories.into_iter().collect();
        self
    }

    /// Also require approval when `predicate` says so for a call, such as a refund above a limit.
    #[must_use]
    pub fn approve_when(
        mut self,
        predicate: impl Fn(&Tool, &Value) -> bool + Send + Sync + 'static,
    ) -> Self {
        self.policy.predicate = Some(Arc::new(predicate));
        self
    }

    /// Leave out the discovery, `whoami`, approval and upload tools.
    #[must_use]
    pub fn without_meta_tools(mut self) -> Self {
        self.meta_tools = false;
        self
    }

    /// Serve only in tenant context (with `tenancy`): central requests get 404.
    #[must_use]
    pub fn tenant_only(mut self) -> Self {
        self.tenant_only = true;
        self
    }

    /// Serve only in central context (with `tenancy`): tenant requests get 404.
    #[must_use]
    pub fn central_only(mut self) -> Self {
        self.central_only = true;
        self
    }

    /// Whose requests the server answers (with `tenancy`); others get 404:
    ///
    /// * [`Scope::Current`](crate::scope::Scope::Current) (default): every context, each request
    ///   working on its own owner's rows (a tenant's on its domain, the central application's on
    ///   a central domain);
    /// * [`Scope::Central`](crate::scope::Scope::Central): central context only, a platform
    ///   server for the central application's admins (same as [`central_only`](Self::central_only));
    /// * [`Scope::Tenant(id)`](crate::scope::Scope::Tenant): that one tenant only.
    ///
    /// For "any tenant but not central" use [`tenant_only`](Self::tenant_only). A central server
    /// and a tenant server can be mounted side by side at different paths.
    #[must_use]
    pub fn scope(mut self, scope: crate::scope::Scope) -> Self {
        self.scope = scope;
        self
    }

    /// The name.
    #[must_use]
    pub fn name(&self) -> &str {
        &self.name
    }

    /// Build the runtime form: discover tools, add the meta tools, apply the approval mode and
    /// index everything.
    ///
    /// # Errors
    ///
    /// A message for an invalid or duplicate tool name, prompt name or resource URI.
    pub fn build(mut self) -> Result<ServerRuntime, String> {
        if self.discover {
            for registration in inventory::iter::<ToolRegistration> {
                if registration.server == self.name {
                    self.tools.push((registration.build)());
                }
            }
        }
        if self.meta_tools {
            self.tools.extend(crate::meta_tools::definitions());
        }
        if self.approval_mode == ApprovalMode::ConfirmFlag {
            for tool in &mut self.tools {
                if !crate::meta_tools::is_builtin(&tool.name)
                    && self.policy.statically_requires(tool)
                {
                    tool.add_confirm_flag();
                }
            }
        }
        let catalogue = Catalogue::new(self.tools, self.resources, self.prompts)?;
        Ok(ServerRuntime {
            name: self.name,
            path: self.path,
            title: self.title,
            version: self.version,
            description: self.description,
            instructions: self.instructions,
            approval_mode: self.approval_mode,
            policy: self.policy,
            meta_tools: self.meta_tools,
            tenant_only: self.tenant_only,
            central_only: self.central_only || self.scope == crate::scope::Scope::Central,
            scope: self.scope,
            catalogue,
        })
    }
}

/// A built server.
#[non_exhaustive]
pub struct ServerRuntime {
    /// The name.
    pub name: String,
    /// The mount path.
    pub path: String,
    /// The title.
    pub title: Option<String>,
    /// The version.
    pub version: String,
    /// The description.
    pub description: Option<String>,
    /// The instructions.
    pub instructions: Option<String>,
    /// The approval mode.
    pub approval_mode: ApprovalMode,
    /// The approval policy.
    pub policy: ApprovalPolicy,
    /// Whether the meta tools are on.
    pub meta_tools: bool,
    /// Tenant context only.
    pub tenant_only: bool,
    /// Central context only.
    pub central_only: bool,
    /// Whose requests it answers.
    pub scope: crate::scope::Scope,
    /// The indexed tools, resources and prompts.
    pub catalogue: Catalogue,
}

impl std::fmt::Debug for ServerRuntime {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("ServerRuntime")
            .field("name", &self.name)
            .field("path", &self.path)
            .finish_non_exhaustive()
    }
}

impl ServerRuntime {
    /// Whether the server answers requests in the current context (tenant or central).
    #[must_use]
    pub fn serves_current(&self) -> bool {
        let current = crate::tenant::current();
        let central = current.is_empty();
        if self.tenant_only && central || self.central_only && !central {
            return false;
        }
        match &self.scope {
            crate::scope::Scope::Tenant(id) => current == *id,
            crate::scope::Scope::Central => central,
            _ => true,
        }
    }

    /// `serverInfo`.
    #[must_use]
    pub fn info(&self) -> Value {
        let mut info = serde_json::json!({ "name": self.name, "version": self.version });
        if let Some(title) = &self.title {
            info["title"] = Value::String(title.clone());
        }
        if let Some(description) = &self.description {
            info["description"] = Value::String(description.clone());
        }
        info
    }

    /// Whether a call of `tool` with `arguments` must wait for the user's approval.
    #[must_use]
    pub fn needs_approval(&self, tool: &Tool, arguments: &Value) -> bool {
        self.approval_mode == ApprovalMode::Approval
            && !crate::meta_tools::is_builtin(&tool.name)
            && self.policy.requires(tool, arguments)
    }

    /// Whether a call of `tool` with `arguments` must wait for approval under the owner's
    /// `settings`: their approval rules first ([`McpSettings::approval_rule`]), then the server's
    /// policy.
    ///
    /// [`McpSettings::approval_rule`]: crate::McpSettings::approval_rule
    #[must_use]
    pub fn needs_approval_with(
        &self,
        tool: &Tool,
        arguments: &Value,
        settings: &crate::settings::McpSettings,
    ) -> bool {
        self.approval_mode == ApprovalMode::Approval
            && !crate::meta_tools::is_builtin(&tool.name)
            && settings
                .approval_rule(tool)
                .unwrap_or_else(|| self.policy.requires(tool, arguments))
    }

    /// Whether a call of `tool` must carry `confirm: true`.
    #[must_use]
    pub fn needs_confirm_flag(&self, tool: &Tool) -> bool {
        self.approval_mode == ApprovalMode::ConfirmFlag
            && !crate::meta_tools::is_builtin(&tool.name)
            && self.policy.statically_requires(tool)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn policy_follows_rules_hints_and_categories() {
        let policy = ApprovalPolicy::default();
        assert!(policy.statically_requires(&Tool::new("delete_post")));
        assert!(!policy.statically_requires(&Tool::new("create_post")));
        assert!(policy.statically_requires(&Tool::new("create_refund").category(Category::Money)));
        assert!(policy.statically_requires(&Tool::new("create_post").dangerous()));
        assert!(
            !policy.statically_requires(&Tool::new("delete_draft").approval(ApprovalRule::Never))
        );
        assert!(
            !policy.statically_requires(
                &Tool::new("list_posts")
                    .dangerous()
                    .approval(ApprovalRule::Never)
            )
        );
        let custom = Server::new("x")
            .approval_categories([Category::Money])
            .approve_when(|_, arguments| arguments["amount"].as_i64().unwrap_or(0) > 100);
        assert!(!custom.policy.statically_requires(&Tool::new("delete_post")));
        assert!(
            custom
                .policy
                .requires(&Tool::new("pay"), &serde_json::json!({ "amount": 500 }))
        );
        assert!(
            !custom
                .policy
                .requires(&Tool::new("pay"), &serde_json::json!({ "amount": 5 }))
        );
    }

    #[test]
    fn paths_follow_names() {
        assert_eq!(Server::new("default").path, "/mcp");
        assert_eq!(Server::new("central").path, "/mcp/central");
        assert_eq!(Server::new("x").path("api/mcp").path, "/api/mcp");
    }

    #[test]
    fn confirm_mode_adds_the_flag_only_where_needed() {
        let runtime = Server::new("x")
            .approval_mode(ApprovalMode::ConfirmFlag)
            .tool(Tool::new("delete_post"))
            .tool(Tool::new("create_post"))
            .build()
            .unwrap();
        let delete = runtime.catalogue.tool("delete_post").unwrap();
        assert!(delete.input_schema["properties"].get("confirm").is_some());
        assert!(runtime.needs_confirm_flag(delete));
        let create = runtime.catalogue.tool("create_post").unwrap();
        assert!(create.input_schema.get("properties").is_none());
        assert!(!runtime.needs_approval(delete, &Value::Null));
    }
}
