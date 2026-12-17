//! Tools: the builder, the handler traits and the typed result wrapper.

use std::collections::BTreeSet;
use std::fmt;
use std::future::Future;
use std::sync::Arc;

use futures::future::BoxFuture;
use schemars::JsonSchema;
use serde::Serialize;
use serde::de::DeserializeOwned;
use serde_json::{Map, Value};

use crate::context::ToolContext;
use crate::error::{ToolError, ToolResult};
use crate::protocol::{Annotations, CallToolResult};
use crate::schema;

/// Whether a tool only reads or also writes.
#[derive(
    Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, serde::Serialize, serde::Deserialize,
)]
#[serde(rename_all = "lowercase")]
#[non_exhaustive]
pub enum Access {
    /// Reads only. A token scoped `group:ro` may call it.
    Read,
    /// Changes something. Needs `group:rw`.
    Write,
}

impl Access {
    /// `ro` or `rw`, as scopes write it.
    #[must_use]
    pub fn as_scope(self) -> &'static str {
        match self {
            Self::Read => "ro",
            Self::Write => "rw",
        }
    }
}

/// What kind of harm a tool can do, for the approval policy.
#[derive(
    Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, serde::Serialize, serde::Deserialize,
)]
#[serde(rename_all = "lowercase")]
#[non_exhaustive]
pub enum Category {
    /// Deletes or overwrites data.
    Destructive,
    /// Moves money: payments, refunds, payouts, balances.
    Money,
    /// Changes many records at once.
    Bulk,
    /// Sends messages to people (email, SMS, chat, push).
    Messaging,
    /// Changes who may do what: roles, permissions, accounts, tokens.
    Access,
    /// Reaches a service outside the application.
    External,
}

impl Category {
    /// Parse the lowercase name.
    #[must_use]
    pub fn parse(name: &str) -> Option<Self> {
        Some(match name {
            "destructive" => Self::Destructive,
            "money" => Self::Money,
            "bulk" => Self::Bulk,
            "messaging" => Self::Messaging,
            "access" => Self::Access,
            "external" => Self::External,
            _ => return None,
        })
    }
}

/// Whether a call of the tool needs the user's approval in the app.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
#[non_exhaustive]
pub enum ApprovalRule {
    /// Ask the server's approval policy.
    #[default]
    Policy,
    /// Always ask the user.
    Always,
    /// Never ask, even when the policy would.
    Never,
}

/// Runs a tool. Implemented for closures by [`Tool::handle`] and [`Tool::handle_raw`].
pub trait ToolHandler: Send + Sync + 'static {
    /// Check the arguments without running the tool, so an approval is never requested for a call
    /// that would fail validation.
    ///
    /// # Errors
    ///
    /// [`ToolError::InvalidArguments`] describing the problem.
    fn check(&self, arguments: &Value) -> ToolResult<()>;

    /// Run the tool.
    fn call(
        &self,
        context: ToolContext,
        arguments: Value,
    ) -> BoxFuture<'static, ToolResult<CallToolResult>>;
}

/// Turns what a handler returns into a tool result.
pub trait IntoToolResult: Send + 'static {
    /// The output schema the tool declares, if any.
    #[must_use]
    fn output_schema() -> Option<Value> {
        None
    }

    /// The result.
    fn into_tool_result(self) -> CallToolResult;
}

impl IntoToolResult for CallToolResult {
    fn into_tool_result(self) -> CallToolResult {
        self
    }
}

impl IntoToolResult for String {
    fn into_tool_result(self) -> CallToolResult {
        CallToolResult::text(self)
    }
}

impl IntoToolResult for &'static str {
    fn into_tool_result(self) -> CallToolResult {
        CallToolResult::text(self)
    }
}

impl IntoToolResult for () {
    fn into_tool_result(self) -> CallToolResult {
        CallToolResult::text("Done.")
    }
}

impl IntoToolResult for Value {
    fn into_tool_result(self) -> CallToolResult {
        if self.is_object() {
            CallToolResult::structured(self)
        } else {
            CallToolResult::text(self.to_string())
        }
    }
}

impl IntoToolResult for crate::files::FileOutput {
    fn into_tool_result(self) -> CallToolResult {
        CallToolResult::content(self.into_content())
    }
}

/// A structured result: `T` becomes `structuredContent` and its schema the tool's
/// `outputSchema`, and the same JSON is sent as text for clients that read only text.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Json<T>(pub T);

impl<T: Serialize + JsonSchema + Send + 'static> IntoToolResult for Json<T> {
    fn output_schema() -> Option<Value> {
        schema::output_schema::<T>()
    }

    fn into_tool_result(self) -> CallToolResult {
        match serde_json::to_value(&self.0) {
            Ok(value) => CallToolResult::structured(value),
            Err(error) => {
                let error = ToolError::internal(error);
                CallToolResult::error(error.safe_message())
            }
        }
    }
}

struct Typed<F, A> {
    function: F,
    unit: bool,
    _arguments: std::marker::PhantomData<fn() -> A>,
}

impl<F, A> Typed<F, A>
where
    A: DeserializeOwned,
{
    fn parse(&self, arguments: &Value) -> ToolResult<A> {
        let value = if self.unit {
            Value::Null
        } else if arguments.is_null() {
            Value::Object(Map::new())
        } else {
            arguments.clone()
        };
        serde_json::from_value(value).map_err(|error| ToolError::invalid(error.to_string()))
    }
}

impl<F, A, R, Fut> ToolHandler for Typed<F, A>
where
    F: Fn(ToolContext, A) -> Fut + Send + Sync + 'static,
    Fut: Future<Output = ToolResult<R>> + Send + 'static,
    A: DeserializeOwned + Send + 'static,
    R: IntoToolResult,
{
    fn check(&self, arguments: &Value) -> ToolResult<()> {
        self.parse(arguments).map(drop)
    }

    fn call(
        &self,
        context: ToolContext,
        arguments: Value,
    ) -> BoxFuture<'static, ToolResult<CallToolResult>> {
        match self.parse(&arguments) {
            Ok(parsed) => {
                let future = (self.function)(context, parsed);
                Box::pin(async move { future.await.map(IntoToolResult::into_tool_result) })
            }
            Err(error) => Box::pin(async move { Err(error) }),
        }
    }
}

struct Raw<F> {
    function: F,
    schema: Arc<Value>,
}

impl<F, Fut> ToolHandler for Raw<F>
where
    F: Fn(ToolContext, Value) -> Fut + Send + Sync + 'static,
    Fut: Future<Output = ToolResult<CallToolResult>> + Send + 'static,
{
    fn check(&self, arguments: &Value) -> ToolResult<()> {
        match schema::validate(&self.schema, arguments) {
            Some(problem) => Err(ToolError::invalid(problem)),
            None => Ok(()),
        }
    }

    fn call(
        &self,
        context: ToolContext,
        arguments: Value,
    ) -> BoxFuture<'static, ToolResult<CallToolResult>> {
        if let Err(error) = self.check(&arguments) {
            return Box::pin(async move { Err(error) });
        }
        Box::pin((self.function)(context, arguments))
    }
}

struct Missing;

impl ToolHandler for Missing {
    fn check(&self, _arguments: &Value) -> ToolResult<()> {
        Ok(())
    }

    fn call(
        &self,
        _context: ToolContext,
        _arguments: Value,
    ) -> BoxFuture<'static, ToolResult<CallToolResult>> {
        Box::pin(async { Err(ToolError::message("This tool has no handler.")) })
    }
}

/// A tool definition.
///
/// ```ignore
/// use mcp::{Json, Tool, ToolContext, ToolError};
///
/// #[derive(serde::Deserialize, schemars::JsonSchema)]
/// struct Archive { /// The post id, from `list_posts`.
///     id: i64 }
///
/// let tool = Tool::new("archive_post")
///     .description("Archive a post. It disappears from the site but can be restored.")
///     .group("posts")
///     .permission("posts.update")
///     .handle(|ctx: ToolContext, args: Archive| async move {
///         Ok(Json(posts::archive(args.id).await?))
///     });
/// ```
#[derive(Clone)]
pub struct Tool {
    pub(crate) name: String,
    pub(crate) title: Option<String>,
    pub(crate) description: String,
    pub(crate) input_schema: Value,
    pub(crate) output_schema: Option<Value>,
    pub(crate) annotations: Annotations,
    pub(crate) group: Option<String>,
    pub(crate) access: Option<Access>,
    pub(crate) permissions: BTreeSet<String>,
    pub(crate) categories: BTreeSet<Category>,
    pub(crate) approval: ApprovalRule,
    pub(crate) toolsets: BTreeSet<String>,
    pub(crate) rate_limit: Option<u32>,
    pub(crate) meta: Map<String, Value>,
    pub(crate) handler: Arc<dyn ToolHandler>,
}

impl fmt::Debug for Tool {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("Tool")
            .field("name", &self.name)
            .field("group", &self.group)
            .field("access", &self.access())
            .field("permissions", &self.permissions)
            .finish_non_exhaustive()
    }
}

/// Name prefixes of tools that only read.
pub const READ_PREFIXES: &[&str] = &[
    "list_",
    "get_",
    "search_",
    "read_",
    "count_",
    "find_",
    "show_",
    "describe_",
    "whoami",
];
/// Name prefixes of tools that remove or overwrite data.
pub const DESTRUCTIVE_PREFIXES: &[&str] = &[
    "delete_",
    "remove_",
    "revoke_",
    "purge_",
    "destroy_",
    "drop_",
    "reset_",
    "wipe_",
    "erase_",
    "cancel_",
    "disconnect_",
    "unlink_",
    "clear_",
    "permanently_",
    "replace_",
    "overwrite_",
    "truncate_",
    "force_",
];
/// Name prefixes of tools whose repeat calls have no further effect.
pub const IDEMPOTENT_PREFIXES: &[&str] = &[
    "update_",
    "set_",
    "delete_",
    "remove_",
    "revoke_",
    "put_",
    "replace_",
    "enable_",
    "disable_",
    "mark_",
    "publish_",
    "unpublish_",
    "archive_",
    "restore_",
    "sync_",
    "toggle_on_",
];
/// Name fragments of tools that reach outside the application.
pub const OPEN_WORLD_FRAGMENTS: &[&str] = &[
    "send_",
    "email",
    "sms",
    "whatsapp",
    "telegram",
    "webhook",
    "notify_",
    "broadcast_",
    "push_",
    "fetch_url",
    "import_from_url",
    "http_",
];

impl Tool {
    /// A tool with this name. Names are 1 to 128 characters of `A-Z a-z 0-9 _ - .`.
    pub fn new(name: impl Into<String>) -> Self {
        Self {
            name: name.into(),
            title: None,
            description: String::new(),
            input_schema: schema::empty_object(),
            output_schema: None,
            annotations: Annotations::default(),
            group: None,
            access: None,
            permissions: BTreeSet::new(),
            categories: BTreeSet::new(),
            approval: ApprovalRule::Policy,
            toolsets: BTreeSet::new(),
            rate_limit: None,
            meta: Map::new(),
            handler: Arc::new(Missing),
        }
    }

    /// What the tool does, written for the model: where ids come from, what is refused, what is
    /// irreversible.
    #[must_use]
    pub fn description(mut self, description: impl Into<String>) -> Self {
        self.description = description.into();
        self
    }

    /// A human-readable title.
    #[must_use]
    pub fn title(mut self, title: impl Into<String>) -> Self {
        self.title = Some(title.into());
        self
    }

    /// The capability group, as token scopes name it (`posts`, `billing`).
    #[must_use]
    pub fn group(mut self, group: impl Into<String>) -> Self {
        self.group = Some(group.into());
        self
    }

    /// Declare the tool read-only, whatever its name.
    #[must_use]
    pub fn read_only(mut self) -> Self {
        self.access = Some(Access::Read);
        self
    }

    /// Declare the tool a write, whatever its name.
    #[must_use]
    pub fn writes(mut self) -> Self {
        self.access = Some(Access::Write);
        self
    }

    /// Require a permission the user must hold and the token's scope must cover.
    #[must_use]
    pub fn permission(mut self, permission: impl Into<String>) -> Self {
        self.permissions.insert(permission.into());
        self
    }

    /// Require several permissions.
    #[must_use]
    pub fn permissions<I, S>(mut self, permissions: I) -> Self
    where
        I: IntoIterator<Item = S>,
        S: Into<String>,
    {
        self.permissions
            .extend(permissions.into_iter().map(Into::into));
        self
    }

    /// Add a harm category for the approval policy.
    #[must_use]
    pub fn category(mut self, category: Category) -> Self {
        self.categories.insert(category);
        if category == Category::External || category == Category::Messaging {
            self.annotations.open_world_hint.get_or_insert(true);
        }
        self
    }

    /// Always ask the user to approve a call in the app.
    #[must_use]
    pub fn dangerous(mut self) -> Self {
        self.approval = ApprovalRule::Always;
        self
    }

    /// Set the approval rule.
    #[must_use]
    pub fn approval(mut self, rule: ApprovalRule) -> Self {
        self.approval = rule;
        self
    }

    /// Put the tool in a named toolset (`?toolset=<name>`).
    #[must_use]
    pub fn toolset(mut self, toolset: impl Into<String>) -> Self {
        self.toolsets.insert(toolset.into());
        self
    }

    /// Put the tool in the `core` toolset.
    #[must_use]
    pub fn core(self) -> Self {
        self.toolset("core")
    }

    /// Set the destructive hint.
    #[must_use]
    pub fn destructive(mut self, destructive: bool) -> Self {
        self.annotations.destructive_hint = Some(destructive);
        if destructive {
            self.categories.insert(Category::Destructive);
        }
        self
    }

    /// Set the idempotent hint.
    #[must_use]
    pub fn idempotent(mut self, idempotent: bool) -> Self {
        self.annotations.idempotent_hint = Some(idempotent);
        self
    }

    /// Set the open-world hint.
    #[must_use]
    pub fn open_world(mut self, open_world: bool) -> Self {
        self.annotations.open_world_hint = Some(open_world);
        self
    }

    /// Calls per minute one token may make to this tool, on top of the token's overall limit.
    #[must_use]
    pub fn rate_limit(mut self, per_minute: u32) -> Self {
        self.rate_limit = Some(per_minute);
        self
    }

    /// Replace the input schema (for [`handle_raw`](Self::handle_raw)).
    #[must_use]
    pub fn input_schema(mut self, schema: Value) -> Self {
        self.input_schema = schema;
        self
    }

    /// Replace the output schema.
    #[must_use]
    pub fn output_schema(mut self, schema: Value) -> Self {
        self.output_schema = Some(schema);
        self
    }

    /// Add a `_meta` entry to the tool definition.
    #[must_use]
    pub fn meta(mut self, key: impl Into<String>, value: Value) -> Self {
        self.meta.insert(key.into(), value);
        self
    }

    /// Handle calls with a typed closure. `A` gives the input schema; a [`Json<T>`] result gives
    /// the output schema.
    #[must_use]
    pub fn handle<A, R, F, Fut>(mut self, function: F) -> Self
    where
        F: Fn(ToolContext, A) -> Fut + Send + Sync + 'static,
        Fut: Future<Output = ToolResult<R>> + Send + 'static,
        A: DeserializeOwned + JsonSchema + Send + 'static,
        R: IntoToolResult,
    {
        self.input_schema = schema::input_schema::<A>();
        if let Some(output) = R::output_schema() {
            self.output_schema = Some(output);
        }
        self.handler = Arc::new(Typed {
            function,
            unit: schema::is_unit::<A>(),
            _arguments: std::marker::PhantomData,
        });
        self
    }

    /// Handle calls with the raw JSON arguments, checked against
    /// [`input_schema`](Self::input_schema) first. Set the schema before calling this.
    #[must_use]
    pub fn handle_raw<F, Fut>(mut self, function: F) -> Self
    where
        F: Fn(ToolContext, Value) -> Fut + Send + Sync + 'static,
        Fut: Future<Output = ToolResult<CallToolResult>> + Send + 'static,
    {
        self.handler = Arc::new(Raw {
            function,
            schema: Arc::new(self.input_schema.clone()),
        });
        self
    }

    /// Use an existing handler.
    #[must_use]
    pub fn handler(mut self, handler: Arc<dyn ToolHandler>) -> Self {
        self.handler = handler;
        self
    }

    /// The name.
    #[must_use]
    pub fn name(&self) -> &str {
        &self.name
    }

    /// The group, `general` when none was set.
    #[must_use]
    pub fn group_name(&self) -> &str {
        self.group.as_deref().unwrap_or("general")
    }

    /// The required permissions.
    #[must_use]
    pub fn required_permissions(&self) -> &BTreeSet<String> {
        &self.permissions
    }

    /// The harm categories.
    #[must_use]
    pub fn categories(&self) -> &BTreeSet<Category> {
        &self.categories
    }

    /// The access level: declared, or `Read` for read-style names and `Write` otherwise.
    #[must_use]
    pub fn access(&self) -> Access {
        self.access.unwrap_or_else(|| {
            if READ_PREFIXES
                .iter()
                .any(|prefix| self.name.starts_with(prefix))
            {
                Access::Read
            } else {
                Access::Write
            }
        })
    }

    /// The behaviour hints, every one filled: explicit values win, the rest are derived from
    /// the access level, the categories and the name.
    #[must_use]
    pub fn effective_annotations(&self) -> Annotations {
        let read = self.access() == Access::Read;
        let name = self.name.as_str();
        let starts = |prefixes: &[&str]| prefixes.iter().any(|prefix| name.starts_with(prefix));
        let destructive = !read
            && (starts(DESTRUCTIVE_PREFIXES) || self.categories.contains(&Category::Destructive));
        let idempotent = read || starts(IDEMPOTENT_PREFIXES);
        let open_world = self.categories.contains(&Category::External)
            || self.categories.contains(&Category::Messaging)
            || OPEN_WORLD_FRAGMENTS
                .iter()
                .any(|fragment| name.contains(fragment));
        Annotations {
            title: self
                .annotations
                .title
                .clone()
                .or_else(|| self.title.clone()),
            read_only_hint: Some(read),
            destructive_hint: Some(if read {
                false
            } else {
                self.annotations.destructive_hint.unwrap_or(destructive)
            }),
            idempotent_hint: Some(self.annotations.idempotent_hint.unwrap_or(idempotent)),
            open_world_hint: Some(self.annotations.open_world_hint.unwrap_or(open_world)),
        }
    }

    /// Whether the name is valid.
    #[must_use]
    pub fn valid_name(name: &str) -> bool {
        (1..=128).contains(&name.len())
            && name
                .bytes()
                .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'_' | b'-' | b'.'))
    }

    /// The `tools/list` entry.
    #[must_use]
    pub fn definition(&self) -> Value {
        let mut definition = serde_json::json!({
            "name": self.name,
            "description": self.description,
            "inputSchema": self.input_schema,
            "annotations": self.effective_annotations(),
        });
        if let Some(title) = &self.title {
            definition["title"] = Value::String(title.clone());
        }
        if let Some(output) = &self.output_schema {
            definition["outputSchema"] = output.clone();
        }
        if !self.meta.is_empty() {
            definition["_meta"] = Value::Object(self.meta.clone());
        }
        definition
    }

    /// Add the `confirm` argument of the confirm-flag mode to the input schema.
    pub(crate) fn add_confirm_flag(&mut self) {
        if let Some(object) = self.input_schema.as_object_mut() {
            object.insert("type".into(), Value::String("object".into()));
            let properties = object
                .entry("properties")
                .or_insert_with(|| Value::Object(Map::new()));
            if let Some(properties) = properties.as_object_mut() {
                properties.insert(
                    "confirm".into(),
                    serde_json::json!({
                        "type": "boolean",
                        "description": "Set to true only after the user explicitly agreed to this exact action. Without it nothing is changed."
                    }),
                );
            }
        }
        self.annotations.destructive_hint = Some(true);
    }
}

/// A tool registered by `#[mcp::tool]`, collected for [`Server::discover`](crate::Server::discover).
#[doc(hidden)]
pub struct ToolRegistration {
    /// The server the tool belongs to (`"default"` unless the attribute names one).
    pub server: &'static str,
    /// Builds the tool.
    pub build: fn() -> Tool,
}

inventory::collect!(ToolRegistration);

#[cfg(test)]
mod tests {
    use super::*;

    fn named(name: &str) -> Tool {
        Tool::new(name)
    }

    #[test]
    fn access_and_hints_are_derived_from_the_name() {
        let list = named("list_posts").effective_annotations();
        assert_eq!(list.read_only_hint, Some(true));
        assert_eq!(list.destructive_hint, Some(false));
        assert_eq!(list.idempotent_hint, Some(true));
        assert_eq!(list.open_world_hint, Some(false));

        let delete = named("delete_post").effective_annotations();
        assert_eq!(delete.read_only_hint, Some(false));
        assert_eq!(delete.destructive_hint, Some(true));
        assert_eq!(delete.idempotent_hint, Some(true));

        let create = named("create_post").effective_annotations();
        assert_eq!(create.destructive_hint, Some(false));
        assert_eq!(create.idempotent_hint, Some(false));

        let send = named("send_campaign").effective_annotations();
        assert_eq!(send.open_world_hint, Some(true));
    }

    #[test]
    fn explicit_hints_win() {
        let tool = named("delete_draft")
            .destructive(false)
            .open_world(true)
            .read_only();
        let hints = tool.effective_annotations();
        assert_eq!(hints.read_only_hint, Some(true));
        assert_eq!(hints.destructive_hint, Some(false));
        assert_eq!(hints.open_world_hint, Some(true));
        assert_eq!(named("archive").writes().access(), Access::Write);
        assert!(
            named("x")
                .destructive(true)
                .categories()
                .contains(&Category::Destructive)
        );
    }

    #[test]
    fn names_are_validated() {
        assert!(Tool::valid_name("posts.create-v2_x"));
        assert!(!Tool::valid_name(""));
        assert!(!Tool::valid_name("has space"));
        assert!(!Tool::valid_name(&"a".repeat(129)));
    }

    #[test]
    fn confirm_flag_is_added_to_the_schema() {
        let mut tool = named("delete_post");
        tool.add_confirm_flag();
        assert_eq!(
            tool.input_schema["properties"]["confirm"]["type"],
            "boolean"
        );
        assert_eq!(tool.effective_annotations().destructive_hint, Some(true));
        assert_eq!(Category::parse("money"), Some(Category::Money));
        assert_eq!(Category::parse("nope"), None);
    }
}
