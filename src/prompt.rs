//! Prompts: templates the user can pick in the client.

use std::collections::{BTreeMap, BTreeSet};
use std::future::Future;
use std::sync::Arc;

use futures::future::BoxFuture;
use serde_json::{Value, json};

use crate::context::ToolContext;
use crate::error::ToolResult;
use crate::protocol::{PromptArgument, PromptResult};
use crate::resource::{Completer, completer, static_completer};
use crate::tool::Access;

/// Renders a prompt.
pub trait PromptHandler: Send + Sync + 'static {
    /// Render with the given arguments.
    fn render(
        &self,
        context: ToolContext,
        arguments: BTreeMap<String, String>,
    ) -> BoxFuture<'static, ToolResult<PromptResult>>;
}

impl<F, Fut> PromptHandler for F
where
    F: Fn(ToolContext, BTreeMap<String, String>) -> Fut + Send + Sync + 'static,
    Fut: Future<Output = ToolResult<PromptResult>> + Send + 'static,
{
    fn render(
        &self,
        context: ToolContext,
        arguments: BTreeMap<String, String>,
    ) -> BoxFuture<'static, ToolResult<PromptResult>> {
        Box::pin(self(context, arguments))
    }
}

/// A prompt.
#[derive(Clone)]
pub struct Prompt {
    pub(crate) name: String,
    pub(crate) title: Option<String>,
    pub(crate) description: Option<String>,
    pub(crate) arguments: Vec<PromptArgument>,
    pub(crate) group: Option<String>,
    pub(crate) permissions: BTreeSet<String>,
    pub(crate) completions: BTreeMap<String, Completer>,
    pub(crate) handler: Option<Arc<dyn PromptHandler>>,
}

impl std::fmt::Debug for Prompt {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("Prompt")
            .field("name", &self.name)
            .finish_non_exhaustive()
    }
}

impl Prompt {
    /// A prompt with this name.
    pub fn new(name: impl Into<String>) -> Self {
        Self {
            name: name.into(),
            title: None,
            description: None,
            arguments: Vec::new(),
            group: None,
            permissions: BTreeSet::new(),
            completions: BTreeMap::new(),
            handler: None,
        }
    }

    /// A title.
    #[must_use]
    pub fn title(mut self, title: impl Into<String>) -> Self {
        self.title = Some(title.into());
        self
    }

    /// A description.
    #[must_use]
    pub fn description(mut self, description: impl Into<String>) -> Self {
        self.description = Some(description.into());
        self
    }

    /// Declare an argument.
    #[must_use]
    pub fn argument(
        mut self,
        name: impl Into<String>,
        description: impl Into<String>,
        required: bool,
    ) -> Self {
        self.arguments.push(PromptArgument {
            name: name.into(),
            description: Some(description.into()),
            required,
        });
        self
    }

    /// The capability group.
    #[must_use]
    pub fn group(mut self, group: impl Into<String>) -> Self {
        self.group = Some(group.into());
        self
    }

    /// Require a permission.
    #[must_use]
    pub fn permission(mut self, permission: impl Into<String>) -> Self {
        self.permissions.insert(permission.into());
        self
    }

    /// Suggest values for an argument.
    #[must_use]
    pub fn complete<F, Fut>(mut self, argument: impl Into<String>, function: F) -> Self
    where
        F: Fn(ToolContext, String) -> Fut + Send + Sync + 'static,
        Fut: Future<Output = ToolResult<Vec<String>>> + Send + 'static,
    {
        self.completions
            .insert(argument.into(), completer(function));
        self
    }

    /// Suggest values from a fixed list.
    #[must_use]
    pub fn complete_values<I, S>(mut self, argument: impl Into<String>, values: I) -> Self
    where
        I: IntoIterator<Item = S>,
        S: Into<String>,
    {
        self.completions.insert(
            argument.into(),
            static_completer(values.into_iter().map(Into::into).collect()),
        );
        self
    }

    /// Render with this handler.
    #[must_use]
    pub fn handle(mut self, handler: impl PromptHandler) -> Self {
        self.handler = Some(Arc::new(handler));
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

    /// Prompts are reads.
    #[must_use]
    pub fn access(&self) -> Access {
        Access::Read
    }

    /// The names of required arguments missing from `given`.
    #[must_use]
    pub fn missing_arguments(&self, given: &BTreeMap<String, String>) -> Vec<String> {
        self.arguments
            .iter()
            .filter(|argument| argument.required && !given.contains_key(&argument.name))
            .map(|argument| argument.name.clone())
            .collect()
    }

    /// The `prompts/list` entry.
    #[must_use]
    pub fn definition(&self) -> Value {
        let mut out = json!({ "name": self.name, "arguments": self.arguments });
        if let Some(title) = &self.title {
            out["title"] = json!(title);
        }
        if let Some(description) = &self.description {
            out["description"] = json!(description);
        }
        out
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reports_missing_required_arguments() {
        let prompt = Prompt::new("summarize")
            .argument("topic", "What to summarize", true)
            .argument("tone", "How", false);
        let mut given = BTreeMap::new();
        assert_eq!(prompt.missing_arguments(&given), vec!["topic"]);
        given.insert("topic".into(), "x".into());
        assert!(prompt.missing_arguments(&given).is_empty());
        assert_eq!(prompt.definition()["arguments"][0]["required"], true);
    }
}
