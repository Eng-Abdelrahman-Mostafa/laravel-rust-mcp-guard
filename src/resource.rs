//! Resources: fixed URIs and RFC 6570 (level 1) templates.

use std::collections::{BTreeMap, BTreeSet};
use std::future::Future;
use std::sync::Arc;

use futures::future::BoxFuture;
use serde_json::{Value, json};

use crate::context::ToolContext;
use crate::error::ToolResult;
use crate::protocol::ResourceContents;
use crate::tool::Access;

/// Reads a resource.
pub trait ResourceHandler: Send + Sync + 'static {
    /// Read the resource at `uri`; `variables` holds the template's values.
    fn read(
        &self,
        context: ToolContext,
        uri: String,
        variables: BTreeMap<String, String>,
    ) -> BoxFuture<'static, ToolResult<Vec<ResourceContents>>>;
}

impl<F, Fut> ResourceHandler for F
where
    F: Fn(ToolContext, String, BTreeMap<String, String>) -> Fut + Send + Sync + 'static,
    Fut: Future<Output = ToolResult<Vec<ResourceContents>>> + Send + 'static,
{
    fn read(
        &self,
        context: ToolContext,
        uri: String,
        variables: BTreeMap<String, String>,
    ) -> BoxFuture<'static, ToolResult<Vec<ResourceContents>>> {
        Box::pin(self(context, uri, variables))
    }
}

/// Suggests values for a prompt argument or template variable.
pub type Completer =
    Arc<dyn Fn(ToolContext, String) -> BoxFuture<'static, ToolResult<Vec<String>>> + Send + Sync>;

pub(crate) fn completer<F, Fut>(function: F) -> Completer
where
    F: Fn(ToolContext, String) -> Fut + Send + Sync + 'static,
    Fut: Future<Output = ToolResult<Vec<String>>> + Send + 'static,
{
    Arc::new(move |context, prefix| Box::pin(function(context, prefix)))
}

pub(crate) fn static_completer(values: Vec<String>) -> Completer {
    let values = Arc::new(values);
    Arc::new(move |_context, prefix: String| {
        let values = Arc::clone(&values);
        Box::pin(async move {
            Ok(values
                .iter()
                .filter(|value| value.starts_with(&prefix))
                .cloned()
                .collect())
        })
    })
}

/// A resource or resource template.
///
/// ```ignore
/// Resource::template("app://posts/{id}", "post")
///     .description("One post as JSON.")
///     .mime_type("application/json")
///     .permission("posts.view")
///     .handle(|ctx, uri, vars| async move {
///         let post = posts::find(vars["id"].parse()?).await?;
///         Ok(vec![ResourceContents::text(uri, "application/json", serde_json::to_string(&post)?)])
///     })
/// ```
#[derive(Clone)]
pub struct Resource {
    pub(crate) uri: String,
    pub(crate) name: String,
    pub(crate) title: Option<String>,
    pub(crate) description: Option<String>,
    pub(crate) mime_type: Option<String>,
    pub(crate) template: bool,
    pub(crate) group: Option<String>,
    pub(crate) permissions: BTreeSet<String>,
    pub(crate) completions: BTreeMap<String, Completer>,
    pub(crate) handler: Option<Arc<dyn ResourceHandler>>,
}

impl std::fmt::Debug for Resource {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("Resource")
            .field("uri", &self.uri)
            .field("template", &self.template)
            .finish_non_exhaustive()
    }
}

impl Resource {
    /// A resource at a fixed URI.
    pub fn new(uri: impl Into<String>, name: impl Into<String>) -> Self {
        Self {
            uri: uri.into(),
            name: name.into(),
            title: None,
            description: None,
            mime_type: None,
            template: false,
            group: None,
            permissions: BTreeSet::new(),
            completions: BTreeMap::new(),
            handler: None,
        }
    }

    /// A resource template such as `app://posts/{id}`.
    pub fn template(uri_template: impl Into<String>, name: impl Into<String>) -> Self {
        Self {
            template: true,
            ..Self::new(uri_template, name)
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

    /// The MIME type of the contents.
    #[must_use]
    pub fn mime_type(mut self, mime_type: impl Into<String>) -> Self {
        self.mime_type = Some(mime_type.into());
        self
    }

    /// The capability group (read access).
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

    /// Suggest values for a template variable.
    #[must_use]
    pub fn complete<F, Fut>(mut self, variable: impl Into<String>, function: F) -> Self
    where
        F: Fn(ToolContext, String) -> Fut + Send + Sync + 'static,
        Fut: Future<Output = ToolResult<Vec<String>>> + Send + 'static,
    {
        self.completions
            .insert(variable.into(), completer(function));
        self
    }

    /// Suggest values from a fixed list.
    #[must_use]
    pub fn complete_values<I, S>(mut self, variable: impl Into<String>, values: I) -> Self
    where
        I: IntoIterator<Item = S>,
        S: Into<String>,
    {
        self.completions.insert(
            variable.into(),
            static_completer(values.into_iter().map(Into::into).collect()),
        );
        self
    }

    /// Read with this handler.
    #[must_use]
    pub fn handle(mut self, handler: impl ResourceHandler) -> Self {
        self.handler = Some(Arc::new(handler));
        self
    }

    /// The group, `general` when none was set.
    #[must_use]
    pub fn group_name(&self) -> &str {
        self.group.as_deref().unwrap_or("general")
    }

    /// Resources are reads.
    #[must_use]
    pub fn access(&self) -> Access {
        Access::Read
    }

    /// The URI or template.
    #[must_use]
    pub fn uri(&self) -> &str {
        &self.uri
    }

    /// The `resources/list` or `resources/templates/list` entry.
    #[must_use]
    pub fn definition(&self) -> Value {
        let mut out = if self.template {
            json!({ "uriTemplate": self.uri, "name": self.name })
        } else {
            json!({ "uri": self.uri, "name": self.name })
        };
        if let Some(title) = &self.title {
            out["title"] = json!(title);
        }
        if let Some(description) = &self.description {
            out["description"] = json!(description);
        }
        if let Some(mime_type) = &self.mime_type {
            out["mimeType"] = json!(mime_type);
        }
        out
    }

    /// Match `uri` against this resource, returning the template's variables.
    #[must_use]
    pub fn matches(&self, uri: &str) -> Option<BTreeMap<String, String>> {
        if !self.template {
            return (self.uri == uri).then(BTreeMap::new);
        }
        match_template(&self.uri, uri)
    }
}

/// Match a level-1 URI template: `{name}` matches one or more characters other than `/`, `?` and
/// `#`; values are percent-decoded.
#[must_use]
pub fn match_template(template: &str, uri: &str) -> Option<BTreeMap<String, String>> {
    let mut variables = BTreeMap::new();
    let mut rest = uri;
    let mut pattern = template;
    while !pattern.is_empty() {
        if let Some(after_brace) = pattern.strip_prefix('{') {
            let close = after_brace.find('}')?;
            let name = &after_brace[..close];
            pattern = &after_brace[close + 1..];
            let literal_end = pattern.find('{').unwrap_or(pattern.len());
            let next_literal = &pattern[..literal_end];
            let stop = rest.find(['/', '?', '#']).unwrap_or(rest.len());
            let candidate = &rest[..stop];
            let end = if next_literal.is_empty() {
                candidate.len()
            } else {
                candidate.find(next_literal).unwrap_or(candidate.len())
            };
            if end == 0 {
                return None;
            }
            let value = percent_decode(&rest[..end])?;
            variables.insert(name.to_owned(), value);
            rest = &rest[end..];
        } else {
            let literal_end = pattern.find('{').unwrap_or(pattern.len());
            let literal = &pattern[..literal_end];
            rest = rest.strip_prefix(literal)?;
            pattern = &pattern[literal_end..];
        }
    }
    rest.is_empty().then_some(variables)
}

fn percent_decode(value: &str) -> Option<String> {
    let bytes = value.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut index = 0;
    while index < bytes.len() {
        if bytes[index] == b'%' {
            let hex = value.get(index + 1..index + 3)?;
            out.push(u8::from_str_radix(hex, 16).ok()?);
            index += 3;
        } else {
            out.push(bytes[index]);
            index += 1;
        }
    }
    String::from_utf8(out).ok()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn templates_match_and_decode() {
        let vars = match_template("app://posts/{id}", "app://posts/42").unwrap();
        assert_eq!(vars["id"], "42");
        let vars = match_template("app://{kind}/{id}.json", "app://posts/a%20b.json").unwrap();
        assert_eq!(vars["kind"], "posts");
        assert_eq!(vars["id"], "a b");
        assert!(match_template("app://posts/{id}", "app://posts/").is_none());
        assert!(match_template("app://posts/{id}", "app://posts/1/2").is_none());
        assert!(match_template("app://posts/{id}", "app://comments/1").is_none());
        assert!(match_template("app://x/{id}", "app://x/%zz").is_none());
    }

    #[test]
    fn fixed_resources_match_exactly() {
        let fixed = Resource::new("app://about", "about");
        assert!(fixed.matches("app://about").is_some());
        assert!(fixed.matches("app://about2").is_none());
        let definition = Resource::template("app://posts/{id}", "post")
            .mime_type("application/json")
            .definition();
        assert_eq!(definition["uriTemplate"], "app://posts/{id}");
        assert_eq!(definition["mimeType"], "application/json");
    }
}
