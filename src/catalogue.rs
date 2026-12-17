//! The indexed tools, resources and prompts of a server, built once at boot.

use std::collections::{BTreeMap, HashMap};
use std::sync::Arc;

use serde_json::{Value, json};

use crate::prompt::Prompt;
use crate::resource::Resource;
use crate::tool::{Access, Tool};

/// One capability group: its tools by access level and the permissions they require.
#[derive(Debug, Clone, Default)]
#[non_exhaustive]
pub struct Group {
    /// Read tools.
    pub read: Vec<String>,
    /// Write tools.
    pub write: Vec<String>,
}

/// Indexed definitions. Tools are sorted by name, so lists and pages are stable.
pub struct Catalogue {
    tools: Vec<Arc<Tool>>,
    by_name: HashMap<String, usize>,
    search_text: Vec<(String, String)>,
    groups: BTreeMap<String, Group>,
    resources: Vec<Arc<Resource>>,
    prompts: Vec<Arc<Prompt>>,
}

impl std::fmt::Debug for Catalogue {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("Catalogue")
            .field("tools", &self.tools.len())
            .field("resources", &self.resources.len())
            .field("prompts", &self.prompts.len())
            .finish()
    }
}

impl Catalogue {
    /// Index the definitions.
    ///
    /// # Errors
    ///
    /// A message naming an invalid or duplicate tool name, a duplicate prompt or resource.
    pub fn new(
        mut tools: Vec<Tool>,
        mut resources: Vec<Resource>,
        mut prompts: Vec<Prompt>,
    ) -> Result<Self, String> {
        tools.sort_by(|left, right| left.name.cmp(&right.name));
        let mut by_name = HashMap::new();
        let mut groups: BTreeMap<String, Group> = BTreeMap::new();
        for (index, tool) in tools.iter().enumerate() {
            if !Tool::valid_name(&tool.name) {
                return Err(format!(
                    "invalid MCP tool name {:?}: use 1 to 128 of A-Z a-z 0-9 _ - .",
                    tool.name
                ));
            }
            if by_name.insert(tool.name.clone(), index).is_some() {
                return Err(format!("the MCP tool {:?} is registered twice", tool.name));
            }
            if crate::meta_tools::is_builtin(&tool.name) {
                continue;
            }
            let group = groups.entry(tool.group_name().to_owned()).or_default();
            match tool.access() {
                Access::Read => group.read.push(tool.name.clone()),
                Access::Write => group.write.push(tool.name.clone()),
            }
        }
        resources.sort_by(|left, right| left.uri.cmp(&right.uri));
        for pair in resources.windows(2) {
            if pair[0].uri == pair[1].uri {
                return Err(format!(
                    "the MCP resource {:?} is registered twice",
                    pair[0].uri
                ));
            }
        }
        prompts.sort_by(|left, right| left.name.cmp(&right.name));
        for pair in prompts.windows(2) {
            if pair[0].name == pair[1].name {
                return Err(format!(
                    "the MCP prompt {:?} is registered twice",
                    pair[0].name
                ));
            }
        }
        let search_text = tools
            .iter()
            .map(|tool| (tool.name.to_lowercase(), tool.description.to_lowercase()))
            .collect();
        Ok(Self {
            tools: tools.into_iter().map(Arc::new).collect(),
            by_name,
            search_text,
            groups,
            resources: resources.into_iter().map(Arc::new).collect(),
            prompts: prompts.into_iter().map(Arc::new).collect(),
        })
    }

    /// Every tool, sorted by name.
    #[must_use]
    pub fn tools(&self) -> &[Arc<Tool>] {
        &self.tools
    }

    /// A tool by name.
    #[must_use]
    pub fn tool(&self, name: &str) -> Option<&Arc<Tool>> {
        self.by_name.get(name).map(|index| &self.tools[*index])
    }

    /// The capability groups.
    #[must_use]
    pub fn groups(&self) -> &BTreeMap<String, Group> {
        &self.groups
    }

    /// Every resource and template, sorted by URI.
    #[must_use]
    pub fn resources(&self) -> &[Arc<Resource>] {
        &self.resources
    }

    /// Every prompt, sorted by name.
    #[must_use]
    pub fn prompts(&self) -> &[Arc<Prompt>] {
        &self.prompts
    }

    /// A prompt by name.
    #[must_use]
    pub fn prompt(&self, name: &str) -> Option<&Arc<Prompt>> {
        self.prompts.iter().find(|prompt| prompt.name == name)
    }

    /// The resource serving `uri`: an exact URI first, then the first matching template.
    #[must_use]
    pub fn resource_for(&self, uri: &str) -> Option<(&Arc<Resource>, BTreeMap<String, String>)> {
        self.resources
            .iter()
            .filter(|resource| !resource.template)
            .chain(self.resources.iter().filter(|resource| resource.template))
            .find_map(|resource| resource.matches(uri).map(|variables| (resource, variables)))
    }

    /// Whether a tool is listed in a toolset. Meta tools are in every toolset.
    #[must_use]
    pub fn in_toolset(tool: &Tool, toolset: Option<&str>) -> bool {
        match toolset {
            None => true,
            Some(toolset) => {
                crate::meta_tools::is_builtin(&tool.name) || tool.toolsets.contains(toolset)
            }
        }
    }

    /// Search tool indexes: every word must appear in the name or the description; a name hit
    /// scores 3 and a description hit 1. Returns indexes, best first.
    #[must_use]
    pub fn search(&self, query: &str) -> Vec<usize> {
        let words: Vec<String> = query.split_whitespace().map(str::to_lowercase).collect();
        let mut hits: Vec<(usize, usize)> = self
            .search_text
            .iter()
            .enumerate()
            .filter_map(|(index, (name, description))| {
                let mut score = 0;
                for word in &words {
                    if name.contains(word.as_str()) {
                        score += 3;
                    } else if description.contains(word.as_str()) {
                        score += 1;
                    } else {
                        return None;
                    }
                }
                Some((index, score))
            })
            .collect();
        hits.sort_by(|left, right| right.1.cmp(&left.1).then(left.0.cmp(&right.0)));
        hits.into_iter().map(|(index, _)| index).collect()
    }

    /// The console's catalogue: groups with their read and write tools.
    #[must_use]
    pub fn groups_json(&self) -> Value {
        Value::Array(
            self.groups
                .iter()
                .map(|(name, group)| {
                    let permissions: std::collections::BTreeSet<&String> = group
                        .read
                        .iter()
                        .chain(&group.write)
                        .filter_map(|tool| self.tool(tool))
                        .flat_map(|tool| tool.permissions.iter())
                        .collect();
                    json!({
                        "group": name,
                        "read_tools": group.read,
                        "write_tools": group.write,
                        "read_count": group.read.len(),
                        "write_count": group.write.len(),
                        "permissions": permissions,
                    })
                })
                .collect(),
        )
    }
}

/// An opaque, tamper-evident page cursor holding an offset.
///
/// # Errors
///
/// Fails when `APP_KEY` is missing.
pub fn encode_cursor(scope: &str, offset: usize) -> laravel::Result<String> {
    crate::crypto::seal("cursor", &json!({ "s": scope, "o": offset }))
}

/// Read a cursor made by [`encode_cursor`] for the same scope.
///
/// # Errors
///
/// Fails when `APP_KEY` is missing.
pub fn decode_cursor(scope: &str, cursor: &str) -> laravel::Result<Option<usize>> {
    Ok(crate::crypto::unseal("cursor", cursor)?.and_then(|value| {
        (value.get("s").and_then(Value::as_str) == Some(scope))
            .then(|| value.get("o").and_then(Value::as_u64))
            .flatten()
            .and_then(|offset| usize::try_from(offset).ok())
    }))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn catalogue() -> Catalogue {
        Catalogue::new(
            vec![
                Tool::new("list_posts")
                    .description("List blog posts")
                    .group("posts")
                    .core(),
                Tool::new("delete_post")
                    .description("Delete a post forever")
                    .group("posts"),
                Tool::new("send_newsletter")
                    .description("Email every subscriber about posts")
                    .group("mail"),
            ],
            vec![
                Resource::template("app://posts/{id}", "post"),
                Resource::new("app://posts/latest", "latest"),
            ],
            vec![Prompt::new("summarize")],
        )
        .unwrap()
    }

    #[test]
    fn sorts_indexes_and_groups() {
        let catalogue = catalogue();
        let names: Vec<&str> = catalogue.tools().iter().map(|tool| tool.name()).collect();
        assert_eq!(names, ["delete_post", "list_posts", "send_newsletter"]);
        assert_eq!(catalogue.groups()["posts"].read, ["list_posts"]);
        assert_eq!(catalogue.groups()["posts"].write, ["delete_post"]);
        assert!(catalogue.tool("list_posts").is_some());
        assert!(catalogue.prompt("summarize").is_some());
        let groups = catalogue.groups_json();
        assert_eq!(groups[0]["group"], "mail");
    }

    #[test]
    fn resources_prefer_exact_uris() {
        let catalogue = catalogue();
        let (resource, _) = catalogue.resource_for("app://posts/latest").unwrap();
        assert_eq!(resource.uri(), "app://posts/latest");
        let (resource, variables) = catalogue.resource_for("app://posts/9").unwrap();
        assert_eq!(resource.uri(), "app://posts/{id}");
        assert_eq!(variables["id"], "9");
        assert!(catalogue.resource_for("app://nothing").is_none());
    }

    #[test]
    fn search_requires_every_word_and_ranks_names_first() {
        let catalogue = catalogue();
        let hits: Vec<&str> = catalogue
            .search("post")
            .into_iter()
            .map(|index| catalogue.tools()[index].name())
            .collect();
        assert_eq!(hits, ["delete_post", "list_posts", "send_newsletter"]);
        assert_eq!(catalogue.search("delete forever").len(), 1);
        assert!(catalogue.search("missing").is_empty());
    }

    #[test]
    fn toolsets_and_duplicates() {
        let catalogue = catalogue();
        assert!(Catalogue::in_toolset(
            catalogue.tool("list_posts").unwrap(),
            Some("core")
        ));
        assert!(!Catalogue::in_toolset(
            catalogue.tool("delete_post").unwrap(),
            Some("core")
        ));
        assert!(Catalogue::in_toolset(
            catalogue.tool("delete_post").unwrap(),
            None
        ));
        assert!(Catalogue::new(vec![Tool::new("a"), Tool::new("a")], vec![], vec![]).is_err());
        assert!(Catalogue::new(vec![Tool::new("bad name")], vec![], vec![]).is_err());
        assert!(
            Catalogue::new(
                vec![],
                vec![Resource::new("a://x", "x"), Resource::new("a://x", "y")],
                vec![]
            )
            .is_err()
        );
    }
}
