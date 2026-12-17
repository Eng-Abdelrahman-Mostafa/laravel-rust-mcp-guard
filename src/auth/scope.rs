//! What a token may reach.

use std::collections::{BTreeMap, BTreeSet};

use serde::{Deserialize, Serialize};

use crate::tool::Access;

/// A token's scope.
///
/// `Full` is the user's own permissions, checked on every call, never more. `Limited` narrows that
/// further to some permissions and capability groups. Either way the user must still hold a
/// tool's permissions when it is called.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(tag = "mode", rename_all = "lowercase")]
#[non_exhaustive]
pub enum Scope {
    /// Everything the user may do.
    #[default]
    Full,
    /// Only these permissions and groups.
    Limited {
        /// Permissions the token may use.
        #[serde(default)]
        permissions: BTreeSet<String>,
        /// Capability groups and the access level granted on each.
        #[serde(default)]
        groups: BTreeMap<String, Access>,
    },
}

impl Scope {
    /// A limited scope.
    #[must_use]
    pub fn limited<P, G, S>(permissions: P, groups: G) -> Self
    where
        P: IntoIterator<Item = S>,
        S: Into<String>,
        G: IntoIterator<Item = (S, Access)>,
    {
        Self::Limited {
            permissions: permissions.into_iter().map(Into::into).collect(),
            groups: groups
                .into_iter()
                .map(|(group, access)| (group.into(), access))
                .collect(),
        }
    }

    /// Whether the scope reaches a tool (or resource or prompt) in `group` with `access` that
    /// requires `permissions`.
    ///
    /// A limited scope reaches it when it grants the group at that access level (`rw` covers
    /// `ro`), or when the item requires permissions and the scope lists all of them.
    #[must_use]
    pub fn covers(&self, group: &str, access: Access, permissions: &BTreeSet<String>) -> bool {
        match self {
            Self::Full => true,
            Self::Limited {
                permissions: granted,
                groups,
            } => {
                groups.get(group).is_some_and(|level| *level >= access)
                    || (!permissions.is_empty() && permissions.is_subset(granted))
            }
        }
    }

    /// Whether this is an empty limited scope, which is refused at issuance.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        matches!(self, Self::Limited { permissions, groups } if permissions.is_empty() && groups.is_empty())
    }

    /// The OAuth `scope` string: `mcp` for full, else `perm:<name>` and `<group>:<ro|rw>` words.
    #[must_use]
    pub fn to_oauth(&self) -> String {
        match self {
            Self::Full => "mcp".into(),
            Self::Limited {
                permissions,
                groups,
            } => permissions
                .iter()
                .map(|permission| format!("perm:{permission}"))
                .chain(
                    groups
                        .iter()
                        .map(|(group, access)| format!("{group}:{}", access.as_scope())),
                )
                .collect::<Vec<_>>()
                .join(" "),
        }
    }

    /// Parse an OAuth `scope` string. An empty string or one containing `mcp` is full.
    #[must_use]
    pub fn from_oauth(scope: &str) -> Self {
        let words: Vec<&str> = scope.split_whitespace().collect();
        if words.is_empty() || words.contains(&"mcp") {
            return Self::Full;
        }
        let mut permissions = BTreeSet::new();
        let mut groups = BTreeMap::new();
        for word in words {
            if let Some(permission) = word.strip_prefix("perm:") {
                permissions.insert(permission.to_owned());
            } else if let Some((group, level)) = word.rsplit_once(':') {
                let access = match level {
                    "ro" => Access::Read,
                    "rw" => Access::Write,
                    _ => continue,
                };
                let entry = groups.entry(group.to_owned()).or_insert(access);
                *entry = (*entry).max(access);
            }
        }
        Self::Limited {
            permissions,
            groups,
        }
    }

    /// The JSON the console shows.
    #[must_use]
    pub fn to_json(&self) -> serde_json::Value {
        serde_json::to_value(self).unwrap_or_default()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn set(items: &[&str]) -> BTreeSet<String> {
        items.iter().map(|item| (*item).to_owned()).collect()
    }

    #[test]
    fn full_covers_everything_limited_covers_its_grants() {
        assert!(Scope::Full.covers("posts", Access::Write, &set(&["posts.delete"])));
        let scope = Scope::limited(["posts.create"], [("billing", Access::Read)]);
        assert!(scope.covers("posts", Access::Write, &set(&["posts.create"])));
        assert!(!scope.covers(
            "posts",
            Access::Write,
            &set(&["posts.create", "posts.delete"])
        ));
        assert!(scope.covers("billing", Access::Read, &set(&[])));
        assert!(!scope.covers("billing", Access::Write, &set(&[])));
        assert!(!scope.covers("posts", Access::Read, &set(&[])));
        let rw = Scope::limited(
            Vec::<String>::new(),
            [("billing".to_owned(), Access::Write)],
        );
        assert!(rw.covers("billing", Access::Read, &set(&[])));
    }

    #[test]
    fn empty_limited_scopes_are_detected() {
        assert!(Scope::limited(Vec::<String>::new(), Vec::<(String, Access)>::new()).is_empty());
        assert!(!Scope::Full.is_empty());
    }

    #[test]
    fn oauth_strings_round_trip() {
        assert_eq!(Scope::from_oauth(""), Scope::Full);
        assert_eq!(Scope::from_oauth("mcp offline_access"), Scope::Full);
        let scope = Scope::from_oauth("perm:posts.create billing:ro billing:rw junk:zz");
        assert_eq!(
            scope,
            Scope::limited(["posts.create"], [("billing", Access::Write)])
        );
        assert_eq!(scope.to_oauth(), "perm:posts.create billing:rw");
        assert_eq!(Scope::Full.to_oauth(), "mcp");
        let json = serde_json::to_value(&scope).unwrap();
        assert_eq!(json["mode"], "limited");
        assert_eq!(json["groups"]["billing"], "write");
        assert_eq!(serde_json::from_value::<Scope>(json).unwrap(), scope);
    }
}
