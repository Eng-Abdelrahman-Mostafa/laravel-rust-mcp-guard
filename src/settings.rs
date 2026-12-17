//! The settings in effect for one owner: the [`McpConfig`] values a tenant (or the central
//! application) may override through [`SettingsProvider`](crate::overrides::SettingsProvider)s,
//! and per-owner approval rules.
//!
//! Group `mcp`. Keys (all optional):
//!
//! | Key | Type | Overrides |
//! |---|---|---|
//! | `approval_ttl_seconds` | integer ≥ 60 | [`McpConfig::approval_ttl_seconds`] |
//! | `approve_others_permission` | string or null | [`McpConfig::approve_others_permission`] |
//! | `rate_limit_per_minute` | integer ≥ 1 | [`McpConfig::rate_limit_per_minute`] |
//! | `ip_rate_limit_per_minute` | integer ≥ 1 | [`McpConfig::ip_rate_limit_per_minute`] |
//! | `token_default_days` | integer ≥ 1 | [`McpConfig::token_default_days`] |
//! | `token_max_days` | integer ≥ 1 | [`McpConfig::token_max_days`] |
//! | `allow_never_expiring_tokens` | bool | [`McpConfig::allow_never_expiring_tokens`] |
//! | `oauth_access_ttl_seconds` | integer ≥ 60 | [`McpConfig::oauth_access_ttl_seconds`] |
//! | `retention_days` | integer ≥ 1 | [`McpConfig::retention_days`] |
//! | `approval_always` | list of patterns | tools that always wait for approval |
//! | `approval_never` | list of patterns | tools that never do, unless marked dangerous in code |
//!
//! A pattern is a tool name (`delete_post`), a prefix glob (`delete_*`), `group:<group>` or
//! `category:<category>` (`category:money`). Approval rules apply to servers in
//! [`ApprovalMode::Approval`](crate::ApprovalMode::Approval).

use serde_json::{Map, Value};

use crate::config::McpConfig;
use crate::scope::Scope;
use crate::tool::{ApprovalRule, Tool};

/// The settings group of this crate.
pub const GROUP: &str = "mcp";

/// The per-owner settings in effect. See the [module docs](self).
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct McpSettings {
    /// Lifetime of a pending approval, in seconds.
    pub approval_ttl_seconds: i64,
    /// The permission that lets a user decide other users' approvals.
    pub approve_others_permission: Option<String>,
    /// The permission of the token and activity console (not overridable: it guards the console
    /// that shows every owner's tokens).
    pub manage_permission: String,
    /// Tool calls one token may make per minute.
    pub rate_limit_per_minute: u32,
    /// Failed authentications per minute from one IP address.
    pub ip_rate_limit_per_minute: u32,
    /// Default token lifetime, in days.
    pub token_default_days: i64,
    /// Longest token lifetime, in days.
    pub token_max_days: i64,
    /// Whether a token may never expire.
    pub allow_never_expiring_tokens: bool,
    /// OAuth access token lifetime, in seconds.
    pub oauth_access_ttl_seconds: i64,
    /// Days audit rows and decided approvals are kept.
    pub retention_days: i64,
    /// Patterns of tools that always wait for approval.
    pub approval_always: Vec<String>,
    /// Patterns of tools that never wait for approval (tools marked dangerous in code still do).
    pub approval_never: Vec<String>,
}

impl Default for McpSettings {
    fn default() -> Self {
        McpSettings::from_config(&McpConfig::default())
    }
}

impl McpSettings {
    /// The configuration's values, with no approval rules.
    #[must_use]
    pub fn from_config(config: &McpConfig) -> McpSettings {
        McpSettings {
            approval_ttl_seconds: config.approval_ttl_seconds,
            approve_others_permission: config.approve_others_permission.clone(),
            manage_permission: config.manage_permission.clone(),
            rate_limit_per_minute: config.rate_limit_per_minute,
            ip_rate_limit_per_minute: config.ip_rate_limit_per_minute,
            token_default_days: config.token_default_days,
            token_max_days: config.token_max_days,
            allow_never_expiring_tokens: config.allow_never_expiring_tokens,
            oauth_access_ttl_seconds: config.oauth_access_ttl_seconds,
            retention_days: config.retention_days,
            approval_always: Vec::new(),
            approval_never: Vec::new(),
        }
    }

    /// Apply overrides (unknown keys are ignored; nothing changes when a value is invalid).
    ///
    /// # Errors
    ///
    /// An error naming the key whose value is invalid.
    pub fn apply(&mut self, overrides: &Map<String, Value>) -> laravel::Result<()> {
        let mut next = self.clone();
        for (key, value) in overrides {
            let bad = || laravel::Error::msg(format!("mcp setting `{key}`: invalid value {value}"));
            match key.as_str() {
                "approval_ttl_seconds" => {
                    next.approval_ttl_seconds = int(value, 60).ok_or_else(bad)?
                }
                "oauth_access_ttl_seconds" => {
                    next.oauth_access_ttl_seconds = int(value, 60).ok_or_else(bad)?;
                }
                "token_default_days" => next.token_default_days = int(value, 1).ok_or_else(bad)?,
                "token_max_days" => next.token_max_days = int(value, 1).ok_or_else(bad)?,
                "retention_days" => next.retention_days = int(value, 1).ok_or_else(bad)?,
                "rate_limit_per_minute" => {
                    next.rate_limit_per_minute =
                        u32::try_from(int(value, 1).ok_or_else(bad)?).map_err(|_| bad())?;
                }
                "ip_rate_limit_per_minute" => {
                    next.ip_rate_limit_per_minute =
                        u32::try_from(int(value, 1).ok_or_else(bad)?).map_err(|_| bad())?;
                }
                "allow_never_expiring_tokens" => {
                    next.allow_never_expiring_tokens = boolean(value).ok_or_else(bad)?;
                }
                "approve_others_permission" => {
                    next.approve_others_permission = match value {
                        Value::Null => None,
                        Value::String(text) if text.trim().is_empty() => None,
                        Value::String(text) => Some(text.trim().to_owned()),
                        _ => return Err(bad()),
                    };
                }
                "approval_always" => next.approval_always = patterns(value).ok_or_else(bad)?,
                "approval_never" => {
                    let patterns = patterns(value).ok_or_else(bad)?;
                    // A bare `*` would exempt every tool but the dangerous ones.
                    if patterns.iter().any(|pattern| pattern == "*") {
                        return Err(bad());
                    }
                    next.approval_never = patterns;
                }
                _ => {}
            }
        }
        if next.token_default_days > next.token_max_days {
            next.token_default_days = next.token_max_days;
        }
        *self = next;
        Ok(())
    }

    /// Apply overrides key by key: an invalid value is logged and the configured value kept,
    /// except for the approval rules, where an invalid value is an error (a broken rule must not
    /// silently let tools run without approval). Used on the request path.
    ///
    /// # Errors
    ///
    /// An error naming the approval-rule key whose value is invalid.
    pub fn apply_lenient(&mut self, overrides: &Map<String, Value>) -> laravel::Result<()> {
        for (key, value) in overrides {
            let mut one = Map::new();
            one.insert(key.clone(), value.clone());
            if let Err(error) = self.apply(&one) {
                if matches!(key.as_str(), "approval_always" | "approval_never") {
                    return Err(error);
                }
                tracing::warn!(error = %error, "ignoring an invalid MCP setting");
            }
        }
        Ok(())
    }

    /// The settings in effect for `scope`: the application's [`McpConfig`], then the registered
    /// providers' values for the scope's owner (applied as [`apply_lenient`](Self::apply_lenient)
    /// does).
    ///
    /// # Errors
    ///
    /// Fails outside an application, when a provider fails or a value is invalid.
    pub async fn resolve(scope: &Scope) -> laravel::Result<McpSettings> {
        let service = laravel::resolve::<crate::Mcp>().await?;
        service.settings_for(scope).await
    }

    /// What the owner's rules say about `tool`: `Some(true)` it must wait for approval,
    /// `Some(false)` it needn't, `None` the server's policy decides. A tool marked dangerous in
    /// code ([`ApprovalRule::Always`]) is never exempted.
    #[must_use]
    pub fn approval_rule(&self, tool: &Tool) -> Option<bool> {
        if self
            .approval_always
            .iter()
            .any(|pattern| matches(pattern, tool))
        {
            return Some(true);
        }
        if tool.approval != ApprovalRule::Always
            && self
                .approval_never
                .iter()
                .any(|pattern| matches(pattern, tool))
        {
            return Some(false);
        }
        None
    }
}

fn int(value: &Value, min: i64) -> Option<i64> {
    let number = match value {
        Value::Number(number) => number.as_i64()?,
        Value::String(text) => text.trim().parse().ok()?,
        _ => return None,
    };
    (number >= min).then_some(number)
}

fn boolean(value: &Value) -> Option<bool> {
    match value {
        Value::Bool(flag) => Some(*flag),
        Value::String(text) => match text.trim().to_ascii_lowercase().as_str() {
            "1" | "true" | "yes" | "on" => Some(true),
            "0" | "false" | "no" | "off" => Some(false),
            _ => None,
        },
        Value::Number(number) => number.as_i64().map(|n| n != 0),
        _ => None,
    }
}

fn patterns(value: &Value) -> Option<Vec<String>> {
    match value {
        Value::Null => Some(Vec::new()),
        Value::String(text) => Some(
            text.split(',')
                .map(str::trim)
                .filter(|item| !item.is_empty())
                .map(str::to_owned)
                .collect(),
        ),
        Value::Array(items) => items
            .iter()
            .map(|item| item.as_str().map(|text| text.trim().to_owned()))
            .collect(),
        _ => None,
    }
}

fn matches(pattern: &str, tool: &Tool) -> bool {
    if let Some(group) = pattern.strip_prefix("group:") {
        return tool.group.as_deref() == Some(group);
    }
    if let Some(category) = pattern.strip_prefix("category:") {
        return crate::tool::Category::parse(&category.to_ascii_lowercase())
            .is_some_and(|category| tool.categories().contains(&category));
    }
    match pattern.strip_suffix('*') {
        Some(prefix) => tool.name.starts_with(prefix),
        None => tool.name == pattern,
    }
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::*;
    use crate::tool::Category;

    fn map(value: Value) -> Map<String, Value> {
        value.as_object().cloned().unwrap()
    }

    #[test]
    fn overrides_apply_and_validate() {
        let mut settings = McpSettings::default();
        settings
            .apply(&map(json!({
                "approval_ttl_seconds": "3600",
                "rate_limit_per_minute": 10,
                "approve_others_permission": "mcp.approve",
                "allow_never_expiring_tokens": "yes",
                "approval_always": "delete_*, group:billing",
                "approval_never": ["publish_post"],
                "unknown": 1,
            })))
            .unwrap();
        assert_eq!(settings.approval_ttl_seconds, 3600);
        assert_eq!(settings.rate_limit_per_minute, 10);
        assert_eq!(
            settings.approve_others_permission.as_deref(),
            Some("mcp.approve")
        );
        assert!(settings.allow_never_expiring_tokens);
        assert_eq!(settings.approval_always, ["delete_*", "group:billing"]);
        let before = settings.clone();
        assert!(
            settings
                .apply(&map(json!({"approval_ttl_seconds": 5})))
                .is_err()
        );
        assert!(
            settings
                .apply(&map(json!({"rate_limit_per_minute": "lots"})))
                .is_err()
        );
        assert!(settings.apply(&map(json!({"approval_never": 3}))).is_err());
        assert!(
            settings
                .apply(&map(json!({"approval_never": "*"})))
                .is_err()
        );
        assert!(
            settings
                .apply_lenient(&map(
                    json!({"rate_limit_per_minute": "lots", "approval_ttl_seconds": 1200})
                ))
                .is_ok()
        );
        assert_eq!(
            settings.approval_ttl_seconds, 1200,
            "valid keys still apply"
        );
        assert!(
            settings
                .apply_lenient(&map(json!({"approval_always": 7})))
                .is_err()
        );
        settings.approval_ttl_seconds = before.approval_ttl_seconds;
        assert_eq!(settings, before, "nothing changes on error");
        settings
            .apply(&map(
                json!({"approve_others_permission": null, "token_max_days": 30}),
            ))
            .unwrap();
        assert_eq!(settings.approve_others_permission, None);
        assert_eq!(settings.token_default_days, 30, "clamped to the maximum");
    }

    #[test]
    fn approval_rules_match_names_globs_groups_and_categories() {
        let mut settings = McpSettings::default();
        settings
            .apply(&map(json!({
                "approval_always": ["delete_*", "group:billing", "category:messaging"],
                "approval_never": ["archive_post", "drop_table", "refund"],
            })))
            .unwrap();
        assert_eq!(
            settings.approval_rule(&Tool::new("delete_post")),
            Some(true)
        );
        assert_eq!(
            settings.approval_rule(&Tool::new("charge").group("billing")),
            Some(true)
        );
        assert_eq!(
            settings.approval_rule(&Tool::new("email").category(Category::Messaging)),
            Some(true)
        );
        assert_eq!(
            settings.approval_rule(&Tool::new("archive_post")),
            Some(false)
        );
        assert_eq!(
            settings.approval_rule(&Tool::new("drop_table").dangerous()),
            None,
            "a dangerous tool is never exempted"
        );
        assert_eq!(settings.approval_rule(&Tool::new("list_posts")), None);
    }
}
