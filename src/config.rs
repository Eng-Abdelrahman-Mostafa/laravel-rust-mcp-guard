//! The `McpConfig` section.
//!
//! The service provider registers it from the environment in its `config` hook, so an application
//! can change any field afterwards:
//!
//! ```ignore
//! Application::configure().with_config(|config, _| {
//!     let mcp = config.section_mut::<mcp::McpConfig>();
//!     mcp.allowed_origins = vec!["https://console.example.com".into()];
//!     mcp.rate_limit_per_minute = 300;
//! })
//! ```

use laravel::config::Env;

/// Where the package's rows live. `MCP_STORAGE=central|scoped`.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
#[non_exhaustive]
pub enum Storage {
    /// Every row in the central database, told apart by `tenant_id`, whatever the tenancy
    /// layout. The tables exist only centrally. Default.
    #[default]
    Central,
    /// Each owner's rows on its own connection: a tenant's in its database (with
    /// database-per-tenant isolation), the central application's centrally. The tables exist in
    /// both places (`tenants:migrate` with [`migrations::tenant`](crate::migrations::tenant)).
    Scoped,
}

impl Storage {
    /// Parse `central` or `scoped`.
    #[must_use]
    pub fn parse(value: &str) -> Option<Storage> {
        match value.trim().to_ascii_lowercase().as_str() {
            "central" => Some(Storage::Central),
            "scoped" | "tenant" => Some(Storage::Scoped),
            _ => None,
        }
    }
}

/// Settings shared by every MCP server of the application.
#[derive(Debug, Clone)]
#[non_exhaustive]
pub struct McpConfig {
    /// Browser origins (exact `scheme://host[:port]`) allowed besides the endpoint's own origin.
    /// Server-side clients send no `Origin` and are unaffected. `MCP_ALLOWED_ORIGINS`, comma
    /// separated.
    pub allowed_origins: Vec<String>,
    /// Tool calls one token may make per minute, all tools together. `MCP_RATE_LIMIT`.
    pub rate_limit_per_minute: u32,
    /// Requests per minute from one IP address without a token. `MCP_IP_RATE_LIMIT`.
    pub ip_rate_limit_per_minute: u32,
    /// Largest serialized tool result, in bytes, before it is replaced by an error asking the
    /// model to narrow the call. `0` disables the cap. `MCP_MAX_RESULT_BYTES`.
    pub max_result_bytes: usize,
    /// Largest MCP request body, in bytes (base64 uploads make requests large).
    /// `MCP_MAX_REQUEST_BYTES`.
    pub max_request_bytes: usize,
    /// Largest file a presigned upload accepts, in bytes. `MCP_UPLOAD_MAX_BYTES`.
    pub upload_max_bytes: u64,
    /// Largest file or text inlined in a result; larger content is sent as a download link.
    /// `MCP_INLINE_MAX_BYTES`.
    pub inline_max_bytes: usize,
    /// Lifetime of signed download links, in seconds. `MCP_DOWNLOAD_TTL`.
    pub download_ttl_seconds: i64,
    /// Lifetime of presigned upload URLs, in seconds. `MCP_UPLOAD_TTL`.
    pub upload_ttl_seconds: i64,
    /// Lifetime of a pending approval, in seconds. `MCP_APPROVAL_TTL`.
    pub approval_ttl_seconds: i64,
    /// Default lifetime of a personal access token, in days. `MCP_TOKEN_DAYS`.
    pub token_default_days: i64,
    /// Longest lifetime a user may choose, in days. `MCP_TOKEN_MAX_DAYS`.
    pub token_max_days: i64,
    /// Whether a token may never expire. `MCP_TOKEN_ALLOW_NEVER`.
    pub allow_never_expiring_tokens: bool,
    /// Lifetime of an OAuth access token, in seconds. `MCP_OAUTH_ACCESS_TTL`.
    pub oauth_access_ttl_seconds: i64,
    /// Lifetime of an OAuth authorization code, in seconds. `MCP_OAUTH_CODE_TTL`.
    pub oauth_code_ttl_seconds: i64,
    /// Days audit rows, connections and spent records are kept. `MCP_RETENTION_DAYS`.
    pub retention_days: i64,
    /// Minutes after its last request a connection counts as active.
    pub active_window_minutes: i64,
    /// The permission that lets a user see and revoke everyone's tokens and read the activity
    /// log. `MCP_MANAGE_PERMISSION`.
    pub manage_permission: String,
    /// When set, users holding this permission may decide other users' approvals.
    /// `MCP_APPROVE_PERMISSION`.
    pub approve_others_permission: Option<String>,
    /// Where the OAuth consent page sends a guest to log in; `{intended}` is replaced by the
    /// URL-encoded consent URL. `MCP_LOGIN_URL`.
    pub login_url: String,
    /// The application page that shows one approval; `{id}` is replaced by the approval id.
    /// Defaults to the package's own page. `MCP_APPROVAL_URL`.
    pub approval_url: Option<String>,
    /// Tools per `tools/list` page.
    pub page_size: usize,
    /// How long clients may cache lists, in milliseconds.
    pub list_ttl_ms: u64,
    /// The prefix of every route the package registers besides the MCP endpoints
    /// (`/mcp/approvals`, `/mcp/admin`, `/mcp/files`). `MCP_ROUTE_PREFIX`.
    pub route_prefix: String,
    /// Keys whose values are masked in the audit log, matched as lowercase substrings.
    pub redact_keys: Vec<String>,
    /// The storage disk for uploads and downloads; `None` is the default disk. `MCP_DISK`.
    pub disk: Option<String>,
    /// Where the rows live. `MCP_STORAGE`.
    pub storage: Storage,
    /// An `MCP_STORAGE` value that didn't parse; the provider refuses to boot with it.
    pub(crate) storage_error: Option<String>,
}

impl Default for McpConfig {
    fn default() -> Self {
        Self {
            allowed_origins: Vec::new(),
            rate_limit_per_minute: 120,
            ip_rate_limit_per_minute: 60,
            max_result_bytes: 200_000,
            max_request_bytes: 16 * 1024 * 1024,
            upload_max_bytes: 50 * 1024 * 1024,
            inline_max_bytes: 256 * 1024,
            download_ttl_seconds: 300,
            upload_ttl_seconds: 900,
            approval_ttl_seconds: 900,
            token_default_days: 90,
            token_max_days: 365,
            allow_never_expiring_tokens: false,
            oauth_access_ttl_seconds: 3600,
            oauth_code_ttl_seconds: 60,
            retention_days: 90,
            active_window_minutes: 15,
            manage_permission: "mcp.manage".into(),
            approve_others_permission: None,
            login_url: "/login?intended={intended}".into(),
            approval_url: None,
            page_size: 100,
            list_ttl_ms: 300_000,
            route_prefix: "/mcp".into(),
            redact_keys: crate::audit::redact::DEFAULT_KEYS
                .iter()
                .map(|key| (*key).to_owned())
                .collect(),
            disk: None,
            storage: Storage::Central,
            storage_error: None,
        }
    }
}

impl McpConfig {
    /// Read the section from the environment, starting from the defaults.
    #[must_use]
    pub fn from_env(env: &Env) -> Self {
        let mut config = Self::default();
        if let Some(origins) = env.get::<String>("MCP_ALLOWED_ORIGINS") {
            config.allowed_origins = split_list(&origins);
        }
        set(env, "MCP_RATE_LIMIT", &mut config.rate_limit_per_minute);
        set(
            env,
            "MCP_IP_RATE_LIMIT",
            &mut config.ip_rate_limit_per_minute,
        );
        set(env, "MCP_MAX_RESULT_BYTES", &mut config.max_result_bytes);
        set(env, "MCP_INLINE_MAX_BYTES", &mut config.inline_max_bytes);
        set(env, "MCP_MAX_REQUEST_BYTES", &mut config.max_request_bytes);
        set(env, "MCP_UPLOAD_MAX_BYTES", &mut config.upload_max_bytes);
        set(env, "MCP_DOWNLOAD_TTL", &mut config.download_ttl_seconds);
        set(env, "MCP_UPLOAD_TTL", &mut config.upload_ttl_seconds);
        set(env, "MCP_APPROVAL_TTL", &mut config.approval_ttl_seconds);
        set(env, "MCP_TOKEN_DAYS", &mut config.token_default_days);
        set(env, "MCP_TOKEN_MAX_DAYS", &mut config.token_max_days);
        set(
            env,
            "MCP_TOKEN_ALLOW_NEVER",
            &mut config.allow_never_expiring_tokens,
        );
        set(
            env,
            "MCP_OAUTH_ACCESS_TTL",
            &mut config.oauth_access_ttl_seconds,
        );
        set(
            env,
            "MCP_OAUTH_CODE_TTL",
            &mut config.oauth_code_ttl_seconds,
        );
        set(env, "MCP_RETENTION_DAYS", &mut config.retention_days);
        set(env, "MCP_MANAGE_PERMISSION", &mut config.manage_permission);
        config.approve_others_permission = env.get("MCP_APPROVE_PERMISSION");
        set(env, "MCP_LOGIN_URL", &mut config.login_url);
        config.approval_url = env.get("MCP_APPROVAL_URL");
        set(env, "MCP_ROUTE_PREFIX", &mut config.route_prefix);
        config.disk = env.get("MCP_DISK");
        if let Some(storage) = env.get::<String>("MCP_STORAGE") {
            match Storage::parse(&storage) {
                Some(storage) => config.storage = storage,
                None => {
                    config.storage_error = Some(format!(
                        "MCP_STORAGE must be `central` or `scoped`, not `{storage}`"
                    ));
                }
            }
        }
        if let Some(keys) = env.get::<String>("MCP_REDACT_KEYS") {
            for key in split_list(&keys) {
                let key = key.to_ascii_lowercase();
                if !config.redact_keys.contains(&key) {
                    config.redact_keys.push(key);
                }
            }
        }
        config
    }

    /// The route prefix without a trailing slash.
    #[must_use]
    pub fn prefix(&self) -> &str {
        self.route_prefix.trim_end_matches('/')
    }
}

fn set<T: std::str::FromStr>(env: &Env, key: &str, target: &mut T)
where
    T::Err: std::fmt::Display,
{
    if let Some(value) = env.get::<T>(key) {
        *target = value;
    }
}

fn split_list(value: &str) -> Vec<String> {
    value
        .split(',')
        .map(str::trim)
        .filter(|item| !item.is_empty())
        .map(str::to_owned)
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn defaults_are_safe() {
        let config = McpConfig::default();
        assert!(!config.allow_never_expiring_tokens);
        assert_eq!(config.token_default_days, 90);
        assert!(config.allowed_origins.is_empty());
        assert_eq!(config.prefix(), "/mcp");
        assert!(config.redact_keys.iter().any(|key| key == "password"));
        assert_eq!(split_list(" a, ,b "), vec!["a", "b"]);
    }
}
