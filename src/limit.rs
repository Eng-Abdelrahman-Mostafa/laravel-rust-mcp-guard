//! Per-token and per-IP rate limits, on the application's cache.

use laravel::rate_limit::{self, Limit};

/// Count one tool call for a token, all tools together, and one for the tool when it has its own
/// limit. Returns the seconds to wait when a limit is reached.
///
/// # Errors
///
/// Fails when the cache fails.
pub async fn tool_call(
    token_id: i64,
    per_minute: u32,
    tool: &str,
    tool_per_minute: Option<u32>,
) -> laravel::Result<Option<u64>> {
    let tenant = crate::tenant::current();
    if per_minute > 0
        && let Err(limited) = rate_limit::attempt(
            &format!("mcp:token:{tenant}:{token_id}"),
            Limit::per_minute(per_minute),
        )
        .await?
    {
        return Ok(Some(limited.retry_after().as_secs().max(1)));
    }
    if let Some(limit) = tool_per_minute.filter(|limit| *limit > 0)
        && let Err(limited) = rate_limit::attempt(
            &format!("mcp:tool:{tenant}:{token_id}:{tool}"),
            Limit::per_minute(limit),
        )
        .await?
    {
        return Ok(Some(limited.retry_after().as_secs().max(1)));
    }
    Ok(None)
}

/// Count a failed authentication from an IP address. Returns the seconds to wait when the address
/// has failed too often.
///
/// # Errors
///
/// Fails when the cache fails.
pub async fn failed_auth(ip: &str, per_minute: u32) -> laravel::Result<Option<u64>> {
    if per_minute == 0 {
        return Ok(None);
    }
    match rate_limit::attempt(&format!("mcp:ip:{ip}"), Limit::per_minute(per_minute)).await? {
        Ok(_) => Ok(None),
        Err(limited) => Ok(Some(limited.retry_after().as_secs().max(1))),
    }
}

/// Whether an IP address is currently blocked for failed authentications, without counting.
///
/// # Errors
///
/// Fails when the cache fails.
pub async fn auth_blocked(ip: &str, per_minute: u32) -> laravel::Result<Option<u64>> {
    if per_minute == 0 {
        return Ok(None);
    }
    match rate_limit::check(&format!("mcp:ip:{ip}"), Limit::per_minute(per_minute)).await? {
        Ok(_) => Ok(None),
        Err(limited) => Ok(Some(limited.retry_after().as_secs().max(1))),
    }
}
