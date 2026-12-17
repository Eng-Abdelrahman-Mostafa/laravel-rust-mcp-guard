//! Small helpers shared by the stores: the clock, JSON columns and LIKE escaping.

use laravel::db::Row;
use serde_json::Value;

/// Seconds since the Unix epoch on the application's clock, which tests can move.
///
/// Every table stores times as epoch seconds, so expiry comparisons are the same on every
/// database and never depend on the database session's time zone.
#[must_use]
pub fn now() -> i64 {
    laravel::now().timestamp().as_second()
}

/// An epoch time as RFC 3339 UTC text.
#[must_use]
pub fn iso(seconds: i64) -> String {
    laravel::time::Timestamp::from_second(seconds)
        .map(|timestamp| timestamp.to_string())
        .unwrap_or_default()
}

/// An optional epoch time as RFC 3339 text or JSON null.
#[must_use]
pub fn iso_opt(seconds: Option<i64>) -> Value {
    seconds.map_or(Value::Null, |seconds| Value::String(iso(seconds)))
}

/// Parse a JSON text column, `Null` when it is empty or invalid.
#[must_use]
pub fn json(text: Option<&str>) -> Value {
    text.and_then(|text| serde_json::from_str(text).ok())
        .unwrap_or(Value::Null)
}

/// Read a column, mapping a missing or NULL column to `None`.
pub fn opt<T: laravel::db::Decode>(row: &Row, column: &str) -> Option<T> {
    row.try_get::<Option<T>>(column).ok().flatten()
}

/// Read a column that must exist.
///
/// # Errors
///
/// Fails when the column is missing or has another type.
pub fn get<T: laravel::db::Decode>(row: &Row, column: &str) -> laravel::Result<T> {
    row.try_get(column)
}

/// Escape `%`, `_` and the escape character itself for a `LIKE ... ESCAPE '!'` pattern.
#[must_use]
pub fn escape_like(value: &str) -> String {
    let mut out = String::with_capacity(value.len());
    for character in value.chars() {
        if matches!(character, '%' | '_' | '!') {
            out.push('!');
        }
        out.push(character);
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn like_patterns_escape_wildcards() {
        assert_eq!(escape_like("50%_off!"), "50!%!_off!!");
        assert_eq!(escape_like("plain"), "plain");
    }

    #[test]
    fn json_columns_tolerate_bad_text() {
        assert_eq!(json(Some("{\"a\":1}"))["a"], 1);
        assert_eq!(json(Some("nope")), Value::Null);
        assert_eq!(json(None), Value::Null);
    }
}

/// The connection that holds the package's tables, for `db::query!(CENTRAL, "...")`.
///
/// With [`Storage::Central`](crate::Storage::Central) (the default) the tables are central: rows
/// carry a `tenant_id` instead of living in each tenant's database. Under the `tenancy` feature
/// this is the central connection (the `Tenancy` service's, which honours both
/// `TENANCY_CENTRAL_CONNECTION` and `TenancyBuilder::central_connection`), so the package keeps
/// working inside a tenant whose scope switched the default connection to the tenant's database.
/// Without it, the default connection.
///
/// With [`Storage::Scoped`](crate::Storage::Scoped) it is the current scope's default
/// connection: the tenant's database inside a tenant scope, the central one in central context.
/// Code that works on another owner's rows enters that owner first
/// ([`Scope::run`](crate::scope::Scope::run), [`tenant::within`](crate::tenant::within)).
pub const CENTRAL: Central = Central;

/// See [`CENTRAL`].
#[derive(Debug, Clone, Copy)]
pub struct Central;

impl Central {
    /// Start a query on the package's connection (the `db::query!` macro calls this).
    pub fn query(&self, sql: &'static str) -> laravel::db::Query<'static> {
        if scoped_storage() {
            return laravel::db::__query_default_connection();
        }
        match central_connection() {
            Some(connection) => connection.query(sql),
            None => laravel::db::__query_default_connection(),
        }
    }
}

/// The package's connection as a handle (see [`CENTRAL`]).
///
/// # Errors
///
/// Fails when the connection isn't defined.
pub fn connection() -> laravel::Result<laravel::db::Connection> {
    if !scoped_storage()
        && let Some(connection) = central_connection()
    {
        return Ok(connection);
    }
    laravel::db::default_connection()
}

/// Whether the configured storage is [`Storage::Scoped`](crate::Storage::Scoped).
pub(crate) fn scoped_storage() -> bool {
    laravel::context::Context::current().is_some()
        && laravel::config()
            .get::<crate::McpConfig>()
            .is_some_and(|config| config.storage == crate::Storage::Scoped)
}

/// The central connection name each application's `Tenancy` service settled on, recorded at
/// boot. Keyed by the application's configuration (one `Arc<Config>` per application), so
/// applications living side by side in one process (tests) don't share it; every boot overwrites
/// its own entry, so a reused address never keeps a stale name.
#[cfg(feature = "tenancy")]
static CENTRAL_NAMES: std::sync::Mutex<Vec<(usize, String)>> = std::sync::Mutex::new(Vec::new());

#[cfg(feature = "tenancy")]
fn app_key() -> Option<usize> {
    laravel::context::Context::current()?;
    Some(std::ptr::from_ref::<laravel::config::Config>(&laravel::config()) as usize)
}

/// Record the `Tenancy` service's central connection name (called by the provider at boot).
#[cfg(feature = "tenancy")]
pub(crate) async fn remember_central_connection(app: &laravel::container::Container) {
    let name = app
        .resolve::<tenancy::Tenancy>()
        .await
        .ok()
        .map(|tenancy| tenancy.central_connection());
    let key = std::ptr::from_ref(app.config()) as usize;
    let mut names = CENTRAL_NAMES
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    names.retain(|(own, _)| *own != key);
    if let Some(name) = name {
        names.push((key, name));
    }
}

/// Record the central connection name (nothing to do without `tenancy`).
#[cfg(not(feature = "tenancy"))]
pub(crate) async fn remember_central_connection(_app: &laravel::container::Container) {}

#[cfg(feature = "tenancy")]
fn central_connection() -> Option<laravel::db::Connection> {
    let recorded = app_key().and_then(|key| {
        CENTRAL_NAMES
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .iter()
            .find(|(own, _)| *own == key)
            .map(|(_, name)| name.clone())
    });
    let name = match recorded {
        Some(name) => name,
        None => {
            let config = laravel::config();
            let tenancy = config.get::<tenancy::TenancyConfig>()?;
            tenancy.central_connection.clone().unwrap_or_else(|| {
                config
                    .section::<laravel::config::database::Database>()
                    .default
                    .clone()
            })
        }
    };
    laravel::db::connection(&name).ok()
}

#[cfg(not(feature = "tenancy"))]
fn central_connection() -> Option<laravel::db::Connection> {
    None
}
