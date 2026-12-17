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
/// The tables are central: rows carry a `tenant_id` instead of living in each tenant's database.
/// Under the `tenancy` feature this is the central connection (`TENANCY_CENTRAL_CONNECTION`, or the
/// application's default connection as configured), so the package keeps working inside a tenant
/// whose scope switched the default connection to the tenant's database. Without it, the default
/// connection.
pub const CENTRAL: Central = Central;

/// See [`CENTRAL`].
#[derive(Debug, Clone, Copy)]
pub struct Central;

impl Central {
    /// Start a query on the central connection (the `db::query!` macro calls this).
    pub fn query(&self, sql: &'static str) -> laravel::db::Query<'static> {
        match central_connection() {
            Some(connection) => connection.query(sql),
            None => laravel::db::__query_default_connection(),
        }
    }
}

#[cfg(feature = "tenancy")]
fn central_connection() -> Option<laravel::db::Connection> {
    let config = laravel::config();
    let tenancy = config.get::<tenancy::TenancyConfig>()?;
    let name = tenancy.central_connection.clone().unwrap_or_else(|| {
        config
            .section::<laravel::config::database::Database>()
            .default
            .clone()
    });
    laravel::db::connection(&name).ok()
}

#[cfg(not(feature = "tenancy"))]
fn central_connection() -> Option<laravel::db::Connection> {
    None
}
