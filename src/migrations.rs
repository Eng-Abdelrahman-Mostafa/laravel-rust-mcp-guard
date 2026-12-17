//! The package's migrations.
//!
//! Every table has a `tenant_id` column (`''` for the central application). Where the tables must
//! exist depends on [`Storage`](crate::Storage) and the tenancy layout (see the README's
//! *Tenancy and scopes* section):
//!
//! | Layout | `migrate` (central) | `tenants:migrate` |
//! |---|---|---|
//! | `Storage::Central` (default), any layout | [`central`] | nothing |
//! | `Storage::Scoped`, no tenancy or one shared database (`none`, `rls`) | [`central`] | nothing |
//! | `Storage::Scoped`, database (or schema) per tenant, tenant servers only | nothing | [`tenant`] |
//! | `Storage::Scoped`, database per tenant, central and tenant servers | [`central`] | [`tenant`] |

laravel::db::migrations!(fn package_migrations = "database/migrations");
laravel::db::migrations!(fn settings_migrations = "database/settings");

/// Every migration of the package (the service provider adds them to the central set unless
/// [`without_migrations`](crate::McpServiceProvider::without_migrations) is called).
#[must_use]
pub fn all() -> laravel::db::Migrations {
    package_migrations()
}

/// The migrations for the central database: the same set as [`all`].
#[must_use]
pub fn central() -> laravel::db::Migrations {
    package_migrations()
}

/// The migrations for each tenant's own database with
/// [`Storage::Scoped`](crate::Storage::Scoped), for `TenancyBuilder::tenant_migrations`: the same
/// set as [`all`].
#[must_use]
pub fn tenant() -> laravel::db::Migrations {
    package_migrations()
}

/// The `spatie/laravel-settings` table, for
/// [`DatabaseSettings`](crate::overrides::DatabaseSettings).
#[must_use]
pub fn settings_table() -> laravel::db::Migrations {
    settings_migrations()
}
