//! The current tenant, for scoping rows, files and tokens.
//!
//! Every package table has a `tenant_id` column that is `''` in central context. Without the
//! `tenancy` feature it is always `''`.

/// The current tenant's id, or `""` in central context.
#[must_use]
pub fn current() -> String {
    #[cfg(feature = "tenancy")]
    {
        tenancy::current_id()
            .map(|id| id.to_string())
            .unwrap_or_default()
    }
    #[cfg(not(feature = "tenancy"))]
    {
        String::new()
    }
}

/// The storage prefix for the current tenant: `tenants/{id}/` or `""` centrally.
#[must_use]
pub fn storage_prefix() -> String {
    storage_prefix_of(&current())
}

/// The storage prefix of the tenant `tenant` (`""` for central).
#[must_use]
pub fn storage_prefix_of(tenant: &str) -> String {
    if tenant.is_empty() {
        String::new()
    } else {
        format!("tenants/{tenant}/")
    }
}

/// Run `future` in the tenant `tenant_id` (or centrally for `""`), as the request that created a
/// pending approval did.
///
/// # Errors
///
/// Fails when the tenant no longer exists.
pub async fn within<F, T>(tenant_id: &str, future: F) -> laravel::Result<T>
where
    F: std::future::Future<Output = laravel::Result<T>> + Send,
    T: Send,
{
    #[cfg(feature = "tenancy")]
    {
        if current() == tenant_id {
            return future.await;
        }
        if tenant_id.is_empty() {
            return tenancy::central(future)
                .await
                .map_err(|error| laravel::Error::msg(error.to_string()))?;
        }
        let tenancy = tenancy::Tenancy::current_instance()
            .await
            .map_err(|error| laravel::Error::msg(error.to_string()))?;
        let id = tenancy::TenantId::parse(tenancy.config().id_kind, tenant_id)
            .map_err(|error| laravel::Error::msg(error.to_string()))?;
        let tenant = tenancy
            .store()
            .find(&id)
            .await
            .map_err(|error| laravel::Error::msg(error.to_string()))?
            .ok_or_else(|| laravel::Error::msg(format!("tenant {tenant_id} no longer exists")))?;
        tenancy::run(tenant, future)
            .await
            .map_err(|error| laravel::Error::msg(error.to_string()))?
    }
    #[cfg(not(feature = "tenancy"))]
    {
        let _ = tenant_id;
        future.await
    }
}

/// Spawn a task that keeps the framework context and, with `tenancy`, the current tenant.
pub fn spawn<F>(future: F) -> tokio::task::JoinHandle<F::Output>
where
    F: std::future::Future + Send + 'static,
    F::Output: Send + 'static,
{
    #[cfg(feature = "tenancy")]
    {
        tenancy::spawn(future)
    }
    #[cfg(not(feature = "tenancy"))]
    {
        laravel::task::spawn(future)
    }
}
