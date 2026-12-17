//! Permission checks against the application's own authorization.

use std::collections::BTreeSet;
use std::future::Future;
use std::sync::Arc;

use futures::future::BoxFuture;

/// The user a permission is checked for.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct PermissionSubject {
    /// The user's id.
    pub id: String,
    /// The user's morph type.
    pub user_type: String,
    /// The current tenant (`""` centrally).
    pub tenant_id: String,
}

impl PermissionSubject {
    /// A subject.
    pub fn new(
        id: impl Into<String>,
        user_type: impl Into<String>,
        tenant_id: impl Into<String>,
    ) -> Self {
        Self {
            id: id.into(),
            user_type: user_type.into(),
            tenant_id: tenant_id.into(),
        }
    }
}

/// Answers whether a user holds a permission right now.
///
/// The `permission` feature provides [`SpatieGate`]. Without a gate, a tool that requires a
/// permission is refused.
pub trait PermissionGate: Send + Sync + 'static {
    /// Whether `subject` holds `permission`. An unknown permission is `false`.
    fn allows<'a>(
        &'a self,
        subject: &'a PermissionSubject,
        permission: &'a str,
    ) -> BoxFuture<'a, laravel::Result<bool>>;

    /// Every permission the subject holds, when the gate can list them (for the console's scope
    /// picker). `None` means "can't list", and the console then checks permissions one by one.
    fn all<'a>(
        &'a self,
        subject: &'a PermissionSubject,
    ) -> BoxFuture<'a, laravel::Result<Option<BTreeSet<String>>>> {
        let _ = subject;
        Box::pin(async { Ok(None) })
    }
}

struct FnGate<F>(F);

impl<F, Fut> PermissionGate for FnGate<F>
where
    F: Fn(PermissionSubject, String) -> Fut + Send + Sync + 'static,
    Fut: Future<Output = laravel::Result<bool>> + Send + 'static,
{
    fn allows<'a>(
        &'a self,
        subject: &'a PermissionSubject,
        permission: &'a str,
    ) -> BoxFuture<'a, laravel::Result<bool>> {
        Box::pin((self.0)(subject.clone(), permission.to_owned()))
    }
}

/// A gate from a closure, for applications that authorize some other way.
///
/// ```ignore
/// McpServiceProvider::<User>::new().gate(mcp::auth::gate_fn(|subject, permission| async move {
///     Ok(my_acl::allows(&subject.id, &permission).await?)
/// }))
/// ```
pub fn gate_fn<F, Fut>(function: F) -> Arc<dyn PermissionGate>
where
    F: Fn(PermissionSubject, String) -> Fut + Send + Sync + 'static,
    Fut: Future<Output = laravel::Result<bool>> + Send + 'static,
{
    Arc::new(FnGate(function))
}

#[cfg(feature = "permission")]
mod spatie {
    use std::collections::BTreeSet;
    use std::marker::PhantomData;
    use std::sync::Arc;

    use futures::future::BoxFuture;
    use spatie_permission::{GrantModel as _, Registrar, Role, RoleModel, Subject};

    use super::{PermissionGate, PermissionSubject};

    type TeamResolver = Arc<dyn Fn(&PermissionSubject) -> Option<String> + Send + Sync>;

    /// Checks permissions with `spatie-laravel-permission`: the user's direct permissions and
    /// those of their roles, in the guard the gate names, for the team the resolver picks.
    pub struct SpatieGate<R: RoleModel = Role> {
        guard: String,
        team: Option<TeamResolver>,
        _role: PhantomData<fn() -> R>,
    }

    impl<R: RoleModel> std::fmt::Debug for SpatieGate<R> {
        fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
            formatter
                .debug_struct("SpatieGate")
                .field("guard", &self.guard)
                .finish_non_exhaustive()
        }
    }

    impl<R: RoleModel> SpatieGate<R> {
        /// A gate for the guard named `guard` (`"web"` in most applications).
        pub fn new(guard: impl Into<String>) -> Self {
            Self {
                guard: guard.into(),
                team: None,
                _role: PhantomData,
            }
        }

        /// Check permissions in a team, such as the current tenant:
        /// `.team(|subject| Some(subject.tenant_id.clone()))`.
        #[must_use]
        pub fn team(
            mut self,
            resolver: impl Fn(&PermissionSubject) -> Option<String> + Send + Sync + 'static,
        ) -> Self {
            self.team = Some(Arc::new(resolver));
            self
        }

        fn subject(&self, subject: &PermissionSubject) -> Subject {
            let mut spatie =
                Subject::new(subject.user_type.clone(), &subject.id, self.guard.clone());
            if let Some(team) = self.team.as_ref().and_then(|resolver| resolver(subject)) {
                spatie = spatie.for_team(team);
            }
            spatie
        }
    }

    impl<R: RoleModel> PermissionGate for SpatieGate<R> {
        fn allows<'a>(
            &'a self,
            subject: &'a PermissionSubject,
            permission: &'a str,
        ) -> BoxFuture<'a, laravel::Result<bool>> {
            Box::pin(async move {
                let registrar = laravel::resolve::<Registrar<R>>().await?;
                registrar
                    .user(self.subject(subject))?
                    .check_permission_to(permission)
                    .await
            })
        }

        fn all<'a>(
            &'a self,
            subject: &'a PermissionSubject,
        ) -> BoxFuture<'a, laravel::Result<Option<BTreeSet<String>>>> {
            Box::pin(async move {
                let registrar = laravel::resolve::<Registrar<R>>().await?;
                let permissions = registrar
                    .user(self.subject(subject))?
                    .get_all_permissions()
                    .await?;
                Ok(Some(
                    permissions
                        .iter()
                        .map(|permission| permission.grant_name().to_owned())
                        .collect(),
                ))
            })
        }
    }
}

#[cfg(feature = "permission")]
pub use spatie::SpatieGate;

/// Whether the subject holds every permission in `permissions`. Without a gate, only an empty set
/// passes (fail closed).
///
/// # Errors
///
/// Fails when the gate fails.
pub async fn holds_all(
    gate: Option<&Arc<dyn PermissionGate>>,
    subject: &PermissionSubject,
    permissions: &BTreeSet<String>,
) -> laravel::Result<bool> {
    if permissions.is_empty() {
        return Ok(true);
    }
    let Some(gate) = gate else {
        return Ok(false);
    };
    for permission in permissions {
        if !gate.allows(subject, permission).await? {
            return Ok(false);
        }
    }
    Ok(true)
}
