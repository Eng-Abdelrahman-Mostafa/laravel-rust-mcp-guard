//! The application's user type, as the MCP endpoint sees it.

use std::any::Any;
use std::future::Future;
use std::marker::PhantomData;
use std::sync::Arc;

use futures::future::BoxFuture;
use laravel::auth::Authenticatable;

/// The application's user, for tokens and approvals.
///
/// Implement it for the same type the application logs in with. The MCP endpoint loads the user on
/// every request with [`find_for_mcp`](Self::find_for_mcp), so a user who was deleted or
/// [deactivated](Self::mcp_active) loses access on the next call, whatever tokens they hold.
///
/// ```ignore
/// impl mcp::McpUser for User {
///     const MORPH: &'static str = "users";
///
///     async fn find_for_mcp(id: &str) -> laravel::Result<Option<Self>> {
///         let Ok(id) = id.parse::<i64>() else { return Ok(None) };
///         User::find(id).await
///     }
///
///     fn mcp_name(&self) -> String { self.name.clone() }
///     fn mcp_email(&self) -> Option<String> { Some(self.email.clone()) }
///     fn mcp_active(&self) -> bool { !self.banned }
/// }
/// ```
pub trait McpUser: Authenticatable {
    /// The model type the permission tables store for this user (spatie's `model_type`, the
    /// morph alias). Also recorded in the audit log.
    const MORPH: &'static str;

    /// Load the user by the id a token stores.
    fn find_for_mcp(id: &str) -> impl Future<Output = laravel::Result<Option<Self>>> + Send;

    /// A display name for the console and the audit log.
    fn mcp_name(&self) -> String;

    /// The email address, for the console and the audit log.
    fn mcp_email(&self) -> Option<String> {
        None
    }

    /// Whether the user may use MCP right now. Return `false` for banned, suspended or pending
    /// accounts; their tokens stop working at once.
    fn mcp_active(&self) -> bool {
        true
    }

    /// The id as text, as tokens store it.
    fn mcp_id(&self) -> String {
        match serde_json::to_value(self.auth_id()) {
            Ok(serde_json::Value::String(id)) => id,
            Ok(other) => other.to_string(),
            Err(_) => String::new(),
        }
    }
}

/// A user loaded for a request, without its type.
#[derive(Clone)]
#[non_exhaustive]
pub struct LoadedUser {
    /// The id.
    pub id: String,
    /// The morph type.
    pub user_type: String,
    /// The display name.
    pub name: String,
    /// The email address.
    pub email: Option<String>,
    /// Whether the user may use MCP.
    pub active: bool,
    /// The user itself, for [`ToolContext::user`](crate::ToolContext::user).
    pub value: Arc<dyn Any + Send + Sync>,
}

impl std::fmt::Debug for LoadedUser {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("LoadedUser")
            .field("id", &self.id)
            .field("user_type", &self.user_type)
            .field("active", &self.active)
            .finish_non_exhaustive()
    }
}

impl LoadedUser {
    /// Describe a user of the application's type.
    pub fn of<U: McpUser>(user: U) -> Self {
        Self {
            id: user.mcp_id(),
            user_type: U::MORPH.to_owned(),
            name: user.mcp_name(),
            email: user.mcp_email(),
            active: user.mcp_active(),
            value: Arc::new(user),
        }
    }
}

/// Loads users by id without knowing their type. The service provider creates one for its `U`.
pub trait UserLoader: Send + Sync + 'static {
    /// Load the user.
    fn load<'a>(&'a self, id: &'a str) -> BoxFuture<'a, laravel::Result<Option<LoadedUser>>>;
}

/// The loader for the user type `U`.
pub struct LoaderOf<U>(PhantomData<fn() -> U>);

impl<U> Default for LoaderOf<U> {
    fn default() -> Self {
        Self(PhantomData)
    }
}

impl<U: McpUser> UserLoader for LoaderOf<U> {
    fn load<'a>(&'a self, id: &'a str) -> BoxFuture<'a, laravel::Result<Option<LoadedUser>>> {
        Box::pin(async move { Ok(U::find_for_mcp(id).await?.map(LoadedUser::of)) })
    }
}
