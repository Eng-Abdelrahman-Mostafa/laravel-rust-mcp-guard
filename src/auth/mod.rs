//! Who is calling: the application's user type, token scopes, permission checks and tokens.

pub mod gate;
pub mod principal;
pub mod scope;
pub mod token;
pub mod user;

#[cfg(feature = "permission")]
pub use gate::SpatieGate;
pub use gate::{PermissionGate, PermissionSubject, gate_fn};
pub use principal::Principal;
pub use scope::Scope;
pub use token::{IssuedToken, NewToken, TokenRecord, TokenSource, TokenStore};
pub use user::{LoadedUser, McpUser, UserLoader};
