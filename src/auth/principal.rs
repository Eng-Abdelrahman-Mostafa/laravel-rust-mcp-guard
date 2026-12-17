//! The authenticated caller of one MCP request.

use serde_json::{Value, json};

use super::scope::Scope;
use super::token::TokenSource;

/// Who is calling: the token, its user and its scope.
#[derive(Debug, Clone)]
#[non_exhaustive]
pub struct Principal {
    /// The user's id.
    pub user_id: String,
    /// The user's morph type.
    pub user_type: String,
    /// The user's display name.
    pub name: String,
    /// The user's email address.
    pub email: Option<String>,
    /// The token's id.
    pub token_id: i64,
    /// The token's name.
    pub token_name: String,
    /// Where the token came from.
    pub source: TokenSource,
    /// The OAuth client that holds the token.
    pub client_id: Option<String>,
    /// The token's scope.
    pub scope: Scope,
    /// The tenant the token belongs to (`""` centrally).
    pub tenant_id: String,
}

impl Principal {
    /// The summary the `whoami` tool returns.
    #[must_use]
    pub fn summary(&self) -> Value {
        json!({
            "user": { "id": self.user_id, "type": self.user_type, "name": self.name, "email": self.email },
            "token": { "id": self.token_id, "name": self.token_name, "source": self.source.as_str(), "client_id": self.client_id },
            "scope": self.scope.to_json(),
            "tenant": if self.tenant_id.is_empty() { Value::Null } else { Value::String(self.tenant_id.clone()) },
        })
    }
}
