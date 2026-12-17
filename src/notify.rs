//! A notification channel that writes to the package's in-app inbox, the `mcp_notifications`
//! table the approval UI reads from `GET /mcp/notifications`.
//!
//! The package already writes an inbox row (and broadcasts) for every approval it asks for. Use this
//! channel to put the application's own notifications in the same inbox:
//!
//! ```ignore
//! use mcp::notify::{Inbox, InboxMessage, InboxRoute};
//! use laravel::notification;
//! use laravel::notification::Receives;
//!
//! impl Receives<Inbox> for User {
//!     fn route(&self) -> Option<InboxRoute> {
//!         Some(InboxRoute::of(self))
//!     }
//! }
//!
//! #[notification]
//! impl ReportReady {
//!     #[via(Inbox)]
//!     fn inbox(&self, _user: &User) -> InboxMessage {
//!         InboxMessage::new("report.ready", serde_json::json!({ "report": self.id }))
//!     }
//! }
//! ```

use laravel::notification;
use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::approval::NotificationStore;
use crate::auth::McpUser;

/// The in-app inbox channel.
#[derive(Debug, Clone, Copy)]
pub struct Inbox;

/// Whose inbox: the user's morph type and id.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[non_exhaustive]
pub struct InboxRoute {
    /// The user's morph type ([`McpUser::MORPH`]).
    pub user_type: String,
    /// The user's id.
    pub user_id: String,
}

impl InboxRoute {
    /// The inbox of `user`.
    #[must_use]
    pub fn of<U: McpUser>(user: &U) -> Self {
        Self {
            user_type: U::MORPH.to_owned(),
            user_id: user.mcp_id(),
        }
    }
}

/// One inbox entry: a kind the UI switches on and its data.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[non_exhaustive]
pub struct InboxMessage {
    /// The kind, such as `report.ready`.
    pub kind: String,
    /// The payload the UI shows.
    pub data: Value,
}

impl InboxMessage {
    /// A message of `kind` carrying `data`.
    #[must_use]
    pub fn new(kind: impl Into<String>, data: Value) -> Self {
        Self {
            kind: kind.into(),
            data,
        }
    }
}

#[notification::channel(name = "mcp_inbox")]
impl Inbox {
    async fn send(route: InboxRoute, message: InboxMessage) -> laravel::Result<()> {
        NotificationStore::push(
            &route.user_type,
            &route.user_id,
            &message.kind,
            &message.data,
        )
        .await?;
        Ok(())
    }

    fn check(message: &InboxMessage) -> laravel::Result<()> {
        if message.kind.is_empty() || message.kind.len() > 100 {
            return Err(laravel::abort_with(
                500,
                "an inbox message kind is 1 to 100 characters",
            ));
        }
        Ok(())
    }
}
