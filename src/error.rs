//! Errors a tool, resource or prompt returns.

use std::fmt;

use serde_json::{Map, Value};

/// Why a tool call didn't produce a normal result.
///
/// Every variant except [`ToolError::Internal`] carries a message that is safe to show to the
/// model and to store in the audit log. `Internal` keeps the real error for the application log
/// and shows only a reference id.
#[non_exhaustive]
pub enum ToolError {
    /// The arguments don't fit the tool's input. The model can fix them and call again.
    InvalidArguments(String),
    /// The caller may not do this.
    Denied(String),
    /// Something the arguments point at doesn't exist.
    NotFound(String),
    /// A refusal or failure with a message for the model, such as a business rule.
    Message(String),
    /// The tool needs answers from the user first (multi round-trip requests). Created by
    /// [`ToolContext::elicit`](crate::ToolContext::elicit); a tool doesn't build it itself.
    InputRequired(Map<String, Value>),
    /// An unexpected failure. Only `reference` reaches the client and the audit log.
    Internal {
        /// The id that ties the client's message to the application log entry.
        reference: String,
        /// The real error.
        source: Box<dyn std::error::Error + Send + Sync>,
    },
}

impl ToolError {
    /// A refusal or failure with a message for the model.
    pub fn message(message: impl Into<String>) -> Self {
        Self::Message(message.into())
    }

    /// Invalid arguments.
    pub fn invalid(message: impl Into<String>) -> Self {
        Self::InvalidArguments(message.into())
    }

    /// A permission refusal.
    pub fn denied(message: impl Into<String>) -> Self {
        Self::Denied(message.into())
    }

    /// Something wasn't found.
    pub fn not_found(message: impl Into<String>) -> Self {
        Self::NotFound(message.into())
    }

    /// Wrap an unexpected error, logging it with a fresh reference.
    pub fn internal(error: impl Into<Box<dyn std::error::Error + Send + Sync>>) -> Self {
        let source = error.into();
        let reference = crate::crypto::reference_id(8);
        tracing::error!(reference = %reference, error = %source, "MCP handler failed");
        Self::Internal { reference, source }
    }

    /// The message the model and the audit log see.
    #[must_use]
    pub fn safe_message(&self) -> String {
        match self {
            Self::InvalidArguments(message) => format!("Invalid arguments: {message}"),
            Self::Denied(message) | Self::NotFound(message) | Self::Message(message) => {
                message.clone()
            }
            Self::InputRequired(_) => "More input is required.".into(),
            Self::Internal { reference, .. } => format!(
                "The action failed because of an internal error (reference {reference}). Nothing more is known to the caller."
            ),
        }
    }

    /// The audit status this error is recorded as.
    #[must_use]
    pub fn audit_status(&self) -> &'static str {
        match self {
            Self::Denied(_) => "denied",
            _ => "error",
        }
    }

    /// The reference id of an internal error.
    #[must_use]
    pub fn reference(&self) -> Option<&str> {
        match self {
            Self::Internal { reference, .. } => Some(reference),
            _ => None,
        }
    }
}

impl fmt::Debug for ToolError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Internal { reference, source } => formatter
                .debug_struct("Internal")
                .field("reference", reference)
                .field("source", &source.to_string())
                .finish(),
            other => formatter
                .debug_tuple("ToolError")
                .field(&other.safe_message())
                .finish(),
        }
    }
}

impl fmt::Display for ToolError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(&self.safe_message())
    }
}

impl From<laravel::Error> for ToolError {
    fn from(error: laravel::Error) -> Self {
        Self::internal(error.to_string())
    }
}

impl From<serde_json::Error> for ToolError {
    fn from(error: serde_json::Error) -> Self {
        Self::internal(error)
    }
}

/// The result type of tool handlers.
pub type ToolResult<T> = std::result::Result<T, ToolError>;

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn internal_errors_never_show_their_source() {
        let error = ToolError::internal("SELECT * FROM users WHERE password = 'hunter2'");
        let message = error.safe_message();
        assert!(!message.contains("hunter2"));
        assert!(message.contains(error.reference().unwrap()));
        assert_eq!(error.audit_status(), "error");
        assert_eq!(ToolError::denied("no").audit_status(), "denied");
        assert_eq!(
            ToolError::invalid("title: required").safe_message(),
            "Invalid arguments: title: required"
        );
    }
}
