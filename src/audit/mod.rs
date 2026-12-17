//! The audit log: every call, refusals included, with redacted payloads.

pub mod recorder;
pub mod redact;

pub use recorder::{AuditEntry, Recorder};
pub use redact::Redactor;
