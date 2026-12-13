//! Audit trail model and sink contract.
//!
//! The audit log is APPEND-ONLY. [`AuditSink`] exposes only `record`; there is no update
//! or delete method anywhere in the contract. The SQLite writer lives in `katia-database`
//! and additionally enforces append-only with triggers.
//!
//! Content rules: `detail` and `target_ref` must never contain secrets, file contents,
//! raw emails, or full filesystem paths. Use hashes or stable identifiers instead.

use std::future::Future;

use chrono::{DateTime, Utc};
use katia_core::KatiaResult;
use serde::{Deserialize, Serialize};
use uuid::Uuid;

/// Who triggered the audited operation.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum AuditActor {
    User,
    System,
    /// An agent run, identified by its run id.
    Agent {
        run_id: String,
    },
}

/// Result of the audited operation.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AuditOutcome {
    Success,
    /// Rejected by permissions, grants, confirmation or validation.
    Denied,
    Failed,
    Cancelled,
}

/// One immutable audit record.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct AuditEvent {
    pub id: Uuid,
    pub occurred_at: DateTime<Utc>,
    pub actor: AuditActor,
    /// Dotted action name, e.g. `settings.updated`, `tool.executed`.
    pub action: String,
    pub tool: Option<String>,
    pub outcome: AuditOutcome,
    /// Type of target, e.g. `file`, `domain`, `provider`.
    pub target_kind: Option<String>,
    /// Stable reference to the target (hash, id, domain). Never a full path or content.
    pub target_ref: Option<String>,
    /// Short free-text detail. Must not contain sensitive data.
    pub detail: Option<String>,
}

impl AuditEvent {
    /// Creates an event stamped now with a fresh id.
    pub fn new(actor: AuditActor, action: impl Into<String>, outcome: AuditOutcome) -> Self {
        Self {
            id: Uuid::new_v4(),
            occurred_at: Utc::now(),
            actor,
            action: action.into(),
            tool: None,
            outcome,
            target_kind: None,
            target_ref: None,
            detail: None,
        }
    }

    pub fn with_tool(mut self, tool: impl Into<String>) -> Self {
        self.tool = Some(tool.into());
        self
    }

    pub fn with_target(mut self, kind: impl Into<String>, reference: impl Into<String>) -> Self {
        self.target_kind = Some(kind.into());
        self.target_ref = Some(reference.into());
        self
    }

    pub fn with_detail(mut self, detail: impl Into<String>) -> Self {
        self.detail = Some(detail.into());
        self
    }
}

/// Append-only sink. Deliberately has no update or delete operation.
pub trait AuditSink: Send + Sync {
    /// Persists one event.
    fn record(&self, event: AuditEvent) -> impl Future<Output = KatiaResult<()>> + Send;
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn builder_sets_fields_and_serializes_snake_case() {
        let event = AuditEvent::new(AuditActor::System, "tool.executed", AuditOutcome::Cancelled)
            .with_tool("file_hash")
            .with_target("file", "sha256:abc")
            .with_detail("cancelled by user");
        assert_eq!(event.tool.as_deref(), Some("file_hash"));
        assert_eq!(event.target_kind.as_deref(), Some("file"));
        let json = serde_json::to_string(&event.outcome).expect("serializes");
        assert_eq!(json, "\"cancelled\"");
    }
}
