//! Structured inter-bot handoff requests and verification results.

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use uuid::Uuid;

use crate::error::CoreError;

/// A file modified during a handoff execution along with its SHA-256 digest.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ChangedFile {
    /// Workspace-relative or canonical path to the modified file.
    pub path: String,
    /// Hex-encoded SHA-256 digest of the file contents after modification.
    pub sha256: String,
}

/// Lifecycle status of a handoff execution.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum HandoffStatus {
    /// Handoff has been created and queued.
    Pending,
    /// Target worker bot is actively executing the handoff.
    Running,
    /// Handoff completed without recorded tool execution evidence (unverified prose reply).
    Completed,
    /// Handoff completed with recorded execution evidence from the required tool(s).
    Verified,
    /// Handoff failed during execution or verification.
    Failed,
    /// Handoff was rejected by policy or validation.
    Denied,
}

/// Structured outcome of a completed handoff.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HandoffResult {
    /// Final status of the handoff.
    pub status: HandoffStatus,
    /// Concise summary of what was accomplished or why it failed.
    pub summary: String,
    /// Files modified by the worker bot with content digests.
    #[serde(default)]
    pub changed_paths: Vec<ChangedFile>,
    /// Optional reference to the audit tape segment providing evidence.
    #[serde(default)]
    pub evidence_tape_ref: Option<String>,
}

/// Scoped delegation request from one bot (typically a Lead) to another bot.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HandoffRequest {
    /// Unique identifier for this handoff.
    pub handoff_id: Uuid,
    /// Parent session identifier that originated this handoff.
    pub parent_session_id: Uuid,
    /// Bot ID issuing the handoff.
    pub from_bot: String,
    /// Target bot ID receiving the handoff.
    pub to_bot: String,
    /// Concrete task assignment description.
    pub assignment: String,
    /// Explicit paths the target bot is permitted to access for this handoff.
    #[serde(default)]
    pub allowed_paths: Vec<String>,
    /// Explicit tools the target bot is permitted to use for this handoff.
    #[serde(default)]
    pub tool_scope: Vec<String>,
    /// Optional UTC deadline by which the handoff must complete.
    #[serde(default)]
    pub deadline_utc: Option<DateTime<Utc>>,
    /// Claims that must be independently verified before marking `Verified`.
    #[serde(default)]
    pub claims_to_verify: Vec<String>,
    /// Populated once the handoff completes or is denied.
    #[serde(default)]
    pub result: Option<HandoffResult>,
}

impl HandoffRequest {
    /// Validates fail-closed handoff invariants.
    ///
    /// Rejects nil UUIDs, empty bot identifiers or assignment, and any `allowed_paths`
    /// entry that is empty or contains a wildcard (`*`).
    pub fn validate(&self) -> Result<(), CoreError> {
        if self.handoff_id.is_nil() {
            return Err(CoreError::Validation(
                "handoff_id must not be nil".to_string(),
            ));
        }
        if self.parent_session_id.is_nil() {
            return Err(CoreError::Validation(
                "parent_session_id must not be nil".to_string(),
            ));
        }
        if self.from_bot.trim().is_empty() {
            return Err(CoreError::Validation(
                "from_bot must not be empty".to_string(),
            ));
        }
        if self.to_bot.trim().is_empty() {
            return Err(CoreError::Validation("to_bot must not be empty".to_string()));
        }
        if self.assignment.trim().is_empty() {
            return Err(CoreError::Validation(
                "assignment must not be empty".to_string(),
            ));
        }

        for path in &self.allowed_paths {
            if path.trim().is_empty() {
                return Err(CoreError::Validation(
                    "allowed_paths must not contain empty entries".to_string(),
                ));
            }
            if path.contains('*') {
                return Err(CoreError::Validation(format!(
                    "allowed_paths entry '{path}' must not contain wildcard '*'"
                )));
            }
        }

        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn valid_handoff() -> HandoffRequest {
        HandoffRequest {
            handoff_id: Uuid::new_v4(),
            parent_session_id: Uuid::new_v4(),
            from_bot: "lead-1".to_string(),
            to_bot: "coder-1".to_string(),
            assignment: "Implement unit tests for tape verification".to_string(),
            allowed_paths: vec!["crates/nirmata-core/src".to_string()],
            tool_scope: vec!["read_file".to_string(), "write_file".to_string()],
            deadline_utc: Some(Utc::now()),
            claims_to_verify: vec!["cargo test -p nirmata-core passes".to_string()],
            result: None,
        }
    }

    #[test]
    fn valid_handoff_passes_and_roundtrips_json() {
        let mut req = valid_handoff();
        req.result = Some(HandoffResult {
            status: HandoffStatus::Verified,
            summary: "All tests pass".to_string(),
            changed_paths: vec![ChangedFile {
                path: "crates/nirmata-core/src/tape.rs".to_string(),
                sha256: "deadbeef".to_string(),
            }],
            evidence_tape_ref: Some("tape.jsonl#seq=1..12".to_string()),
        });

        assert!(req.validate().is_ok());

        let json = serde_json::to_string(&req).unwrap();
        let decoded: HandoffRequest = serde_json::from_str(&json).unwrap();
        assert_eq!(decoded, req);
    }

    #[test]
    fn reject_nil_uuids() {
        let mut req = valid_handoff();
        req.handoff_id = Uuid::nil();
        assert!(matches!(req.validate(), Err(CoreError::Validation(_))));

        let mut req2 = valid_handoff();
        req2.parent_session_id = Uuid::nil();
        assert!(matches!(req2.validate(), Err(CoreError::Validation(_))));
    }

    #[test]
    fn reject_empty_assignment_and_bot_ids() {
        let mut req = valid_handoff();
        req.assignment = "   ".to_string();
        assert!(matches!(req.validate(), Err(CoreError::Validation(_))));

        let mut req2 = valid_handoff();
        req2.from_bot = String::new();
        assert!(matches!(req2.validate(), Err(CoreError::Validation(_))));

        let mut req3 = valid_handoff();
        req3.to_bot = "  ".to_string();
        assert!(matches!(req3.validate(), Err(CoreError::Validation(_))));
    }

    #[test]
    fn reject_wildcard_in_allowed_paths() {
        let mut req = valid_handoff();
        req.allowed_paths = vec!["crates/*".to_string()];
        assert!(matches!(req.validate(), Err(CoreError::Validation(_))));

        let mut req2 = valid_handoff();
        req2.allowed_paths = vec!["*".to_string()];
        assert!(matches!(req2.validate(), Err(CoreError::Validation(_))));

        let mut req3 = valid_handoff();
        req3.allowed_paths = vec!["  ".to_string()];
        assert!(matches!(req3.validate(), Err(CoreError::Validation(_))));
    }
}
