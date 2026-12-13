//! Argument-bound, single-use human approval tokens and store.

use std::collections::{BTreeMap, HashMap};
use std::path::PathBuf;
use std::sync::Mutex;

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use uuid::Uuid;

use crate::error::PolicyError;

/// A proposed tool invocation submitted to the policy engine for evaluation.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ToolProposal {
    /// Name of the tool being invoked (e.g., `read_file`, `write_file`, `shell`, `argv_exec`).
    pub tool_name: String,
    /// Optional command argv for execution tools.
    pub argv: Option<Vec<String>>,
    /// Target filesystem paths referenced by the tool call.
    pub resolved_paths: Vec<PathBuf>,
    /// Raw JSON arguments supplied by the model (or post-repair).
    pub raw_args: serde_json::Value,
    /// Whether `raw_args` was produced/mutated by a JSON tool-call repair pass.
    pub is_repaired: bool,
}

/// Single-use approval token cryptographically bound via SHA-256 to a specific
/// `(bot_id, tool_name, argv, resolved_paths, raw_args, is_repaired)` tuple.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ApprovalToken {
    /// Unique opaque token identifier.
    pub token_id: String,
    /// Bot identifier this approval is bound to.
    pub bot_id: String,
    /// Tool name this approval is bound to.
    pub tool_name: String,
    /// Hex-encoded SHA-256 hash of the canonicalized proposal binding.
    pub argument_hash: String,
    /// UTC timestamp when the token was issued.
    pub created_at: DateTime<Utc>,
    /// Whether a human operator has explicitly approved this token.
    pub approved: bool,
    /// Whether this single-use token has already been consumed.
    pub consumed: bool,
}

/// Computes the deterministic SHA-256 argument-binding hash for a proposal.
///
/// Uses canonical JSON serialization (sorted object keys, unambiguous array/string
/// boundaries) over `(bot_id, tool_name, argv, resolved_paths, raw_args, is_repaired)`
/// so that ANY change to bot, tool, argv, paths, raw arguments, or repair status
/// produces a completely different digest.
#[must_use]
pub fn compute_proposal_hash(bot_id: &str, proposal: &ToolProposal) -> String {
    let canonical_paths: Vec<String> = proposal
        .resolved_paths
        .iter()
        .map(|p| {
            let s = p.to_string_lossy();
            #[cfg(windows)]
            {
                s.strip_prefix(r"\\?\").unwrap_or(&s).to_lowercase()
            }
            #[cfg(not(windows))]
            {
                s.into_owned()
            }
        })
        .collect();

    let canonical_raw = canonicalize_json_value(&proposal.raw_args);

    let binding = serde_json::json!({
        "bot_id": bot_id,
        "tool_name": proposal.tool_name.trim().to_ascii_lowercase(),
        "argv": proposal.argv,
        "resolved_paths": canonical_paths,
        "raw_args": canonical_raw,
        "is_repaired": proposal.is_repaired,
    });

    // `binding` is a pure JSON value built from owned strings/arrays/bools, so
    // serialization cannot fail.
    let serialized = serde_json::to_string(&binding).unwrap_or_default();
    let mut hasher = Sha256::new();
    hasher.update(b"nirmata-approval-v1:");
    hasher.update(serialized.as_bytes());
    hex::encode(hasher.finalize())
}

/// Recursively normalizes a `serde_json::Value` so object keys are strictly sorted
/// regardless of `serde_json` feature flags.
fn canonicalize_json_value(value: &serde_json::Value) -> serde_json::Value {
    match value {
        serde_json::Value::Object(map) => {
            let sorted: BTreeMap<String, serde_json::Value> = map
                .iter()
                .map(|(k, v)| (k.clone(), canonicalize_json_value(v)))
                .collect();
            let mut out = serde_json::Map::with_capacity(sorted.len());
            for (k, v) in sorted {
                out.insert(k, v);
            }
            serde_json::Value::Object(out)
        }
        serde_json::Value::Array(items) => {
            serde_json::Value::Array(items.iter().map(canonicalize_json_value).collect())
        }
        other => other.clone(),
    }
}

/// Thread-safe in-memory store for single-use, argument-bound approval tokens.
#[derive(Debug, Default)]
pub struct ApprovalStore {
    tokens: Mutex<HashMap<String, ApprovalToken>>,
}

impl ApprovalStore {
    /// Creates an empty [`ApprovalStore`].
    #[must_use]
    pub fn new() -> Self {
        Self {
            tokens: Mutex::new(HashMap::new()),
        }
    }

    /// Issues a new unapproved, single-use [`ApprovalToken`] bound to `(bot_id, proposal)`.
    pub fn issue(&self, bot_id: &str, proposal: &ToolProposal) -> Result<ApprovalToken, PolicyError> {
        let token = ApprovalToken {
            token_id: Uuid::new_v4().to_string(),
            bot_id: bot_id.to_string(),
            tool_name: proposal.tool_name.trim().to_ascii_lowercase(),
            argument_hash: compute_proposal_hash(bot_id, proposal),
            created_at: Utc::now(),
            approved: false,
            consumed: false,
        };

        let mut guard = self
            .tokens
            .lock()
            .map_err(|_| PolicyError::InternalError("approval store lock poisoned".to_string()))?;
        guard.insert(token.token_id.clone(), token.clone());
        Ok(token)
    }

    /// Marks an existing unconsumed token as approved by a human operator.
    pub fn approve(&self, token_id: &str) -> Result<(), PolicyError> {
        let mut guard = self
            .tokens
            .lock()
            .map_err(|_| PolicyError::InternalError("approval store lock poisoned".to_string()))?;

        let token = guard
            .get_mut(token_id)
            .ok_or_else(|| PolicyError::ApprovalNotFound(token_id.to_string()))?;

        if token.consumed {
            return Err(PolicyError::ApprovalAlreadyConsumed(token_id.to_string()));
        }

        token.approved = true;
        Ok(())
    }

    /// Verifies that `token_id` exists, is approved, has not been consumed, and matches
    /// the recomputed SHA-256 argument hash of `(bot_id, proposal)`, then atomically
    /// marks it as consumed.
    ///
    /// Fails closed if ANY argument, path, argv, bot_id, tool_name, or repair flag changed.
    pub fn verify_and_consume(
        &self,
        bot_id: &str,
        proposal: &ToolProposal,
        token_id: &str,
    ) -> Result<(), PolicyError> {
        let mut guard = self
            .tokens
            .lock()
            .map_err(|_| PolicyError::InternalError("approval store lock poisoned".to_string()))?;

        let token = guard
            .get_mut(token_id)
            .ok_or_else(|| PolicyError::ApprovalNotFound(token_id.to_string()))?;

        if token.consumed {
            return Err(PolicyError::ApprovalAlreadyConsumed(token_id.to_string()));
        }

        if !token.approved {
            return Err(PolicyError::ApprovalNotGranted(token_id.to_string()));
        }

        let actual_hash = compute_proposal_hash(bot_id, proposal);
        if actual_hash != token.argument_hash {
            return Err(PolicyError::ApprovalMismatch {
                expected: token.argument_hash.clone(),
                actual: actual_hash,
            });
        }

        token.consumed = true;
        Ok(())
    }

    /// Retrieves a snapshot of an [`ApprovalToken`] by ID (for audit/inspection).
    pub fn get(&self, token_id: &str) -> Result<Option<ApprovalToken>, PolicyError> {
        let guard = self
            .tokens
            .lock()
            .map_err(|_| PolicyError::InternalError("approval store lock poisoned".to_string()))?;
        Ok(guard.get(token_id).cloned())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn sample_proposal() -> ToolProposal {
        ToolProposal {
            tool_name: "shell".to_string(),
            argv: Some(vec!["rm".to_string(), "temp.txt".to_string()]),
            resolved_paths: vec![PathBuf::from("/workspace/temp.txt")],
            raw_args: json!({"cmd": "rm temp.txt", "force": false}),
            is_repaired: false,
        }
    }

    #[test]
    fn approval_token_happy_path_and_single_use_enforcement() {
        let store = ApprovalStore::new();
        let proposal = sample_proposal();

        let token = store.issue("worker-1", &proposal).unwrap();
        assert!(!token.approved);
        assert!(!token.consumed);

        // Unapproved token fails
        let err = store
            .verify_and_consume("worker-1", &proposal, &token.token_id)
            .unwrap_err();
        assert!(matches!(err, PolicyError::ApprovalNotGranted(_)));

        // Approve and consume succeeds once
        store.approve(&token.token_id).unwrap();
        store
            .verify_and_consume("worker-1", &proposal, &token.token_id)
            .unwrap();

        // Replay fails (single-use)
        let replay = store
            .verify_and_consume("worker-1", &proposal, &token.token_id)
            .unwrap_err();
        assert!(matches!(replay, PolicyError::ApprovalAlreadyConsumed(_)));
    }

    #[test]
    fn argument_mutation_invalidates_approval() {
        let store = ApprovalStore::new();
        let proposal = sample_proposal();
        let token = store.issue("worker-1", &proposal).unwrap();
        store.approve(&token.token_id).unwrap();

        // Mutate argv
        let mut mutated_argv = proposal.clone();
        mutated_argv.argv = Some(vec!["rm".to_string(), "-rf".to_string(), "/".to_string()]);
        assert!(matches!(
            store.verify_and_consume("worker-1", &mutated_argv, &token.token_id),
            Err(PolicyError::ApprovalMismatch { .. })
        ));

        // Mutate resolved_paths
        let mut mutated_path = proposal.clone();
        mutated_path.resolved_paths = vec![PathBuf::from("/workspace/other.txt")];
        assert!(matches!(
            store.verify_and_consume("worker-1", &mutated_path, &token.token_id),
            Err(PolicyError::ApprovalMismatch { .. })
        ));

        // Mutate raw_args
        let mut mutated_raw = proposal.clone();
        mutated_raw.raw_args = json!({"cmd": "rm temp.txt", "force": true});
        assert!(matches!(
            store.verify_and_consume("worker-1", &mutated_raw, &token.token_id),
            Err(PolicyError::ApprovalMismatch { .. })
        ));

        // Mutate bot_id
        assert!(matches!(
            store.verify_and_consume("worker-2", &proposal, &token.token_id),
            Err(PolicyError::ApprovalMismatch { .. })
        ));

        // Mutate is_repaired (JSON tool-call repair occurred after token issued)
        let mut repaired = proposal.clone();
        repaired.is_repaired = true;
        assert!(matches!(
            store.verify_and_consume("worker-1", &repaired, &token.token_id),
            Err(PolicyError::ApprovalMismatch { .. })
        ));
    }

    #[test]
    fn hash_is_order_independent_for_json_object_keys() {
        let p1 = ToolProposal {
            tool_name: "write_file".to_string(),
            argv: None,
            resolved_paths: vec![],
            raw_args: json!({"a": 1, "b": {"x": true, "y": "ok"}}),
            is_repaired: false,
        };
        let p2 = ToolProposal {
            tool_name: "write_file".to_string(),
            argv: None,
            resolved_paths: vec![],
            raw_args: json!({"b": {"y": "ok", "x": true}, "a": 1}),
            is_repaired: false,
        };
        assert_eq!(
            compute_proposal_hash("bot-1", &p1),
            compute_proposal_hash("bot-1", &p2)
        );
    }
}
