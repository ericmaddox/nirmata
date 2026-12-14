//! Risk classification, permission profiles, session taint tracking, and policy decision types.

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};

/// Maximum number of [`TaintSource`] entries retained in [`TaintState::Tainted`].
pub const MAX_TAINT_SOURCES: usize = 20;

/// Risk classification assigned to tool actions and operations.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RiskClass {
    /// Pure read operations with no side effects.
    ReadOnly,
    /// Mutations scoped to allowed workspace paths.
    Write,
    /// High-impact or irreversible operations (e.g., shell execution, deletions).
    Destructive,
    /// Operations that cross external network or host boundaries.
    External,
}

/// High-level permission profile assigned to a bot in `bot.toml`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PermissionProfile {
    /// Read-only access to allowed paths; no writes or shell execution.
    ReadOnly,
    /// Can read and write within allowed workspace paths; no destructive tools.
    WorkspaceWriter,
    /// Elevated profile permitting destructive tools subject to policy checks.
    PowerUser,
    /// Lead coordinator profile for orchestrating worker bots without direct destructive tools.
    LeadCoordinator,
}

/// Fail-closed policy decision returned for a proposed tool action.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "decision", rename_all = "snake_case")]
pub enum PolicyDecision {
    /// Action is permitted to execute immediately.
    Allow,
    /// Action requires explicit human approval carrying the issued token.
    Ask {
        /// Single-use approval token bound to the proposed action.
        approval_token: String,
        /// Explanation of why approval is required.
        reason: String,
    },
    /// Action is strictly forbidden.
    Deny {
        /// Explanation of why the action was denied.
        reason: String,
    },
}

impl PolicyDecision {
    /// Returns `true` if the decision is [`PolicyDecision::Allow`].
    #[must_use]
    pub fn is_allow(&self) -> bool {
        matches!(self, Self::Allow)
    }

    /// Returns `true` if the decision is [`PolicyDecision::Ask`].
    #[must_use]
    pub fn is_ask(&self) -> bool {
        matches!(self, Self::Ask { .. })
    }

    /// Returns `true` if the decision is [`PolicyDecision::Deny`].
    #[must_use]
    pub fn is_deny(&self) -> bool {
        matches!(self, Self::Deny { .. })
    }
}

/// Record of an untrusted external data source that tainted a bot session.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TaintSource {
    /// Name of the external tool that introduced untrusted data (e.g., `web_search`, `web_fetch`).
    pub tool: String,
    /// Concise summary of the untrusted source (e.g., URL, search query, or browser action).
    pub summary: String,
    /// UTC timestamp when this source tainted the session.
    pub tainted_at: DateTime<Utc>,
}

/// Session-level taint state tracking exposure to untrusted external data ("Lethal Trifecta" defense).
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(tag = "status", rename_all = "snake_case")]
pub enum TaintState {
    /// Session has not been exposed to untrusted external data (or taint was explicitly cleared).
    #[default]
    Clean,
    /// Session has ingested untrusted external data and requires elevated human approval.
    Tainted {
        /// Bounded history of external sources (most recent [`MAX_TAINT_SOURCES`] entries).
        sources: Vec<TaintSource>,
        /// UTC timestamp when the session initially became tainted.
        tainted_at: DateTime<Utc>,
    },
}

impl TaintState {
    /// Returns `true` if the session is currently tainted.
    #[must_use]
    pub fn is_tainted(&self) -> bool {
        matches!(self, Self::Tainted { .. })
    }

    /// Returns the recorded taint sources (empty when [`TaintState::Clean`]).
    #[must_use]
    pub fn sources(&self) -> &[TaintSource] {
        match self {
            Self::Clean => &[],
            Self::Tainted { sources, .. } => sources.as_slice(),
        }
    }

    /// Marks the session as tainted by `tool` with `summary`, capping stored sources
    /// to the most recent [`MAX_TAINT_SOURCES`] (20) entries so state never grows unbounded.
    pub fn mark_tainted(&mut self, tool: impl Into<String>, summary: impl Into<String>) {
        let now = Utc::now();
        let source = TaintSource {
            tool: tool.into(),
            summary: summary.into(),
            tainted_at: now,
        };
        match self {
            Self::Clean => {
                *self = Self::Tainted {
                    sources: vec![source],
                    tainted_at: now,
                };
            }
            Self::Tainted { sources, .. } => {
                sources.push(source);
                if sources.len() > MAX_TAINT_SOURCES {
                    let excess = sources.len() - MAX_TAINT_SOURCES;
                    sources.drain(0..excess);
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn risk_class_serde_snake_case() {
        assert_eq!(
            serde_json::to_string(&RiskClass::ReadOnly).unwrap(),
            "\"read_only\""
        );
        assert_eq!(
            serde_json::to_string(&RiskClass::Write).unwrap(),
            "\"write\""
        );
        assert_eq!(
            serde_json::to_string(&RiskClass::Destructive).unwrap(),
            "\"destructive\""
        );
        assert_eq!(
            serde_json::to_string(&RiskClass::External).unwrap(),
            "\"external\""
        );

        let parsed: RiskClass = serde_json::from_str("\"read_only\"").unwrap();
        assert_eq!(parsed, RiskClass::ReadOnly);
    }

    #[test]
    fn permission_profile_serde_snake_case() {
        assert_eq!(
            serde_json::to_string(&PermissionProfile::ReadOnly).unwrap(),
            "\"read_only\""
        );
        assert_eq!(
            serde_json::to_string(&PermissionProfile::WorkspaceWriter).unwrap(),
            "\"workspace_writer\""
        );
        assert_eq!(
            serde_json::to_string(&PermissionProfile::PowerUser).unwrap(),
            "\"power_user\""
        );
        assert_eq!(
            serde_json::to_string(&PermissionProfile::LeadCoordinator).unwrap(),
            "\"lead_coordinator\""
        );

        let parsed: PermissionProfile = serde_json::from_str("\"lead_coordinator\"").unwrap();
        assert_eq!(parsed, PermissionProfile::LeadCoordinator);
    }

    #[test]
    fn policy_decision_serde_tagged_roundtrip() {
        let allow = PolicyDecision::Allow;
        let allow_json = serde_json::to_string(&allow).unwrap();
        assert_eq!(allow_json, r#"{"decision":"allow"}"#);
        assert!(allow.is_allow());
        assert!(!allow.is_ask());
        assert!(!allow.is_deny());

        let ask = PolicyDecision::Ask {
            approval_token: "tok-123".to_string(),
            reason: "destructive shell command".to_string(),
        };
        let ask_json = serde_json::to_string(&ask).unwrap();
        assert!(ask_json.contains(r#""decision":"ask""#));
        assert_eq!(
            serde_json::from_str::<PolicyDecision>(&ask_json).unwrap(),
            ask
        );
        assert!(ask.is_ask());

        let deny = PolicyDecision::Deny {
            reason: "path outside workspace".to_string(),
        };
        let deny_json = serde_json::to_string(&deny).unwrap();
        assert!(deny_json.contains(r#""decision":"deny""#));
        assert_eq!(
            serde_json::from_str::<PolicyDecision>(&deny_json).unwrap(),
            deny
        );
        assert!(deny.is_deny());
    }

    #[test]
    fn taint_state_default_clean_and_serde_roundtrip() {
        let state = TaintState::default();
        assert_eq!(state, TaintState::Clean);
        assert!(!state.is_tainted());
        assert!(state.sources().is_empty());

        let clean_json = serde_json::to_string(&state).unwrap();
        assert_eq!(clean_json, r#"{"status":"clean"}"#);
        assert_eq!(
            serde_json::from_str::<TaintState>(&clean_json).unwrap(),
            TaintState::Clean
        );

        let mut tainted = TaintState::Clean;
        tainted.mark_tainted("web_fetch", "https://docs.rs/serde");
        assert!(tainted.is_tainted());
        assert_eq!(tainted.sources().len(), 1);
        assert_eq!(tainted.sources()[0].tool, "web_fetch");
        assert_eq!(tainted.sources()[0].summary, "https://docs.rs/serde");

        let tainted_json = serde_json::to_string(&tainted).unwrap();
        assert!(tainted_json.contains(r#""status":"tainted""#));
        assert_eq!(
            serde_json::from_str::<TaintState>(&tainted_json).unwrap(),
            tainted
        );
    }

    #[test]
    fn taint_state_caps_sources_to_last_20() {
        let mut state = TaintState::Clean;
        for i in 0..25 {
            state.mark_tainted("web_search", format!("query-{i}"));
        }
        assert!(state.is_tainted());
        assert_eq!(state.sources().len(), MAX_TAINT_SOURCES);
        assert_eq!(state.sources().first().unwrap().summary, "query-5");
        assert_eq!(state.sources().last().unwrap().summary, "query-24");
    }
}
