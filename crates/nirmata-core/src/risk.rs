//! Risk classification, permission profiles, and policy decision types.

use serde::{Deserialize, Serialize};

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
}
