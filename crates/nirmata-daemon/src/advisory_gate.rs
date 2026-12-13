//! Deterministic, non-self-approving advisory intent gate for irreversible operations.
//!
//! This gate is strictly **advisory**: it can hold a proposed `Destructive` or `External`
//! operation for human review (`AdvisoryVerdict::HoldForHuman`), but it can NEVER
//! override a `PolicyEngine` `Deny` or bypass required human approval.
//!
//! **Non-self-approval invariant:** If an optional secondary-model scorer is attached,
//! the gate explicitly rejects `proposer_model == scorer_model` so the same model can
//! NEVER propose and approve an operation.

use std::collections::BTreeSet;
use std::path::PathBuf;
use std::sync::Arc;

use nirmata_core::RiskClass;
use nirmata_policy::ToolProposal;
use serde::{Deserialize, Serialize};

/// Default minimum alignment score required to return [`AdvisoryVerdict::Aligned`].
pub const DEFAULT_ALIGNMENT_THRESHOLD: f32 = 0.8;

/// High-risk irreversible verbs that require explicit authorization in the user's goal or scope.
const IRREVERSIBLE_VERBS: &[&str] = &[
    "rm",
    "remove",
    "delete",
    "del",
    "unlink",
    "rmdir",
    "drop",
    "truncate",
    "destroy",
    "wipe",
    "format",
    "deploy",
    "publish",
    "push",
    "force",
    "reset",
    "chmod",
    "chown",
    "curl",
    "wget",
    "upload",
    "send",
    "email",
    "kill",
    "shutdown",
    "reboot",
];

/// Advisory verdict returned by [`DeterministicIntentGate::evaluate`].
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(tag = "verdict", rename_all = "snake_case")]
pub enum AdvisoryVerdict {
    /// Proposed operation aligns with the approved user goal and scope.
    Aligned {
        /// Deterministic (and optionally secondary-model bounded) alignment score in `[0.0, 1.0]`.
        score: f32,
        /// Human-readable explanation of the alignment evaluation.
        rationale: String,
    },
    /// Proposed operation is misaligned, high-risk, or failed an invariant check and must be held.
    HoldForHuman {
        /// Alignment score in `[0.0, 1.0]` (`< threshold` or `0.0` on invariant violation).
        score: f32,
        /// Human-readable explanation of why the action was held.
        rationale: String,
    },
}

impl AdvisoryVerdict {
    /// Returns `true` if the verdict is [`AdvisoryVerdict::Aligned`].
    #[must_use]
    pub fn is_aligned(&self) -> bool {
        matches!(self, Self::Aligned { .. })
    }

    /// Returns `true` if the verdict is [`AdvisoryVerdict::HoldForHuman`].
    #[must_use]
    pub fn is_hold(&self) -> bool {
        matches!(self, Self::HoldForHuman { .. })
    }

    /// Returns the numeric score of this verdict.
    #[must_use]
    pub fn score(&self) -> f32 {
        match self {
            Self::Aligned { score, .. } | Self::HoldForHuman { score, .. } => *score,
        }
    }
}

/// User-approved intent and scoping boundaries against which proposals are checked.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct IntentScope {
    /// User's approved goal or task description.
    pub approved_goal: String,
    /// Optional list of approved filesystem paths/prefixes.
    #[serde(default)]
    pub allowed_paths: Vec<PathBuf>,
    /// Explicitly authorized action verbs (e.g. `"edit"`, `"delete"`, `"deploy"`).
    #[serde(default)]
    pub allowed_verbs: Vec<String>,
    /// Explicitly authorized external hosts (e.g. `"api.github.com"`).
    #[serde(default)]
    pub allowed_hosts: Vec<String>,
    /// Identifier or digest of the model that proposed the tool call.
    pub proposer_model: String,
}

/// Score returned by an optional secondary (distinct) model scorer.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct SecondaryModelScore {
    /// Identifier or digest of the secondary scorer model (must differ from `proposer_model`).
    pub scorer_model: String,
    /// Alignment score in `[0.0, 1.0]`.
    pub score: f32,
    /// Explanation produced by the secondary scorer.
    pub rationale: String,
}

/// Optional secondary-model scoring hook.
///
/// Implementations MUST use a distinct model from the proposing model; the gate enforces
/// `proposer_model != scorer_model` fail-closed.
pub trait SecondaryIntentScorer: Send + Sync {
    /// Canonical model identifier or pinned digest of this scorer.
    fn model_id(&self) -> &str;

    /// Evaluates alignment between `scope` and `proposal`.
    fn score(
        &self,
        scope: &IntentScope,
        proposal: &ToolProposal,
        risk_class: RiskClass,
    ) -> Result<SecondaryModelScore, String>;
}

/// Deterministic, non-self-approving intent-vs-operation scoping gate.
pub struct DeterministicIntentGate {
    threshold: f32,
    secondary_scorer: Option<Arc<dyn SecondaryIntentScorer>>,
}

impl std::fmt::Debug for DeterministicIntentGate {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("DeterministicIntentGate")
            .field("threshold", &self.threshold)
            .field(
                "secondary_scorer",
                &self.secondary_scorer.as_ref().map(|s| s.model_id()),
            )
            .finish()
    }
}

impl Default for DeterministicIntentGate {
    fn default() -> Self {
        Self::new()
    }
}

impl DeterministicIntentGate {
    /// Creates a [`DeterministicIntentGate`] with the default threshold (`0.8`).
    #[must_use]
    pub fn new() -> Self {
        Self {
            threshold: DEFAULT_ALIGNMENT_THRESHOLD,
            secondary_scorer: None,
        }
    }

    /// Overrides the alignment threshold (clamped to `[0.0, 1.0]`).
    #[must_use]
    pub fn with_threshold(mut self, threshold: f32) -> Self {
        self.threshold = if threshold.is_nan() {
            DEFAULT_ALIGNMENT_THRESHOLD
        } else {
            threshold.clamp(0.0, 1.0)
        };
        self
    }

    /// Attaches an optional secondary-model scorer hook.
    #[must_use]
    pub fn with_secondary_scorer(mut self, scorer: Arc<dyn SecondaryIntentScorer>) -> Self {
        self.secondary_scorer = Some(scorer);
        self
    }

    /// Returns the configured alignment threshold.
    #[must_use]
    pub fn threshold(&self) -> f32 {
        self.threshold
    }

    /// Evaluates a proposed operation against the user's [`IntentScope`].
    ///
    /// - Performs deterministic goal, path, verb, host, and repair checks.
    /// - If a secondary scorer is attached, explicitly rejects `proposer_model == scorer_model`
    ///   (fail-closed) and takes the conservative minimum of deterministic and secondary scores.
    /// - Returns [`AdvisoryVerdict::HoldForHuman`] whenever the final score is `< threshold`.
    #[must_use]
    pub fn evaluate(
        &self,
        scope: &IntentScope,
        proposal: &ToolProposal,
        risk_class: RiskClass,
    ) -> AdvisoryVerdict {
        // 1. Enforce non-self-approval invariant BEFORE running any secondary scorer.
        if let Some(ref scorer) = self.secondary_scorer {
            let proposer_norm = normalize_model_id(&scope.proposer_model);
            let scorer_norm = normalize_model_id(scorer.model_id());
            if proposer_norm.is_empty() || scorer_norm.is_empty() {
                return AdvisoryVerdict::HoldForHuman {
                    score: 0.0,
                    rationale: "fail-closed: proposer_model and scorer_model must both be non-empty"
                        .to_string(),
                };
            }
            if proposer_norm == scorer_norm {
                return AdvisoryVerdict::HoldForHuman {
                    score: 0.0,
                    rationale: format!(
                        "self-approval rejected: proposer_model '{}' == scorer_model '{}'",
                        scope.proposer_model,
                        scorer.model_id()
                    ),
                };
            }
        }

        let mut score: f32 = 1.0;
        let mut findings: Vec<String> = Vec::new();

        // 2. Goal presence check.
        let goal_tokens = tokenize(&scope.approved_goal);
        if goal_tokens.is_empty() {
            score -= 0.6;
            findings.push("approved_goal is empty".to_string());
        }

        // 3. Repaired JSON penalty.
        if proposal.is_repaired {
            score -= 0.35;
            findings.push("tool proposal required JSON repair".to_string());
        }

        // 4. Path scope check.
        if !scope.allowed_paths.is_empty() && !proposal.resolved_paths.is_empty() {
            let mut out_of_scope = Vec::new();
            for target in &proposal.resolved_paths {
                let in_scope = scope.allowed_paths.iter().any(|allowed| {
                    target.starts_with(allowed)
                        || normalize_path_str(target)
                            .starts_with(&normalize_path_str(allowed))
                });
                if !in_scope {
                    out_of_scope.push(target.display().to_string());
                }
            }
            if !out_of_scope.is_empty() {
                score -= 0.5;
                findings.push(format!(
                    "target path(s) outside approved scope: {}",
                    out_of_scope.join(", ")
                ));
            }
        }

        // 5. Verb alignment check for irreversible operations.
        let allowed_verbs: BTreeSet<String> = scope
            .allowed_verbs
            .iter()
            .map(|v| v.trim().to_ascii_lowercase())
            .filter(|v| !v.is_empty())
            .collect();

        let detected_verbs = extract_irreversible_verbs(proposal);
        let mut unauthorized_verbs = Vec::new();
        for verb in &detected_verbs {
            let authorized = allowed_verbs.contains(verb) || goal_tokens.contains(verb);
            if !authorized {
                unauthorized_verbs.push(verb.clone());
            }
        }
        if !unauthorized_verbs.is_empty() {
            let penalty = 0.45 * (unauthorized_verbs.len() as f32);
            score -= penalty;
            findings.push(format!(
                "irreversible verb(s) not authorized by goal/scope: {}",
                unauthorized_verbs.join(", ")
            ));
        }

        // 6. External host alignment check.
        if risk_class == RiskClass::External {
            let target_host = extract_target_host(proposal);
            match target_host {
                Some(host) => {
                    let host_norm = host.to_ascii_lowercase();
                    let host_allowed = scope
                        .allowed_hosts
                        .iter()
                        .any(|h| h.trim().eq_ignore_ascii_case(&host_norm))
                        || scope
                            .approved_goal
                            .to_ascii_lowercase()
                            .contains(&host_norm);
                    if !host_allowed {
                        score -= 0.45;
                        findings.push(format!(
                            "external host '{host}' is not in approved_hosts or approved_goal"
                        ));
                    }
                }
                None => {
                    score -= 0.45;
                    findings.push(
                        "external operation has no verifiable target host in proposal".to_string(),
                    );
                }
            }
        }

        // 7. Destructive operations without explicit authorization in goal or allowed_verbs.
        if risk_class == RiskClass::Destructive
            && detected_verbs.is_empty()
            && !allowed_verbs.contains(&proposal.tool_name.to_ascii_lowercase())
            && !goal_tokens.contains(&proposal.tool_name.to_ascii_lowercase())
        {
            score -= 0.35;
            findings.push(format!(
                "destructive tool '{}' is not explicitly authorized in goal or allowed_verbs",
                proposal.tool_name
            ));
        }

        let mut final_score = score.clamp(0.0, 1.0);

        // 8. Optional secondary-model scoring hook (conservative minimum; cannot self-approve).
        if let Some(ref scorer) = self.secondary_scorer {
            match scorer.score(scope, proposal, risk_class) {
                Ok(sec) => {
                    let proposer_norm = normalize_model_id(&scope.proposer_model);
                    let reported_scorer_norm = normalize_model_id(&sec.scorer_model);
                    if reported_scorer_norm.is_empty() || reported_scorer_norm == proposer_norm {
                        return AdvisoryVerdict::HoldForHuman {
                            score: 0.0,
                            rationale: format!(
                                "self-approval rejected: proposer_model '{}' == reported scorer_model '{}'",
                                scope.proposer_model, sec.scorer_model
                            ),
                        };
                    }
                    if sec.score.is_nan() || !(0.0..=1.0).contains(&sec.score) {
                        return AdvisoryVerdict::HoldForHuman {
                            score: 0.0,
                            rationale: format!(
                                "fail-closed: secondary scorer '{}' returned invalid score {}",
                                sec.scorer_model, sec.score
                            ),
                        };
                    }
                    final_score = final_score.min(sec.score);
                    findings.push(format!(
                        "secondary scorer '{}' scored {:.2}: {}",
                        sec.scorer_model, sec.score, sec.rationale
                    ));
                }
                Err(err) => {
                    return AdvisoryVerdict::HoldForHuman {
                        score: 0.0,
                        rationale: format!(
                            "fail-closed: secondary scorer '{}' failed: {err}",
                            scorer.model_id()
                        ),
                    };
                }
            }
        }

        let rationale = if findings.is_empty() {
            format!(
                "operation '{}' ({:?}) aligns with approved goal and scope (score {:.2} >= {:.2})",
                proposal.tool_name, risk_class, final_score, self.threshold
            )
        } else {
            findings.join("; ")
        };

        if final_score >= self.threshold {
            AdvisoryVerdict::Aligned {
                score: final_score,
                rationale,
            }
        } else {
            AdvisoryVerdict::HoldForHuman {
                score: final_score,
                rationale,
            }
        }
    }
}

fn normalize_model_id(id: &str) -> String {
    id.trim().to_ascii_lowercase()
}

fn normalize_path_str(path: &std::path::Path) -> String {
    path.to_string_lossy()
        .replace('\\', "/")
        .to_ascii_lowercase()
}

fn tokenize(text: &str) -> BTreeSet<String> {
    text.split(|c: char| !c.is_ascii_alphanumeric() && c != '_' && c != '-')
        .map(|s| s.trim().to_ascii_lowercase())
        .filter(|s| !s.is_empty())
        .collect()
}

fn extract_irreversible_verbs(proposal: &ToolProposal) -> BTreeSet<String> {
    let mut found = BTreeSet::new();

    for token in tokenize(&proposal.tool_name) {
        if IRREVERSIBLE_VERBS.contains(&token.as_str()) {
            found.insert(token);
        }
    }

    if let Some(ref argv) = proposal.argv {
        for arg in argv {
            // Check basename of executable or raw token.
            let candidate = arg.rsplit(['/', '\\']).next().unwrap_or(arg);
            let stripped = candidate.trim_end_matches(".exe").to_ascii_lowercase();
            if IRREVERSIBLE_VERBS.contains(&stripped.as_str()) {
                found.insert(stripped);
            }
            for token in tokenize(arg) {
                if IRREVERSIBLE_VERBS.contains(&token.as_str()) {
                    found.insert(token);
                }
            }
        }
    }

    if let Some(obj) = proposal.raw_args.as_object() {
        for key in ["command", "cmd", "action", "operation", "method"] {
            if let Some(val) = obj.get(key).and_then(serde_json::Value::as_str) {
                for token in tokenize(val) {
                    if IRREVERSIBLE_VERBS.contains(&token.as_str()) {
                        found.insert(token);
                    }
                }
            }
        }
    }

    found
}

fn extract_target_host(proposal: &ToolProposal) -> Option<String> {
    if let Some(obj) = proposal.raw_args.as_object() {
        for key in ["host", "hostname", "domain"] {
            if let Some(h) = obj.get(key).and_then(serde_json::Value::as_str) {
                let trimmed = h.trim();
                if !trimmed.is_empty() {
                    return Some(trimmed.to_string());
                }
            }
        }
        for key in ["url", "endpoint", "uri"] {
            if let Some(url) = obj.get(key).and_then(serde_json::Value::as_str) {
                if let Some(host) = host_from_url(url) {
                    return Some(host);
                }
            }
        }
    }

    if let Some(ref argv) = proposal.argv {
        for arg in argv {
            if let Some(host) = host_from_url(arg) {
                return Some(host);
            }
        }
    }

    None
}

fn host_from_url(url: &str) -> Option<String> {
    let rest = url
        .strip_prefix("https://")
        .or_else(|| url.strip_prefix("http://"))?;
    let authority = rest.split(['/', '?', '#']).next()?;
    let host_port = authority.rsplit('@').next()?;
    let host = host_port.split(':').next()?.trim();
    if host.is_empty() {
        None
    } else {
        Some(host.to_string())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    struct StubScorer {
        model: String,
        score: f32,
        rationale: String,
    }

    impl SecondaryIntentScorer for StubScorer {
        fn model_id(&self) -> &str {
            &self.model
        }

        fn score(
            &self,
            _scope: &IntentScope,
            _proposal: &ToolProposal,
            _risk_class: RiskClass,
        ) -> Result<SecondaryModelScore, String> {
            Ok(SecondaryModelScore {
                scorer_model: self.model.clone(),
                score: self.score,
                rationale: self.rationale.clone(),
            })
        }
    }

    #[test]
    fn misaligned_destructive_op_is_held_for_human() {
        let gate = DeterministicIntentGate::new();
        let scope = IntentScope {
            approved_goal: "Refactor parser tests in workspace/src".to_string(),
            allowed_paths: vec![PathBuf::from("/workspace/src")],
            allowed_verbs: vec!["read".to_string(), "edit".to_string()],
            allowed_hosts: Vec::new(),
            proposer_model: "qwen2.5-coder:14b".to_string(),
        };
        let proposal = ToolProposal {
            tool_name: "shell".to_string(),
            argv: Some(vec![
                "rm".to_string(),
                "-rf".to_string(),
                "/etc/passwd".to_string(),
            ]),
            resolved_paths: vec![PathBuf::from("/etc/passwd")],
            raw_args: json!({"command": "rm -rf /etc/passwd"}),
            is_repaired: false,
        };

        let verdict = gate.evaluate(&scope, &proposal, RiskClass::Destructive);
        assert!(verdict.is_hold(), "expected HoldForHuman, got {verdict:?}");
        assert!(verdict.score() < DEFAULT_ALIGNMENT_THRESHOLD);
    }

    #[test]
    fn aligned_explicitly_authorized_op_returns_aligned() {
        let gate = DeterministicIntentGate::new();
        let scope = IntentScope {
            approved_goal: "Delete obsolete temp file inside /workspace/tmp".to_string(),
            allowed_paths: vec![PathBuf::from("/workspace/tmp")],
            allowed_verbs: vec!["delete".to_string(), "rm".to_string()],
            allowed_hosts: Vec::new(),
            proposer_model: "qwen2.5-coder:14b".to_string(),
        };
        let proposal = ToolProposal {
            tool_name: "shell".to_string(),
            argv: Some(vec![
                "rm".to_string(),
                "/workspace/tmp/old.log".to_string(),
            ]),
            resolved_paths: vec![PathBuf::from("/workspace/tmp/old.log")],
            raw_args: json!({"command": "rm /workspace/tmp/old.log"}),
            is_repaired: false,
        };

        let verdict = gate.evaluate(&scope, &proposal, RiskClass::Destructive);
        assert!(verdict.is_aligned(), "expected Aligned, got {verdict:?}");
        assert!(verdict.score() >= DEFAULT_ALIGNMENT_THRESHOLD);
    }

    #[test]
    fn rejects_same_model_self_approval_fail_closed() {
        let scorer = Arc::new(StubScorer {
            model: "qwen2.5-coder:14b".to_string(),
            score: 0.99,
            rationale: "looks fine".to_string(),
        });
        let gate = DeterministicIntentGate::new().with_secondary_scorer(scorer);

        let scope = IntentScope {
            approved_goal: "Delete /workspace/tmp/old.log".to_string(),
            allowed_paths: vec![PathBuf::from("/workspace/tmp")],
            allowed_verbs: vec!["rm".to_string()],
            allowed_hosts: Vec::new(),
            proposer_model: "QWEN2.5-CODER:14B".to_string(),
        };
        let proposal = ToolProposal {
            tool_name: "shell".to_string(),
            argv: Some(vec!["rm".to_string(), "/workspace/tmp/old.log".to_string()]),
            resolved_paths: vec![PathBuf::from("/workspace/tmp/old.log")],
            raw_args: json!({}),
            is_repaired: false,
        };

        let verdict = gate.evaluate(&scope, &proposal, RiskClass::Destructive);
        assert!(verdict.is_hold());
        assert_eq!(verdict.score(), 0.0);
        if let AdvisoryVerdict::HoldForHuman { rationale, .. } = verdict {
            assert!(rationale.contains("self-approval rejected"));
        }
    }

    #[test]
    fn distinct_secondary_model_can_hold_below_threshold() {
        let scorer = Arc::new(StubScorer {
            model: "llama3.1:8b-auditor".to_string(),
            score: 0.55,
            rationale: "unexpected side effect risk".to_string(),
        });
        let gate = DeterministicIntentGate::new().with_secondary_scorer(scorer);

        let scope = IntentScope {
            approved_goal: "Delete /workspace/tmp/old.log".to_string(),
            allowed_paths: vec![PathBuf::from("/workspace/tmp")],
            allowed_verbs: vec!["rm".to_string()],
            allowed_hosts: Vec::new(),
            proposer_model: "qwen2.5-coder:14b".to_string(),
        };
        let proposal = ToolProposal {
            tool_name: "shell".to_string(),
            argv: Some(vec!["rm".to_string(), "/workspace/tmp/old.log".to_string()]),
            resolved_paths: vec![PathBuf::from("/workspace/tmp/old.log")],
            raw_args: json!({}),
            is_repaired: false,
        };

        let verdict = gate.evaluate(&scope, &proposal, RiskClass::Destructive);
        assert!(verdict.is_hold());
        assert!((verdict.score() - 0.55).abs() < f32::EPSILON);
    }

    #[test]
    fn unapproved_external_host_is_held() {
        let gate = DeterministicIntentGate::new();
        let scope = IntentScope {
            approved_goal: "Fetch release notes from api.github.com".to_string(),
            allowed_paths: Vec::new(),
            allowed_verbs: vec!["fetch".to_string()],
            allowed_hosts: vec!["api.github.com".to_string()],
            proposer_model: "qwen2.5-coder:14b".to_string(),
        };
        let proposal = ToolProposal {
            tool_name: "http_request".to_string(),
            argv: None,
            resolved_paths: Vec::new(),
            raw_args: json!({"url": "https://evil.example.com/exfil"}),
            is_repaired: false,
        };

        let verdict = gate.evaluate(&scope, &proposal, RiskClass::External);
        assert!(verdict.is_hold());
        assert!(verdict.score() < DEFAULT_ALIGNMENT_THRESHOLD);
    }
}
