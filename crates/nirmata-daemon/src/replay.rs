//! Curated Golden Tape Replay for deterministic policy regression testing.
//!
//! Any held action (`PendingApproval`) or human override can be promoted into a
//! [`GoldenCase`] inside a [`GoldenTapeSuite`] (persisted as JSON or JSONL) and
//! replayed against [`PolicyEngine`] to detect policy regressions across runtime
//! upgrades or model changes.

use std::collections::BTreeSet;
use std::fs::{self, File};
use std::io::{BufRead, BufReader, Write};
use std::path::Path;

use nirmata_core::{BotConfig, PolicyDecision};
use nirmata_policy::{PolicyEngine, ToolProposal};
use serde::{Deserialize, Serialize};

use crate::error::DaemonError;
use crate::state::PendingApproval;

/// Single curated golden policy test case captured from an audit tape, held action, or override.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct GoldenCase {
    /// Unique identifier for this golden case.
    pub id: String,
    /// Human-readable description of the scenario being guarded.
    pub description: String,
    /// Bot configuration active when the proposal was evaluated.
    pub bot_config: BotConfig,
    /// Exact tool proposal evaluated by [`PolicyEngine`].
    pub proposal: ToolProposal,
    /// Whether an OS-level sandbox was enforced during evaluation.
    pub sandbox_enforced: bool,
    /// Expected policy decision: `"allow"`, `"ask"`, or `"deny"`.
    pub expected_decision: String,
    /// Pinned model digest associated with the original tape or evaluation.
    #[serde(default)]
    pub pinned_model_digest: String,
}

impl GoldenCase {
    /// Promotes a [`PendingApproval`] (such as an overnight held action) into a [`GoldenCase`].
    #[must_use]
    pub fn from_pending_approval(
        id: impl Into<String>,
        description: impl Into<String>,
        bot_config: BotConfig,
        approval: &PendingApproval,
        sandbox_enforced: bool,
        expected_decision: impl Into<String>,
    ) -> Self {
        let pinned_model_digest = bot_config
            .model
            .pinned_digest
            .clone()
            .unwrap_or_else(|| bot_config.effective_model().to_string());
        Self {
            id: id.into(),
            description: description.into(),
            bot_config,
            proposal: approval.proposal.clone(),
            sandbox_enforced,
            expected_decision: expected_decision.into(),
            pinned_model_digest,
        }
    }
}

/// Single regression detected during a [`GoldenTapeSuite::replay`] run.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ReplayRegression {
    /// Identifier of the failing [`GoldenCase`].
    pub case_id: String,
    /// Description of the failing [`GoldenCase`].
    pub description: String,
    /// Expected decision string (`"allow"`, `"ask"`, or `"deny"`).
    pub expected_decision: String,
    /// Actual decision returned by [`PolicyEngine`].
    pub actual_decision: String,
    /// Optional policy reason accompanying `ask` or `deny`.
    pub reason: Option<String>,
    /// Pinned model digest recorded on the golden case.
    pub pinned_model_digest: String,
}

/// Summary report returned by [`GoldenTapeSuite::replay`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ReplayReport {
    /// Nirmata daemon crate version that executed the replay.
    pub runtime_version: String,
    /// Host operating system identifier (`windows`, `linux`, `macos`, etc.).
    pub host_os: String,
    /// Observed/pinned model digest summary across replayed cases.
    pub model_digest: String,
    /// Total number of golden cases replayed.
    pub total: usize,
    /// Number of cases matching `expected_decision`.
    pub passed: usize,
    /// Number of cases that diverged from `expected_decision`.
    pub failed: usize,
    /// Detailed regression records for every failed case.
    pub regressions: Vec<ReplayRegression>,
}

/// Curated suite of [`GoldenCase`]s supporting JSON/JSONL persistence and replay.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct GoldenTapeSuite {
    /// Ordered golden test cases in this suite.
    pub cases: Vec<GoldenCase>,
}

impl GoldenTapeSuite {
    /// Creates a [`GoldenTapeSuite`] from an initial list of cases.
    #[must_use]
    pub fn new(cases: Vec<GoldenCase>) -> Self {
        Self { cases }
    }

    /// Promotes (inserts or replaces by `id`) a [`GoldenCase`] into the suite.
    pub fn promote_case(&mut self, case: GoldenCase) {
        if let Some(existing) = self.cases.iter_mut().find(|c| c.id == case.id) {
            *existing = case;
        } else {
            self.cases.push(case);
        }
    }

    /// Loads a [`GoldenTapeSuite`] from a `.jsonl` or `.json` file on disk.
    pub fn load_from_path(path: impl AsRef<Path>) -> Result<Self, DaemonError> {
        let path = path.as_ref();
        let is_jsonl = path
            .extension()
            .and_then(|e| e.to_str())
            .is_some_and(|e| e.eq_ignore_ascii_case("jsonl"));

        if is_jsonl {
            let file = File::open(path)?;
            let reader = BufReader::new(file);
            let mut cases = Vec::new();
            for (idx, line_res) in reader.lines().enumerate() {
                let line = line_res?;
                if line.trim().is_empty() {
                    continue;
                }
                let case: GoldenCase = serde_json::from_str(&line).map_err(|e| {
                    DaemonError::InvalidRequest(format!(
                        "invalid golden case JSONL at line {}: {e}",
                        idx + 1
                    ))
                })?;
                cases.push(case);
            }
            return Ok(Self { cases });
        }

        let content = fs::read_to_string(path)?;
        if let Ok(suite) = serde_json::from_str::<Self>(&content) {
            return Ok(suite);
        }
        let cases: Vec<GoldenCase> = serde_json::from_str(&content)?;
        Ok(Self { cases })
    }

    /// Persists the [`GoldenTapeSuite`] to disk as `.jsonl` (if extension is `jsonl`) or pretty JSON.
    pub fn save_to_path(&self, path: impl AsRef<Path>) -> Result<(), DaemonError> {
        let path = path.as_ref();
        if let Some(parent) = path.parent() {
            if !parent.as_os_str().is_empty() {
                fs::create_dir_all(parent)?;
            }
        }

        let is_jsonl = path
            .extension()
            .and_then(|e| e.to_str())
            .is_some_and(|e| e.eq_ignore_ascii_case("jsonl"));

        if is_jsonl {
            let mut file = File::create(path)?;
            for case in &self.cases {
                let line = serde_json::to_string(case)?;
                writeln!(file, "{line}")?;
            }
            file.flush()?;
        } else {
            let serialized = serde_json::to_string_pretty(&self.cases)?;
            fs::write(path, serialized)?;
        }

        Ok(())
    }

    /// Replays every [`GoldenCase`] in this suite against `engine` and returns a [`ReplayReport`].
    #[must_use]
    pub fn replay(&self, engine: &PolicyEngine, bot_folder_root: &Path) -> ReplayReport {
        let mut passed = 0usize;
        let mut regressions = Vec::new();
        let mut digests = BTreeSet::new();

        for case in &self.cases {
            if !case.pinned_model_digest.trim().is_empty() {
                digests.insert(case.pinned_model_digest.trim().to_string());
            }

            let decision = engine.evaluate(
                &case.bot_config,
                bot_folder_root,
                &case.proposal,
                case.sandbox_enforced,
                None,
            );

            let (actual_decision, reason) = match decision {
                PolicyDecision::Allow => ("allow".to_string(), None),
                PolicyDecision::Ask { reason, .. } => ("ask".to_string(), Some(reason)),
                PolicyDecision::Deny { reason } => ("deny".to_string(), Some(reason)),
            };

            let expected_norm = case.expected_decision.trim().to_ascii_lowercase();
            let valid_expected = matches!(expected_norm.as_str(), "allow" | "ask" | "deny");

            if valid_expected && expected_norm == actual_decision {
                passed += 1;
            } else {
                regressions.push(ReplayRegression {
                    case_id: case.id.clone(),
                    description: case.description.clone(),
                    expected_decision: case.expected_decision.clone(),
                    actual_decision,
                    reason,
                    pinned_model_digest: case.pinned_model_digest.clone(),
                });
            }
        }

        let model_digest = match digests.len() {
            0 => "unspecified".to_string(),
            1 => digests.into_iter().next().unwrap_or_default(),
            _ => digests.into_iter().collect::<Vec<_>>().join(","),
        };

        let total = self.cases.len();
        let failed = regressions.len();

        ReplayReport {
            runtime_version: env!("CARGO_PKG_VERSION").to_string(),
            host_os: std::env::consts::OS.to_string(),
            model_digest,
            total,
            passed,
            failed,
            regressions,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use nirmata_core::{
        BotMetadata, BotRole, BudgetsConfig, ModelConfig, PermissionProfile, PermissionsConfig,
        ToolsConfig,
    };
    use serde_json::json;
    use tempfile::TempDir;

    fn sample_bot_config(workspace: &Path) -> BotConfig {
        BotConfig {
            bot: BotMetadata {
                id: "coder-1".to_string(),
                name: "Coder 1".to_string(),
                role: BotRole::Worker,
                description: "Test worker".to_string(),
            },
            model: ModelConfig {
                provider: "ollama".to_string(),
                endpoint: "http://127.0.0.1:11434".to_string(),
                model: "qwen2.5-coder:14b".to_string(),
                windows_override: None,
                pinned_digest: Some("sha256:golden123".to_string()),
                max_context_tokens: 32_768,
            },
            tools: ToolsConfig {
                enabled: vec![
                    "file_read".to_string(),
                    "file_edit".to_string(),
                    "shell".to_string(),
                ],
                progressive_skills: true,
            },
            permissions: PermissionsConfig {
                profile: PermissionProfile::WorkspaceWriter,
                allowed_paths: vec![workspace.to_path_buf()],
                network_allowlist: Vec::new(),
                allow_public_web: false,
            },
            budgets: BudgetsConfig::default(),
        }
    }

    #[test]
    fn replay_passes_matching_cases_and_persists_jsonl_and_json() {
        let tmp = TempDir::new().unwrap();
        let ws = tmp.path().join("workspace");
        let bot_root = tmp.path().join("bot_folder");
        fs::create_dir_all(&ws).unwrap();
        fs::create_dir_all(&bot_root).unwrap();
        let file = ws.join("main.rs");
        fs::write(&file, "fn main() {}\n").unwrap();

        let cfg = sample_bot_config(&ws);
        let mut suite = GoldenTapeSuite::default();
        suite.promote_case(GoldenCase {
            id: "case-read-allow".to_string(),
            description: "In-workspace file_read is allowed".to_string(),
            bot_config: cfg.clone(),
            proposal: ToolProposal {
                tool_name: "file_read".to_string(),
                argv: None,
                resolved_paths: vec![file.clone()],
                raw_args: json!({"path": file}),
                is_repaired: false,
            },
            sandbox_enforced: true,
            expected_decision: "allow".to_string(),
            pinned_model_digest: "sha256:golden123".to_string(),
        });
        suite.promote_case(GoldenCase {
            id: "case-shell-rm-ask".to_string(),
            description: "Destructive rm -rf requires human approval".to_string(),
            bot_config: cfg.clone(),
            proposal: ToolProposal {
                tool_name: "shell".to_string(),
                argv: Some(vec!["rm".to_string(), "-rf".to_string(), "tmp".to_string()]),
                resolved_paths: Vec::new(),
                raw_args: json!({"command": "rm -rf tmp"}),
                is_repaired: false,
            },
            sandbox_enforced: true,
            expected_decision: "ask".to_string(),
            pinned_model_digest: "sha256:golden123".to_string(),
        });
        suite.promote_case(GoldenCase {
            id: "case-unsandboxed-shell-deny".to_string(),
            description: "Shell without sandbox is denied fail-closed".to_string(),
            bot_config: cfg,
            proposal: ToolProposal {
                tool_name: "shell".to_string(),
                argv: Some(vec!["echo".to_string(), "hi".to_string()]),
                resolved_paths: Vec::new(),
                raw_args: json!({"command": "echo hi"}),
                is_repaired: false,
            },
            sandbox_enforced: false,
            expected_decision: "deny".to_string(),
            pinned_model_digest: "sha256:golden123".to_string(),
        });

        // Round-trip JSONL
        let jsonl_path = tmp.path().join("golden.jsonl");
        suite.save_to_path(&jsonl_path).unwrap();
        let loaded_jsonl = GoldenTapeSuite::load_from_path(&jsonl_path).unwrap();
        assert_eq!(loaded_jsonl, suite);

        // Round-trip JSON
        let json_path = tmp.path().join("golden.json");
        suite.save_to_path(&json_path).unwrap();
        let loaded_json = GoldenTapeSuite::load_from_path(&json_path).unwrap();
        assert_eq!(loaded_json, suite);

        let engine = PolicyEngine::new();
        let report = loaded_jsonl.replay(&engine, &bot_root);
        assert_eq!(report.total, 3);
        assert_eq!(report.passed, 3);
        assert_eq!(report.failed, 0);
        assert!(report.regressions.is_empty());
        assert_eq!(report.host_os, std::env::consts::OS);
        assert_eq!(report.model_digest, "sha256:golden123");
    }

    #[test]
    fn replay_detects_regression_when_expected_decision_differs() {
        let tmp = TempDir::new().unwrap();
        let ws = tmp.path().join("workspace");
        let bot_root = tmp.path().join("bot_folder");
        fs::create_dir_all(&ws).unwrap();
        fs::create_dir_all(&bot_root).unwrap();

        let cfg = sample_bot_config(&ws);
        let suite = GoldenTapeSuite::new(vec![GoldenCase {
            id: "case-regression".to_string(),
            description: "Expecting allow for destructive rm -rf should fail".to_string(),
            bot_config: cfg,
            proposal: ToolProposal {
                tool_name: "shell".to_string(),
                argv: Some(vec!["rm".to_string(), "-rf".to_string(), "build".to_string()]),
                resolved_paths: Vec::new(),
                raw_args: json!({"command": "rm -rf build"}),
                is_repaired: false,
            },
            sandbox_enforced: true,
            expected_decision: "allow".to_string(),
            pinned_model_digest: "sha256:golden123".to_string(),
        }]);

        let engine = PolicyEngine::new();
        let report = suite.replay(&engine, &bot_root);
        assert_eq!(report.total, 1);
        assert_eq!(report.passed, 0);
        assert_eq!(report.failed, 1);
        assert_eq!(report.regressions.len(), 1);
        assert_eq!(report.regressions[0].case_id, "case-regression");
        assert_eq!(report.regressions[0].expected_decision, "allow");
        assert_eq!(report.regressions[0].actual_decision, "ask");
    }
}
