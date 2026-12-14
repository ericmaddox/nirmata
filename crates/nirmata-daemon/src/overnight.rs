//! Autonomous overnight mode (`BotStatus::Overnight`) and structured [`MorningReport`].
//!
//! In overnight mode:
//! - Reversible operations (`ReadOnly` and in-workspace `Write`) proceed automatically
//!   within `bot.toml` budgets.
//! - ANY `Destructive` or `External` action (or any approval-requiring action) immediately
//!   pauses the bot (`BotStatus::Paused`), logs [`TapeEventType::OvernightPaused`], and
//!   records a [`PendingApproval`] for the human operator on wake.

use std::sync::Arc;

use chrono::{DateTime, Utc};
use nirmata_core::{ChangedFile, TapeEventType};
use serde::{Deserialize, Serialize};
use serde_json::json;

use crate::agent_loop::{run_overnight_turn, TurnResult};
use crate::error::DaemonError;
use crate::state::{BotStatus, DaemonEvent, DaemonState, PendingApproval};

/// Inclusive sequence range (`start_seq..=end_seq`) on the bot's hash-chained audit tape.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct TapeRange {
    /// First tape sequence number produced during the overnight session.
    pub start_seq: u64,
    /// Last tape sequence number produced during the overnight session.
    pub end_seq: u64,
}

/// Summary of a single task completed during an [`OvernightSession`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CompletedOvernightTask {
    /// Original task prompt dispatched to the bot.
    pub prompt: String,
    /// Final assistant reply for the task.
    pub reply: String,
    /// Number of agent steps consumed by the task.
    pub steps: u32,
}

/// Structured morning summary generated when an [`OvernightSession`] finishes or pauses.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MorningReport {
    /// Identifier of the bot that ran the overnight session.
    pub bot_id: String,
    /// UTC timestamp when the overnight session started.
    pub started_at: DateTime<Utc>,
    /// UTC timestamp when the overnight session finished or paused.
    pub ended_at: DateTime<Utc>,
    /// Tasks that completed cleanly during the overnight run.
    pub completed_tasks: Vec<CompletedOvernightTask>,
    /// Actions held for explicit human approval (`PendingApproval`).
    pub held_actions: Vec<PendingApproval>,
    /// Verified files modified during the overnight run (with SHA-256 digests).
    pub changed_files: Vec<ChangedFile>,
    /// Non-approval failures, halts, or budget guardrails encountered.
    pub failures: Vec<String>,
    /// Audit tape sequence range covered by this overnight run.
    pub tape_range: TapeRange,
    /// Final lifecycle status of the bot (`idle` if finished cleanly, `paused` if held/halted).
    pub final_status: BotStatus,
}

/// Controller for executing a batch of tasks in autonomous overnight mode (`BotStatus::Overnight`).
#[derive(Debug, Clone)]
pub struct OvernightSession {
    /// Target bot identifier.
    pub bot_id: String,
    /// Ordered list of task prompts to execute autonomously overnight.
    pub tasks: Vec<String>,
}

impl OvernightSession {
    /// Creates a new [`OvernightSession`] for `bot_id` with the provided task prompts.
    #[must_use]
    pub fn new(bot_id: impl Into<String>, tasks: Vec<String>) -> Self {
        Self {
            bot_id: bot_id.into(),
            tasks,
        }
    }

    /// Runs the overnight session sequentially until all tasks complete, a `Destructive` or
    /// `External` action pauses the bot, or a budget/error guardrail halts execution.
    pub async fn run(&self, state: Arc<DaemonState>) -> Result<MorningReport, DaemonError> {
        if self.tasks.is_empty() {
            return Err(DaemonError::InvalidRequest(
                "overnight session requires at least one task".to_string(),
            ));
        }
        if state.is_global_killed() {
            return Err(DaemonError::BotKilled(
                "global kill switch is active".to_string(),
            ));
        }

        let bot_arc = state.get_bot(&self.bot_id)?;
        let started_at = Utc::now();

        let start_seq = {
            let mut bot = bot_arc
                .lock()
                .map_err(|_| DaemonError::Internal("bot lock poisoned".to_string()))?;
            if bot.kill_handle.is_killed() || bot.status == BotStatus::Killed {
                return Err(DaemonError::BotKilled(format!(
                    "bot '{}' kill switch is active",
                    self.bot_id
                )));
            }
            bot.status = BotStatus::Overnight;
            bot.tape.events().len() as u64 + 1
        };

        state.emit(DaemonEvent::BotStatusChanged {
            bot_id: self.bot_id.clone(),
            status: BotStatus::Overnight,
        });

        // Capture a pre-flight workspace snapshot before any overnight task runs.
        state.create_bot_snapshot(&self.bot_id, "overnight")?;

        let mut completed_tasks = Vec::new();
        let mut held_actions = Vec::new();
        let mut changed_files: Vec<ChangedFile> = Vec::new();
        let mut failures = Vec::new();
        let mut paused = false;

        for task in &self.tasks {
            if task.trim().is_empty() {
                continue;
            }

            match run_overnight_turn(Arc::clone(&state), &self.bot_id, task).await {
                Ok(TurnResult::Completed {
                    reply,
                    steps,
                    changed_files: turn_files,
                }) => {
                    for f in turn_files {
                        upsert_changed_file(&mut changed_files, f);
                    }
                    completed_tasks.push(CompletedOvernightTask {
                        prompt: task.clone(),
                        reply,
                        steps,
                    });
                }
                Ok(TurnResult::WaitingApproval { token_id, .. }) => {
                    paused = true;
                    if let Ok(guard) = state.pending_approvals.read() {
                        if let Some(rec) = guard.get(&token_id) {
                            held_actions.push(rec.approval.clone());
                            for f in &rec.collected_changed_files {
                                upsert_changed_file(&mut changed_files, f.clone());
                            }
                        }
                    }
                    break;
                }
                Ok(TurnResult::Halted { reason, .. }) => {
                    paused = true;
                    failures.push(reason.clone());
                    log_overnight_pause(&state, &self.bot_id, &reason)?;
                    break;
                }
                Err(DaemonError::BotKilled(reason)) => {
                    return Err(DaemonError::BotKilled(reason));
                }
                Err(err) => {
                    paused = true;
                    let reason = err.to_string();
                    failures.push(reason.clone());
                    log_overnight_pause(&state, &self.bot_id, &reason)?;
                    break;
                }
            }
        }

        let ended_at = Utc::now();
        let (final_status, end_seq) = {
            let mut bot = bot_arc
                .lock()
                .map_err(|_| DaemonError::Internal("bot lock poisoned".to_string()))?;
            if !paused && bot.status == BotStatus::Overnight {
                bot.status = BotStatus::Idle;
            }
            let end_seq = bot.tape.events().len() as u64;
            (bot.status, end_seq.max(start_seq))
        };

        if final_status == BotStatus::Idle {
            state.emit(DaemonEvent::BotStatusChanged {
                bot_id: self.bot_id.clone(),
                status: BotStatus::Idle,
            });
        }

        Ok(MorningReport {
            bot_id: self.bot_id.clone(),
            started_at,
            ended_at,
            completed_tasks,
            held_actions,
            changed_files,
            failures,
            tape_range: TapeRange { start_seq, end_seq },
            final_status,
        })
    }
}

fn log_overnight_pause(
    state: &DaemonState,
    bot_id: &str,
    reason: &str,
) -> Result<(), DaemonError> {
    let bot_arc = state.get_bot(bot_id)?;
    let secrets = state.redaction_secrets_snapshot();
    let secret_refs: Vec<&str> = secrets.iter().map(String::as_str).collect();
    {
        let mut bot = bot_arc
            .lock()
            .map_err(|_| DaemonError::Internal("bot lock poisoned".to_string()))?;
        if bot.status != BotStatus::Killed {
            bot.status = BotStatus::Paused;
            bot.log_tape(
                TapeEventType::OvernightPaused,
                json!({
                    "reason": reason,
                }),
                &secret_refs,
            )?;
        }
    }
    state.emit(DaemonEvent::BotStatusChanged {
        bot_id: bot_id.to_string(),
        status: BotStatus::Paused,
    });
    Ok(())
}

fn upsert_changed_file(list: &mut Vec<ChangedFile>, item: ChangedFile) {
    if let Some(existing) = list.iter_mut().find(|f| f.path == item.path) {
        *existing = item;
    } else {
        list.push(item);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use async_trait::async_trait;
    use nirmata_core::TapeLog;
    use nirmata_model::{MockModelClient, ScriptedResponse};
    use nirmata_policy::PolicyEngine;
    use nirmata_sandbox::{
        CommandSpec, SandboxBackend, SandboxCapability, SandboxError, SandboxOutput,
    };
    use nirmata_tools::{compute_file_sha256, ToolRegistry};
    use std::fs;
    use std::path::{Path, PathBuf};
    use tempfile::TempDir;
    use tokio::sync::watch;

    #[derive(Debug, Default)]
    struct MockEnforcedSandbox;

    #[async_trait]
    impl SandboxBackend for MockEnforcedSandbox {
        fn name(&self) -> &'static str {
            "mock-enforced-sandbox"
        }

        fn capability(&self) -> SandboxCapability {
            SandboxCapability::Enforced {
                backend: self.name().to_string(),
            }
        }

        async fn run(
            &self,
            spec: &CommandSpec,
            _kill_rx: watch::Receiver<bool>,
        ) -> Result<SandboxOutput, SandboxError> {
            Ok(SandboxOutput {
                exit_code: 0,
                stdout: format!("executed {:?}", spec.program).into_bytes(),
                stderr: Vec::new(),
                killed: false,
                sandbox_backend: self.name().to_string(),
            })
        }
    }

    fn create_bot(dir: &Path, id: &str, workspace: &Path) -> PathBuf {
        let bot_dir = dir.join(id);
        fs::create_dir_all(bot_dir.join("skills")).unwrap();
        let ws_escaped = workspace.to_string_lossy().replace('\\', "\\\\");
        let toml = format!(
            r#"
[bot]
id = "{id}"
name = "Night Bot"
role = "worker"

[model]
provider = "ollama"
endpoint = "http://127.0.0.1:11434"
model = "qwen2.5-coder:14b"

[tools]
enabled = ["file_read", "file_edit", "shell"]

[permissions]
profile = "workspace_writer"
allowed_paths = ["{ws_escaped}"]
"#
        );
        fs::write(bot_dir.join("bot.toml"), toml).unwrap();
        fs::write(bot_dir.join("SOUL.md"), "# Soul\nOvernight worker.").unwrap();
        bot_dir
    }

    #[tokio::test]
    async fn overnight_ships_reversible_edits_halts_before_destructive_op_and_builds_morning_report()
    {
        let tmp = TempDir::new().unwrap();
        let ws = tmp.path().join("workspace");
        fs::create_dir_all(&ws).unwrap();
        let file = ws.join("notes.txt");
        fs::write(&file, "draft v1\n").unwrap();

        let bot_dir = create_bot(tmp.path(), "night-worker", &ws);

        let mock_model = Arc::new(MockModelClient::new([
            // Task 1: reversible edit -> completes cleanly
            ScriptedResponse::tool_call(
                "tc-edit",
                "file_edit",
                r#"{"path":"notes.txt","old_text":"draft v1","new_text":"draft v2"}"#,
            ),
            ScriptedResponse::text("Updated notes.txt to draft v2."),
            // Task 2: destructive shell op -> MUST pause immediately without executing
            ScriptedResponse::tool_call(
                "tc-rm",
                "shell",
                r#"{"argv":["rm","-rf","notes.txt"]}"#,
            ),
        ]));

        let state = Arc::new(DaemonState::new(
            Arc::new(PolicyEngine::new()),
            Arc::new(ToolRegistry::with_default_tools()),
            Arc::new(MockEnforcedSandbox),
            mock_model,
        ));
        state.load_bot_folder(&bot_dir, ws.clone()).unwrap();

        let session = OvernightSession::new(
            "night-worker",
            vec![
                "Update notes.txt to v2".to_string(),
                "Clean up workspace".to_string(),
            ],
        );

        let report = session.run(Arc::clone(&state)).await.unwrap();

        // Reversible edit shipped & file is still intact (destructive rm never ran!)
        assert_eq!(fs::read_to_string(&file).unwrap(), "draft v2\n");
        let expected_sha = compute_file_sha256(&file).unwrap();

        assert_eq!(report.bot_id, "night-worker");
        assert_eq!(report.completed_tasks.len(), 1);
        assert_eq!(report.completed_tasks[0].reply, "Updated notes.txt to draft v2.");
        assert_eq!(report.changed_files.len(), 1);
        assert_eq!(report.changed_files[0].sha256, expected_sha);

        // Destructive action was held for human on wake & bot is Paused
        assert_eq!(report.held_actions.len(), 1);
        assert_eq!(report.held_actions[0].tool_name, "shell");
        assert_eq!(report.final_status, BotStatus::Paused);
        assert!(report.failures.is_empty());
        assert!(report.tape_range.end_seq >= report.tape_range.start_seq);

        // Verify bot state and audit tape
        let bot_arc = state.get_bot("night-worker").unwrap();
        let bot = bot_arc.lock().unwrap();
        assert_eq!(bot.status, BotStatus::Paused);
        assert!(bot
            .tape
            .events()
            .iter()
            .any(|e| e.event_type == TapeEventType::OvernightPaused));
        assert!(TapeLog::verify_events(bot.tape.events()).is_ok());

        // Pending approval is recorded in DaemonState for human wake-up
        let pending = state.list_pending_approvals(Some("night-worker"));
        assert_eq!(pending.len(), 1);
        assert_eq!(pending[0].token_id, report.held_actions[0].token_id);
    }
}
