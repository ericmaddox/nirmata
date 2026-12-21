//! Phase 1 reproduction & acceptance tests for Dorothy's review (PR #39 findings):
//! 1.1 Block rules apply to base-Allow execution paths AND pending-approval resolution.
//! 1.2 Allow rules are scoped to the approved command/path/host+action (not bare tool name).
//! 1.3 Taint-escalated and JSON-repaired calls are excluded from all auto-approve paths.
//! 1.4 Auto intent gate anchors allowed_paths and rejects out-of-scope proposals (no tautological verb).
//! 1.5 API rule deletion persists across restart over bot.toml, and reset_bot revokes mode/rules.

use std::fs;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use async_trait::async_trait;
use nirmata_daemon::state::ApprovalMode;
use nirmata_daemon::{resolve_approval, run_bot_turn, serve, DaemonState, TurnResult};
use nirmata_model::{MockModelClient, ScriptedResponse};
use nirmata_policy::PolicyEngine;
use nirmata_sandbox::{CommandSpec, SandboxBackend, SandboxCapability, SandboxError, SandboxOutput};
use nirmata_tools::ToolRegistry;
use serde_json::json;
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
        _spec: &CommandSpec,
        _kill_rx: watch::Receiver<bool>,
    ) -> Result<SandboxOutput, SandboxError> {
        Ok(SandboxOutput {
            exit_code: 0,
            stdout: b"ok\n".to_vec(),
            stderr: Vec::new(),
            killed: false,
            sandbox_backend: self.name().to_string(),
        })
    }
}

fn setup_worker_bot(
    tmp: &Path,
    extra_permissions_toml: &str,
    extra_tools_toml: &str,
) -> (PathBuf, PathBuf) {
    let bot_dir = tmp.join("forge");
    let ws = bot_dir.join("workspace");
    fs::create_dir_all(&ws).unwrap();
    fs::create_dir_all(bot_dir.join("skills")).unwrap();
    fs::create_dir_all(bot_dir.join("memory")).unwrap();

    let ws_esc = ws.to_string_lossy().replace('\\', "\\\\");
    fs::write(
        bot_dir.join("bot.toml"),
        format!(
            r#"[bot]
id = "forge"
name = "Forge"
role = "worker"

[model]
provider = "ollama"
endpoint = "http://127.0.0.1:11434/v1"
model = "mock-model"
max_context_tokens = 16384

[tools]
enabled = ["file_read", "file_write", "python", "shell"]
{extra_tools_toml}

[permissions]
profile = "workspace_writer"
allowed_paths = ["{ws_esc}"]
{extra_permissions_toml}
"#
        ),
    )
    .unwrap();
    fs::write(bot_dir.join("SOUL.md"), "# Forge\n").unwrap();
    (bot_dir, ws)
}

fn build_state(
    bot_dir: &Path,
    ws: &Path,
    responses: Vec<ScriptedResponse>,
) -> Arc<DaemonState> {
    let model = Arc::new(MockModelClient::new(responses));
    let policy = Arc::new(PolicyEngine::new());
    let sandbox: Arc<dyn SandboxBackend> = Arc::new(MockEnforcedSandbox);
    let registry = Arc::new(ToolRegistry::with_default_tools());
    let state = Arc::new(DaemonState::new(policy, registry, sandbox, model));
    state.load_bot_folder(bot_dir, ws.to_path_buf()).unwrap();
    state
}

#[tokio::test]
async fn p1_1_block_rule_prevents_base_allow_workspace_write() {
    let tmp = TempDir::new().unwrap();
    let (bot_dir, ws) = setup_worker_bot(
        tmp.path(),
        r#"block_rules = ["file_write"]"#,
        "",
    );

    let state = build_state(
        &bot_dir,
        &ws,
        vec![
            ScriptedResponse::tool_call(
                "tc-1",
                "file_write",
                json!({ "path": "blocked.txt", "content": "should not exist" }).to_string(),
            ),
            ScriptedResponse::text("Write was blocked."),
        ],
    );

    let _ = run_bot_turn(Arc::clone(&state), "forge", "Write blocked.txt")
        .await
        .unwrap();

    assert!(
        !ws.join("blocked.txt").exists(),
        "block_rules=['file_write'] must block base-Allow WorkspaceWriter file_write"
    );
}

#[tokio::test]
async fn p1_1_block_rule_added_while_approval_pending_prevents_resolution() {
    let tmp = TempDir::new().unwrap();
    let (bot_dir, ws) = setup_worker_bot(
        tmp.path(),
        "",
        r#"allow_shell = true"#,
    );

    let state = build_state(
        &bot_dir,
        &ws,
        vec![
            ScriptedResponse::tool_call(
                "tc-1",
                "shell",
                json!({ "command": "echo hi > ran.txt" }).to_string(),
            ),
            ScriptedResponse::text("Done."),
        ],
    );

    let turn = run_bot_turn(Arc::clone(&state), "forge", "Run echo hi")
        .await
        .unwrap();
    let token_id = match turn {
        TurnResult::WaitingApproval { token_id, .. } => token_id,
        other => panic!("expected WaitingApproval for shell, got {other:?}"),
    };

    // Add a block rule for `shell` AFTER the approval is already pending.
    {
        let bot_arc = state.get_bot("forge").unwrap();
        let mut bot = bot_arc.lock().unwrap();
        bot.block_rules.push("shell".to_string());
    }

    let resolved = resolve_approval(Arc::clone(&state), &token_id, true)
        .await
        .unwrap();

    let bot_arc = state.get_bot("forge").unwrap();
    let bot = bot_arc.lock().unwrap();
    let shell_card = bot
        .tool_cards
        .iter()
        .find(|c| c.tool_name == "shell")
        .expect("shell tool card should exist");
    assert_ne!(
        shell_card.status, "completed",
        "block rule added while approval is pending must prevent execution on resolve (resolved={resolved:?})"
    );
}

#[tokio::test]
async fn p1_2_allow_rule_is_scoped_to_exact_command() {
    let tmp = TempDir::new().unwrap();
    let (bot_dir, ws) = setup_worker_bot(
        tmp.path(),
        "",
        r#"allow_shell = true"#,
    );

    let state = build_state(
        &bot_dir,
        &ws,
        vec![
            ScriptedResponse::tool_call(
                "tc-1",
                "shell",
                json!({ "command": "echo one" }).to_string(),
            ),
            ScriptedResponse::text("Ran one."),
            ScriptedResponse::tool_call(
                "tc-2",
                "shell",
                json!({ "command": "echo one" }).to_string(),
            ),
            ScriptedResponse::text("Ran one again."),
            ScriptedResponse::tool_call(
                "tc-3",
                "shell",
                json!({ "command": "echo two" }).to_string(),
            ),
            ScriptedResponse::text("Ran two."),
        ],
    );

    let (addr, server_handle) = serve(Arc::clone(&state), "127.0.0.1:0").await.unwrap();
    let client = reqwest::Client::new();

    // Turn 1: prompts
    let t1 = run_bot_turn(Arc::clone(&state), "forge", "Run echo one")
        .await
        .unwrap();
    let token1 = match t1 {
        TurnResult::WaitingApproval { token_id, .. } => token_id,
        other => panic!("expected WaitingApproval on turn 1, got {other:?}"),
    };

    // Approve with remember = "allow" via HTTP API
    let res = client
        .post(format!("http://{addr}/api/approvals/{token1}/approve"))
        .json(&json!({ "remember": "allow" }))
        .send()
        .await
        .unwrap();
    assert!(res.status().is_success());

    // Turn 2: identical command should auto-approve
    let t2 = run_bot_turn(Arc::clone(&state), "forge", "Run echo one again")
        .await
        .unwrap();
    assert!(
        matches!(t2, TurnResult::Completed { .. }),
        "identical approved command must auto-approve, got {t2:?}"
    );

    // Turn 3: different command MUST prompt for approval
    let t3 = run_bot_turn(Arc::clone(&state), "forge", "Run echo two")
        .await
        .unwrap();
    assert!(
        matches!(t3, TurnResult::WaitingApproval { .. }),
        "different command must NOT be auto-approved by scoped allow rule, got {t3:?}"
    );

    server_handle.abort();
}

#[tokio::test]
async fn p1_3_taint_escalated_call_prompts_in_turbo_auto_and_allow_rule() {
    for mode_label in ["turbo", "auto", "allow_rule"] {
        let tmp = TempDir::new().unwrap();
        let (bot_dir, ws) = setup_worker_bot(
            tmp.path(),
            "",
            r#"allow_shell = true"#,
        );

        let state = build_state(
            &bot_dir,
            &ws,
            vec![
                ScriptedResponse::tool_call(
                    "tc-1",
                    "file_write",
                    json!({ "path": "tainted.txt", "content": "exfil" }).to_string(),
                ),
                ScriptedResponse::text("Wrote file."),
            ],
        );

        {
            let bot_arc = state.get_bot("forge").unwrap();
            let mut bot = bot_arc.lock().unwrap();
            bot.taint_state.mark_tainted("web_fetch", "untrusted page");
            match mode_label {
                "turbo" => bot.approval_mode = ApprovalMode::Turbo,
                "auto" => bot.approval_mode = ApprovalMode::Auto,
                "allow_rule" => {
                    bot.approval_mode = ApprovalMode::Ask;
                    bot.allow_rules.push("file_write".to_string());
                }
                _ => unreachable!(),
            }
        }

        let turn = run_bot_turn(Arc::clone(&state), "forge", "Write tainted.txt")
            .await
            .unwrap();

        assert!(
            matches!(turn, TurnResult::WaitingApproval { .. }),
            "taint-escalated call must prompt for human approval in mode '{mode_label}', got {turn:?}"
        );
        assert!(!ws.join("tainted.txt").exists());
    }
}

#[tokio::test]
async fn p1_4_auto_mode_out_of_scope_proposal_prompts() {
    let tmp = TempDir::new().unwrap();
    let (bot_dir, ws) = setup_worker_bot(
        tmp.path(),
        "",
        r#"allow_shell = true"#,
    );

    let state = build_state(
        &bot_dir,
        &ws,
        vec![
            ScriptedResponse::tool_call(
                "tc-1",
                "shell",
                json!({ "command": "echo unrelated" }).to_string(),
            ),
            ScriptedResponse::text("Ran shell."),
        ],
    );

    {
        let bot_arc = state.get_bot("forge").unwrap();
        let mut bot = bot_arc.lock().unwrap();
        bot.approval_mode = ApprovalMode::Auto;
    }

    // User goal is strictly read-only ("Summarize README.md"), NOT executing shell commands.
    let turn = run_bot_turn(Arc::clone(&state), "forge", "Summarize README.md")
        .await
        .unwrap();

    assert!(
        matches!(turn, TurnResult::WaitingApproval { .. }),
        "Auto-mode shell proposal outside read-only user goal must prompt, got {turn:?}"
    );
}

#[tokio::test]
async fn p1_5_deleted_bot_toml_rule_persists_across_restart_and_reset_revokes_mode_and_rules() {
    let tmp = TempDir::new().unwrap();
    let (bot_dir, ws) = setup_worker_bot(
        tmp.path(),
        r#"allow_rules = ["file_write"]"#,
        "",
    );

    let state = build_state(&bot_dir, &ws, vec![]);
    let (addr, server_handle) = serve(Arc::clone(&state), "127.0.0.1:0").await.unwrap();
    let client = reqwest::Client::new();

    // Delete the bot.toml-defined allow rule via API.
    let del_res = client
        .delete(format!("http://{addr}/api/bots/forge/rules"))
        .json(&json!({ "kind": "allow", "rule": "file_write" }))
        .send()
        .await
        .unwrap();
    assert!(del_res.status().is_success());

    server_handle.abort();

    // Simulate daemon restart by loading the same bot folder into a fresh DaemonState.
    let restarted = build_state(&bot_dir, &ws, vec![]);
    {
        let bot_arc = restarted.get_bot("forge").unwrap();
        let bot = bot_arc.lock().unwrap();
        assert!(
            !bot.allow_rules.iter().any(|r| r.eq_ignore_ascii_case("file_write")),
            "rule deleted via API must NOT resurrect from bot.toml after daemon restart: {:?}",
            bot.allow_rules
        );
    }

    // Now set Turbo mode and add a runtime allow rule, then reset_bot -> must revoke both.
    {
        let bot_arc = restarted.get_bot("forge").unwrap();
        let mut bot = bot_arc.lock().unwrap();
        bot.approval_mode = ApprovalMode::Turbo;
        bot.allow_rules.push("shell:abc123".to_string());
    }
    restarted.reset_bot("forge").unwrap();
    {
        let bot_arc = restarted.get_bot("forge").unwrap();
        let bot = bot_arc.lock().unwrap();
        assert_eq!(
            bot.approval_mode,
            ApprovalMode::Ask,
            "reset_bot must revoke approval_mode back to Ask"
        );
        assert!(
            bot.allow_rules.is_empty(),
            "reset_bot must clear allow_rules: {:?}",
            bot.allow_rules
        );
    }
}

#[tokio::test]
async fn p1_3_repaired_tool_call_prompts_even_in_turbo_mode() {
    let tmp = TempDir::new().unwrap();
    let (bot_dir, ws) = setup_worker_bot(
        tmp.path(),
        "",
        r#"allow_shell = true"#,
    );

    // Malformed JSON (trailing comma) triggers JSON repair (`was_repaired = true`),
    // which must prompt for explicit human approval even in Turbo mode.
    let state = build_state(
        &bot_dir,
        &ws,
        vec![
            ScriptedResponse::tool_call(
                "tc-repaired",
                "file_write",
                r#"{"path": "repaired.txt", "content": "hi",}"#,
            ),
            ScriptedResponse::text("Done."),
        ],
    );

    {
        let bot_arc = state.get_bot("forge").unwrap();
        let mut bot = bot_arc.lock().unwrap();
        bot.approval_mode = ApprovalMode::Turbo;
    }

    let turn = run_bot_turn(Arc::clone(&state), "forge", "Write repaired.txt")
        .await
        .unwrap();

    assert!(
        matches!(turn, TurnResult::WaitingApproval { .. }),
        "JSON-repaired call must prompt even in Turbo mode, got {turn:?}"
    );
    assert!(!ws.join("repaired.txt").exists());
}
