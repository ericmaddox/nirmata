//! Regression tests for v1.0.1 handoff execution evidence & clean transcript UX:
//! 1. Action-scoped handoff nudges a worker once when it skips calling tools, and verifies on recovery.
//! 2. Action-scoped handoff fails closed (never `verified`) if the worker still executes zero tools.
//! 3. Extracted content tool calls clear raw JSON from `msg.content` while keeping `msg.tool_calls` and `ToolCard` intact.

use std::fs;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use async_trait::async_trait;
use nirmata_core::HandoffStatus;
use nirmata_daemon::{serve, BotSessionResponse, DaemonState, TurnResult};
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
            stdout: b"Hello, World!\n".to_vec(),
            stderr: Vec::new(),
            killed: false,
            sandbox_backend: self.name().to_string(),
        })
    }
}

fn setup_lead_and_worker(tmp: &Path) -> (PathBuf, PathBuf, PathBuf) {
    let coord_dir = tmp.join("coordinator");
    let coord_ws = coord_dir.join("workspace");
    fs::create_dir_all(&coord_ws).unwrap();
    fs::create_dir_all(coord_dir.join("skills")).unwrap();
    fs::create_dir_all(coord_dir.join("memory")).unwrap();

    let forge_dir = tmp.join("forge");
    let forge_ws = forge_dir.join("workspace");
    fs::create_dir_all(&forge_ws).unwrap();
    fs::create_dir_all(forge_dir.join("skills")).unwrap();
    fs::create_dir_all(forge_dir.join("memory")).unwrap();

    let coord_ws_esc = coord_ws.to_string_lossy().replace('\\', "\\\\");
    let forge_ws_esc = forge_ws.to_string_lossy().replace('\\', "\\\\");

    fs::write(
        coord_dir.join("bot.toml"),
        format!(
            r#"[bot]
id = "coordinator"
name = "Coordinator"
role = "lead"

[model]
provider = "ollama"
endpoint = "http://127.0.0.1:11434/v1"
model = "mock-model"
max_context_tokens = 16384

[tools]
enabled = ["handoff"]

[permissions]
profile = "lead_coordinator"
allowed_paths = ["{coord_ws_esc}"]
"#
        ),
    )
    .unwrap();
    fs::write(coord_dir.join("SOUL.md"), "# Coordinator\n").unwrap();

    fs::write(
        forge_dir.join("bot.toml"),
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
enabled = ["file_read", "file_write"]

[permissions]
profile = "workspace_writer"
allowed_paths = ["{forge_ws_esc}"]
"#
        ),
    )
    .unwrap();
    fs::write(forge_dir.join("SOUL.md"), "# Forge\n").unwrap();

    (coord_dir, forge_dir, forge_ws)
}

#[tokio::test]
async fn action_handoff_nudges_once_strips_extracted_json_and_verifies_on_recovery() {
    let tmp = TempDir::new().unwrap();
    let (coord_dir, forge_dir, forge_ws) = setup_lead_and_worker(tmp.path());

    // Scripted sequence:
    // 1. Coordinator emits bare JSON handoff in content -> content-repaired- suppressed & nudged once.
    // 2. Coordinator retries with bare JSON handoff again -> falls through to WaitingApproval under Turbo
    //    (stripped from msg.content!).
    // 3. Forge skips calling file_write and returns premature JSON/prose -> triggers one-shot nudge.
    // 4. Forge responds to nudge by calling file_write -> succeeds under delegated Turbo.
    // 5. Forge summarizes completion.
    // 6. Coordinator summarizes to user.
    let mock = Arc::new(MockModelClient::new(vec![
        ScriptedResponse::text(
            r#"{"to_bot":"forge","assignment":"Write hello.py","allowed_paths":["."],"tool_scope":["file_write"]}"#,
        ),
        ScriptedResponse::text(
            r#"{"to_bot":"forge","assignment":"Write hello.py","allowed_paths":["."],"tool_scope":["file_write"]}"#,
        ),
        ScriptedResponse::text(r#"{"program":"print('Hello, World!')"}"#),
        ScriptedResponse::tool_call(
            "tc-fw-1",
            "file_write",
            r#"{"path":"hello.py","content":"print('Hello, World!')"}"#,
        ),
        ScriptedResponse::text("Wrote hello.py cleanly."),
        ScriptedResponse::text("Forge created hello.py."),
    ]));

    let state = Arc::new(DaemonState::new(
        Arc::new(PolicyEngine::new()),
        Arc::new(ToolRegistry::with_default_tools()),
        Arc::new(MockEnforcedSandbox),
        mock,
    ));
    state.set_bots_dir(tmp.path().to_path_buf());
    state
        .load_bot_folder(&coord_dir, coord_dir.join("workspace"))
        .unwrap();
    state
        .load_bot_folder(&forge_dir, forge_ws.clone())
        .unwrap();

    let (addr, handle) = serve(Arc::clone(&state), "127.0.0.1:0").await.unwrap();
    let base = format!("http://{addr}");
    let http = reqwest::Client::new();

    // Enable Turbo on Coordinator so delegated file_write auto-approves cleanly.
    http.post(format!("{base}/api/bots/coordinator/approval-mode"))
        .json(&json!({ "approval_mode": "turbo" }))
        .send()
        .await
        .unwrap();

    let turn: TurnResult = http
        .post(format!("{base}/api/bots/coordinator/chat"))
        .json(&json!({ "message": "Ask forge to write hello.py" }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    // Content-extracted (repaired) tool calls are excluded from Turbo auto-approve and must
    // prompt for explicit human approval first.
    let turn = match turn {
        TurnResult::WaitingApproval { token_id, .. } => http
            .post(format!("{base}/api/approvals/{token_id}/approve"))
            .json(&json!({}))
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap(),
        other => panic!("expected WaitingApproval for repaired handoff, got {other:?}"),
    };
    assert!(matches!(turn, TurnResult::Completed { .. }));

    // File must actually have been written after the one-shot nudge.
    assert!(forge_ws.join("hello.py").is_file());

    // Coordinator's extracted handoff message must have content: None (no raw JSON chat bubble),
    // while tool_calls and the handoff tool card retain full arguments and Verified status.
    let session: BotSessionResponse = http
        .get(format!("{base}/api/bots/coordinator/session"))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();

    let extracted_msg = session
        .messages
        .iter()
        .find(|m| {
            m.tool_calls
                .as_ref()
                .is_some_and(|tcs| tcs.iter().any(|tc| tc.function.name == "handoff"))
        })
        .expect("expected assistant message with extracted handoff tool_call");
    assert!(
        extracted_msg.content.is_none(),
        "extracted tool-call JSON must be stripped from msg.content, got {:?}",
        extracted_msg.content
    );

    let handoff_card = session
        .tool_cards
        .iter()
        .find(|c| c.tool_name == "handoff")
        .expect("expected handoff tool card");
    let out_json: serde_json::Value =
        serde_json::from_str(handoff_card.output.as_deref().unwrap()).unwrap();
    assert_eq!(out_json["status"], json!(HandoffStatus::Verified));

    handle.abort();
    let _ = handle.await;
}

#[tokio::test]
async fn action_handoff_fails_closed_when_worker_refuses_to_call_tool_after_nudge() {
    let tmp = TempDir::new().unwrap();
    let (coord_dir, forge_dir, forge_ws) = setup_lead_and_worker(tmp.path());

    // Forge skips calling file_write both initially AND after the one-shot nudge.
    let mock = Arc::new(MockModelClient::new(vec![
        ScriptedResponse::tool_call(
            "tc-ho-1",
            "handoff",
            r#"{"to_bot":"forge","assignment":"Write hello.py","allowed_paths":["."],"tool_scope":["file_write"]}"#,
        ),
        ScriptedResponse::text("print('Hello, World!')"),
        ScriptedResponse::text("Still just prose, no tool executed."),
        ScriptedResponse::text("Forge did not execute file_write."),
    ]));

    let state = Arc::new(DaemonState::new(
        Arc::new(PolicyEngine::new()),
        Arc::new(ToolRegistry::with_default_tools()),
        Arc::new(MockEnforcedSandbox),
        mock,
    ));
    state.set_bots_dir(tmp.path().to_path_buf());
    state
        .load_bot_folder(&coord_dir, coord_dir.join("workspace"))
        .unwrap();
    state
        .load_bot_folder(&forge_dir, forge_ws.clone())
        .unwrap();

    let (addr, handle) = serve(Arc::clone(&state), "127.0.0.1:0").await.unwrap();
    let base = format!("http://{addr}");
    let http = reqwest::Client::new();

    let turn: TurnResult = http
        .post(format!("{base}/api/bots/coordinator/chat"))
        .json(&json!({ "message": "Ask forge to write hello.py" }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert!(matches!(turn, TurnResult::Completed { .. }));

    let session: BotSessionResponse = http
        .get(format!("{base}/api/bots/coordinator/session"))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();

    let handoff_card = session
        .tool_cards
        .iter()
        .find(|c| c.tool_name == "handoff")
        .expect("expected handoff tool card");
    let out_json: serde_json::Value =
        serde_json::from_str(handoff_card.output.as_deref().unwrap()).unwrap();
    assert_eq!(
        out_json["status"],
        json!(HandoffStatus::Failed),
        "0-tool worker reply on action tool_scope must NEVER be verified"
    );
    assert!(
        out_json["summary"]
            .as_str()
            .unwrap_or("")
            .contains("without executing any requested tool"),
        "expected missing tool evidence message, got: {}",
        out_json["summary"]
    );

    handle.abort();
    let _ = handle.await;
}

#[tokio::test]
async fn two_identical_failed_handoffs_hard_stop_at_two_with_retry_context_and_plain_halt() {
    let tmp = TempDir::new().unwrap();
    let (coord_dir, forge_dir, forge_ws) = setup_lead_and_worker(tmp.path());

    // Confirm HandoffTool::spec() does not advertise required_fields to bait small models.
    let spec = nirmata_tools::Tool::spec(&nirmata_tools::HandoffTool);
    assert!(
        spec.parameters_schema["properties"]
            .get("required_fields")
            .is_none(),
        "required_fields must not be advertised in HandoffTool::spec()"
    );

    // Coordinator tries the same failing handoff twice; Forge refuses to call file_write on both.
    let mock = Arc::new(MockModelClient::new(vec![
        // Attempt 1
        ScriptedResponse::tool_call(
            "tc-ho-1",
            "handoff",
            r#"{"to_bot":"forge","assignment":"Write hello.py","allowed_paths":["."],"tool_scope":["file_write"]}"#,
        ),
        ScriptedResponse::text("fabricated output 1"),
        ScriptedResponse::text("still fabricated 1"),
        // Attempt 2 (different handoff_id UUID internally, same normalized failure reason)
        ScriptedResponse::tool_call(
            "tc-ho-2",
            "handoff",
            r#"{"to_bot":"forge","assignment":"Write hello.py","allowed_paths":["."],"tool_scope":["file_write"]}"#,
        ),
        ScriptedResponse::text("fabricated output 2"),
        ScriptedResponse::text("still fabricated 2"),
        // Attempt 3 would only run if LoopBreaker failed to stop at 2.
        ScriptedResponse::text("should never reach 3rd turn"),
    ]));

    let state = Arc::new(DaemonState::new(
        Arc::new(PolicyEngine::new()),
        Arc::new(ToolRegistry::with_default_tools()),
        Arc::new(MockEnforcedSandbox),
        mock,
    ));
    state.set_bots_dir(tmp.path().to_path_buf());
    state
        .load_bot_folder(&coord_dir, coord_dir.join("workspace"))
        .unwrap();
    state
        .load_bot_folder(&forge_dir, forge_ws.clone())
        .unwrap();

    let (addr, handle) = serve(Arc::clone(&state), "127.0.0.1:0").await.unwrap();
    let base = format!("http://{addr}");
    let http = reqwest::Client::new();

    let turn: TurnResult = http
        .post(format!("{base}/api/bots/coordinator/chat"))
        .json(&json!({ "message": "Ask forge to write hello.py" }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();

    match turn {
        TurnResult::Halted { reason, .. } => {
            assert!(
                reason.contains("Stopped after 2 identical 'handoff' failures"),
                "expected 2-failure hard-stop, got: {reason}"
            );
            assert!(
                !reason.contains("handoff_id"),
                "halt reason should be plain language, not raw JSON: {reason}"
            );
        }
        other => panic!("expected TurnResult::Halted after 2 identical handoff failures, got {other:?}"),
    }

    // Verify Forge received Role::User nudge and retry context on attempt 2.
    let forge_session: BotSessionResponse = http
        .get(format!("{base}/api/bots/forge/session"))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert!(
        forge_session.messages.iter().any(|m| {
            matches!(m.role, nirmata_model::Role::User)
                && m.content
                    .as_deref()
                    .is_some_and(|c| c.contains("Do not fabricate output"))
        }),
        "expected Role::User anti-fabrication nudge in Forge messages"
    );
    assert!(
        forge_session.messages.iter().any(|m| {
            matches!(m.role, nirmata_model::Role::User)
                && m.content
                    .as_deref()
                    .is_some_and(|c| c.contains("Previous attempt failed:"))
        }),
        "expected prior-failure retry context on attempt 2 in Forge messages"
    );

    handle.abort();
    let _ = handle.await;
}

#[tokio::test]
async fn grok_bot_chief_of_staff_strips_required_fields_formats_tool_prose_and_guards_echo_replies()
{
    let tmp = TempDir::new().unwrap();
    let (coord_dir, forge_dir, forge_ws) = setup_lead_and_worker(tmp.path());

    // Simulate the exact live failure mode:
    // 1. Coordinator hallucinates `required_fields: ["question_reply"]` from old history.
    // 2. Forge replies cleanly in plain prose (no JSON wrapper).
    // 3. Coordinator echoes the prompt ("Ask forge a question.") instead of relaying Forge's reply.
    let mock = Arc::new(MockModelClient::new(vec![
        ScriptedResponse::tool_call(
            "tc-ho-grok-1",
            "handoff",
            r#"{"to_bot":"forge","assignment":"Ask forge a question.","required_fields":["question_reply"]}"#,
        ),
        ScriptedResponse::text("Sure! What would you like to ask me?"),
        // Coordinator echoes the assignment instead of relaying Forge's answer.
        ScriptedResponse::text("Ask forge a question."),
    ]));

    let state = Arc::new(DaemonState::new(
        Arc::new(PolicyEngine::new()),
        Arc::new(ToolRegistry::with_default_tools()),
        Arc::new(MockEnforcedSandbox),
        mock,
    ));
    state
        .load_bot_folder(&coord_dir, coord_dir.join("workspace"))
        .unwrap();
    state.load_bot_folder(&forge_dir, forge_ws).unwrap();

    let (addr, handle) = serve(Arc::clone(&state), "127.0.0.1:0").await.unwrap();
    let base = format!("http://{addr}");
    let http = reqwest::Client::new();

    let turn: TurnResult = http
        .post(format!("{base}/api/bots/coordinator/chat"))
        .json(&json!({ "message": "ask forge a question" }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();

    match turn {
        TurnResult::Completed { reply, .. } => {
            assert_eq!(
                reply, "Forge: Sure! What would you like to ask me?",
                "echo guard must surface Forge's actual answer instead of the echoed prompt"
            );
        }
        other => panic!("expected TurnResult::Completed, got {other:?}"),
    }

    // 1. Forge must NEVER receive an injected `Output requirement: ... valid JSON object` prompt.
    let forge_session: BotSessionResponse = http
        .get(format!("{base}/api/bots/forge/session"))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert!(
        !forge_session.messages.iter().any(|m| {
            m.content
                .as_deref()
                .is_some_and(|c| c.contains("Output requirement:"))
        }),
        "hallucinated required_fields must not inject JSON Output requirement into worker prompt"
    );

    // 2. Coordinator's Role::Tool message must receive natural-language feedback while
    //    ToolCard.output preserves the full structured JSON audit envelope.
    let coord_session: BotSessionResponse = http
        .get(format!("{base}/api/bots/coordinator/session"))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();

    let tool_msg = coord_session
        .messages
        .iter()
        .find(|m| matches!(m.role, nirmata_model::Role::Tool))
        .expect("expected Role::Tool message in Coordinator history");
    let tool_content = tool_msg.content.as_deref().unwrap_or("");
    assert!(
        tool_content.contains(
            "Forge replied (unverified — no tool execution): Sure! What would you like to ask me?"
        ),
        "expected natural-language unverified handoff feedback in Lead LLM history, got: {tool_content}"
    );
    assert!(
        !tool_content.contains("handoff_id"),
        "Lead LLM tool message should not dump raw JSON envelope keys: {tool_content}"
    );

    let handoff_card = coord_session
        .tool_cards
        .iter()
        .find(|c| c.tool_name == "handoff")
        .expect("expected handoff ToolCard");
    let card_json: serde_json::Value =
        serde_json::from_str(handoff_card.output.as_deref().unwrap()).unwrap();
    assert_eq!(card_json["status"], json!(HandoffStatus::Completed));
    assert!(card_json.get("handoff_id").is_some());
    assert!(card_json.get("evidence_tape_ref").is_some());

    // 3. Final assistant message stored in Coordinator's transcript must also be the guarded reply.
    let last_asst = coord_session
        .messages
        .iter()
        .rev()
        .find(|m| matches!(m.role, nirmata_model::Role::Assistant))
        .and_then(|m| m.content.as_deref())
        .unwrap_or("");
    assert_eq!(last_asst, "Forge: Sure! What would you like to ask me?");

    handle.abort();
    let _ = handle.await;
}

#[tokio::test]
async fn malformed_ghost_tool_call_after_handoff_is_replaced_with_verified_worker_prose() {
    let tmp = TempDir::new().unwrap();
    let (coord_dir, forge_dir, forge_ws) = setup_lead_and_worker(tmp.path());

    // Exact live repro: Coordinator delegates to Forge -> Forge returns clean prose ->
    // Coordinator emits broken `{"name": "file_write", ...}` with unescaped quotes.
    let broken_ghost_call = r#"{"name": "file_write", "arguments": {"path":"./rust_ownership.md","text":"fn main() { println!("{}", s); }"}}"#;
    let mock = Arc::new(MockModelClient::new(vec![
        ScriptedResponse::tool_call(
            "tc-ho-ghost-1",
            "handoff",
            r#"{"to_bot":"forge","assignment":"Explain Rust ownership in plain text."}"#,
        ),
        ScriptedResponse::text("Rust ownership guarantees memory safety without a GC."),
        ScriptedResponse::text(broken_ghost_call),
    ]));

    let state = Arc::new(DaemonState::new(
        Arc::new(PolicyEngine::new()),
        Arc::new(ToolRegistry::with_default_tools()),
        Arc::new(MockEnforcedSandbox),
        mock,
    ));
    state
        .load_bot_folder(&coord_dir, coord_dir.join("workspace"))
        .unwrap();
    state.load_bot_folder(&forge_dir, forge_ws).unwrap();

    let (addr, handle) = serve(Arc::clone(&state), "127.0.0.1:0").await.unwrap();
    let base = format!("http://{addr}");
    let http = reqwest::Client::new();

    let turn: TurnResult = http
        .post(format!("{base}/api/bots/coordinator/chat"))
        .json(&json!({ "message": "ask forge a question" }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();

    match turn {
        TurnResult::Completed { reply, .. } => {
            assert_eq!(
                reply, "Forge: Rust ownership guarantees memory safety without a GC.",
                "malformed ghost tool call must be replaced with Forge's verified prose"
            );
        }
        other => panic!("expected TurnResult::Completed, got {other:?}"),
    }

    let coord_session: BotSessionResponse = http
        .get(format!("{base}/api/bots/coordinator/session"))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert!(
        !coord_session.messages.iter().any(|m| {
            matches!(m.role, nirmata_model::Role::Assistant)
                && m.content
                    .as_deref()
                    .is_some_and(|c| c.contains("file_write"))
        }),
        "leaked ghost file_write JSON must never appear in Coordinator's transcript"
    );

    handle.abort();
    let _ = handle.await;
}

#[tokio::test]
async fn non_handoff_ghost_tool_leak_suppresses_raw_json_and_self_corrects_once() {
    let tmp = TempDir::new().unwrap();
    let (coord_dir, forge_dir, forge_ws) = setup_lead_and_worker(tmp.path());

    // On a direct non-handoff turn, Coordinator emits a broken/disallowed `file_write` JSON,
    // receives the one-shot self-correction nudge, and replies cleanly in plain prose.
    let broken_ghost_call =
        r#"{"name": "file_write", "arguments": {"path":"./notes.md","text":"hello "world""}}"#;
    let mock = Arc::new(MockModelClient::new(vec![
        ScriptedResponse::text(broken_ghost_call),
        ScriptedResponse::text("Here is the plain-language answer you asked for."),
    ]));

    let state = Arc::new(DaemonState::new(
        Arc::new(PolicyEngine::new()),
        Arc::new(ToolRegistry::with_default_tools()),
        Arc::new(MockEnforcedSandbox),
        mock,
    ));
    state
        .load_bot_folder(&coord_dir, coord_dir.join("workspace"))
        .unwrap();
    state.load_bot_folder(&forge_dir, forge_ws).unwrap();

    let (addr, handle) = serve(Arc::clone(&state), "127.0.0.1:0").await.unwrap();
    let base = format!("http://{addr}");
    let http = reqwest::Client::new();

    let turn: TurnResult = http
        .post(format!("{base}/api/bots/coordinator/chat"))
        .json(&json!({ "message": "explain ownership" }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();

    match turn {
        TurnResult::Completed { reply, .. } => {
            assert_eq!(reply, "Here is the plain-language answer you asked for.");
        }
        other => panic!("expected TurnResult::Completed, got {other:?}"),
    }

    let coord_session: BotSessionResponse = http
        .get(format!("{base}/api/bots/coordinator/session"))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert!(
        !coord_session.messages.iter().any(|m| {
            matches!(m.role, nirmata_model::Role::Assistant)
                && m.content
                    .as_deref()
                    .is_some_and(|c| c.contains("file_write"))
        }),
        "suppressed ghost tool-call JSON must not pollute bot.messages"
    );

    handle.abort();
    let _ = handle.await;
}
