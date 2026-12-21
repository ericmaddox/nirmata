//! Phase 4 reproduction & acceptance tests for Dorothy's review (PRs #28-#36 Verified Handoffs):
//! 4.1 Empty tool_scope with zero tool execution must NOT produce HandoffStatus::Verified.
//! 4.2 Capitalized "Python" in tool_scope with zero execution must NOT produce HandoffStatus::Verified.
//! 4.3 Mixed tool_scope ["python", "file_read"] with only file_read executed must NOT produce Verified.
//! 4.4 Read/external tool_scope (e.g. ["file_read"], ["web_search"]) with zero execution must NOT verify.
//! 4.5 Positive control: executing the requested action tool still produces HandoffStatus::Verified.

use std::fs;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use async_trait::async_trait;
use nirmata_core::{HandoffRequest, HandoffStatus};
use nirmata_daemon::{execute_handoff, DaemonState};
use nirmata_model::{MockModelClient, ScriptedResponse};
use nirmata_policy::PolicyEngine;
use nirmata_sandbox::{CommandSpec, SandboxBackend, SandboxCapability, SandboxError, SandboxOutput};
use nirmata_tools::ToolRegistry;
use serde_json::json;
use tempfile::TempDir;
use tokio::sync::watch;
use uuid::Uuid;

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

fn setup_lead_and_worker(tmp: &Path) -> (PathBuf, PathBuf, PathBuf, PathBuf) {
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

    fs::write(forge_ws.join("README.md"), "# Forge workspace\n").unwrap();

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
enabled = ["file_read", "file_write", "python", "web_search"]

[permissions]
profile = "workspace_writer"
allowed_paths = ["{forge_ws_esc}"]
"#
        ),
    )
    .unwrap();
    fs::write(forge_dir.join("SOUL.md"), "# Forge\n").unwrap();

    (coord_dir, coord_ws, forge_dir, forge_ws)
}

fn build_state(tmp: &Path, responses: Vec<ScriptedResponse>) -> Arc<DaemonState> {
    let (coord_dir, coord_ws, forge_dir, forge_ws) = setup_lead_and_worker(tmp);
    let state = Arc::new(
        DaemonState::new(
            Arc::new(PolicyEngine::new()),
            Arc::new(ToolRegistry::with_default_tools()),
            Arc::new(MockEnforcedSandbox),
            Arc::new(MockModelClient::new(responses)),
        )
        .with_in_memory_provider_keys(),
    );
    state.load_bot_folder(&coord_dir, coord_ws).unwrap();
    state.load_bot_folder(&forge_dir, forge_ws).unwrap();
    state
}

fn make_handoff(assignment: &str, tool_scope: Vec<&str>) -> HandoffRequest {
    HandoffRequest {
        handoff_id: Uuid::new_v4(),
        parent_session_id: Uuid::new_v4(),
        from_bot: "coordinator".to_string(),
        to_bot: "forge".to_string(),
        assignment: assignment.to_string(),
        allowed_paths: vec![".".to_string()],
        tool_scope: tool_scope.into_iter().map(str::to_string).collect(),
        deadline_utc: None,
        claims_to_verify: Vec::new(),
        result: None,
    }
}

#[tokio::test]
async fn p4_1_empty_tool_scope_without_tool_execution_does_not_verify() {
    let tmp = TempDir::new().unwrap();
    let state = build_state(
        tmp.path(),
        vec![
            ScriptedResponse::text("I definitely ran everything cleanly!"),
            ScriptedResponse::text("Still no tool call."),
        ],
    );

    let done = execute_handoff(state, make_handoff("Verify workspace state.", vec![]))
        .await
        .unwrap();
    let res = done.result.expect("handoff result should be populated");
    assert_ne!(
        res.status,
        HandoffStatus::Verified,
        "empty tool_scope with zero tool execution must NOT produce Verified: {res:?}"
    );
}

#[tokio::test]
async fn p4_2_capitalized_python_tool_scope_without_execution_does_not_verify() {
    let tmp = TempDir::new().unwrap();
    let state = build_state(
        tmp.path(),
        vec![
            ScriptedResponse::text("Hello, World!"),
            ScriptedResponse::text("Hello, World!"),
        ],
    );

    let done = execute_handoff(
        state,
        make_handoff("Run print('Hello, World!')", vec!["Python"]),
    )
    .await
    .unwrap();
    let res = done.result.expect("handoff result should be populated");
    assert_ne!(
        res.status,
        HandoffStatus::Verified,
        "capitalized 'Python' tool_scope with zero execution must NOT produce Verified: {res:?}"
    );
}

#[tokio::test]
async fn p4_3_mixed_python_and_file_read_scope_with_only_file_read_does_not_verify() {
    let tmp = TempDir::new().unwrap();
    let state = build_state(
        tmp.path(),
        vec![
            ScriptedResponse::tool_call(
                "tc-fr-1",
                "file_read",
                json!({ "path": "README.md" }).to_string(),
            ),
            ScriptedResponse::text("Read README.md and claimed python ran."),
            ScriptedResponse::text("Still did not run python."),
        ],
    );

    let done = execute_handoff(
        state,
        make_handoff(
            "Inspect README.md and run python script.",
            vec!["python", "file_read"],
        ),
    )
    .await
    .unwrap();
    let res = done.result.expect("handoff result should be populated");
    assert_ne!(
        res.status,
        HandoffStatus::Verified,
        "scope [python, file_read] with only file_read executed must NOT produce Verified: {res:?}"
    );
}

#[tokio::test]
async fn p4_4_read_and_external_scopes_without_execution_do_not_verify() {
    for scope_tool in ["file_read", "web_search"] {
        let tmp = TempDir::new().unwrap();
        let state = build_state(
            tmp.path(),
            vec![
                ScriptedResponse::text("Fabricated answer without calling tool."),
                ScriptedResponse::text("Still no tool call."),
            ],
        );

        let done = execute_handoff(
            state,
            make_handoff("Look up facts.", vec![scope_tool]),
        )
        .await
        .unwrap();
        let res = done.result.expect("handoff result should be populated");
        assert_ne!(
            res.status,
            HandoffStatus::Verified,
            "scope [{scope_tool}] with zero tool execution must NOT produce Verified: {res:?}"
        );
    }
}

#[tokio::test]
async fn p4_5_action_tool_actually_executed_still_verifies() {
    let tmp = TempDir::new().unwrap();
    let state = build_state(
        tmp.path(),
        vec![
            ScriptedResponse::tool_call(
                "tc-fw-1",
                "file_write",
                json!({ "path": "out.txt", "content": "verified" }).to_string(),
            ),
            ScriptedResponse::text("Wrote out.txt."),
        ],
    );

    let done = execute_handoff(
        state,
        make_handoff("Write out.txt", vec!["file_write", "file_read"]),
    )
    .await
    .unwrap();
    let res = done.result.expect("handoff result should be populated");
    assert_eq!(
        res.status,
        HandoffStatus::Verified,
        "executing requested action tool file_write must produce Verified: {res:?}"
    );
}

#[tokio::test]
async fn p4_6_claims_to_verify_with_empty_scope_and_no_tool_fails() {
    let tmp = TempDir::new().unwrap();
    let state = build_state(
        tmp.path(),
        vec![ScriptedResponse::text("Claim verified without running any tool.")],
    );

    let mut req = make_handoff("Check build status.", vec![]);
    req.claims_to_verify = vec!["cargo check passes".to_string()];

    let done = execute_handoff(state, req).await.unwrap();
    let res = done.result.expect("handoff result should be populated");
    assert_eq!(
        res.status,
        HandoffStatus::Failed,
        "non-empty claims_to_verify with zero tool execution must fail closed: {res:?}"
    );
}
