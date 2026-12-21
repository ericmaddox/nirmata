//! Phase 5 reproduction & acceptance tests for Dorothy's review (PRs #21-#48):
//! 5.1 Shared team memory: Layer 3 prompt wiring, Isolated default, size cap, source_bot validation, corrupt-file handling.
//! 5.2 Browser takeover: BotStatus::Paused enforced on chat, webhook, scheduler, and handoff turns; resume restores turns.
//! 5.4 Pages viewer: .env / non-allowlisted extension denied on content endpoint, symlink escape denied in list & content.
//! 5.5 Avatar Studio: bounded disk read, PNG chunk validation (truncated/missing IEND rejected), unique tmp names.
//! 5.6 Team Room: deterministic Lead selection, concurrency cap, no plaintext approval tokens in team_session.json.

use std::fs;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};

use async_trait::async_trait;
use nirmata_core::{HandoffRequest, HandoffStatus};
use nirmata_daemon::avatar::{read_avatar_png, validate_avatar_png, MAX_AVATAR_PNG_BYTES};
use nirmata_daemon::team_memory::{team_memory_path, MemoryScope, TeamMemoryStore};
use nirmata_daemon::team_room::team_session_path;
use nirmata_daemon::{execute_handoff, serve, DaemonState, TurnResult};
use nirmata_model::{
    ChatRequest, ChatResponse, MockModelClient, ModelClient, ModelError, ScriptedResponse,
};
use nirmata_policy::PolicyEngine;
use nirmata_sandbox::{CommandSpec, SandboxBackend, SandboxCapability, SandboxError, SandboxOutput};
use nirmata_tools::ToolRegistry;
use serde_json::json;
use tempfile::TempDir;
use tokio::sync::{watch, Notify};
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

/// Model client that records every system prompt & call count while delegating to MockModelClient.
struct CapturingModelClient {
    inner: MockModelClient,
    captured_prompts: Arc<Mutex<Vec<String>>>,
    call_count: Arc<Mutex<usize>>,
    release_rx: Option<watch::Receiver<bool>>,
    entered_notify: Option<Arc<Notify>>,
}

impl CapturingModelClient {
    fn new(
        responses: Vec<ScriptedResponse>,
        captured_prompts: Arc<Mutex<Vec<String>>>,
        call_count: Arc<Mutex<usize>>,
    ) -> Self {
        Self {
            inner: MockModelClient::new(responses),
            captured_prompts,
            call_count,
            release_rx: None,
            entered_notify: None,
        }
    }

    fn with_gate(mut self, release_rx: watch::Receiver<bool>, entered_notify: Arc<Notify>) -> Self {
        self.release_rx = Some(release_rx);
        self.entered_notify = Some(entered_notify);
        self
    }
}

#[async_trait]
impl ModelClient for CapturingModelClient {
    async fn chat(&self, request: &ChatRequest) -> Result<ChatResponse, ModelError> {
        if let Some(sys) = request
            .messages
            .first()
            .and_then(|m| m.content.as_deref())
        {
            self.captured_prompts.lock().unwrap().push(sys.to_string());
        }
        *self.call_count.lock().unwrap() += 1;

        if let Some(ref entered) = self.entered_notify {
            entered.notify_waiters();
        }
        if let Some(ref rx) = self.release_rx {
            let mut rx = rx.clone();
            while !*rx.borrow() {
                if rx.changed().await.is_err() {
                    break;
                }
            }
        }

        self.inner.chat(request).await
    }

    async fn resolve_digest(&self, model: &str) -> Result<Option<String>, ModelError> {
        self.inner.resolve_digest(model).await
    }

    async fn verify_pinned_digest(
        &self,
        model: &str,
        expected: &str,
    ) -> Result<(), ModelError> {
        self.inner.verify_pinned_digest(model, expected).await
    }
}

fn write_bot(
    tmp: &Path,
    id: &str,
    name: &str,
    role: &str,
    profile: &str,
    tools: &str,
) -> (PathBuf, PathBuf) {
    let dir = tmp.join(id);
    let ws = dir.join("workspace");
    fs::create_dir_all(&ws).unwrap();
    fs::create_dir_all(dir.join("skills")).unwrap();
    fs::create_dir_all(dir.join("memory")).unwrap();
    let ws_esc = ws.to_string_lossy().replace('\\', "\\\\");
    fs::write(
        dir.join("bot.toml"),
        format!(
            r#"[bot]
id = "{id}"
name = "{name}"
role = "{role}"

[model]
provider = "ollama"
endpoint = "http://127.0.0.1:11434/v1"
model = "mock-model"
max_context_tokens = 16384

[tools]
enabled = [{tools}]

[permissions]
profile = "{profile}"
allowed_paths = ["{ws_esc}"]
"#
        ),
    )
    .unwrap();
    fs::write(dir.join("SOUL.md"), format!("# {name}\n")).unwrap();
    (dir, ws)
}

#[tokio::test]
async fn p5_1a_shared_bot_recalls_team_memory_in_prompt_and_isolated_does_not() {
    let tmp = TempDir::new().unwrap();
    let (forge_dir, forge_ws) = write_bot(
        tmp.path(),
        "forge",
        "Forge",
        "worker",
        "workspace_writer",
        "\"file_read\"",
    );
    let (scout_dir, scout_ws) = write_bot(
        tmp.path(),
        "scout",
        "Scout",
        "worker",
        "workspace_writer",
        "\"file_read\"",
    );

    let prompts = Arc::new(Mutex::new(Vec::new()));
    let calls = Arc::new(Mutex::new(0));
    let client = Arc::new(CapturingModelClient::new(
        vec![
            ScriptedResponse::text("Isolated reply."),
            ScriptedResponse::text("Shared reply."),
        ],
        Arc::clone(&prompts),
        Arc::clone(&calls),
    ));

    let state = Arc::new(
        DaemonState::new(
            Arc::new(PolicyEngine::new()),
            Arc::new(ToolRegistry::with_default_tools()),
            Arc::new(MockEnforcedSandbox),
            client,
        )
        .with_in_memory_provider_keys(),
    );
    state.load_bot_folder(&forge_dir, forge_ws).unwrap();
    state.load_bot_folder(&scout_dir, scout_ws).unwrap();

    // Add a shared team memory entry attributed to scout.
    state
        .team_memory
        .add("scout", "SHARED_FACT_ALPHA: Target hardware is ARM64.")
        .unwrap();

    let (addr, handle) = serve(Arc::clone(&state), "127.0.0.1:0").await.unwrap();
    let base = format!("http://{addr}");
    let http = reqwest::Client::new();

    // 1. Default scope is Isolated: forge must NOT see the shared entry.
    let resp: TurnResult = http
        .post(format!("{base}/api/bots/forge/chat"))
        .json(&json!({ "message": "What hardware are we targeting?" }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert!(matches!(resp, TurnResult::Completed { .. }));

    // 2. Toggle forge to Shared: forge MUST now see the shared entry in its prompt.
    let toggle = http
        .post(format!("{base}/api/bots/forge/memory-scope"))
        .json(&json!({ "memory_scope": "shared" }))
        .send()
        .await
        .unwrap();
    assert!(toggle.status().is_success());

    let resp2: TurnResult = http
        .post(format!("{base}/api/bots/forge/chat"))
        .json(&json!({ "message": "What hardware are we targeting now?" }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert!(matches!(resp2, TurnResult::Completed { .. }));

    handle.abort();

    let captured = prompts.lock().unwrap();
    assert_eq!(captured.len(), 2);
    assert!(
        !captured[0].contains("SHARED_FACT_ALPHA"),
        "isolated bot must NEVER recall shared team memory"
    );
    assert!(
        captured[1].contains("SHARED_FACT_ALPHA"),
        "shared bot must recall shared team memory in its prompt, got: {}",
        captured[1]
    );
}

#[tokio::test]
async fn p5_1b_team_memory_hardening_size_limit_corrupt_file_and_source_bot() {
    let tmp = TempDir::new().unwrap();
    let path = team_memory_path(tmp.path());
    fs::create_dir_all(path.parent().unwrap()).unwrap();

    // 1. Corrupt store file fails closed without crashing and yields empty recall.
    fs::write(&path, "{not valid json!!!").unwrap();
    let store = TeamMemoryStore::new();
    assert_eq!(store.set_persist_path(path.clone()).unwrap(), 0);
    assert!(store.recall_for_scope(MemoryScope::Shared, 10).is_empty());

    // 2. Oversized write (> 4096 bytes) must be rejected.
    let huge = "x".repeat(5000);
    assert!(
        store.add("scout", &huge).is_err(),
        "oversized team memory write (> 4 KiB) must be rejected"
    );

    // 3. Invalid source_bot characters (path traversal / spoofing) must be rejected.
    assert!(
        store.add("../evil", "injected").is_err(),
        "invalid source_bot must be rejected"
    );

    // 4. API rejects unknown/unloaded source_bot (cannot attribute to arbitrary nonexistent bot).
    let (forge_dir, forge_ws) = write_bot(
        tmp.path(),
        "forge",
        "Forge",
        "worker",
        "workspace_writer",
        "\"file_read\"",
    );
    let state = Arc::new(
        DaemonState::new(
            Arc::new(PolicyEngine::new()),
            Arc::new(ToolRegistry::with_default_tools()),
            Arc::new(MockEnforcedSandbox),
            Arc::new(CapturingModelClient::new(
                vec![],
                Arc::new(Mutex::new(vec![])),
                Arc::new(Mutex::new(0)),
            )),
        )
        .with_in_memory_provider_keys(),
    );
    state.load_bot_folder(&forge_dir, forge_ws).unwrap();

    let (addr, handle) = serve(Arc::clone(&state), "127.0.0.1:0").await.unwrap();
    let base = format!("http://{addr}");
    let http = reqwest::Client::new();

    let spoof = http
        .post(format!("{base}/api/team/memory"))
        .json(&json!({ "source_bot": "nonexistent-bot", "content": "spoofed fact" }))
        .send()
        .await
        .unwrap();
    assert!(
        !spoof.status().is_success(),
        "API must reject team memory write attributed to an unknown bot, got {}",
        spoof.status()
    );
    handle.abort();
}

#[tokio::test]
async fn p5_2_paused_bot_refuses_chat_webhook_scheduler_and_handoff_until_resumed() {
    let tmp = TempDir::new().unwrap();
    let (coord_dir, coord_ws) = write_bot(
        tmp.path(),
        "coordinator",
        "Coordinator",
        "lead",
        "lead_coordinator",
        "\"handoff\"",
    );
    let (forge_dir, forge_ws) = write_bot(
        tmp.path(),
        "forge",
        "Forge",
        "worker",
        "workspace_writer",
        "\"file_read\"",
    );

    let prompts = Arc::new(Mutex::new(Vec::new()));
    let calls = Arc::new(Mutex::new(0));
    let client = Arc::new(CapturingModelClient::new(
        vec![ScriptedResponse::text("Resumed and ready.")],
        Arc::clone(&prompts),
        Arc::clone(&calls),
    ));

    let state = Arc::new(
        DaemonState::new(
            Arc::new(PolicyEngine::new()),
            Arc::new(ToolRegistry::with_default_tools()),
            Arc::new(MockEnforcedSandbox),
            client,
        )
        .with_in_memory_provider_keys(),
    );
    state.load_bot_folder(&coord_dir, coord_ws).unwrap();
    state.load_bot_folder(&forge_dir, forge_ws).unwrap();

    let (addr, handle) = serve(Arc::clone(&state), "127.0.0.1:0").await.unwrap();
    let base = format!("http://{addr}");
    let http = reqwest::Client::new();

    // Create a webhook routine targeting forge.
    let sched_resp: serde_json::Value = http
        .post(format!("{base}/api/schedules"))
        .json(&json!({
            "id": "wh-forge",
            "bot_id": "forge",
            "interval_secs": 3600,
            "prompt": "Run check",
            "trigger": "webhook"
        }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let wh_secret = sched_resp["webhook_secret"].as_str().unwrap().to_string();

    // Pause forge via browser takeover.
    let pause_resp = http
        .post(format!("{base}/api/bots/forge/browser/takeover"))
        .send()
        .await
        .unwrap();
    assert!(pause_resp.status().is_success());

    // (a) Chat turn while paused must refuse (Halted) with 0 model calls.
    let chat_turn: TurnResult = http
        .post(format!("{base}/api/bots/forge/chat"))
        .json(&json!({ "message": "Hello?" }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert!(
        matches!(chat_turn, TurnResult::Halted { .. }),
        "paused bot must refuse chat turn with Halted, got: {chat_turn:?}"
    );

    // (b) Webhook turn while paused must refuse (Halted) with 0 model calls.
    let wh_turn: TurnResult = http
        .post(format!("{base}/api/webhooks/wh-forge"))
        .header("x-webhook-secret", &wh_secret)
        .json(&json!({ "event": "ping" }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert!(
        matches!(wh_turn, TurnResult::Halted { .. }),
        "paused bot must refuse webhook turn with Halted, got: {wh_turn:?}"
    );

    // (c) Handoff turn while paused must fail with 0 model calls.
    let handoff_done = execute_handoff(
        Arc::clone(&state),
        HandoffRequest {
            handoff_id: Uuid::new_v4(),
            parent_session_id: Uuid::new_v4(),
            from_bot: "coordinator".to_string(),
            to_bot: "forge".to_string(),
            assignment: "Check README".to_string(),
            allowed_paths: vec![".".to_string()],
            tool_scope: vec!["file_read".to_string()],
            deadline_utc: None,
            claims_to_verify: vec![],
            result: None,
        },
    )
    .await
    .unwrap();
    let h_res = handoff_done.result.unwrap();
    assert_eq!(
        h_res.status,
        HandoffStatus::Failed,
        "paused bot must refuse handoff turn, got: {h_res:?}"
    );

    assert_eq!(
        *calls.lock().unwrap(),
        0,
        "paused bot must make ZERO model calls across chat/webhook/handoff"
    );

    // Tape must visibly record the paused refusal.
    let tape: serde_json::Value = http
        .get(format!("{base}/api/bots/forge/tape"))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let tape_str = tape.to_string();
    assert!(
        tape_str.contains("paused"),
        "audit tape must record paused refusal, got: {tape_str}"
    );

    // Resume via handback -> chat turn now succeeds!
    let resume_resp = http
        .post(format!("{base}/api/bots/forge/browser/handback"))
        .send()
        .await
        .unwrap();
    assert!(resume_resp.status().is_success());

    let resumed_turn: TurnResult = http
        .post(format!("{base}/api/bots/forge/chat"))
        .json(&json!({ "message": "Now reply." }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert!(
        matches!(resumed_turn, TurnResult::Completed { .. }),
        "resumed bot must execute chat turns normally, got: {resumed_turn:?}"
    );
    assert_eq!(*calls.lock().unwrap(), 1);

    handle.abort();
}

#[tokio::test]
async fn p5_4_pages_viewer_blocks_dotenv_and_symlink_escape() {
    let tmp = TempDir::new().unwrap();
    let (forge_dir, forge_ws) = write_bot(
        tmp.path(),
        "forge",
        "Forge",
        "worker",
        "workspace_writer",
        "\"file_read\"",
    );

    // Plant .env inside workspace and an outside secret file targeted by a symlink.
    fs::write(forge_ws.join(".env"), "API_SECRET=super-secret-123\n").unwrap();
    fs::write(forge_ws.join("index.html"), "<h1>Safe Page</h1>").unwrap();
    let outside = tmp.path().join("outside.html");
    fs::write(&outside, "<h1>Outside Secret</h1>").unwrap();
    #[cfg(unix)]
    std::os::unix::fs::symlink(&outside, forge_ws.join("escape.html")).unwrap();

    let state = Arc::new(
        DaemonState::new(
            Arc::new(PolicyEngine::new()),
            Arc::new(ToolRegistry::with_default_tools()),
            Arc::new(MockEnforcedSandbox),
            Arc::new(CapturingModelClient::new(
                vec![],
                Arc::new(Mutex::new(vec![])),
                Arc::new(Mutex::new(0)),
            )),
        )
        .with_in_memory_provider_keys(),
    );
    state.load_bot_folder(&forge_dir, forge_ws).unwrap();

    let (addr, handle) = serve(Arc::clone(&state), "127.0.0.1:0").await.unwrap();
    let base = format!("http://{addr}");
    let http = reqwest::Client::new();

    // 1. .env must be denied on content endpoint.
    let env_resp = http
        .get(format!("{base}/api/bots/forge/pages/content?path=.env"))
        .send()
        .await
        .unwrap();
    assert!(
        !env_resp.status().is_success(),
        "Pages content endpoint must deny .env, got {}",
        env_resp.status()
    );

    // 2. Symlink escape must not be listed and must be denied on content endpoint.
    #[cfg(unix)]
    {
        let list: serde_json::Value = http
            .get(format!("{base}/api/bots/forge/pages"))
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        let listed = list.to_string();
        assert!(
            !listed.contains("escape.html"),
            "Pages lister must not list symlinks: {listed}"
        );

        let sym_resp = http
            .get(format!(
                "{base}/api/bots/forge/pages/content?path=escape.html"
            ))
            .send()
            .await
            .unwrap();
        assert!(
            !sym_resp.status().is_success(),
            "Pages content endpoint must deny symlink escape, got {}",
            sym_resp.status()
        );
    }

    // 3. Legitimate index.html still serves cleanly.
    let ok_resp = http
        .get(format!(
            "{base}/api/bots/forge/pages/content?path=index.html"
        ))
        .send()
        .await
        .unwrap();
    assert!(ok_resp.status().is_success());

    handle.abort();
}

#[test]
fn p5_5_avatar_rejects_truncated_png_and_oversized_disk_file() {
    // 1. Truncated PNG (only magic + IHDR, missing IEND terminator) must be rejected.
    let mut truncated = Vec::new();
    truncated.extend_from_slice(&[0x89, b'P', b'N', b'G', 0x0D, 0x0A, 0x1A, 0x0A]);
    truncated.extend_from_slice(&13u32.to_be_bytes());
    truncated.extend_from_slice(b"IHDR");
    truncated.extend_from_slice(&64u32.to_be_bytes());
    truncated.extend_from_slice(&64u32.to_be_bytes());
    truncated.extend_from_slice(&[8, 6, 0, 0, 0]);
    truncated.extend_from_slice(&[0, 0, 0, 0]);
    assert!(
        validate_avatar_png(&truncated).is_err(),
        "truncated PNG without IEND chunk must be rejected"
    );

    // 2. Oversized file planted on disk must be rejected via bounded read.
    let tmp = TempDir::new().unwrap();
    let mut oversized = truncated.clone();
    oversized.resize(MAX_AVATAR_PNG_BYTES + 1024, 0);
    fs::write(tmp.path().join("avatar.png"), &oversized).unwrap();
    assert!(
        read_avatar_png(tmp.path()).is_err(),
        "oversized avatar.png on disk must be rejected"
    );
}

#[tokio::test]
async fn p5_6a_team_room_session_file_omits_plaintext_approval_token() {
    let tmp = TempDir::new().unwrap();
    let (forge_dir, forge_ws) = write_bot(
        tmp.path(),
        "forge",
        "Forge",
        "worker",
        "workspace_writer",
        "\"python\"",
    );

    let prompts = Arc::new(Mutex::new(Vec::new()));
    let calls = Arc::new(Mutex::new(0));
    let client = Arc::new(CapturingModelClient::new(
        vec![
            ScriptedResponse::tool_call(
                "tc-py-1",
                "python",
                json!({ "code": "print('hi')" }).to_string(),
            ),
            ScriptedResponse::text("Ran python."),
        ],
        Arc::clone(&prompts),
        Arc::clone(&calls),
    ));

    let state = Arc::new(
        DaemonState::new(
            Arc::new(PolicyEngine::new()),
            Arc::new(ToolRegistry::with_default_tools()),
            Arc::new(MockEnforcedSandbox),
            client,
        )
        .with_in_memory_provider_keys(),
    );
    state.load_bot_folder(&forge_dir, forge_ws).unwrap();
    let session_file = team_session_path(tmp.path());
    state
        .team_room
        .set_persist_path(session_file.clone())
        .unwrap();

    let (addr, handle) = serve(Arc::clone(&state), "127.0.0.1:0").await.unwrap();
    let base = format!("http://{addr}");
    let http = reqwest::Client::new();

    // Trigger a python approval via Team Room.
    let chat_resp: serde_json::Value = http
        .post(format!("{base}/api/team/chat"))
        .json(&json!({ "message": "@forge run python" }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();

    let token = chat_resp["messages"]
        .as_array()
        .unwrap()
        .iter()
        .find_map(|m| m.get("approval_token").and_then(|v| v.as_str()))
        .expect("expected pending approval token in live response")
        .to_string();

    // Persisted team_session.json must NOT contain the plaintext approval token!
    let disk_raw = fs::read_to_string(&session_file).unwrap();
    assert!(
        !disk_raw.contains(&token),
        "team_session.json must NOT persist plaintext approval token '{token}': {disk_raw}"
    );

    // Live approval token must still resolve cleanly.
    let approve_resp = http
        .post(format!("{base}/api/approvals/{token}/approve"))
        .send()
        .await
        .unwrap();
    assert!(
        approve_resp.status().is_success(),
        "approval must still resolve cleanly, got {}",
        approve_resp.status()
    );

    handle.abort();
}

#[tokio::test]
async fn p5_6b_team_room_enforces_concurrency_cap() {
    let tmp = TempDir::new().unwrap();
    let (forge_dir, forge_ws) = write_bot(
        tmp.path(),
        "forge",
        "Forge",
        "worker",
        "workspace_writer",
        "\"file_read\"",
    );

    let (release_tx, release_rx) = watch::channel(false);
    let entered = Arc::new(Notify::new());
    let calls = Arc::new(Mutex::new(0));
    let client = Arc::new(
        CapturingModelClient::new(
            vec![
                ScriptedResponse::text("one"),
                ScriptedResponse::text("two"),
                ScriptedResponse::text("three"),
                ScriptedResponse::text("four"),
                ScriptedResponse::text("five"),
            ],
            Arc::new(Mutex::new(vec![])),
            Arc::clone(&calls),
        )
        .with_gate(release_rx, Arc::clone(&entered)),
    );

    let state = Arc::new(
        DaemonState::new(
            Arc::new(PolicyEngine::new()),
            Arc::new(ToolRegistry::with_default_tools()),
            Arc::new(MockEnforcedSandbox),
            client,
        )
        .with_in_memory_provider_keys(),
    );
    state.load_bot_folder(&forge_dir, forge_ws).unwrap();

    let (addr, handle) = serve(Arc::clone(&state), "127.0.0.1:0").await.unwrap();
    let base = format!("http://{addr}");
    let http = reqwest::Client::new();

    // Launch 5 simultaneous Team Room turns while model is held on the level-triggered gate.
    let mut futs = Vec::new();
    for i in 0..5 {
        let client = http.clone();
        let url = format!("{base}/api/team/chat");
        futs.push(tokio::spawn(async move {
            client
                .post(url)
                .json(&json!({ "message": format!("@forge task {i}") }))
                .send()
                .await
                .unwrap()
                .status()
        }));
    }

    // Wait until the 2 permitted concurrent turns are in-flight (with a hard deadline),
    // give the excess requests a moment to hit 429, then release the level-triggered gate.
    let deadline = tokio::time::Instant::now() + std::time::Duration::from_secs(5);
    while *calls.lock().unwrap() < 2 && tokio::time::Instant::now() < deadline {
        let _ = tokio::time::timeout(std::time::Duration::from_millis(50), entered.notified()).await;
    }
    tokio::time::sleep(std::time::Duration::from_millis(100)).await;
    let _ = release_tx.send(true);

    let mut statuses = Vec::new();
    for f in futs {
        statuses.push(f.await.unwrap());
    }
    handle.abort();

    assert!(
        statuses.contains(&reqwest::StatusCode::TOO_MANY_REQUESTS),
        "Team Room must enforce concurrency cap with 429 Too Many Requests, got: {statuses:?}"
    );
}

#[tokio::test]
async fn p5_6c_team_room_lead_selection_is_deterministic() {
    for _ in 0..5 {
        let tmp = TempDir::new().unwrap();
        let (z_dir, z_ws) = write_bot(
            tmp.path(),
            "z-lead",
            "Zeta Lead",
            "lead",
            "lead_coordinator",
            "\"handoff\"",
        );
        let (a_dir, a_ws) = write_bot(
            tmp.path(),
            "a-lead",
            "Alpha Lead",
            "lead",
            "lead_coordinator",
            "\"handoff\"",
        );

        let state = Arc::new(
            DaemonState::new(
                Arc::new(PolicyEngine::new()),
                Arc::new(ToolRegistry::with_default_tools()),
                Arc::new(MockEnforcedSandbox),
                Arc::new(CapturingModelClient::new(
                    vec![ScriptedResponse::text("Alpha handled it.")],
                    Arc::new(Mutex::new(vec![])),
                    Arc::new(Mutex::new(0)),
                )),
            )
            .with_in_memory_provider_keys(),
        );
        // Load z-lead first to verify insertion order does not influence Lead selection.
        state.load_bot_folder(&z_dir, z_ws).unwrap();
        state.load_bot_folder(&a_dir, a_ws).unwrap();

        let msgs = nirmata_daemon::team_room::run_team_chat(state, "Who is lead?")
            .await
            .unwrap();
        let reply = msgs.last().expect("expected assistant reply");
        assert_eq!(
            reply.sender, "a-lead",
            "Lead selection must deterministically choose lexicographically first Lead 'a-lead'"
        );
    }
}
