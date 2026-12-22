//! Phase 3 reproduction & acceptance tests for Dorothy's review (PR #41 webhook findings):
//! 3.1 Plaintext webhook_secret returned once at creation; webhook_secret_sha256 never leaked.
//! 3.2 POST /api/webhooks/{id} exempt from daemon bearer auth; uniform 401 (no enumeration oracle).
//! 3.3 Replay protection rejects duplicate webhook deliveries.
//! 3.4 Rate / concurrency limit returns 429 Too Many Requests.
//! 3.5 Webhook-triggered turns are pinned to Ask mode even when bot is in Turbo mode.

use std::fs;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use async_trait::async_trait;
use nirmata_daemon::state::ApprovalMode;
use nirmata_daemon::{serve, DaemonState, TurnResult};
use nirmata_model::{MockModelClient, ScriptedResponse};
use nirmata_policy::PolicyEngine;
use nirmata_sandbox::{CommandSpec, SandboxBackend, SandboxCapability, SandboxError, SandboxOutput};
use nirmata_tools::ToolRegistry;
use serde_json::{json, Value};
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

fn setup_worker_bot(tmp: &Path) -> (PathBuf, PathBuf) {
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
enabled = ["file_read", "file_write", "shell"]
allow_shell = true

[permissions]
profile = "workspace_writer"
allowed_paths = ["{ws_esc}"]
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
    daemon_token: &str,
    responses: Vec<ScriptedResponse>,
) -> Arc<DaemonState> {
    let model = Arc::new(MockModelClient::new(responses));
    let policy = Arc::new(PolicyEngine::new());
    let sandbox: Arc<dyn SandboxBackend> = Arc::new(MockEnforcedSandbox);
    let registry = Arc::new(ToolRegistry::with_default_tools());
    let state = Arc::new(
        DaemonState::new(policy, registry, sandbox, model).with_in_memory_provider_keys(),
    );
    state.set_auth_token(Some(daemon_token.to_string()));
    state.load_bot_folder(bot_dir, ws.to_path_buf()).unwrap();
    state
}

async fn create_webhook_routine(
    http: &reqwest::Client,
    base: &str,
    daemon_token: &str,
    id: &str,
) -> (Value, String) {
    let res = http
        .post(format!("{base}/api/schedules"))
        .bearer_auth(daemon_token)
        .json(&json!({
            "id": id,
            "bot_id": "forge",
            "interval_secs": 3600,
            "prompt": "Handle incoming webhook event.",
            "enabled": true,
            "trigger": "webhook"
        }))
        .send()
        .await
        .unwrap();
    assert!(res.status().is_success());
    let raw = res.text().await.unwrap();
    let val: Value = serde_json::from_str(&raw).unwrap();
    let secret = val
        .get("webhook_secret")
        .and_then(|v| v.as_str())
        .unwrap_or("")
        .to_string();
    (val, secret)
}

#[tokio::test]
async fn p3_1_create_webhook_returns_secret_once_and_never_leaks_hash() {
    let tmp = TempDir::new().unwrap();
    let (bot_dir, ws) = setup_worker_bot(tmp.path());
    let daemon_token = "daemon-master-token-p3-1";
    let state = build_state(&bot_dir, &ws, daemon_token, vec![]);
    let (addr, handle) = serve(Arc::clone(&state), "127.0.0.1:0").await.unwrap();
    let base = format!("http://{addr}");
    let http = reqwest::Client::new();

    let (created, secret) = create_webhook_routine(&http, &base, daemon_token, "hook-1").await;
    assert!(
        !secret.is_empty(),
        "POST /api/schedules must return plaintext webhook_secret once at creation: {created}"
    );
    assert!(
        created.get("webhook_secret_sha256").is_none(),
        "POST /api/schedules must NEVER leak webhook_secret_sha256: {created}"
    );

    // Subsequent GET /api/schedules must omit both plaintext secret and hash.
    let list_raw = http
        .get(format!("{base}/api/schedules"))
        .bearer_auth(daemon_token)
        .send()
        .await
        .unwrap()
        .text()
        .await
        .unwrap();
    assert!(
        !list_raw.contains("webhook_secret_sha256"),
        "GET /api/schedules must NEVER leak webhook_secret_sha256: {list_raw}"
    );
    assert!(
        !list_raw.contains(&secret),
        "GET /api/schedules must NEVER re-expose plaintext webhook_secret"
    );

    handle.abort();
}

#[tokio::test]
async fn p3_2_webhook_route_exempt_from_daemon_auth_and_uniform_401() {
    let tmp = TempDir::new().unwrap();
    let (bot_dir, ws) = setup_worker_bot(tmp.path());
    let daemon_token = "daemon-master-token-p3-2";
    let state = build_state(
        &bot_dir,
        &ws,
        daemon_token,
        vec![ScriptedResponse::text("Webhook handled.")],
    );
    let (addr, handle) = serve(Arc::clone(&state), "127.0.0.1:0").await.unwrap();
    let base = format!("http://{addr}");
    let http = reqwest::Client::new();

    // Create webhook routine first so an immediately-due cron routine cannot wake the scheduler
    // and consume the single scripted model response before step 1 fires.
    let (_created, secret) = create_webhook_routine(&http, &base, daemon_token, "hook-auth").await;
    assert!(!secret.is_empty(), "need plaintext webhook_secret");

    // 1. Valid webhook call with ONLY X-Webhook-Secret (NO daemon bearer token) -> 200 OK.
    let ok_res = http
        .post(format!("{base}/api/webhooks/hook-auth"))
        .header("x-webhook-secret", &secret)
        .body(r#"{"event":"deploy"}"#)
        .send()
        .await
        .unwrap();
    assert_eq!(
        ok_res.status(),
        200,
        "webhook with only webhook secret must bypass daemon bearer auth and succeed"
    );

    // 2. Wrong secret -> 401 Unauthorized (NOT 400).
    let bad_secret = http
        .post(format!("{base}/api/webhooks/hook-auth"))
        .header("x-webhook-secret", "wrong-secret")
        .body(r#"{"event":"deploy"}"#)
        .send()
        .await
        .unwrap();
    assert_eq!(bad_secret.status(), 401);

    // 3. Unknown routine ID -> identical 401 Unauthorized (no 404 enumeration oracle).
    let unknown_id = http
        .post(format!("{base}/api/webhooks/does-not-exist"))
        .header("x-webhook-secret", "wrong-secret")
        .body(r#"{"event":"deploy"}"#)
        .send()
        .await
        .unwrap();
    assert_eq!(unknown_id.status(), 401);

    // Create an enabled cron routine now that step 1 has consumed the scripted response.
    let cron_create = http
        .post(format!("{base}/api/schedules"))
        .bearer_auth(daemon_token)
        .json(&json!({
            "id": "cron-only",
            "bot_id": "forge",
            "interval_secs": 3600,
            "prompt": "Cron job",
            "enabled": true,
            "trigger": "cron"
        }))
        .send()
        .await
        .unwrap();
    assert!(cron_create.status().is_success());

    // 4. Non-webhook (cron) routine ID -> identical 401 Unauthorized (no enumeration oracle).
    let cron_id = http
        .post(format!("{base}/api/webhooks/cron-only"))
        .header("x-webhook-secret", "wrong-secret")
        .body(r#"{"event":"deploy"}"#)
        .send()
        .await
        .unwrap();
    assert_eq!(cron_id.status(), 401);

    handle.abort();
}

#[tokio::test]
async fn p3_3_webhook_rejects_replay_delivery() {
    let tmp = TempDir::new().unwrap();
    let (bot_dir, ws) = setup_worker_bot(tmp.path());
    let daemon_token = "daemon-master-token-p3-3";
    let state = build_state(
        &bot_dir,
        &ws,
        daemon_token,
        vec![
            ScriptedResponse::text("First delivery handled."),
            ScriptedResponse::text("Second delivery should not run."),
        ],
    );
    let (addr, handle) = serve(Arc::clone(&state), "127.0.0.1:0").await.unwrap();
    let base = format!("http://{addr}");
    let http = reqwest::Client::new();

    let (_created, secret) =
        create_webhook_routine(&http, &base, daemon_token, "hook-replay").await;
    assert!(!secret.is_empty());

    let first = http
        .post(format!("{base}/api/webhooks/hook-replay"))
        .header("x-webhook-secret", &secret)
        .header("x-webhook-nonce", "nonce-abc-123")
        .body(r#"{"event":"ping"}"#)
        .send()
        .await
        .unwrap();
    assert_eq!(first.status(), 200);

    // Exact replay with the same nonce must be rejected (401 or 409).
    let replay = http
        .post(format!("{base}/api/webhooks/hook-replay"))
        .header("x-webhook-secret", &secret)
        .header("x-webhook-nonce", "nonce-abc-123")
        .body(r#"{"event":"ping"}"#)
        .send()
        .await
        .unwrap();
    assert!(
        replay.status() == 401 || replay.status() == 409,
        "replayed webhook nonce must be rejected with 401/409, got {}",
        replay.status()
    );

    handle.abort();
}

#[tokio::test]
async fn p3_4_webhook_enforces_rate_limit() {
    let tmp = TempDir::new().unwrap();
    let (bot_dir, ws) = setup_worker_bot(tmp.path());
    let daemon_token = "daemon-master-token-p3-4";
    let responses = (0..15)
        .map(|i| ScriptedResponse::text(format!("Handled {i}")))
        .collect();
    let state = build_state(&bot_dir, &ws, daemon_token, responses);
    let (addr, handle) = serve(Arc::clone(&state), "127.0.0.1:0").await.unwrap();
    let base = format!("http://{addr}");
    let http = reqwest::Client::new();

    let (_created, secret) = create_webhook_routine(&http, &base, daemon_token, "hook-rate").await;
    assert!(!secret.is_empty());

    let mut saw_429 = false;
    for i in 0..15 {
        let res = http
            .post(format!("{base}/api/webhooks/hook-rate"))
            .header("x-webhook-secret", &secret)
            .header("x-webhook-nonce", format!("nonce-{i}"))
            .body(format!(r#"{{"seq":{i}}}"#))
            .send()
            .await
            .unwrap();
        if res.status() == 429 {
            saw_429 = true;
            break;
        }
    }
    assert!(
        saw_429,
        "rapid webhook burst must hit per-routine rate limit (429 Too Many Requests)"
    );

    handle.abort();
}

#[tokio::test]
async fn p3_5_webhook_turn_pinned_to_ask_mode_under_turbo() {
    let tmp = TempDir::new().unwrap();
    let (bot_dir, ws) = setup_worker_bot(tmp.path());
    let daemon_token = "daemon-master-token-p3-5";
    let state = build_state(
        &bot_dir,
        &ws,
        daemon_token,
        vec![
            ScriptedResponse::tool_call(
                "tc-wh-shell",
                "shell",
                json!({ "command": "echo from-webhook" }).to_string(),
            ),
            ScriptedResponse::text("Ran shell."),
        ],
    );

    // Put Forge into Turbo mode BEFORE webhook fires.
    {
        let bot_arc = state.get_bot("forge").unwrap();
        let mut bot = bot_arc.lock().unwrap();
        bot.approval_mode = ApprovalMode::Turbo;
    }

    let (addr, handle) = serve(Arc::clone(&state), "127.0.0.1:0").await.unwrap();
    let base = format!("http://{addr}");
    let http = reqwest::Client::new();

    let (_created, secret) = create_webhook_routine(&http, &base, daemon_token, "hook-ask").await;
    assert!(!secret.is_empty());

    let res = http
        .post(format!("{base}/api/webhooks/hook-ask"))
        .header("x-webhook-secret", &secret)
        .header("x-webhook-nonce", "nonce-ask-1")
        .body(r#"{"cmd":"run"}"#)
        .send()
        .await
        .unwrap();
    assert_eq!(res.status(), 200);
    let turn: TurnResult = res.json().await.unwrap();
    assert!(
        matches!(turn, TurnResult::WaitingApproval { .. }),
        "webhook-triggered turn must be pinned to Ask mode even under Turbo, got {turn:?}"
    );

    // Bot's interactive mode should still remain Turbo (webhook did not corrupt saved mode).
    {
        let bot_arc = state.get_bot("forge").unwrap();
        let bot = bot_arc.lock().unwrap();
        assert_eq!(bot.approval_mode, ApprovalMode::Turbo);
    }

    handle.abort();
}

#[tokio::test]
async fn p3_6_webhook_force_ask_and_taint_propagate_through_handoff_and_approval_resume() {
    let tmp = TempDir::new().unwrap();
    let (forge_dir, forge_ws) = setup_worker_bot(tmp.path());

    // Also create a Lead (coordinator) bot with handoff enabled.
    let coord_dir = tmp.path().join("coordinator");
    let coord_ws = coord_dir.join("workspace");
    fs::create_dir_all(&coord_ws).unwrap();
    fs::create_dir_all(coord_dir.join("skills")).unwrap();
    fs::create_dir_all(coord_dir.join("memory")).unwrap();
    let coord_ws_esc = coord_ws.to_string_lossy().replace('\\', "\\\\");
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

    let daemon_token = "daemon-master-token-p3-6";
    let state = build_state(
        &forge_dir,
        &forge_ws,
        daemon_token,
        vec![
            // Coordinator receives webhook and hands off to Forge.
            ScriptedResponse::tool_call(
                "tc-handoff-1",
                "handoff",
                json!({
                    "to_bot": "forge",
                    "assignment": "Run two shell commands.",
                    "tool_scope": ["shell"]
                })
                .to_string(),
            ),
            // Forge proposes shell #1 -> MUST prompt (not auto-approved via Turbo or delegated Turbo).
            ScriptedResponse::tool_call(
                "tc-forge-sh-1",
                "shell",
                json!({ "command": "echo first" }).to_string(),
            ),
            // After human approves shell #1, Forge proposes shell #2 -> MUST STILL prompt (force_ask survives resume!).
            ScriptedResponse::tool_call(
                "tc-forge-sh-2",
                "shell",
                json!({ "command": "echo second" }).to_string(),
            ),
            ScriptedResponse::text("Ran both."),
            ScriptedResponse::text("Coordinator done."),
        ],
    );
    state
        .load_bot_folder(&coord_dir, coord_ws)
        .unwrap();

    // Put BOTH Coordinator (Lead) and Forge (Worker) in Turbo mode!
    {
        let c = state.get_bot("coordinator").unwrap();
        c.lock().unwrap().approval_mode = ApprovalMode::Turbo;
        let f = state.get_bot("forge").unwrap();
        f.lock().unwrap().approval_mode = ApprovalMode::Turbo;
    }

    let (addr, handle) = serve(Arc::clone(&state), "127.0.0.1:0").await.unwrap();
    let base = format!("http://{addr}");
    let http = reqwest::Client::new();

    // Register webhook targeting Coordinator.
    let created: Value = http
        .post(format!("{base}/api/schedules"))
        .bearer_auth(daemon_token)
        .json(&json!({
            "id": "hook-lead-handoff",
            "bot_id": "coordinator",
            "interval_secs": 3600,
            "prompt": "Delegate to forge.",
            "enabled": true,
            "trigger": "webhook"
        }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let secret = created["webhook_secret"].as_str().unwrap().to_string();

    // 1. Trigger webhook into Turbo Coordinator -> hands off to Turbo Forge -> Forge MUST pause for approval!
    let res = http
        .post(format!("{base}/api/webhooks/hook-lead-handoff"))
        .header("x-webhook-secret", &secret)
        .header("x-webhook-nonce", "nonce-handoff-1")
        .body(r#"{"task":"run"}"#)
        .send()
        .await
        .unwrap();
    assert_eq!(res.status(), 200);

    // Forge must have a pending approval for shell #1 (NOT auto-approved via Turbo or delegated Turbo).
    let forge_session: nirmata_daemon::BotSessionResponse = http
        .get(format!("{base}/api/bots/forge/session"))
        .bearer_auth(daemon_token)
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(
        forge_session.pending_approvals.len(),
        1,
        "webhook -> Turbo Lead -> Turbo Worker handoff MUST pause Forge for approval (got {:?})",
        forge_session.pending_approvals
    );
    let token1 = forge_session.pending_approvals[0].token_id.clone();

    // Forge must also be marked tainted (propagated from webhook-tainted Coordinator).
    {
        let f = state.get_bot("forge").unwrap();
        assert!(
            f.lock().unwrap().taint_state.is_tainted(),
            "worker receiving handoff from webhook-tainted Lead must inherit taint"
        );
    }

    // Clear Forge's taint explicitly BEFORE approving shell #1 to prove `force_ask` ITSELF
    // survives approval-resume independently of taint!
    {
        let f = state.get_bot("forge").unwrap();
        f.lock().unwrap().taint_state = nirmata_core::TaintState::Clean;
    }

    // 2. Human approves shell #1 -> Forge proposes shell #2 -> MUST STILL prompt (force_ask survives resume)!
    let res2 = http
        .post(format!("{base}/api/approvals/{token1}/approve"))
        .bearer_auth(daemon_token)
        .json(&json!({}))
        .send()
        .await
        .unwrap();
    assert_eq!(res2.status(), 200);
    let turn2: TurnResult = res2.json().await.unwrap();
    assert!(
        matches!(turn2, TurnResult::WaitingApproval { .. }),
        "second shell call after approval-resume must STILL prompt (force_ask must survive resume even if taint cleared), got {turn2:?}"
    );

    handle.abort();
}
