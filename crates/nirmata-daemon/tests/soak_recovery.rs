//! Soak and restart crash-recovery integration tests for `nirmata-daemon`.

use std::fs;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use async_trait::async_trait;
use nirmata_core::{
    MemoryKind, MemoryProvenance, NewTapeEvent, SqliteMemoryStore, TapeEventType, TapeLog,
    TrustLevel,
};
use nirmata_daemon::{serve, BotSchedule, BotSessionResponse, DaemonState, TurnResult};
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
            stdout: b"ok".to_vec(),
            stderr: Vec::new(),
            killed: false,
            sandbox_backend: self.name().to_string(),
        })
    }
}

fn create_worker_bot(parent: &Path, id: &str) -> PathBuf {
    let bot_dir = parent.join(id);
    let workspace = bot_dir.join("workspace");
    fs::create_dir_all(&workspace).unwrap();
    fs::create_dir_all(bot_dir.join("skills")).unwrap();
    fs::create_dir_all(bot_dir.join("memory")).unwrap();

    let ws_escaped = workspace.to_string_lossy().replace('\\', "\\\\");
    let toml = format!(
        r#"[bot]
id = "{id}"
name = "{id}"
role = "worker"
description = "Soak test worker {id}"

[model]
provider = "ollama"
endpoint = "http://127.0.0.1:11434/v1"
model = "mock-model"
max_context_tokens = 16384

[tools]
enabled = ["file_read", "file_write"]

[permissions]
profile = "workspace_writer"
allowed_paths = ["{ws_escaped}"]

[budgets]
max_steps_per_run = 10
max_refills = 1
daily_action_cap = 200
max_consecutive_failures = 3
"#
    );
    fs::write(bot_dir.join("bot.toml"), toml).unwrap();
    fs::write(bot_dir.join("SOUL.md"), format!("# {id}\nWorker soul.\n")).unwrap();
    bot_dir
}

#[test]
fn audit_tape_soak_1200_events_verifies_hash_chain_across_reload() {
    let tmp = TempDir::new().unwrap();
    let tape_path = tmp.path().join("tape.jsonl");

    let mut tape = TapeLog::open(&tape_path).unwrap();
    for i in 1..=1200_u64 {
        let entry = tape
            .append(NewTapeEvent {
                bot_id: "alpha".to_string(),
                model_digest: None,
                event_type: TapeEventType::ToolExecuted,
                payload: json!({ "iteration": i, "tool": "file_read", "ok": true }),
                redacted_fields: Vec::new(),
                passport_sig: None,
            })
            .unwrap();
        assert_eq!(entry.seq, i);
    }
    drop(tape);

    assert_eq!(TapeLog::verify_chain(&tape_path).unwrap(), 1200);
}

#[tokio::test]
async fn concurrent_multi_bot_turns_and_restart_preserve_sessions_schedules_and_memory() {
    let tmp = TempDir::new().unwrap();
    let bots_dir = tmp.path().join("bots");
    fs::create_dir_all(&bots_dir).unwrap();

    let alpha_dir = create_worker_bot(&bots_dir, "alpha");
    let beta_dir = create_worker_bot(&bots_dir, "beta");

    // Seed promoted memory for alpha.
    {
        let mut store = SqliteMemoryStore::open(alpha_dir.join("memory/memory.db")).unwrap();
        store
            .append_entry(
                "Always verify cargo clippy before committing.",
                MemoryKind::Semantic,
                MemoryProvenance::UserDirect,
                vec!["ci".to_string()],
                TrustLevel::Promoted,
                None,
            )
            .unwrap();
    }

    let http = reqwest::Client::new();

    // First daemon lifecycle: run concurrent turns on alpha & beta + persist a schedule.
    {
        let mock = Arc::new(MockModelClient::new(vec![
            ScriptedResponse::text("Alpha turn 1 complete."),
            ScriptedResponse::text("Beta turn 1 complete."),
            ScriptedResponse::text("Alpha turn 2 complete."),
            ScriptedResponse::text("Beta turn 2 complete."),
        ]));
        let state = Arc::new(DaemonState::new(
            Arc::new(PolicyEngine::new()),
            Arc::new(ToolRegistry::with_default_tools()),
            Arc::new(MockEnforcedSandbox),
            mock,
        ));
        state.set_bots_dir(bots_dir.clone());
        state.load_bot_folder(&alpha_dir, alpha_dir.join("workspace")).unwrap();
        state.load_bot_folder(&beta_dir, beta_dir.join("workspace")).unwrap();

        let (addr, handle) = serve(Arc::clone(&state), "127.0.0.1:0").await.unwrap();
        let base = format!("http://{addr}");

        let sched_res = http
            .post(format!("{base}/api/schedules"))
            .json(&json!({
                "bot_id": "alpha",
                "interval_secs": 3600,
                "prompt": "Check workspace status",
                "enabled": true,
                "max_consecutive_failures": 3
            }))
            .send()
            .await
            .unwrap();
        assert_eq!(sched_res.status(), 200);

        let (r1, r2) = tokio::join!(
            http.post(format!("{base}/api/bots/alpha/chat"))
                .json(&json!({ "message": "Run task A1" }))
                .send(),
            http.post(format!("{base}/api/bots/beta/chat"))
                .json(&json!({ "message": "Run task B1" }))
                .send(),
        );
        let t1: TurnResult = r1.unwrap().json().await.unwrap();
        let t2: TurnResult = r2.unwrap().json().await.unwrap();
        assert!(matches!(t1, TurnResult::Completed { .. }));
        assert!(matches!(t2, TurnResult::Completed { .. }));

        let (r3, r4) = tokio::join!(
            http.post(format!("{base}/api/bots/alpha/chat"))
                .json(&json!({ "message": "Run task A2" }))
                .send(),
            http.post(format!("{base}/api/bots/beta/chat"))
                .json(&json!({ "message": "Run task B2" }))
                .send(),
        );
        let t3: TurnResult = r3.unwrap().json().await.unwrap();
        let t4: TurnResult = r4.unwrap().json().await.unwrap();
        assert!(matches!(t3, TurnResult::Completed { .. }));
        assert!(matches!(t4, TurnResult::Completed { .. }));

        handle.abort();
        let _ = handle.await;
    }

    // Simulated restart: fresh DaemonState loading from the same bots_dir.
    {
        let mock = Arc::new(MockModelClient::new(vec![]));
        let state = Arc::new(DaemonState::new(
            Arc::new(PolicyEngine::new()),
            Arc::new(ToolRegistry::with_default_tools()),
            Arc::new(MockEnforcedSandbox),
            mock,
        ));
        state.set_bots_dir(bots_dir.clone());
        state.load_bot_folder(&alpha_dir, alpha_dir.join("workspace")).unwrap();
        state.load_bot_folder(&beta_dir, beta_dir.join("workspace")).unwrap();

        let (addr, handle) = serve(Arc::clone(&state), "127.0.0.1:0").await.unwrap();
        let base = format!("http://{addr}");

        let alpha_session: BotSessionResponse = http
            .get(format!("{base}/api/bots/alpha/session"))
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        let beta_session: BotSessionResponse = http
            .get(format!("{base}/api/bots/beta/session"))
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();

        assert!(
            alpha_session.messages.len() >= 4,
            "expected alpha session messages to persist across restart, got {}",
            alpha_session.messages.len()
        );
        assert!(
            beta_session.messages.len() >= 4,
            "expected beta session messages to persist across restart, got {}",
            beta_session.messages.len()
        );

        let schedules: Vec<BotSchedule> = http
            .get(format!("{base}/api/schedules?bot_id=alpha"))
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        assert_eq!(schedules.len(), 1);
        assert_eq!(schedules[0].prompt, "Check workspace status");

        let store = SqliteMemoryStore::open(alpha_dir.join("memory/memory.db")).unwrap();
        let hits = store.search_promoted("clippy", None, 5, None).unwrap();
        assert_eq!(hits.len(), 1);

        assert!(TapeLog::verify_chain(alpha_dir.join("memory/tape.jsonl")).unwrap() > 0);
        assert!(TapeLog::verify_chain(beta_dir.join("memory/tape.jsonl")).unwrap() > 0);

        handle.abort();
        let _ = handle.await;
    }
}
