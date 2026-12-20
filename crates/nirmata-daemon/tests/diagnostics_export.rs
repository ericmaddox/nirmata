//! Integration tests for `POST /api/diagnostics/export` auth enforcement and secret redaction.

use std::fs;
use std::sync::Arc;

use async_trait::async_trait;
use nirmata_core::{NewTapeEvent, ProviderKind, TapeEventType, REDACTION_MARKER};
use nirmata_daemon::{serve, DaemonState, DiagnosticsExportResponse};
use nirmata_model::MockModelClient;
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
            stdout: Vec::new(),
            stderr: Vec::new(),
            killed: false,
            sandbox_backend: self.name().to_string(),
        })
    }
}

#[tokio::test]
async fn diagnostics_export_requires_auth_and_redacts_all_secrets() {
    let tmp = TempDir::new().unwrap();
    let bot_dir = tmp.path().join("forge");
    let workspace = bot_dir.join("workspace");
    fs::create_dir_all(&workspace).unwrap();
    fs::create_dir_all(bot_dir.join("skills")).unwrap();
    fs::create_dir_all(bot_dir.join("memory")).unwrap();

    let ws_escaped = workspace.to_string_lossy().replace('\\', "\\\\");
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
enabled = ["file_read"]

[permissions]
profile = "workspace_writer"
allowed_paths = ["{ws_escaped}"]
"#
        ),
    )
    .unwrap();
    fs::write(bot_dir.join("SOUL.md"), "# Forge\n").unwrap();

    let daemon_token = "nirmata-diag-bearer-secret-998877";
    let openai_key = "sk-proj-supersecret-diag-key-123456";

    let state = Arc::new(
        DaemonState::new(
            Arc::new(PolicyEngine::new()),
            Arc::new(ToolRegistry::with_default_tools()),
            Arc::new(MockEnforcedSandbox),
            Arc::new(MockModelClient::new(vec![])),
        )
        .with_in_memory_provider_keys(),
    );
    state.set_auth_token(Some(daemon_token.to_string()));
    state
        .set_provider_key(ProviderKind::OpenAi, openai_key)
        .unwrap();
    state.load_bot_folder(&bot_dir, workspace).unwrap();

    // Inject an event containing both secrets into the bot's tape to prove diagnostics redacts it.
    {
        let bot_arc = state.get_bot("forge").unwrap();
        let mut bot = bot_arc.lock().unwrap();
        bot.tape
            .append(NewTapeEvent {
                bot_id: "forge".to_string(),
                model_digest: None,
                event_type: TapeEventType::ToolExecuted,
                payload: json!({
                    "note": format!("leaked {openai_key} and {daemon_token}")
                }),
                redacted_fields: Vec::new(),
                passport_sig: None,
            })
            .unwrap();
    }

    let (addr, handle) = serve(Arc::clone(&state), "127.0.0.1:0").await.unwrap();
    let base = format!("http://{addr}");
    let http = reqwest::Client::new();

    // Unauthenticated export must fail closed with 401.
    let unauth = http
        .post(format!("{base}/api/diagnostics/export"))
        .send()
        .await
        .unwrap();
    assert_eq!(unauth.status(), 401);

    // Authenticated export returns 200 and contains zero secret material.
    let res = http
        .post(format!("{base}/api/diagnostics/export"))
        .bearer_auth(daemon_token)
        .send()
        .await
        .unwrap();
    assert_eq!(res.status(), 200);
    let raw_body = res.text().await.unwrap();
    assert!(
        !raw_body.contains(daemon_token),
        "diagnostics bundle must never leak daemon bearer token"
    );
    assert!(
        !raw_body.contains(openai_key),
        "diagnostics bundle must never leak vault API keys"
    );
    assert!(
        raw_body.contains(REDACTION_MARKER),
        "expected redaction marker in sanitized diagnostics output"
    );

    let parsed: DiagnosticsExportResponse = serde_json::from_str(&raw_body).unwrap();
    assert!(parsed.auth_enabled);
    assert_eq!(parsed.bots.len(), 1);
    assert_eq!(parsed.bots[0].id, "forge");
    assert!(parsed.bots[0].tape_chain_valid);

    handle.abort();
    let _ = handle.await;
}
