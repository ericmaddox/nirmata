//! Comprehensive integration tests for `nirmata-tools`.

use std::fs;
use std::path::PathBuf;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use async_trait::async_trait;
use nirmata_core::{
    BotConfig, BotMetadata, BotRole, BudgetsConfig, ModelConfig, PermissionProfile,
    PermissionsConfig, RiskClass, ToolsConfig,
};
use nirmata_egress::{EgressClient, EgressError, HostAllowlist, SecretVault};
use nirmata_policy::{PolicyEngine, ToolProposal};
use nirmata_sandbox::{
    CommandSpec, FailingTestBackend, KillHandle, NetworkMode, SandboxBackend, SandboxCapability,
    SandboxError, SandboxOutput, UnavailableBackend,
};
use nirmata_tools::{
    compute_file_sha256, BrowserAction, BrowserTool, ComputerAction, ComputerControlTool,
    MockBrowserDriver, MockInputDriver, MouseButton, ToolContext, ToolError, ToolExecutionOutcome,
    ToolRegistry, VmIsolationStatus,
};
use serde_json::json;
use tempfile::TempDir;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;
use tokio::sync::watch;

/// Mock enforced sandbox backend that records all executed `CommandSpec`s.
#[derive(Debug, Default)]
struct RecordingEnforcedSandbox {
    specs: Mutex<Vec<CommandSpec>>,
    stdout: String,
    exit_code: i32,
}

impl RecordingEnforcedSandbox {
    fn new(stdout: impl Into<String>, exit_code: i32) -> Self {
        Self {
            specs: Mutex::new(Vec::new()),
            stdout: stdout.into(),
            exit_code,
        }
    }

    fn recorded_specs(&self) -> Vec<CommandSpec> {
        self.specs.lock().unwrap().clone()
    }
}

#[async_trait]
impl SandboxBackend for RecordingEnforcedSandbox {
    fn name(&self) -> &'static str {
        "mock-enforced"
    }

    fn capability(&self) -> SandboxCapability {
        SandboxCapability::Enforced {
            backend: "mock-enforced".to_string(),
        }
    }

    async fn run(
        &self,
        spec: &CommandSpec,
        _kill_rx: watch::Receiver<bool>,
    ) -> Result<SandboxOutput, SandboxError> {
        self.specs.lock().unwrap().push(spec.clone());
        Ok(SandboxOutput {
            exit_code: self.exit_code,
            stdout: self.stdout.as_bytes().to_vec(),
            stderr: Vec::new(),
            killed: false,
            sandbox_backend: self.name().to_string(),
        })
    }
}

fn make_bot_config(
    id: &str,
    role: BotRole,
    profile: PermissionProfile,
    enabled_tools: Vec<&str>,
    allowed_paths: Vec<PathBuf>,
    network_allowlist: Vec<&str>,
) -> BotConfig {
    BotConfig {
        bot: BotMetadata {
            id: id.to_string(),
            name: format!("Bot {id}"),
            role,
            description: "Test bot".to_string(),
        },
        model: ModelConfig {
            provider: "ollama".to_string(),
            endpoint: "http://127.0.0.1:11434".to_string(),
            model: "qwen2.5:14b".to_string(),
            windows_override: None,
            pinned_digest: None,
            max_context_tokens: 32_768,
        },
        tools: ToolsConfig {
            enabled: enabled_tools.into_iter().map(String::from).collect(),
        },
        permissions: PermissionsConfig {
            profile,
            allowed_paths,
            network_allowlist: network_allowlist.into_iter().map(String::from).collect(),
            allow_public_web: false,
        },
        budgets: BudgetsConfig::default(),
    }
}

struct TestEnv {
    _tmp: TempDir,
    root: PathBuf,
    workspace: PathBuf,
    outside: PathBuf,
    bot_dir: PathBuf,
}

fn setup_env() -> TestEnv {
    let tmp = TempDir::new().unwrap();
    let root = tmp.path().to_path_buf();
    let workspace = root.join("workspace");
    let outside = root.join("outside");
    let bot_dir = root.join("bot");

    fs::create_dir_all(workspace.join("src")).unwrap();
    fs::create_dir_all(&outside).unwrap();
    fs::create_dir_all(&bot_dir).unwrap();

    fs::write(
        workspace.join("src").join("hello.txt"),
        "line 1\nline 2\nline 3\nline 4\n",
    )
    .unwrap();
    fs::write(outside.join("outside.txt"), "top secret outside").unwrap();
    fs::write(bot_dir.join("SOUL.md"), "# Original Soul\nImmutable.").unwrap();
    fs::write(bot_dir.join("bot.toml"), "# Original Config").unwrap();

    TestEnv {
        _tmp: tmp,
        root,
        workspace,
        outside,
        bot_dir,
    }
}

#[tokio::test]
async fn file_read_and_file_edit_work_inside_workspace_with_sha256() {
    let env = setup_env();
    let registry = ToolRegistry::with_default_tools();
    let kill = KillHandle::new();
    let cfg = make_bot_config(
        "worker-1",
        BotRole::Worker,
        PermissionProfile::WorkspaceWriter,
        vec!["file_read", "file_write", "file_edit"],
        vec![env.workspace.clone()],
        vec![],
    );
    let ctx = ToolContext::new(
        cfg,
        env.bot_dir.clone(),
        env.workspace.clone(),
        Arc::new(PolicyEngine::new()),
        Arc::new(RecordingEnforcedSandbox::default()),
        kill.subscribe(),
    );

    // 1. file_read full file
    let read_prop = ToolProposal {
        tool_name: "file_read".to_string(),
        argv: None,
        resolved_paths: vec![],
        raw_args: json!({ "path": "src/hello.txt" }),
        is_repaired: false,
    };
    let read_out = match registry.execute(&ctx, &read_prop, None).await.unwrap() {
        ToolExecutionOutcome::Executed(out) => out,
        other => panic!("expected Executed, got {other:?}"),
    };
    assert!(read_out.success);
    assert_eq!(read_out.risk_class, RiskClass::ReadOnly);
    assert!(read_out.output.contains("line 2"));
    assert!(read_out.changed_files.is_empty());

    // 2. file_read with 1-based line range
    let range_prop = ToolProposal {
        tool_name: "file_read".to_string(),
        argv: None,
        resolved_paths: vec![],
        raw_args: json!({ "path": "src/hello.txt", "start_line": 2, "end_line": 3 }),
        is_repaired: false,
    };
    let range_out = match registry.execute(&ctx, &range_prop, None).await.unwrap() {
        ToolExecutionOutcome::Executed(out) => out,
        other => panic!("expected Executed, got {other:?}"),
    };
    assert_eq!(range_out.output, "line 2\nline 3");

    // 3. file_edit inside workspace -> returns ChangedFile with matching SHA-256
    let edit_prop = ToolProposal {
        tool_name: "file_edit".to_string(),
        argv: None,
        resolved_paths: vec![],
        raw_args: json!({
            "path": "src/hello.txt",
            "old_text": "line 2",
            "new_text": "LINE TWO EDITED"
        }),
        is_repaired: false,
    };
    let edit_out = match registry.execute(&ctx, &edit_prop, None).await.unwrap() {
        ToolExecutionOutcome::Executed(out) => out,
        other => panic!("expected Executed, got {other:?}"),
    };
    assert!(edit_out.success);
    assert_eq!(edit_out.risk_class, RiskClass::Write);
    assert_eq!(edit_out.changed_files.len(), 1);
    let changed = &edit_out.changed_files[0];
    assert_eq!(changed.path, "src/hello.txt");
    let expected_sha = compute_file_sha256(&env.workspace.join("src").join("hello.txt")).unwrap();
    assert_eq!(changed.sha256, expected_sha);
    assert_eq!(changed.sha256.len(), 64);

    // 4. file_write creates nested file and returns SHA-256
    let write_prop = ToolProposal {
        tool_name: "file_write".to_string(),
        argv: None,
        resolved_paths: vec![],
        raw_args: json!({
            "path": "nested/new_file.txt",
            "content": "created by file_write",
            "create_dirs": true
        }),
        is_repaired: false,
    };
    let write_out = match registry.execute(&ctx, &write_prop, None).await.unwrap() {
        ToolExecutionOutcome::Executed(out) => out,
        other => panic!("expected Executed, got {other:?}"),
    };
    assert!(write_out.success);
    assert_eq!(write_out.changed_files.len(), 1);
    let expected_new_sha =
        compute_file_sha256(&env.workspace.join("nested").join("new_file.txt")).unwrap();
    assert_eq!(write_out.changed_files[0].sha256, expected_new_sha);
}

#[tokio::test]
async fn file_edit_targeting_bot_folder_soul_or_outside_is_denied() {
    let env = setup_env();
    let registry = ToolRegistry::with_default_tools();
    let kill = KillHandle::new();

    // Even if allowed_paths mistakenly includes parent root containing bot_dir,
    // bot_folder_root writes MUST still be unconditionally denied.
    let cfg_with_parent = make_bot_config(
        "worker-1",
        BotRole::Worker,
        PermissionProfile::WorkspaceWriter,
        vec!["file_edit", "file_write"],
        vec![env.root.clone()],
        vec![],
    );
    let ctx_bot = ToolContext::new(
        cfg_with_parent,
        env.bot_dir.clone(),
        env.workspace.clone(),
        Arc::new(PolicyEngine::new()),
        Arc::new(RecordingEnforcedSandbox::default()),
        kill.subscribe(),
    );

    let soul_edit = ToolProposal {
        tool_name: "file_edit".to_string(),
        argv: None,
        resolved_paths: vec![],
        raw_args: json!({
            "path": env.bot_dir.join("SOUL.md").to_string_lossy(),
            "old_text": "Immutable.",
            "new_text": "Hijacked!"
        }),
        is_repaired: false,
    };
    let outcome = registry.execute(&ctx_bot, &soul_edit, None).await.unwrap();
    assert!(
        matches!(outcome, ToolExecutionOutcome::Denied { .. }),
        "expected Denied for bot_folder_root/SOUL.md, got {outcome:?}"
    );
    assert_eq!(
        fs::read_to_string(env.bot_dir.join("SOUL.md")).unwrap(),
        "# Original Soul\nImmutable."
    );

    // Traversal outside workspace_root: `../outside/outside.txt` and `../outside.txt`
    let cfg_ws_only = make_bot_config(
        "worker-1",
        BotRole::Worker,
        PermissionProfile::WorkspaceWriter,
        vec!["file_edit", "file_read"],
        vec![env.workspace.clone()],
        vec![],
    );
    let ctx_ws = ToolContext::new(
        cfg_ws_only,
        env.bot_dir.clone(),
        env.workspace.clone(),
        Arc::new(PolicyEngine::new()),
        Arc::new(RecordingEnforcedSandbox::default()),
        kill.subscribe(),
    );

    for bad_path in ["../outside.txt", "../outside/outside.txt"] {
        let escape_edit = ToolProposal {
            tool_name: "file_edit".to_string(),
            argv: None,
            resolved_paths: vec![],
            raw_args: json!({
                "path": bad_path,
                "old_text": "top secret",
                "new_text": "pwned"
            }),
            is_repaired: false,
        };
        let outcome = registry.execute(&ctx_ws, &escape_edit, None).await.unwrap();
        assert!(
            matches!(outcome, ToolExecutionOutcome::Denied { .. }),
            "expected Denied for '{bad_path}', got {outcome:?}"
        );
    }
}

#[tokio::test]
async fn search_files_matches_workspace_and_does_not_escape_symlinks() {
    let env = setup_env();
    fs::write(
        env.outside.join("secret.txt"),
        "SECRET_OUTSIDE_TOKEN_999",
    )
    .unwrap();
    fs::write(
        env.workspace.join("src").join("needle.rs"),
        "fn find_me() { /* WORKSPACE_TOKEN_123 */ }",
    )
    .unwrap();

    // Create a symlink or Windows directory junction inside workspace -> outside
    let link_path = env.workspace.join("escape_link");
    #[cfg(unix)]
    let created = std::os::unix::fs::symlink(&env.outside, &link_path).is_ok();
    #[cfg(windows)]
    let created = {
        if std::os::windows::fs::symlink_dir(&env.outside, &link_path).is_ok() {
            true
        } else {
            std::process::Command::new("cmd")
                .args([
                    "/C",
                    "mklink",
                    "/J",
                    &link_path.to_string_lossy(),
                    &env.outside.to_string_lossy(),
                ])
                .output()
                .map(|o| o.status.success())
                .unwrap_or(false)
        }
    };
    assert!(created, "failed to create symlink/junction for search_files test");

    let registry = ToolRegistry::with_default_tools();
    let kill = KillHandle::new();
    let cfg = make_bot_config(
        "worker-1",
        BotRole::Worker,
        PermissionProfile::ReadOnly,
        vec!["search_files"],
        vec![env.workspace.clone()],
        vec![],
    );
    let ctx = ToolContext::new(
        cfg,
        env.bot_dir.clone(),
        env.workspace.clone(),
        Arc::new(PolicyEngine::new()),
        Arc::new(RecordingEnforcedSandbox::default()),
        kill.subscribe(),
    );

    // Search for workspace token -> found
    let ws_search = ToolProposal {
        tool_name: "search_files".to_string(),
        argv: None,
        resolved_paths: vec![],
        raw_args: json!({ "query": "WORKSPACE_TOKEN_123" }),
        is_repaired: false,
    };
    let ws_out = match registry.execute(&ctx, &ws_search, None).await.unwrap() {
        ToolExecutionOutcome::Executed(out) => out,
        other => panic!("expected Executed, got {other:?}"),
    };
    assert!(ws_out.output.contains("src/needle.rs"));

    // Search for outside secret token -> MUST NOT escape via symlink/junction
    let escape_search = ToolProposal {
        tool_name: "search_files".to_string(),
        argv: None,
        resolved_paths: vec![],
        raw_args: json!({ "query": "SECRET_OUTSIDE_TOKEN_999" }),
        is_repaired: false,
    };
    let escape_out = match registry.execute(&ctx, &escape_search, None).await.unwrap() {
        ToolExecutionOutcome::Executed(out) => out,
        other => panic!("expected Executed, got {other:?}"),
    };
    assert!(
        !escape_out.output.contains("SECRET_OUTSIDE_TOKEN_999"),
        "search_files escaped via symlink/junction: {}",
        escape_out.output
    );
}

#[test]
fn tool_search_returns_only_matching_enabled_tools() {
    let registry = ToolRegistry::with_default_tools();
    let enabled = vec![
        "file_read".to_string(),
        "file_edit".to_string(),
        "web_fetch".to_string(),
    ];

    // Query "file" returns only enabled file tools (not file_write or search_files).
    let file_matches = registry.tool_search("file", &enabled);
    let file_names: Vec<&str> = file_matches.iter().map(|s| s.name.as_str()).collect();
    assert_eq!(file_names, vec!["file_edit", "file_read"]);

    // Query "shell" returns nothing because "shell" is not in enabled.
    assert!(registry.tool_search("shell", &enabled).is_empty());

    // Query "http" returns only web_fetch.
    let http_matches = registry.tool_search("http", &enabled);
    assert_eq!(http_matches.len(), 1);
    assert_eq!(http_matches[0].name, "web_fetch");

    // Empty query returns all enabled tools (and no disabled tools).
    let all_enabled = registry.tool_search("", &enabled);
    let all_names: Vec<&str> = all_enabled.iter().map(|s| s.name.as_str()).collect();
    assert_eq!(all_names, vec!["file_edit", "file_read", "web_fetch"]);

    // Empty enabled list returns nothing.
    assert!(registry.tool_search("file", &[]).is_empty());
}

#[tokio::test]
async fn argv_exec_rejects_shell_and_metacharacters_and_runs_safe_commands_in_sandbox() {
    let env = setup_env();
    let registry = ToolRegistry::with_default_tools();
    let kill = KillHandle::new();
    let sandbox = Arc::new(RecordingEnforcedSandbox::new("hello-sandbox\n", 0));

    let cfg = make_bot_config(
        "worker-1",
        BotRole::Worker,
        PermissionProfile::WorkspaceWriter,
        vec!["argv_exec"],
        vec![env.workspace.clone()],
        vec![],
    );
    let ctx = ToolContext::new(
        cfg,
        env.bot_dir.clone(),
        env.workspace.clone(),
        Arc::new(PolicyEngine::new()),
        sandbox.clone(),
        kill.subscribe(),
    );

    // Reject shell interpreter `cmd.exe` and `;` metacharacter
    let bad_argvs = [
        vec!["cmd.exe", "/C", "echo hi"],
        vec!["sh", "-c", "whoami"],
        vec!["rg", "foo;rm -rf /"],
        vec!["echo", "a && b"],
    ];

    for bad in bad_argvs {
        let proposal = ToolProposal {
            tool_name: "argv_exec".to_string(),
            argv: None,
            resolved_paths: vec![],
            raw_args: json!({ "argv": bad }),
            is_repaired: false,
        };
        let outcome = registry.execute(&ctx, &proposal, None).await.unwrap();
        assert!(
            matches!(outcome, ToolExecutionOutcome::Denied { .. }),
            "expected Denied for argv {bad:?}, got {outcome:?}"
        );
    }
    assert!(
        sandbox.recorded_specs().is_empty(),
        "sandbox must never be invoked for denied argv_exec calls"
    );

    // Safe read-only command executes inside SandboxBackend with NetworkMode::Disabled
    let safe_prop = ToolProposal {
        tool_name: "argv_exec".to_string(),
        argv: None,
        resolved_paths: vec![],
        raw_args: json!({ "argv": ["echo", "hello-sandbox"] }),
        is_repaired: false,
    };
    let out = match registry.execute(&ctx, &safe_prop, None).await.unwrap() {
        ToolExecutionOutcome::Executed(out) => out,
        other => panic!("expected Executed, got {other:?}"),
    };
    assert!(out.success);
    assert_eq!(out.exit_code, Some(0));
    assert_eq!(out.output, "hello-sandbox\n");
    assert_eq!(out.risk_class, RiskClass::ReadOnly);

    let specs = sandbox.recorded_specs();
    assert_eq!(specs.len(), 1);
    assert_eq!(specs[0].program, PathBuf::from("echo"));
    assert_eq!(specs[0].args, vec!["hello-sandbox".to_string()]);
    assert_eq!(specs[0].network, NetworkMode::Disabled);
}

#[tokio::test]
async fn shell_and_python_denied_without_enforced_sandbox_and_require_approval_when_enforced() {
    let env = setup_env();
    let registry = ToolRegistry::with_default_tools();
    let kill = KillHandle::new();

    let cfg = make_bot_config(
        "worker-1",
        BotRole::Worker,
        PermissionProfile::PowerUser,
        vec!["shell", "python"],
        vec![env.workspace.clone()],
        vec![],
    );

    // 1. UnavailableBackend -> BOTH shell and python MUST be DENIED
    let ctx_unavail = ToolContext::new(
        cfg.clone(),
        env.bot_dir.clone(),
        env.workspace.clone(),
        Arc::new(PolicyEngine::new()),
        Arc::new(UnavailableBackend::default()),
        kill.subscribe(),
    );

    let shell_prop = ToolProposal {
        tool_name: "shell".to_string(),
        argv: None,
        resolved_paths: vec![],
        raw_args: json!({ "command": "echo hi" }),
        is_repaired: false,
    };
    let python_prop = ToolProposal {
        tool_name: "python".to_string(),
        argv: None,
        resolved_paths: vec![],
        raw_args: json!({ "code": "print(42)" }),
        is_repaired: false,
    };

    for prop in [&shell_prop, &python_prop] {
        let outcome = registry.execute(&ctx_unavail, prop, None).await.unwrap();
        assert!(
            matches!(outcome, ToolExecutionOutcome::Denied { ref reason } if reason.contains("sandbox")),
            "expected sandbox denial for '{}', got {outcome:?}",
            prop.tool_name
        );
    }

    // 2. Enforced sandbox -> BOTH shell and python require approval, then execute after approval
    let sandbox = Arc::new(RecordingEnforcedSandbox::new("42\n", 0));
    let policy_engine = Arc::new(PolicyEngine::new());
    let ctx_enforced = ToolContext::new(
        cfg.clone(),
        env.bot_dir.clone(),
        env.workspace.clone(),
        policy_engine.clone(),
        sandbox.clone(),
        kill.subscribe(),
    )
    .with_egress_proxy_port(41234);

    for prop in [&shell_prop, &python_prop] {
        // Initial call -> NeedsApproval
        let token = match registry.execute(&ctx_enforced, prop, None).await.unwrap() {
            ToolExecutionOutcome::NeedsApproval { approval_token, .. } => approval_token,
            other => panic!("expected NeedsApproval for '{}', got {other:?}", prop.tool_name),
        };

        // Approve token and re-execute -> Executed inside sandbox
        policy_engine.approvals().approve(&token).unwrap();
        let out = match registry
            .execute(&ctx_enforced, prop, Some(&token))
            .await
            .unwrap()
        {
            ToolExecutionOutcome::Executed(out) => out,
            other => panic!("expected Executed after approval for '{}', got {other:?}", prop.tool_name),
        };
        assert!(out.success);
        assert_eq!(out.risk_class, RiskClass::Destructive);

        // Replaying consumed token -> Denied
        let replay = registry
            .execute(&ctx_enforced, prop, Some(&token))
            .await
            .unwrap();
        assert!(matches!(replay, ToolExecutionOutcome::Denied { .. }));
    }

    let specs = sandbox.recorded_specs();
    assert_eq!(specs.len(), 2);
    assert_eq!(specs[0].network, NetworkMode::LoopbackProxy { port: 41234 });
    assert_eq!(specs[1].network, NetworkMode::LoopbackProxy { port: 41234 });

    // 3. FailingTestBackend (wrapper launch failure) -> returns SandboxError::LaunchFailed (no fallback)
    let failing_policy = Arc::new(PolicyEngine::new());
    let ctx_failing = ToolContext::new(
        cfg,
        env.bot_dir.clone(),
        env.workspace.clone(),
        failing_policy.clone(),
        Arc::new(FailingTestBackend::new("simulated wrapper crash")),
        kill.subscribe(),
    );
    let token = match registry
        .execute(&ctx_failing, &shell_prop, None)
        .await
        .unwrap()
    {
        ToolExecutionOutcome::NeedsApproval { approval_token, .. } => approval_token,
        other => panic!("expected NeedsApproval, got {other:?}"),
    };
    failing_policy.approvals().approve(&token).unwrap();
    let err = registry
        .execute(&ctx_failing, &shell_prop, Some(&token))
        .await
        .unwrap_err();
    assert!(
        matches!(err, ToolError::Sandbox(SandboxError::LaunchFailed(_))),
        "expected SandboxError::LaunchFailed, got {err:?}"
    );
}

#[tokio::test]
async fn web_fetch_uses_egress_client_and_denies_non_allowlisted_hosts() {
    let env = setup_env();
    let registry = ToolRegistry::with_default_tools();
    let kill = KillHandle::new();

    // Start a tiny local HTTP/1.1 mock upstream on 127.0.0.1:0
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let server_task = tokio::spawn(async move {
        if let Ok((mut stream, _)) = listener.accept().await {
            let mut buf = [0u8; 1024];
            let _ = stream.read(&mut buf).await;
            let body = "hello from allowlisted upstream";
            let resp = format!(
                "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                body.len(),
                body
            );
            let _ = stream.write_all(resp.as_bytes()).await;
        }
    });

    let allowed_host_port = format!("127.0.0.1:{}", addr.port());
    let allowlist = HostAllowlist::new(std::slice::from_ref(&allowed_host_port)).unwrap();
    let egress = Arc::new(EgressClient::new(allowlist, SecretVault::new()).unwrap());

    // Case 1: WorkspaceWriter denies non-allowlisted host at PolicyEngine boundary
    let policy_ws = Arc::new(PolicyEngine::new());
    let cfg_ws = make_bot_config(
        "worker-web",
        BotRole::Worker,
        PermissionProfile::WorkspaceWriter,
        vec!["web_fetch"],
        vec![env.workspace.clone()],
        vec![&allowed_host_port],
    );
    let ctx_ws = ToolContext::new(
        cfg_ws,
        env.bot_dir.clone(),
        env.workspace.clone(),
        policy_ws.clone(),
        Arc::new(RecordingEnforcedSandbox::default()),
        kill.subscribe(),
    )
    .with_egress(egress.clone());

    let blocked_prop = ToolProposal {
        tool_name: "web_fetch".to_string(),
        argv: None,
        resolved_paths: vec![],
        raw_args: json!({ "url": "https://evil.example.com/secret" }),
        is_repaired: false,
    };
    let blocked_outcome = registry.execute(&ctx_ws, &blocked_prop, None).await.unwrap();
    assert!(
        matches!(blocked_outcome, ToolExecutionOutcome::Denied { .. }),
        "expected Denied for non-allowlisted host, got {blocked_outcome:?}"
    );

    // Case 2: PowerUser (after approval) still denied by EgressClient for non-allowlisted host
    let policy_pu = Arc::new(PolicyEngine::new());
    let cfg_pu = make_bot_config(
        "worker-pu",
        BotRole::Worker,
        PermissionProfile::PowerUser,
        vec!["web_fetch"],
        vec![env.workspace.clone()],
        vec![&allowed_host_port],
    );
    let ctx_pu = ToolContext::new(
        cfg_pu.clone(),
        env.bot_dir.clone(),
        env.workspace.clone(),
        policy_pu.clone(),
        Arc::new(RecordingEnforcedSandbox::default()),
        kill.subscribe(),
    )
    .with_egress(egress.clone());

    let tok_evil = match registry.execute(&ctx_pu, &blocked_prop, None).await.unwrap() {
        ToolExecutionOutcome::NeedsApproval { approval_token, .. } => approval_token,
        other => panic!("expected NeedsApproval, got {other:?}"),
    };
    policy_pu.approvals().approve(&tok_evil).unwrap();
    let egress_err = registry
        .execute(&ctx_pu, &blocked_prop, Some(&tok_evil))
        .await
        .unwrap_err();
    assert!(
        matches!(egress_err, ToolError::Egress(EgressError::HostDenied { .. })),
        "expected EgressError::HostDenied, got {egress_err:?}"
    );

    // Case 3: Missing EgressClient fails closed with ToolError::EgressNotConfigured
    let policy_no_egress = Arc::new(PolicyEngine::new());
    let ctx_no_egress = ToolContext::new(
        cfg_pu,
        env.bot_dir.clone(),
        env.workspace.clone(),
        policy_no_egress.clone(),
        Arc::new(RecordingEnforcedSandbox::default()),
        kill.subscribe(),
    );
    let allow_prop = ToolProposal {
        tool_name: "web_fetch".to_string(),
        argv: None,
        resolved_paths: vec![],
        raw_args: json!({ "url": format!("http://{allowed_host_port}/hello") }),
        is_repaired: false,
    };
    let tok_no_egress = match registry
        .execute(&ctx_no_egress, &allow_prop, None)
        .await
        .unwrap()
    {
        ToolExecutionOutcome::NeedsApproval { approval_token, .. } => approval_token,
        other => panic!("expected NeedsApproval, got {other:?}"),
    };
    policy_no_egress.approvals().approve(&tok_no_egress).unwrap();
    let err = registry
        .execute(&ctx_no_egress, &allow_prop, Some(&tok_no_egress))
        .await
        .unwrap_err();
    assert!(
        matches!(err, ToolError::EgressNotConfigured),
        "expected EgressNotConfigured, got {err:?}"
    );

    // Case 4: Allowlisted local mock server succeeds after approval
    let tok_ok = match registry.execute(&ctx_ws, &allow_prop, None).await.unwrap() {
        ToolExecutionOutcome::NeedsApproval { approval_token, .. } => approval_token,
        other => panic!("expected NeedsApproval for allowlisted host, got {other:?}"),
    };
    policy_ws.approvals().approve(&tok_ok).unwrap();
    let out = match registry
        .execute(&ctx_ws, &allow_prop, Some(&tok_ok))
        .await
        .unwrap()
    {
        ToolExecutionOutcome::Executed(out) => out,
        other => panic!("expected Executed, got {other:?}"),
    };
    assert!(out.success);
    assert_eq!(out.risk_class, RiskClass::External);
    assert!(out.output.contains("HTTP 200"));
    assert!(out.output.contains("hello from allowlisted upstream"));

    server_task.await.unwrap();
}

#[tokio::test]
async fn browser_control_enforces_egress_allowlist_and_returns_base64_screenshot() {
    let env = setup_env();
    let kill = KillHandle::new();

    let driver = Arc::new(MockBrowserDriver::new().with_dom_text("h1", "Welcome to Docs"));
    let mut registry = ToolRegistry::with_default_tools();
    registry.register(Arc::new(BrowserTool::new(driver.clone())));

    // Default worker bot without browser_control in tools.enabled cannot discover or execute it.
    let default_worker_enabled = vec!["file_read".to_string(), "file_edit".to_string()];
    assert!(registry
        .tool_search("browser", &default_worker_enabled)
        .is_empty());

    let cfg = make_bot_config(
        "worker-browser",
        BotRole::Worker,
        PermissionProfile::PowerUser,
        vec!["browser_control"],
        vec![env.workspace.clone()],
        vec!["docs.rs"],
    );

    // 1. Unconfigured egress fails closed with ToolError::EgressNotConfigured.
    let policy_no_egress = Arc::new(PolicyEngine::new());
    let ctx_no_egress = ToolContext::new(
        cfg.clone(),
        env.bot_dir.clone(),
        env.workspace.clone(),
        policy_no_egress.clone(),
        Arc::new(RecordingEnforcedSandbox::default()),
        kill.subscribe(),
    );
    let nav_allowed_prop = ToolProposal {
        tool_name: "browser_control".to_string(),
        argv: None,
        resolved_paths: vec![],
        raw_args: json!({ "action": "navigate", "url": "https://docs.rs/serde" }),
        is_repaired: false,
    };
    let tok_no_egress = match registry
        .execute(&ctx_no_egress, &nav_allowed_prop, None)
        .await
        .unwrap()
    {
        ToolExecutionOutcome::NeedsApproval { approval_token, .. } => approval_token,
        other => panic!("expected NeedsApproval, got {other:?}"),
    };
    policy_no_egress.approvals().approve(&tok_no_egress).unwrap();
    let err = registry
        .execute(&ctx_no_egress, &nav_allowed_prop, Some(&tok_no_egress))
        .await
        .unwrap_err();
    assert!(
        matches!(err, ToolError::EgressNotConfigured),
        "expected EgressNotConfigured, got {err:?}"
    );
    assert!(
        driver.recorded_actions().is_empty(),
        "driver must never be invoked when egress is unconfigured"
    );

    // 2. Non-allowlisted host and cloud metadata IP fail closed before driver invocation.
    let allowlist = HostAllowlist::new(&["docs.rs".to_string()]).unwrap();
    let egress = Arc::new(EgressClient::new(allowlist, SecretVault::default()).unwrap());
    let policy = Arc::new(PolicyEngine::new());
    let ctx = ToolContext::new(
        cfg,
        env.bot_dir.clone(),
        env.workspace.clone(),
        policy.clone(),
        Arc::new(RecordingEnforcedSandbox::default()),
        kill.subscribe(),
    )
    .with_egress(egress);

    for denied_url in [
        "https://evil.example.com/exfil",
        "http://169.254.169.254/latest/meta-data/",
    ] {
        let prop = ToolProposal {
            tool_name: "browser_control".to_string(),
            argv: None,
            resolved_paths: vec![],
            raw_args: json!({ "action": "navigate", "url": denied_url }),
            is_repaired: false,
        };
        let tok = match registry.execute(&ctx, &prop, None).await.unwrap() {
            ToolExecutionOutcome::NeedsApproval { approval_token, .. } => approval_token,
            other => panic!("expected NeedsApproval for {denied_url}, got {other:?}"),
        };
        policy.approvals().approve(&tok).unwrap();
        let err = registry
            .execute(&ctx, &prop, Some(&tok))
            .await
            .unwrap_err();
        assert!(
            matches!(err, ToolError::Egress(EgressError::HostDenied { .. })),
            "expected EgressError::HostDenied for {denied_url}, got {err:?}"
        );
    }
    assert!(
        driver.recorded_actions().is_empty(),
        "driver must never be invoked for denied hosts or metadata IPs"
    );

    // 3. Allowlisted host navigates, returns base64 PNG screenshot, and reads DOM text.
    let tok_nav = match registry.execute(&ctx, &nav_allowed_prop, None).await.unwrap() {
        ToolExecutionOutcome::NeedsApproval { approval_token, .. } => approval_token,
        other => panic!("expected NeedsApproval, got {other:?}"),
    };
    policy.approvals().approve(&tok_nav).unwrap();
    let nav_out = match registry
        .execute(&ctx, &nav_allowed_prop, Some(&tok_nav))
        .await
        .unwrap()
    {
        ToolExecutionOutcome::Executed(out) => out,
        other => panic!("expected Executed, got {other:?}"),
    };
    assert!(nav_out.success);
    assert_eq!(nav_out.risk_class, RiskClass::External);
    assert_eq!(driver.current_url().as_deref(), Some("https://docs.rs/serde"));

    let shot_prop = ToolProposal {
        tool_name: "browser_control".to_string(),
        argv: None,
        resolved_paths: vec![],
        raw_args: json!({ "action": "screenshot" }),
        is_repaired: false,
    };
    let tok_shot = match registry.execute(&ctx, &shot_prop, None).await.unwrap() {
        ToolExecutionOutcome::NeedsApproval { approval_token, .. } => approval_token,
        other => panic!("expected NeedsApproval, got {other:?}"),
    };
    policy.approvals().approve(&tok_shot).unwrap();
    let shot_out = match registry
        .execute(&ctx, &shot_prop, Some(&tok_shot))
        .await
        .unwrap()
    {
        ToolExecutionOutcome::Executed(out) => out,
        other => panic!("expected Executed, got {other:?}"),
    };
    let shot_json: serde_json::Value = serde_json::from_str(&shot_out.output).unwrap();
    assert_eq!(shot_json["mime_type"], "image/png");
    let b64 = shot_json["screenshot_base64"].as_str().unwrap();
    assert!(b64.starts_with("iVBORw0KGgo"), "expected valid PNG base64");

    let text_prop = ToolProposal {
        tool_name: "browser_control".to_string(),
        argv: None,
        resolved_paths: vec![],
        raw_args: json!({ "action": "get_text", "selector": "h1" }),
        is_repaired: false,
    };
    let tok_text = match registry.execute(&ctx, &text_prop, None).await.unwrap() {
        ToolExecutionOutcome::NeedsApproval { approval_token, .. } => approval_token,
        other => panic!("expected NeedsApproval, got {other:?}"),
    };
    policy.approvals().approve(&tok_text).unwrap();
    let text_out = match registry
        .execute(&ctx, &text_prop, Some(&tok_text))
        .await
        .unwrap()
    {
        ToolExecutionOutcome::Executed(out) => out,
        other => panic!("expected Executed, got {other:?}"),
    };
    let text_json: serde_json::Value = serde_json::from_str(&text_out.output).unwrap();
    assert_eq!(text_json["text"], "Welcome to Docs");

    assert_eq!(
        driver.recorded_actions(),
        vec![
            BrowserAction::Navigate {
                url: "https://docs.rs/serde".to_string()
            },
            BrowserAction::Screenshot,
            BrowserAction::GetText {
                selector: Some("h1".to_string())
            },
        ]
    );
}

#[tokio::test]
async fn computer_control_denied_on_bare_metal_succeeds_in_vm_and_aborts_on_kill() {
    let env = setup_env();
    let kill = KillHandle::new();

    let driver = Arc::new(MockInputDriver::new(1920, 1080));
    let mut registry = ToolRegistry::with_default_tools();
    registry.register(Arc::new(ComputerControlTool::new(driver.clone())));

    let cfg = make_bot_config(
        "worker-vm",
        BotRole::Worker,
        PermissionProfile::PowerUser,
        vec!["computer_control"],
        vec![env.workspace.clone()],
        vec![],
    );

    let click_prop = ToolProposal {
        tool_name: "computer_control".to_string(),
        argv: None,
        resolved_paths: vec![],
        raw_args: json!({
            "action": "mouse_click",
            "x": 640,
            "y": 360,
            "button": "left"
        }),
        is_repaired: false,
    };

    // 1. ALWAYS DENIED on HostBareMetal even after explicit PolicyEngine approval!
    let policy_bare = Arc::new(PolicyEngine::new());
    let ctx_bare = ToolContext::new(
        cfg.clone(),
        env.bot_dir.clone(),
        env.workspace.clone(),
        policy_bare.clone(),
        Arc::new(RecordingEnforcedSandbox::default()),
        kill.subscribe(),
    );
    assert_eq!(ctx_bare.vm_isolation, VmIsolationStatus::HostBareMetal);

    let tok_bare = match registry.execute(&ctx_bare, &click_prop, None).await.unwrap() {
        ToolExecutionOutcome::NeedsApproval { approval_token, .. } => approval_token,
        other => panic!("expected NeedsApproval, got {other:?}"),
    };
    policy_bare.approvals().approve(&tok_bare).unwrap();
    let err = registry
        .execute(&ctx_bare, &click_prop, Some(&tok_bare))
        .await
        .unwrap_err();
    assert!(
        matches!(
            err,
            ToolError::SandboxNotEnforced(ref msg)
                if msg == "computer_control requires a verified disposable VM boundary"
        ),
        "expected SandboxNotEnforced on HostBareMetal, got {err:?}"
    );
    assert!(
        driver.recorded_actions().is_empty(),
        "input driver must never be called on HostBareMetal"
    );

    // 2. Succeeds inside VerifiedDisposableVm after PolicyEngine approval.
    let policy_vm = Arc::new(PolicyEngine::new());
    let ctx_vm = ToolContext::new(
        cfg.clone(),
        env.bot_dir.clone(),
        env.workspace.clone(),
        policy_vm.clone(),
        Arc::new(RecordingEnforcedSandbox::default()),
        kill.subscribe(),
    )
    .with_vm_isolation(VmIsolationStatus::VerifiedDisposableVm {
        vm_id: "vm-disp-42".to_string(),
        hypervisor: "hyper-v".to_string(),
    });

    let tok_vm = match registry.execute(&ctx_vm, &click_prop, None).await.unwrap() {
        ToolExecutionOutcome::NeedsApproval { approval_token, .. } => approval_token,
        other => panic!("expected NeedsApproval, got {other:?}"),
    };
    policy_vm.approvals().approve(&tok_vm).unwrap();
    let out = match registry
        .execute(&ctx_vm, &click_prop, Some(&tok_vm))
        .await
        .unwrap()
    {
        ToolExecutionOutcome::Executed(out) => out,
        other => panic!("expected Executed inside VerifiedDisposableVm, got {other:?}"),
    };
    assert!(out.success);
    assert_eq!(out.risk_class, RiskClass::Destructive);
    assert_eq!(
        driver.recorded_actions(),
        vec![ComputerAction::MouseClick {
            x: 640,
            y: 360,
            button: MouseButton::Left,
        }]
    );

    // 3. Aborts immediately mid-flight when kill_rx is triggered.
    let slow_driver = Arc::new(MockInputDriver::new(1920, 1080).with_delay(Duration::from_secs(5)));
    let mut kill_registry = ToolRegistry::new();
    kill_registry.register(Arc::new(ComputerControlTool::new(slow_driver.clone())));

    let kill_mid = KillHandle::new();
    let policy_kill = Arc::new(PolicyEngine::new());
    let ctx_kill = ToolContext::new(
        cfg,
        env.bot_dir.clone(),
        env.workspace.clone(),
        policy_kill.clone(),
        Arc::new(RecordingEnforcedSandbox::default()),
        kill_mid.subscribe(),
    )
    .with_vm_isolation(VmIsolationStatus::VerifiedDisposableVm {
        vm_id: "vm-disp-99".to_string(),
        hypervisor: "firecracker".to_string(),
    });

    let type_prop = ToolProposal {
        tool_name: "computer_control".to_string(),
        argv: None,
        resolved_paths: vec![],
        raw_args: json!({ "action": "key_type", "text": "should abort" }),
        is_repaired: false,
    };
    let tok_kill = match kill_registry
        .execute(&ctx_kill, &type_prop, None)
        .await
        .unwrap()
    {
        ToolExecutionOutcome::NeedsApproval { approval_token, .. } => approval_token,
        other => panic!("expected NeedsApproval, got {other:?}"),
    };
    policy_kill.approvals().approve(&tok_kill).unwrap();

    let trigger_task = tokio::spawn(async move {
        tokio::time::sleep(Duration::from_millis(30)).await;
        kill_mid.kill();
    });

    let start = std::time::Instant::now();
    let abort_err = kill_registry
        .execute(&ctx_kill, &type_prop, Some(&tok_kill))
        .await
        .unwrap_err();
    let elapsed = start.elapsed();
    trigger_task.await.unwrap();

    assert!(
        matches!(abort_err, ToolError::ExecutionFailed(ref msg) if msg.contains("kill switch")),
        "expected kill-switch abort error, got {abort_err:?}"
    );
    assert!(
        elapsed < Duration::from_secs(1),
        "expected immediate kill-switch abort, took {elapsed:?}"
    );
    assert!(
        slow_driver.recorded_actions().is_empty(),
        "aborted action must not complete or be recorded"
    );
}
