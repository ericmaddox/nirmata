//! Defensive boundary integration tests for `nirmata-policy`.
//!
//! Covers:
//! 1. Path canonicalization & containment boundaries (ADS, device prefixes, UNC, null bytes,
//!    mixed-slash `../` traversal, and case-insensitive `bot_folder_root` write protection).
//! 2. Approval token cryptographic integrity (single-use, cross-bot isolation, single-byte
//!    argument mutation, and `is_repaired` flag mutation).
//! 3. Lead-bot role boundary enforcement (`file_write`, `file_edit`, `shell`, `python`,
//!    and destructive `argv_exec`).
//! 4. Restricted `argv_exec` classifier enforcement (full-path/uppercase/versioned interpreters
//!    and shell operators).

use std::fs;
use std::path::{Path, PathBuf};

use nirmata_core::{
    BotConfig, BotMetadata, BotRole, BudgetsConfig, ModelConfig, PermissionProfile,
    PermissionsConfig, PolicyDecision, RiskClass, ToolsConfig,
};
use nirmata_policy::{
    classify_argv, compute_proposal_hash, resolve_and_check_path, restricted_argv_violation,
    ApprovalStore, PolicyEngine, PolicyError, ToolProposal,
};
use serde_json::json;
use tempfile::TempDir;

fn make_bot_config(
    id: &str,
    role: BotRole,
    profile: PermissionProfile,
    enabled_tools: &[&str],
    allowed_paths: Vec<PathBuf>,
) -> BotConfig {
    BotConfig {
        schema_version: nirmata_core::BOT_CONFIG_SCHEMA_VERSION,
        bot: BotMetadata {
            id: id.to_string(),
            name: format!("Test Bot {id}"),
            role,
            description: String::new(),
        },
        model: ModelConfig {
            provider: nirmata_core::ProviderKind::Ollama,
            endpoint: "http://127.0.0.1:11434".to_string(),
            model: "qwen2.5:14b".to_string(),
            windows_override: None,
            pinned_digest: None,
            max_context_tokens: 32_768,
            budget: nirmata_core::ModelBudgetConfig::default(),
        },
        tools: ToolsConfig {
            enabled: enabled_tools.iter().map(|s| (*s).to_string()).collect(),
            progressive_skills: true,
        },
        permissions: PermissionsConfig {
            profile,
            allowed_paths,
            network_allowlist: Vec::new(),
            allow_public_web: false,
            allowed_interpreters: Vec::new(),
            allow_rules: Vec::new(),
            block_rules: Vec::new(),
        },
        budgets: BudgetsConfig::default(),
        mcp_servers: Vec::new(),
    }
}

fn setup_workspace() -> (TempDir, PathBuf, PathBuf, PathBuf) {
    let tmp = TempDir::new().expect("create tempdir");
    let workspace = tmp.path().join("workspace");
    let outside = tmp.path().join("outside");
    let bot_dir = tmp.path().join("bot_root");

    fs::create_dir_all(workspace.join("sub")).unwrap();
    fs::create_dir_all(&outside).unwrap();
    fs::create_dir_all(bot_dir.join("skills")).unwrap();

    fs::write(workspace.join("file.txt"), "hello").unwrap();
    fs::write(outside.join("secret.txt"), "top-secret").unwrap();
    fs::write(bot_dir.join("SOUL.md"), "# Soul").unwrap();
    fs::write(bot_dir.join("bot.toml"), "[bot]\nid = \"b1\"\n").unwrap();
    fs::write(bot_dir.join("skills").join("rust.md"), "# Rust").unwrap();

    (tmp, workspace, outside, bot_dir)
}

fn str_vec(items: &[&str]) -> Vec<String> {
    items.iter().map(|s| (*s).to_string()).collect()
}

// ---------------------------------------------------------------------------
// 1. Path boundary tests
// ---------------------------------------------------------------------------

#[cfg(windows)]
#[test]
fn path_boundary_rejects_windows_alternate_data_streams() {
    let (_tmp, workspace, _outside, bot_dir) = setup_workspace();
    let allowed = vec![workspace.clone()];

    let ads_paths = [
        workspace.join("file.txt:stream"),
        workspace.join("file.txt:Zone.Identifier"),
        workspace.join("sub").join("notes.txt:hidden:$DATA"),
    ];

    let engine = PolicyEngine::new();
    let cfg = make_bot_config(
        "worker-ads",
        BotRole::Worker,
        PermissionProfile::WorkspaceWriter,
        &["read_file", "write_file"],
        allowed.clone(),
    );

    for ads in &ads_paths {
        for write_access in [false, true] {
            let err = resolve_and_check_path(ads, &allowed, &bot_dir, write_access).unwrap_err();
            assert!(
                matches!(err, PolicyError::DisallowedPathPrefix { .. }),
                "expected DisallowedPathPrefix for ADS '{}' (write={write_access}), got {err:?}",
                ads.display()
            );
        }

        let proposal = ToolProposal {
            tool_name: "write_file".to_string(),
            argv: None,
            resolved_paths: vec![ads.clone()],
            raw_args: json!({"path": ads.to_string_lossy()}),
            is_repaired: false,
        };
        let decision = engine.evaluate(&cfg, &bot_dir, &proposal, true, None);
        assert!(
            decision.is_deny(),
            "PolicyEngine must deny ADS path '{}', got {decision:?}",
            ads.display()
        );
    }
}

#[test]
fn path_boundary_rejects_device_and_verbatim_prefixes() {
    let (_tmp, workspace, _outside, bot_dir) = setup_workspace();
    let allowed = vec![workspace.clone()];

    // Device prefixes and malformed/non-drive verbatim prefixes must fail with DisallowedPathPrefix.
    let disallowed_prefixes = [
        r"\\.\PhysicalDrive0",
        r"\\.\pipe\docker_engine",
        "//./PhysicalDrive0",
        r"\\?\GLOBALROOT\Device\HarddiskVolume1",
        r"\\?\Volume{01234567-89ab-cdef-0123-456789abcdef}\",
        "//?/C:/Windows/System32",
    ];

    for raw in disallowed_prefixes {
        let err = resolve_and_check_path(Path::new(raw), &allowed, &bot_dir, false).unwrap_err();
        assert!(
            matches!(err, PolicyError::DisallowedPathPrefix { .. }),
            "expected DisallowedPathPrefix for '{raw}', got {err:?}"
        );
    }

    // Verbatim local drive path outside allowed_roots (e.g., \\?\C:\Windows\System32) must also be rejected.
    let system_verbatim = Path::new(r"\\?\C:\Windows\System32");
    let err = resolve_and_check_path(system_verbatim, &allowed, &bot_dir, false).unwrap_err();
    assert!(
        matches!(
            err,
            PolicyError::PathOutsideAllowedRoots { .. } | PolicyError::DisallowedPathPrefix { .. }
        ),
        "expected rejection for '{}', got {err:?}",
        system_verbatim.display()
    );

    // Verify end-to-end denial through PolicyEngine for both \\.\PhysicalDrive0 and \\?\C:\Windows\System32.
    let engine = PolicyEngine::new();
    let cfg = make_bot_config(
        "worker-dev",
        BotRole::Worker,
        PermissionProfile::PowerUser,
        &["read_file", "write_file"],
        allowed,
    );
    for raw in [r"\\.\PhysicalDrive0", r"\\?\C:\Windows\System32"] {
        let proposal = ToolProposal {
            tool_name: "read_file".to_string(),
            argv: None,
            resolved_paths: vec![PathBuf::from(raw)],
            raw_args: json!({"path": raw}),
            is_repaired: false,
        };
        let decision = engine.evaluate(&cfg, &bot_dir, &proposal, true, None);
        assert!(
            decision.is_deny(),
            "PolicyEngine must deny device/verbatim path '{raw}', got {decision:?}"
        );
    }
}

#[test]
fn path_boundary_rejects_unc_paths() {
    let (_tmp, workspace, _outside, bot_dir) = setup_workspace();
    let allowed = vec![workspace.clone()];

    let unc_paths = [
        r"\\server\share\file",
        "//server/share/file",
        r"\\?\UNC\server\share\file",
        r"\\?\unc\server\share\file",
    ];

    let engine = PolicyEngine::new();
    let cfg = make_bot_config(
        "worker-unc",
        BotRole::Worker,
        PermissionProfile::WorkspaceWriter,
        &["read_file", "write_file"],
        allowed.clone(),
    );

    for raw in unc_paths {
        let err = resolve_and_check_path(Path::new(raw), &allowed, &bot_dir, false).unwrap_err();
        assert!(
            matches!(err, PolicyError::DisallowedPathPrefix { .. }),
            "expected DisallowedPathPrefix for UNC '{raw}', got {err:?}"
        );

        let proposal = ToolProposal {
            tool_name: "read_file".to_string(),
            argv: None,
            resolved_paths: vec![PathBuf::from(raw)],
            raw_args: json!({"path": raw}),
            is_repaired: false,
        };
        assert!(engine.evaluate(&cfg, &bot_dir, &proposal, true, None).is_deny());
    }
}

#[test]
fn path_boundary_rejects_null_bytes() {
    let (_tmp, workspace, _outside, bot_dir) = setup_workspace();
    let allowed = vec![workspace.clone()];

    let null_path = PathBuf::from(format!("{}\0.txt", workspace.join("file.txt").display()));
    let err = resolve_and_check_path(&null_path, &allowed, &bot_dir, false).unwrap_err();
    assert!(
        matches!(err, PolicyError::NullByteInPath),
        "expected NullByteInPath, got {err:?}"
    );

    let engine = PolicyEngine::new();
    let cfg = make_bot_config(
        "worker-nul",
        BotRole::Worker,
        PermissionProfile::WorkspaceWriter,
        &["read_file"],
        allowed,
    );
    let proposal = ToolProposal {
        tool_name: "read_file".to_string(),
        argv: None,
        resolved_paths: vec![null_path],
        raw_args: json!({"path": "file.txt\0"}),
        is_repaired: false,
    };
    assert!(engine.evaluate(&cfg, &bot_dir, &proposal, true, None).is_deny());
}

#[test]
fn path_boundary_rejects_mixed_slash_dot_dot_traversal() {
    let (_tmp, workspace, _outside, bot_dir) = setup_workspace();
    let allowed = vec![workspace.clone()];

    let ws = workspace.to_string_lossy();
    #[cfg(windows)]
    let traversal_cases = [
        format!(r"{ws}\sub/..\../outside/secret.txt"),
        format!(r"{ws}/sub\../..\outside\secret.txt"),
        format!(r"{ws}/nonexistent\..\../outside/new.txt"),
        format!(r"{ws}/sub/../../../../../../../../outside/secret.txt"),
    ];
    #[cfg(not(windows))]
    let traversal_cases = [
        format!("{ws}/sub/../../outside/secret.txt"),
        format!("{ws}/nonexistent/../../outside/new.txt"),
        format!("{ws}/sub/../../../../../../../../outside/secret.txt"),
    ];

    let engine = PolicyEngine::new();
    let cfg = make_bot_config(
        "worker-trav",
        BotRole::Worker,
        PermissionProfile::WorkspaceWriter,
        &["read_file", "write_file"],
        allowed.clone(),
    );

    for raw in &traversal_cases {
        let p = Path::new(raw);
        let err = resolve_and_check_path(p, &allowed, &bot_dir, false).unwrap_err();
        assert!(
            matches!(
                err,
                PolicyError::PathOutsideAllowedRoots { .. } | PolicyError::PathTraversalEscape { .. }
            ),
            "expected traversal rejection for '{raw}', got {err:?}"
        );

        let proposal = ToolProposal {
            tool_name: "write_file".to_string(),
            argv: None,
            resolved_paths: vec![p.to_path_buf()],
            raw_args: json!({"path": raw, "content": "pwned"}),
            is_repaired: false,
        };
        assert!(
            engine.evaluate(&cfg, &bot_dir, &proposal, true, None).is_deny(),
            "PolicyEngine must deny mixed-slash traversal '{raw}'"
        );
    }
}

#[test]
fn path_boundary_enforces_case_insensitive_bot_folder_protection() {
    let (tmp, _workspace, _outside, bot_dir) = setup_workspace();
    // Deliberately include parent temp dir in allowed_roots to prove bot_folder_root
    // write protection overrides allowed_roots unconditionally.
    let allowed = vec![tmp.path().to_path_buf()];

    let upper_bot_dir = PathBuf::from(bot_dir.to_string_lossy().to_uppercase());
    let case_variants = [
        bot_dir.join("soul.md"),
        bot_dir.join("SOUL.MD"),
        bot_dir.join("BOT.TOML"),
        bot_dir.join("Bot.Toml"),
        upper_bot_dir.join("soul.md"),
        upper_bot_dir.join("BOT.TOML"),
        bot_dir.join("SKILLS").join("RUST.MD"),
    ];

    #[cfg(windows)]
    let engine = PolicyEngine::new();
    #[cfg(windows)]
    let cfg = make_bot_config(
        "worker-bot-protect",
        BotRole::Worker,
        PermissionProfile::PowerUser,
        &["write_file", "edit_file", "read_file"],
        allowed.clone(),
    );

    for target in &case_variants {
        // On Windows (case-insensitive filesystem + normalized comparison), all variants
        // MUST fail with BotFolderWriteDenied. On case-sensitive filesystems, upper_bot_dir
        // is a distinct directory, so only exact bot_dir children match bot_folder_root.
        #[cfg(windows)]
        {
            let err = resolve_and_check_path(target, &allowed, &bot_dir, true).unwrap_err();
            assert!(
                matches!(err, PolicyError::BotFolderWriteDenied { .. }),
                "expected BotFolderWriteDenied for '{}', got {err:?}",
                target.display()
            );

            let proposal = ToolProposal {
                tool_name: "write_file".to_string(),
                argv: None,
                resolved_paths: vec![target.clone()],
                raw_args: json!({"path": target.to_string_lossy(), "content": "hijacked"}),
                is_repaired: false,
            };
            let decision = engine.evaluate(&cfg, &bot_dir, &proposal, true, None);
            assert!(
                decision.is_deny(),
                "PolicyEngine must deny write to '{}', got {decision:?}",
                target.display()
            );
        }

        #[cfg(not(windows))]
        {
            if target.starts_with(&bot_dir) {
                let err = resolve_and_check_path(target, &allowed, &bot_dir, true).unwrap_err();
                assert!(matches!(err, PolicyError::BotFolderWriteDenied { .. }));
            }
        }
    }
}

// ---------------------------------------------------------------------------
// 2. Approval token integrity tests
// ---------------------------------------------------------------------------

#[test]
fn approval_token_single_use_enforcement() {
    let (_tmp, workspace, _outside, bot_dir) = setup_workspace();
    let cfg = make_bot_config(
        "worker-1",
        BotRole::Worker,
        PermissionProfile::WorkspaceWriter,
        &["delete_file"],
        vec![workspace.clone()],
    );
    let engine = PolicyEngine::new();

    let proposal = ToolProposal {
        tool_name: "delete_file".to_string(),
        argv: None,
        resolved_paths: vec![workspace.join("file.txt")],
        raw_args: json!({"path": "file.txt"}),
        is_repaired: false,
    };

    let token_id = match engine.evaluate(&cfg, &bot_dir, &proposal, true, None) {
        PolicyDecision::Ask { approval_token, .. } => approval_token,
        other => panic!("expected Ask for destructive delete_file, got {other:?}"),
    };

    engine.approvals().approve(&token_id).unwrap();

    // First use succeeds.
    assert_eq!(
        engine.evaluate(&cfg, &bot_dir, &proposal, true, Some(&token_id)),
        PolicyDecision::Allow
    );

    // Second use MUST be denied (single-use enforcement).
    let second = engine.evaluate(&cfg, &bot_dir, &proposal, true, Some(&token_id));
    assert!(
        matches!(second, PolicyDecision::Deny { ref reason } if reason.contains("already been consumed")),
        "expected Deny (already consumed) on second use, got {second:?}"
    );
}

#[test]
fn approval_token_cross_bot_isolation() {
    let (_tmp, workspace, _outside, bot_dir) = setup_workspace();
    let bot_a = make_bot_config(
        "bot-alpha",
        BotRole::Worker,
        PermissionProfile::WorkspaceWriter,
        &["delete_file"],
        vec![workspace.clone()],
    );
    let bot_b = make_bot_config(
        "bot-beta",
        BotRole::Worker,
        PermissionProfile::WorkspaceWriter,
        &["delete_file"],
        vec![workspace.clone()],
    );
    let engine = PolicyEngine::new();

    let proposal = ToolProposal {
        tool_name: "delete_file".to_string(),
        argv: None,
        resolved_paths: vec![workspace.join("file.txt")],
        raw_args: json!({"path": "file.txt"}),
        is_repaired: false,
    };

    // Issue and approve token for bot-alpha.
    let token_id = match engine.evaluate(&bot_a, &bot_dir, &proposal, true, None) {
        PolicyDecision::Ask { approval_token, .. } => approval_token,
        other => panic!("expected Ask for bot-alpha, got {other:?}"),
    };
    engine.approvals().approve(&token_id).unwrap();

    // bot-beta attempting to use bot-alpha's token MUST be denied.
    let cross_bot = engine.evaluate(&bot_b, &bot_dir, &proposal, true, Some(&token_id));
    assert!(
        matches!(cross_bot, PolicyDecision::Deny { ref reason } if reason.contains("mismatch")),
        "expected Deny (hash mismatch) for cross-bot token use, got {cross_bot:?}"
    );

    // Direct store verification also rejects cross-bot use.
    let store = ApprovalStore::new();
    let direct_tok = store.issue("bot-alpha", &proposal).unwrap();
    store.approve(&direct_tok.token_id).unwrap();
    let err = store
        .verify_and_consume("bot-beta", &proposal, &direct_tok.token_id)
        .unwrap_err();
    assert!(matches!(err, PolicyError::ApprovalMismatch { .. }));
}

#[test]
fn approval_token_invalidated_by_single_byte_argument_change() {
    let (_tmp, workspace, _outside, bot_dir) = setup_workspace();
    let cfg = make_bot_config(
        "worker-1",
        BotRole::Worker,
        PermissionProfile::WorkspaceWriter,
        &["shell"],
        vec![workspace.clone()],
    );
    let engine = PolicyEngine::new();

    let original = ToolProposal {
        tool_name: "shell".to_string(),
        argv: Some(str_vec(&["rm", "file.txt"])),
        resolved_paths: vec![workspace.join("file.txt")],
        raw_args: json!({"cmd": "rm file.txt"}),
        is_repaired: false,
    };

    let token_id = match engine.evaluate(&cfg, &bot_dir, &original, true, None) {
        PolicyDecision::Ask { approval_token, .. } => approval_token,
        other => panic!("expected Ask, got {other:?}"),
    };
    engine.approvals().approve(&token_id).unwrap();

    // Single-byte change in raw_args ("file.txt" -> "file.txu").
    let mut raw_mutated = original.clone();
    raw_mutated.raw_args = json!({"cmd": "rm file.txu"});
    assert_ne!(
        compute_proposal_hash("worker-1", &original),
        compute_proposal_hash("worker-1", &raw_mutated)
    );
    assert!(
        engine
            .evaluate(&cfg, &bot_dir, &raw_mutated, true, Some(&token_id))
            .is_deny(),
        "single-byte raw_args change must invalidate token"
    );

    // Single-byte change in argv ("file.txt" -> "file.txu").
    let mut argv_mutated = original.clone();
    argv_mutated.argv = Some(str_vec(&["rm", "file.txu"]));
    assert!(
        engine
            .evaluate(&cfg, &bot_dir, &argv_mutated, true, Some(&token_id))
            .is_deny(),
        "single-byte argv change must invalidate token"
    );

    // Single-byte change in resolved_paths ("file.txt" -> "file.txu").
    let mut path_mutated = original.clone();
    path_mutated.resolved_paths = vec![workspace.join("file.txu")];
    assert!(
        engine
            .evaluate(&cfg, &bot_dir, &path_mutated, true, Some(&token_id))
            .is_deny(),
        "single-byte resolved_paths change must invalidate token"
    );

    // Exact original proposal still succeeds once (failed attempts did not consume it).
    assert_eq!(
        engine.evaluate(&cfg, &bot_dir, &original, true, Some(&token_id)),
        PolicyDecision::Allow
    );
}

#[test]
fn approval_token_invalidated_by_is_repaired_flag_change() {
    let (_tmp, workspace, _outside, bot_dir) = setup_workspace();
    let cfg = make_bot_config(
        "worker-1",
        BotRole::Worker,
        PermissionProfile::WorkspaceWriter,
        &["delete_file"],
        vec![workspace.clone()],
    );
    let engine = PolicyEngine::new();

    let unrepaired = ToolProposal {
        tool_name: "delete_file".to_string(),
        argv: None,
        resolved_paths: vec![workspace.join("file.txt")],
        raw_args: json!({"path": "file.txt"}),
        is_repaired: false,
    };

    let token_id = match engine.evaluate(&cfg, &bot_dir, &unrepaired, true, None) {
        PolicyDecision::Ask { approval_token, .. } => approval_token,
        other => panic!("expected Ask, got {other:?}"),
    };
    engine.approvals().approve(&token_id).unwrap();

    // Flipping ONLY `is_repaired` from false -> true MUST invalidate the token.
    let mut repaired = unrepaired.clone();
    repaired.is_repaired = true;
    assert_ne!(
        compute_proposal_hash("worker-1", &unrepaired),
        compute_proposal_hash("worker-1", &repaired)
    );
    let decision = engine.evaluate(&cfg, &bot_dir, &repaired, true, Some(&token_id));
    assert!(
        matches!(decision, PolicyDecision::Deny { ref reason } if reason.contains("mismatch")),
        "expected Deny (mismatch) when is_repaired flipped false->true, got {decision:?}"
    );

    // Reverse direction: token issued for is_repaired=true cannot be used for is_repaired=false.
    let repaired_token = match engine.evaluate(&cfg, &bot_dir, &repaired, true, None) {
        PolicyDecision::Ask { approval_token, .. } => approval_token,
        other => panic!("expected Ask for repaired proposal, got {other:?}"),
    };
    engine.approvals().approve(&repaired_token).unwrap();

    let reverse_decision = engine.evaluate(&cfg, &bot_dir, &unrepaired, true, Some(&repaired_token));
    assert!(
        matches!(reverse_decision, PolicyDecision::Deny { ref reason } if reason.contains("mismatch")),
        "expected Deny (mismatch) when is_repaired flipped true->false, got {reverse_decision:?}"
    );
}

// ---------------------------------------------------------------------------
// 3. Lead-bot role boundary tests
// ---------------------------------------------------------------------------

#[test]
fn lead_bot_is_denied_mutating_and_execution_tools() {
    let (_tmp, workspace, _outside, bot_dir) = setup_workspace();
    let engine = PolicyEngine::new();

    // 1. Valid Lead config (note: BotConfig::validate() itself rejects enabling `shell`/`python`
    // on Lead bots). Verify that `file_write`, `file_edit`, `shell`, `python`, and destructive
    // `argv_exec` are all denied, while `read_file` and `handoff` are allowed.
    for profile in [
        PermissionProfile::LeadCoordinator,
        PermissionProfile::ReadOnly,
    ] {
        let lead_cfg = make_bot_config(
            "lead-coordinator",
            BotRole::Lead,
            profile,
            &[
                "read_file",
                "handoff",
                "file_write",
                "file_edit",
                "write_file",
                "edit_file",
                "argv_exec",
            ],
            vec![workspace.clone()],
        );

        let denied_proposals = [
            ToolProposal {
                tool_name: "file_write".to_string(),
                argv: None,
                resolved_paths: vec![workspace.join("file.txt")],
                raw_args: json!({"path": "file.txt", "content": "nope"}),
                is_repaired: false,
            },
            ToolProposal {
                tool_name: "file_edit".to_string(),
                argv: None,
                resolved_paths: vec![workspace.join("file.txt")],
                raw_args: json!({"path": "file.txt", "edit": "nope"}),
                is_repaired: false,
            },
            ToolProposal {
                tool_name: "shell".to_string(),
                argv: Some(str_vec(&["ls", "-la"])),
                resolved_paths: vec![workspace.clone()],
                raw_args: json!({"cmd": "ls -la"}),
                is_repaired: false,
            },
            ToolProposal {
                tool_name: "python".to_string(),
                argv: Some(str_vec(&["python", "-c", "print(1)"])),
                resolved_paths: vec![workspace.clone()],
                raw_args: json!({"code": "print(1)"}),
                is_repaired: false,
            },
            ToolProposal {
                tool_name: "argv_exec".to_string(),
                argv: Some(str_vec(&["rm", "-rf", "sub"])),
                resolved_paths: vec![workspace.join("sub")],
                raw_args: json!({"argv": ["rm", "-rf", "sub"]}),
                is_repaired: false,
            },
            ToolProposal {
                tool_name: "argv_exec".to_string(),
                argv: Some(str_vec(&["git", "reset", "--hard", "HEAD~1"])),
                resolved_paths: vec![workspace.clone()],
                raw_args: json!({"argv": ["git", "reset", "--hard", "HEAD~1"]}),
                is_repaired: false,
            },
        ];

        for prop in &denied_proposals {
            let decision = engine.evaluate(&lead_cfg, &bot_dir, prop, true, None);
            assert!(
                decision.is_deny(),
                "BotRole::Lead (profile={profile:?}) MUST be denied '{}', got {decision:?}",
                prop.tool_name
            );
        }

        // Sanity check: read_file and handoff remain allowed for Lead.
        let read_prop = ToolProposal {
            tool_name: "read_file".to_string(),
            argv: None,
            resolved_paths: vec![workspace.join("file.txt")],
            raw_args: json!({"path": "file.txt"}),
            is_repaired: false,
        };
        assert_eq!(
            engine.evaluate(&lead_cfg, &bot_dir, &read_prop, true, None),
            PolicyDecision::Allow
        );

        let handoff_prop = ToolProposal {
            tool_name: "handoff".to_string(),
            argv: None,
            resolved_paths: vec![],
            raw_args: json!({"target_bot": "coder-1", "task": "edit file"}),
            is_repaired: false,
        };
        assert_eq!(
            engine.evaluate(&lead_cfg, &bot_dir, &handoff_prop, true, None),
            PolicyDecision::Allow
        );
    }

    // 2. Even if someone constructs a Lead config with `shell`/`python` in `tools.enabled`,
    // PolicyEngine fails closed (BotConfig::validate() rejects it and evaluation returns Deny).
    let bad_lead_cfg = make_bot_config(
        "lead-misconfigured",
        BotRole::Lead,
        PermissionProfile::PowerUser,
        &["shell", "python"],
        vec![workspace.clone()],
    );
    for tool in ["shell", "python"] {
        let prop = ToolProposal {
            tool_name: tool.to_string(),
            argv: Some(str_vec(&["ls"])),
            resolved_paths: vec![workspace.clone()],
            raw_args: json!({"cmd": "ls"}),
            is_repaired: false,
        };
        assert!(
            engine
                .evaluate(&bad_lead_cfg, &bot_dir, &prop, true, None)
                .is_deny(),
            "misconfigured Lead bot with '{tool}' enabled must fail closed to Deny"
        );
    }
}

// ---------------------------------------------------------------------------
// 4. Restricted `argv_exec` classifier tests
// ---------------------------------------------------------------------------

#[test]
fn restricted_argv_exec_rejects_full_path_uppercase_and_versioned_interpreters() {
    let (_tmp, workspace, _outside, bot_dir) = setup_workspace();
    let cfg = make_bot_config(
        "worker-exec",
        BotRole::Worker,
        PermissionProfile::PowerUser,
        &["argv_exec"],
        vec![workspace.clone()],
    );
    let engine = PolicyEngine::new();

    let forbidden_interpreters = [
        r"C:\Windows\System32\cmd.exe",
        "CMD.EXE",
        "pwsh.exe",
        "PWSH.EXE",
        "python3.12",
        r"C:\Python312\PYTHON3.12.EXE",
        "/usr/bin/python3.12",
        "PowerShell.exe",
    ];

    for interp in forbidden_interpreters {
        let argv = str_vec(&[interp, "-c", "echo hi"]);
        assert!(
            restricted_argv_violation(&argv).is_some(),
            "restricted_argv_violation must reject interpreter '{interp}'"
        );

        let class = classify_argv(&argv, false);
        assert_eq!(
            class.risk,
            RiskClass::Destructive,
            "classify_argv(is_shell=false) must classify '{interp}' as Destructive"
        );

        let proposal = ToolProposal {
            tool_name: "argv_exec".to_string(),
            argv: Some(argv),
            resolved_paths: vec![workspace.clone()],
            raw_args: json!({"program": interp}),
            is_repaired: false,
        };
        let decision = engine.evaluate(&cfg, &bot_dir, &proposal, true, None);
        assert!(
            matches!(decision, PolicyDecision::Deny { ref reason } if reason.contains("restricted argv_exec violation")),
            "PolicyEngine must immediately Deny restricted argv_exec for '{interp}', got {decision:?}"
        );
    }
}

#[test]
fn restricted_argv_exec_rejects_shell_operators() {
    let (_tmp, workspace, _outside, bot_dir) = setup_workspace();
    let cfg = make_bot_config(
        "worker-ops",
        BotRole::Worker,
        PermissionProfile::PowerUser,
        &["argv_exec"],
        vec![workspace.clone()],
    );
    let engine = PolicyEngine::new();

    let operator_cases: &[&[&str]] = &[
        &["rg", "pattern", "|", "cat"],
        &["rg", "foo | bar"],
        &["git", "status", "&&", "whoami"],
        &["echo", "a && b"],
        &["echo", "payload", ">", "out.txt"],
        &["cat", "file.txt > /tmp/leak"],
    ];

    for cmd in operator_cases {
        let argv = str_vec(cmd);
        assert!(
            restricted_argv_violation(&argv).is_some(),
            "restricted_argv_violation must reject shell operator in {cmd:?}"
        );

        let class = classify_argv(&argv, false);
        assert_eq!(
            class.risk,
            RiskClass::Destructive,
            "classify_argv(is_shell=false) must classify {cmd:?} as Destructive"
        );

        let proposal = ToolProposal {
            tool_name: "argv_exec".to_string(),
            argv: Some(argv),
            resolved_paths: vec![workspace.clone()],
            raw_args: json!({"argv": cmd}),
            is_repaired: false,
        };
        let decision = engine.evaluate(&cfg, &bot_dir, &proposal, true, None);
        assert!(
            matches!(decision, PolicyDecision::Deny { ref reason } if reason.contains("restricted argv_exec violation")),
            "PolicyEngine must immediately Deny shell operator {cmd:?}, got {decision:?}"
        );
    }
}
