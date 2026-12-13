//! Fail-closed, argument-aware policy engine.

use std::path::{Path, PathBuf};

use nirmata_core::{BotConfig, BotRole, PermissionProfile, PolicyDecision, RiskClass};

use crate::approval::{ApprovalStore, ToolProposal};
use crate::command::{classify_argv, restricted_argv_violation};
use crate::error::PolicyError;
use crate::path::resolve_and_check_path;

/// Fail-closed policy engine that evaluates proposed tool invocations against
/// bot configuration, path containment, command risk, sandbox status, and
/// single-use argument-bound human approvals.
#[derive(Debug, Default)]
pub struct PolicyEngine {
    approvals: ApprovalStore,
}

impl PolicyEngine {
    /// Creates a new [`PolicyEngine`] with an empty [`ApprovalStore`].
    #[must_use]
    pub fn new() -> Self {
        Self {
            approvals: ApprovalStore::new(),
        }
    }

    /// Creates a new [`PolicyEngine`] backed by the provided [`ApprovalStore`].
    #[must_use]
    pub fn with_approval_store(approvals: ApprovalStore) -> Self {
        Self { approvals }
    }

    /// Returns a reference to the underlying [`ApprovalStore`].
    #[must_use]
    pub fn approvals(&self) -> &ApprovalStore {
        &self.approvals
    }

    /// Evaluates a proposed tool invocation and returns a fail-closed [`PolicyDecision`].
    ///
    /// ANY internal or validation error encountered during evaluation unconditionally
    /// resolves to [`PolicyDecision::Deny`].
    #[must_use]
    pub fn evaluate(
        &self,
        bot_config: &BotConfig,
        bot_folder_root: &Path,
        proposal: &ToolProposal,
        sandbox_enforced: bool,
        approval_token: Option<&str>,
    ) -> PolicyDecision {
        self.evaluate_with_fault_injection(
            bot_config,
            bot_folder_root,
            proposal,
            sandbox_enforced,
            approval_token,
            None,
        )
    }

    /// Evaluates a proposed tool invocation with an optional injected [`PolicyError`],
    /// demonstrating and verifying fail-closed behavior at the public boundary.
    #[must_use]
    pub fn evaluate_with_fault_injection(
        &self,
        bot_config: &BotConfig,
        bot_folder_root: &Path,
        proposal: &ToolProposal,
        sandbox_enforced: bool,
        approval_token: Option<&str>,
        inject_fault: Option<PolicyError>,
    ) -> PolicyDecision {
        match self.evaluate_inner(
            bot_config,
            bot_folder_root,
            proposal,
            sandbox_enforced,
            approval_token,
            inject_fault,
        ) {
            Ok(decision) => decision,
            Err(err) => PolicyDecision::Deny {
                reason: format!("policy evaluation error (fail-closed): {err}"),
            },
        }
    }

    fn evaluate_inner(
        &self,
        bot_config: &BotConfig,
        bot_folder_root: &Path,
        proposal: &ToolProposal,
        sandbox_enforced: bool,
        approval_token: Option<&str>,
        inject_fault: Option<PolicyError>,
    ) -> Result<PolicyDecision, PolicyError> {
        if let Some(fault) = inject_fault {
            return Err(fault);
        }

        // 1. Validate bot configuration invariants (fail-closed on malformed config).
        bot_config
            .validate()
            .map_err(|e| PolicyError::InvalidToolProposal(format!("invalid bot config: {e}")))?;

        let tool_norm = proposal.tool_name.trim().to_ascii_lowercase();
        if tool_norm.is_empty() {
            return Err(PolicyError::InvalidToolProposal(
                "tool_name must not be empty".to_string(),
            ));
        }

        // 2. Enforce explicit tool allowlist (`bot_config.tools.enabled`).
        let tool_enabled = bot_config
            .tools
            .enabled
            .iter()
            .any(|t| t.trim().eq_ignore_ascii_case(&tool_norm));
        if !tool_enabled {
            return Ok(PolicyDecision::Deny {
                reason: format!(
                    "tool '{}' is not enabled in bot '{}' allowlist",
                    proposal.tool_name, bot_config.bot.id
                ),
            });
        }

        // 3. Enforce hard restrictions for `shell` and `python` execution tools.
        let is_shell_or_python = matches!(tool_norm.as_str(), "shell" | "python" | "python3");
        if is_shell_or_python {
            if bot_config.bot.role == BotRole::Lead {
                return Ok(PolicyDecision::Deny {
                    reason: format!(
                        "lead bot '{}' is strictly prohibited from using '{}' tool",
                        bot_config.bot.id, proposal.tool_name
                    ),
                });
            }
            if !sandbox_enforced {
                return Ok(PolicyDecision::Deny {
                    reason: format!(
                        "OS sandbox not enforced; '{}' execution denied (fail-closed)",
                        proposal.tool_name
                    ),
                });
            }
        }

        // 4. Determine effective RiskClass, write_access requirement, and restricted-argv checks.
        let (risk, write_access, classification_reason) =
            classify_tool_proposal(&tool_norm, proposal)?;

        // Restricted `argv_exec` mode immediately denies shell interpreters & metacharacters.
        if matches!(tool_norm.as_str(), "argv_exec" | "exec_argv" | "command") {
            let argv = proposal.argv.as_deref().unwrap_or(&[]);
            if let Some(violation) = restricted_argv_violation(argv) {
                return Ok(PolicyDecision::Deny {
                    reason: format!("restricted argv_exec violation: {violation}"),
                });
            }
        }

        // 5. Enforce path containment & unconditional bot-folder write protection.
        if is_path_mutating_tool(&tool_norm) && proposal.resolved_paths.is_empty() {
            return Ok(PolicyDecision::Deny {
                reason: format!(
                    "mutating tool '{}' must specify at least one target path",
                    proposal.tool_name
                ),
            });
        }

        let mut canonical_paths: Vec<PathBuf> = Vec::with_capacity(proposal.resolved_paths.len());
        for raw_path in &proposal.resolved_paths {
            let resolved = resolve_and_check_path(
                raw_path,
                &bot_config.permissions.allowed_paths,
                bot_folder_root,
                write_access,
            )?;
            canonical_paths.push(resolved);
        }

        // Build canonicalized proposal for cryptographic approval binding.
        let mut canonical_proposal = proposal.clone();
        canonical_proposal.resolved_paths = canonical_paths;

        // 6. Enforce Lead bot role restrictions: read-only + handoff dispatch only.
        if bot_config.bot.role == BotRole::Lead && risk != RiskClass::ReadOnly {
            return Ok(PolicyDecision::Deny {
                reason: format!(
                    "lead bot '{}' is denied {:?} tool '{}' (read-only and handoff only)",
                    bot_config.bot.id, risk, proposal.tool_name
                ),
            });
        }

        // 7. Evaluate PermissionProfile x RiskClass matrix.
        enum BaseOutcome {
            Allow,
            Ask(String),
            Deny(String),
        }

        let base_outcome = match bot_config.permissions.profile {
            PermissionProfile::ReadOnly => match risk {
                RiskClass::ReadOnly => BaseOutcome::Allow,
                other => BaseOutcome::Deny(format!(
                    "profile 'read_only' denies {other:?} action ({classification_reason})"
                )),
            },
            PermissionProfile::LeadCoordinator => match risk {
                RiskClass::ReadOnly => BaseOutcome::Allow,
                other => BaseOutcome::Deny(format!(
                    "profile 'lead_coordinator' denies {other:?} action ({classification_reason})"
                )),
            },
            PermissionProfile::WorkspaceWriter => match risk {
                RiskClass::ReadOnly | RiskClass::Write => BaseOutcome::Allow,
                RiskClass::Destructive => BaseOutcome::Ask(format!(
                    "destructive action requires human approval: {classification_reason}"
                )),
                RiskClass::External => {
                    let target_host = extract_target_host(&canonical_proposal);
                    match target_host {
                        Some(ref host)
                            if is_host_allowed(host, &bot_config.permissions.network_allowlist) =>
                        {
                            BaseOutcome::Ask(format!(
                                "external access to allowlisted host '{host}' requires human approval"
                            ))
                        }
                        Some(host) => BaseOutcome::Deny(format!(
                            "external host '{host}' is not in network_allowlist"
                        )),
                        None => BaseOutcome::Deny(
                            "external action without verifiable allowlisted host is denied (fail-closed)"
                                .to_string(),
                        ),
                    }
                }
            },
            PermissionProfile::PowerUser => match risk {
                RiskClass::ReadOnly | RiskClass::Write => BaseOutcome::Allow,
                RiskClass::Destructive => BaseOutcome::Ask(format!(
                    "destructive action requires human approval: {classification_reason}"
                )),
                RiskClass::External => BaseOutcome::Ask(format!(
                    "external action requires human approval: {classification_reason}"
                )),
            },
        };

        // 8. Handle Deny immediately (repaired calls or approval tokens can NEVER override Deny).
        let ask_reason = match base_outcome {
            BaseOutcome::Deny(reason) => return Ok(PolicyDecision::Deny { reason }),
            BaseOutcome::Ask(reason) => Some(reason),
            BaseOutcome::Allow => {
                // Repaired tool calls ALWAYS re-trigger approval so a human verifies the
                // post-repair arguments before execution.
                if canonical_proposal.is_repaired {
                    Some(format!(
                        "repaired tool call '{}' requires re-approval of modified arguments",
                        proposal.tool_name
                    ))
                } else {
                    None
                }
            }
        };

        // 9. If approval is required, verify single-use token or issue a new one.
        if let Some(reason) = ask_reason {
            if let Some(token_id) = approval_token {
                match self.approvals.verify_and_consume(
                    &bot_config.bot.id,
                    &canonical_proposal,
                    token_id,
                ) {
                    Ok(()) => return Ok(PolicyDecision::Allow),
                    Err(err) => {
                        return Ok(PolicyDecision::Deny {
                            reason: format!("approval verification failed: {err}"),
                        });
                    }
                }
            }

            let token = self
                .approvals
                .issue(&bot_config.bot.id, &canonical_proposal)?;
            return Ok(PolicyDecision::Ask {
                approval_token: token.token_id,
                reason,
            });
        }

        Ok(PolicyDecision::Allow)
    }
}

/// Returns `true` if the tool is a filesystem-mutating tool that requires explicit target paths.
fn is_path_mutating_tool(tool_norm: &str) -> bool {
    matches!(
        tool_norm,
        "write_file"
            | "file_write"
            | "edit_file"
            | "file_edit"
            | "create_file"
            | "patch_file"
            | "apply_patch"
            | "mkdir"
            | "delete_file"
            | "remove_file"
    )
}

/// Classifies a tool proposal into `(RiskClass, write_access, reason)`.
fn classify_tool_proposal(
    tool_norm: &str,
    proposal: &ToolProposal,
) -> Result<(RiskClass, bool, String), PolicyError> {
    match tool_norm {
        "read_file" | "file_read" | "list_dir" | "search_files" | "grep" | "rg" | "glob" | "stat"
        | "handoff" | "dispatch_handoff" | "memory_read" | "tool_search" | "git_status"
        | "git_diff" | "git_log" => Ok((
            RiskClass::ReadOnly,
            false,
            format!("read-only tool '{tool_norm}'"),
        )),

        "write_file" | "file_write" | "edit_file" | "file_edit" | "create_file" | "patch_file"
        | "apply_patch" | "mkdir" => Ok((
            RiskClass::Write,
            true,
            format!("workspace write tool '{tool_norm}'"),
        )),

        "delete_file" | "remove_file" | "rm" => Ok((
            RiskClass::Destructive,
            true,
            format!("destructive file tool '{tool_norm}'"),
        )),

        "http_request" | "http_get" | "http_post" | "fetch" | "web_fetch" | "curl"
        | "network" => Ok((
            RiskClass::External,
            false,
            format!("external network tool '{tool_norm}'"),
        )),

        "shell" | "python" | "python3" => {
            let argv = proposal.argv.as_deref().ok_or_else(|| {
                PolicyError::InvalidToolProposal(format!(
                    "execution tool '{tool_norm}' requires non-empty argv"
                ))
            })?;
            let class = classify_argv(argv, true);
            let write_access = class.risk != RiskClass::ReadOnly;
            Ok((class.risk, write_access, class.reason))
        }

        "argv_exec" | "exec_argv" | "command" => {
            let argv = proposal.argv.as_deref().ok_or_else(|| {
                PolicyError::InvalidToolProposal(format!(
                    "restricted execution tool '{tool_norm}' requires non-empty argv"
                ))
            })?;
            let class = classify_argv(argv, false);
            let write_access = class.risk != RiskClass::ReadOnly;
            Ok((class.risk, write_access, class.reason))
        }

        // Unknown tool -> fail closed as Destructive + write_access.
        other => Ok((
            RiskClass::Destructive,
            true,
            format!("unrecognized tool '{other}' classified as destructive (fail-closed)"),
        )),
    }
}

/// Extracts a target `host[:port]` from `proposal.raw_args` (`host` or `url`) or `proposal.argv`.
fn extract_target_host(proposal: &ToolProposal) -> Option<String> {
    if let Some(obj) = proposal.raw_args.as_object() {
        if let Some(host) = obj.get("host").and_then(|v| v.as_str()) {
            let trimmed = host.trim();
            if !trimmed.is_empty() {
                return Some(trimmed.to_ascii_lowercase());
            }
        }
        if let Some(url) = obj.get("url").and_then(|v| v.as_str()) {
            if let Some(h) = parse_host_from_url(url) {
                return Some(h);
            }
        }
    }

    if let Some(argv) = &proposal.argv {
        for arg in argv {
            if let Some(h) = parse_host_from_url(arg) {
                return Some(h);
            }
        }
    }

    None
}

/// Extracts `host[:port]` from an `http://` or `https://` URL string.
fn parse_host_from_url(raw: &str) -> Option<String> {
    let trimmed = raw.trim();
    let rest = trimmed
        .strip_prefix("https://")
        .or_else(|| trimmed.strip_prefix("http://"))?;
    let authority = rest.split(['/', '?', '#']).next()?;
    let host_port = authority.rsplit('@').next()?;
    if host_port.is_empty() {
        return None;
    }
    Some(host_port.to_ascii_lowercase())
}

/// Checks whether `target` (`host` or `host:port`, already lowercased) matches an entry
/// in `network_allowlist`.
fn is_host_allowed(target: &str, allowlist: &[String]) -> bool {
    let target_host_only = target.split(':').next().unwrap_or(target);
    for entry in allowlist {
        let entry_lower = entry.trim().to_ascii_lowercase();
        if entry_lower.is_empty() {
            continue;
        }
        if entry_lower.contains(':') {
            // Allowlist entry pins a specific port -> require exact host:port match.
            if target == entry_lower {
                return true;
            }
        } else if target == entry_lower || target_host_only == entry_lower {
            return true;
        }
    }
    false
}

#[cfg(test)]
mod tests {
    use super::*;
    use nirmata_core::{
        BotMetadata, BudgetsConfig, ModelConfig, PermissionsConfig, ToolsConfig,
    };
    use serde_json::json;
    use std::fs;
    use tempfile::TempDir;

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
                description: String::new(),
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
            },
            budgets: BudgetsConfig::default(),
        }
    }

    fn setup_dirs() -> (TempDir, PathBuf, PathBuf) {
        let tmp = TempDir::new().unwrap();
        let workspace = tmp.path().join("workspace");
        let bot_dir = tmp.path().join("bot");
        fs::create_dir_all(&workspace).unwrap();
        fs::create_dir_all(&bot_dir).unwrap();
        fs::write(workspace.join("main.rs"), "fn main() {}").unwrap();
        fs::write(bot_dir.join("SOUL.md"), "# Soul").unwrap();
        fs::write(bot_dir.join("bot.toml"), "# Config").unwrap();
        (tmp, workspace, bot_dir)
    }

    #[test]
    fn absent_tool_in_enabled_list_is_denied() {
        let (_tmp, workspace, bot_dir) = setup_dirs();
        let cfg = make_bot_config(
            "w1",
            BotRole::Worker,
            PermissionProfile::WorkspaceWriter,
            vec!["read_file"],
            vec![workspace.clone()],
            vec![],
        );
        let engine = PolicyEngine::new();
        let proposal = ToolProposal {
            tool_name: "write_file".to_string(),
            argv: None,
            resolved_paths: vec![workspace.join("main.rs")],
            raw_args: json!({"path": "main.rs"}),
            is_repaired: false,
        };
        let decision = engine.evaluate(&cfg, &bot_dir, &proposal, true, None);
        assert!(decision.is_deny());
    }

    #[test]
    fn shell_and_python_without_sandbox_are_denied() {
        let (_tmp, workspace, bot_dir) = setup_dirs();
        let cfg = make_bot_config(
            "w1",
            BotRole::Worker,
            PermissionProfile::PowerUser,
            vec!["shell", "python"],
            vec![workspace.clone()],
            vec![],
        );
        let engine = PolicyEngine::new();

        for tool in ["shell", "python"] {
            let proposal = ToolProposal {
                tool_name: tool.to_string(),
                argv: Some(vec!["ls".to_string()]),
                resolved_paths: vec![workspace.clone()],
                raw_args: json!({"cmd": "ls"}),
                is_repaired: false,
            };
            let decision = engine.evaluate(&cfg, &bot_dir, &proposal, false, None);
            assert!(
                matches!(decision, PolicyDecision::Deny { ref reason } if reason.contains("OS sandbox not enforced")),
                "expected sandbox denial for {tool}, got {decision:?}"
            );
        }

        // With sandbox enforced, read-only `ls` under shell is allowed for PowerUser.
        let proposal = ToolProposal {
            tool_name: "shell".to_string(),
            argv: Some(vec!["ls".to_string()]),
            resolved_paths: vec![workspace],
            raw_args: json!({"cmd": "ls"}),
            is_repaired: false,
        };
        assert_eq!(
            engine.evaluate(&cfg, &bot_dir, &proposal, true, None),
            PolicyDecision::Allow
        );
    }

    #[test]
    fn lead_bot_denied_write_and_destructive_allowed_readonly_and_handoff() {
        let (_tmp, workspace, bot_dir) = setup_dirs();
        let cfg = make_bot_config(
            "lead-1",
            BotRole::Lead,
            PermissionProfile::LeadCoordinator,
            vec!["read_file", "handoff", "write_file", "delete_file"],
            vec![workspace.clone()],
            vec![],
        );
        let engine = PolicyEngine::new();

        // Read-only allowed
        let read_prop = ToolProposal {
            tool_name: "read_file".to_string(),
            argv: None,
            resolved_paths: vec![workspace.join("main.rs")],
            raw_args: json!({"path": "main.rs"}),
            is_repaired: false,
        };
        assert_eq!(
            engine.evaluate(&cfg, &bot_dir, &read_prop, true, None),
            PolicyDecision::Allow
        );

        // Handoff allowed
        let handoff_prop = ToolProposal {
            tool_name: "handoff".to_string(),
            argv: None,
            resolved_paths: vec![],
            raw_args: json!({"target_bot": "coder-1", "task": "implement feature"}),
            is_repaired: false,
        };
        assert_eq!(
            engine.evaluate(&cfg, &bot_dir, &handoff_prop, true, None),
            PolicyDecision::Allow
        );

        // Write denied
        let write_prop = ToolProposal {
            tool_name: "write_file".to_string(),
            argv: None,
            resolved_paths: vec![workspace.join("main.rs")],
            raw_args: json!({"path": "main.rs", "content": "x"}),
            is_repaired: false,
        };
        assert!(engine.evaluate(&cfg, &bot_dir, &write_prop, true, None).is_deny());

        // Destructive denied
        let del_prop = ToolProposal {
            tool_name: "delete_file".to_string(),
            argv: None,
            resolved_paths: vec![workspace.join("main.rs")],
            raw_args: json!({"path": "main.rs"}),
            is_repaired: false,
        };
        assert!(engine.evaluate(&cfg, &bot_dir, &del_prop, true, None).is_deny());
    }

    #[test]
    fn bot_folder_write_protection_enforced_through_engine() {
        let (tmp, _workspace, bot_dir) = setup_dirs();
        // Even if allowed_paths mistakenly includes tmp root containing bot_dir!
        let cfg = make_bot_config(
            "w1",
            BotRole::Worker,
            PermissionProfile::WorkspaceWriter,
            vec!["write_file", "edit_file"],
            vec![tmp.path().to_path_buf()],
            vec![],
        );
        let engine = PolicyEngine::new();

        for protected in [bot_dir.join("SOUL.md"), bot_dir.join("bot.toml")] {
            let proposal = ToolProposal {
                tool_name: "edit_file".to_string(),
                argv: None,
                resolved_paths: vec![protected],
                raw_args: json!({"content": "hijacked"}),
                is_repaired: false,
            };
            let decision = engine.evaluate(&cfg, &bot_dir, &proposal, true, None);
            assert!(
                decision.is_deny(),
                "expected Deny for bot folder write, got {decision:?}"
            );
        }
    }

    #[test]
    fn destructive_action_requires_approval_and_mutated_args_invalidate_token() {
        let (_tmp, workspace, bot_dir) = setup_dirs();
        let cfg = make_bot_config(
            "w1",
            BotRole::Worker,
            PermissionProfile::WorkspaceWriter,
            vec!["shell"],
            vec![workspace.clone()],
            vec![],
        );
        let engine = PolicyEngine::new();

        let original = ToolProposal {
            tool_name: "shell".to_string(),
            argv: Some(vec!["rm".to_string(), "temp.txt".to_string()]),
            resolved_paths: vec![workspace.join("temp.txt")],
            raw_args: json!({"cmd": "rm temp.txt"}),
            is_repaired: false,
        };

        // 1. Initial evaluation -> Ask with token
        let token_id = match engine.evaluate(&cfg, &bot_dir, &original, true, None) {
            PolicyDecision::Ask { approval_token, .. } => approval_token,
            other => panic!("expected Ask, got {other:?}"),
        };

        // 2. Approve token
        engine.approvals().approve(&token_id).unwrap();

        // 3. Mutated argument with approved token -> MUST DENY!
        let mut mutated = original.clone();
        mutated.argv = Some(vec!["rm".to_string(), "-rf".to_string(), "src".to_string()]);
        let mutated_decision = engine.evaluate(&cfg, &bot_dir, &mutated, true, Some(&token_id));
        assert!(
            mutated_decision.is_deny(),
            "expected Deny on mutated argv, got {mutated_decision:?}"
        );

        // 4. Exact original proposal with approved token -> Allow (and consumes token)
        assert_eq!(
            engine.evaluate(&cfg, &bot_dir, &original, true, Some(&token_id)),
            PolicyDecision::Allow
        );

        // 5. Replaying the same single-use token -> Deny
        assert!(
            engine
                .evaluate(&cfg, &bot_dir, &original, true, Some(&token_id))
                .is_deny()
        );
    }

    #[test]
    fn repaired_tool_call_retriggers_approval_and_rejects_old_token() {
        let (_tmp, workspace, bot_dir) = setup_dirs();
        let cfg = make_bot_config(
            "w1",
            BotRole::Worker,
            PermissionProfile::WorkspaceWriter,
            vec!["write_file"],
            vec![workspace.clone()],
            vec![],
        );
        let engine = PolicyEngine::new();

        // Unrepaired write_file inside workspace is normally Allow for WorkspaceWriter.
        let unrepaired = ToolProposal {
            tool_name: "write_file".to_string(),
            argv: None,
            resolved_paths: vec![workspace.join("main.rs")],
            raw_args: json!({"path": "main.rs", "content": "fn main() {}"}),
            is_repaired: false,
        };
        assert_eq!(
            engine.evaluate(&cfg, &bot_dir, &unrepaired, true, None),
            PolicyDecision::Allow
        );

        // Repaired tool call MUST re-trigger Ask!
        let repaired = ToolProposal {
            tool_name: "write_file".to_string(),
            argv: None,
            resolved_paths: vec![workspace.join("main.rs")],
            raw_args: json!({"path": "main.rs", "content": "fn main() { println!(\"repaired\"); }"}),
            is_repaired: true,
        };
        let new_token = match engine.evaluate(&cfg, &bot_dir, &repaired, true, None) {
            PolicyDecision::Ask { approval_token, .. } => approval_token,
            other => panic!("expected Ask for repaired tool call, got {other:?}"),
        };

        // Approving the new token allows the exact repaired call.
        engine.approvals().approve(&new_token).unwrap();
        assert_eq!(
            engine.evaluate(&cfg, &bot_dir, &repaired, true, Some(&new_token)),
            PolicyDecision::Allow
        );
    }

    #[test]
    fn workspace_writer_external_checks_network_allowlist() {
        let (_tmp, workspace, bot_dir) = setup_dirs();
        let cfg = make_bot_config(
            "w1",
            BotRole::Worker,
            PermissionProfile::WorkspaceWriter,
            vec!["http_get"],
            vec![workspace],
            vec!["docs.rs", "crates.io:443"],
        );
        let engine = PolicyEngine::new();

        // Allowlisted host -> Ask
        let allowed_req = ToolProposal {
            tool_name: "http_get".to_string(),
            argv: None,
            resolved_paths: vec![],
            raw_args: json!({"url": "https://docs.rs/serde/latest"}),
            is_repaired: false,
        };
        assert!(engine.evaluate(&cfg, &bot_dir, &allowed_req, true, None).is_ask());

        // Non-allowlisted host -> Deny
        let denied_req = ToolProposal {
            tool_name: "http_get".to_string(),
            argv: None,
            resolved_paths: vec![],
            raw_args: json!({"url": "https://evil.example.com/exfil"}),
            is_repaired: false,
        };
        assert!(engine.evaluate(&cfg, &bot_dir, &denied_req, true, None).is_deny());
    }

    #[test]
    fn profile_matrix_readonly_denies_write_and_external() {
        let (_tmp, workspace, bot_dir) = setup_dirs();
        let cfg = make_bot_config(
            "ro-1",
            BotRole::Worker,
            PermissionProfile::ReadOnly,
            vec!["read_file", "write_file", "http_get"],
            vec![workspace.clone()],
            vec!["docs.rs"],
        );
        let engine = PolicyEngine::new();

        let read_p = ToolProposal {
            tool_name: "read_file".to_string(),
            argv: None,
            resolved_paths: vec![workspace.join("main.rs")],
            raw_args: json!({}),
            is_repaired: false,
        };
        assert_eq!(
            engine.evaluate(&cfg, &bot_dir, &read_p, true, None),
            PolicyDecision::Allow
        );

        let write_p = ToolProposal {
            tool_name: "write_file".to_string(),
            argv: None,
            resolved_paths: vec![workspace.join("main.rs")],
            raw_args: json!({}),
            is_repaired: false,
        };
        assert!(engine.evaluate(&cfg, &bot_dir, &write_p, true, None).is_deny());

        let ext_p = ToolProposal {
            tool_name: "http_get".to_string(),
            argv: None,
            resolved_paths: vec![],
            raw_args: json!({"url": "https://docs.rs"}),
            is_repaired: false,
        };
        assert!(engine.evaluate(&cfg, &bot_dir, &ext_p, true, None).is_deny());
    }

    #[test]
    fn fail_closed_on_injected_internal_error() {
        let (_tmp, workspace, bot_dir) = setup_dirs();
        let cfg = make_bot_config(
            "w1",
            BotRole::Worker,
            PermissionProfile::WorkspaceWriter,
            vec!["read_file"],
            vec![workspace.clone()],
            vec![],
        );
        let engine = PolicyEngine::new();
        let read_p = ToolProposal {
            tool_name: "read_file".to_string(),
            argv: None,
            resolved_paths: vec![workspace.join("main.rs")],
            raw_args: json!({}),
            is_repaired: false,
        };

        let decision = engine.evaluate_with_fault_injection(
            &cfg,
            &bot_dir,
            &read_p,
            true,
            None,
            Some(PolicyError::InternalError("simulated fault".to_string())),
        );
        assert!(
            matches!(decision, PolicyDecision::Deny { ref reason } if reason.contains("fail-closed")),
            "expected fail-closed Deny on fault injection, got {decision:?}"
        );
    }
}
