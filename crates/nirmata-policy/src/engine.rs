//! Fail-closed, argument-aware policy engine.

use std::path::{Path, PathBuf};

use nirmata_core::{BotConfig, BotRole, PermissionProfile, PolicyDecision, RiskClass};

use crate::approval::{ApprovalStore, ToolProposal};
use crate::command::{classify_argv, restricted_argv_violation};
use crate::error::PolicyError;
use crate::path::resolve_and_check_path;

/// Additional runtime evaluation context passed to [`PolicyEngine::evaluate_with_context`].
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct PolicyContext {
    /// Whether the OS sandbox is actively enforced for subprocess execution.
    pub sandbox_enforced: bool,
    /// Whether the current bot session has been tainted by untrusted external data.
    pub session_tainted: bool,
}

impl PolicyContext {
    /// Creates a [`PolicyContext`] with the given `sandbox_enforced` status and
    /// `session_tainted = false`.
    #[must_use]
    pub fn new(sandbox_enforced: bool) -> Self {
        Self {
            sandbox_enforced,
            session_tainted: false,
        }
    }

    /// Sets whether the current session is tainted by untrusted external data.
    #[must_use]
    pub fn with_session_tainted(mut self, tainted: bool) -> Self {
        self.session_tainted = tainted;
        self
    }
}

/// Fail-closed policy engine that evaluates proposed tool invocations against
/// bot configuration, path containment, command risk, sandbox status, session taint,
/// and single-use argument-bound human approvals.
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
        self.evaluate_with_context(
            bot_config,
            bot_folder_root,
            proposal,
            PolicyContext::new(sandbox_enforced),
            approval_token,
        )
    }

    /// Evaluates a proposed tool invocation with an explicit [`PolicyContext`] (including
    /// session taint state) and returns a fail-closed [`PolicyDecision`].
    #[must_use]
    pub fn evaluate_with_context(
        &self,
        bot_config: &BotConfig,
        bot_folder_root: &Path,
        proposal: &ToolProposal,
        ctx: PolicyContext,
        approval_token: Option<&str>,
    ) -> PolicyDecision {
        match self.evaluate_inner(
            bot_config,
            bot_folder_root,
            proposal,
            ctx,
            approval_token,
            None,
        ) {
            Ok(decision) => decision,
            Err(err) => PolicyDecision::Deny {
                reason: format!("policy evaluation error (fail-closed): {err}"),
            },
        }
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
            PolicyContext::new(sandbox_enforced),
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
        ctx: PolicyContext,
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
        // `load_skill` is a safe built-in ReadOnly tool allowed for both Worker and Lead bots
        // without requiring explicit opt-in in `bot.toml` (fail-closed skill name & enablement
        // checks are enforced by `LoadSkillTool`).
        let is_builtin_readonly = tool_norm == "load_skill";
        let tool_enabled = is_builtin_readonly
            || bot_config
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
            if !ctx.sandbox_enforced {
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

        // 6. Enforce Lead bot role restrictions: read-only, handoff, and governed external research only.
        if bot_config.bot.role == BotRole::Lead
            && !matches!(risk, RiskClass::ReadOnly | RiskClass::External)
        {
            return Ok(PolicyDecision::Deny {
                reason: format!(
                    "lead bot '{}' is denied {:?} tool '{}' (read-only, handoff, and governed external research only)",
                    bot_config.bot.id, risk, proposal.tool_name
                ),
            });
        }

        // 7. Evaluate PermissionProfile x RiskClass matrix.
        let is_lead = bot_config.bot.role == BotRole::Lead
            || bot_config.permissions.profile == PermissionProfile::LeadCoordinator;

        let base_outcome = match bot_config.permissions.profile {
            PermissionProfile::ReadOnly => match risk {
                RiskClass::ReadOnly => BaseOutcome::Allow,
                other => BaseOutcome::Deny(format!(
                    "profile 'read_only' denies {other:?} action ({classification_reason})"
                )),
            },
            PermissionProfile::LeadCoordinator => match risk {
                RiskClass::ReadOnly => BaseOutcome::Allow,
                RiskClass::External => evaluate_external_action(
                    bot_config,
                    &tool_norm,
                    &canonical_proposal,
                    true,
                    false,
                ),
                other => BaseOutcome::Deny(format!(
                    "profile 'lead_coordinator' denies {other:?} action ({classification_reason})"
                )),
            },
            PermissionProfile::WorkspaceWriter => match risk {
                RiskClass::ReadOnly | RiskClass::Write => BaseOutcome::Allow,
                RiskClass::Destructive => BaseOutcome::Ask(format!(
                    "destructive action requires human approval: {classification_reason}"
                )),
                RiskClass::External => evaluate_external_action(
                    bot_config,
                    &tool_norm,
                    &canonical_proposal,
                    is_lead,
                    false,
                ),
            },
            PermissionProfile::PowerUser => match risk {
                RiskClass::ReadOnly | RiskClass::Write => BaseOutcome::Allow,
                RiskClass::Destructive => BaseOutcome::Ask(format!(
                    "destructive action requires human approval: {classification_reason}"
                )),
                RiskClass::External => evaluate_external_action(
                    bot_config,
                    &tool_norm,
                    &canonical_proposal,
                    is_lead,
                    true,
                ),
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
                } else if ctx.session_tainted
                    && requires_taint_escalation(&tool_norm, risk, &canonical_proposal)
                {
                    Some(format!(
                        "session tainted by untrusted external data: tool '{}' ({risk:?}) requires human approval",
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

/// Returns `true` when an otherwise-allowed tool call must escalate to `Ask` because the
/// session is tainted by untrusted external data ("Lethal Trifecta" defense).
///
/// Escalates all external, write, destructive, and read/search/skill operations: reading
/// local files after ingesting untrusted external data is how exfiltration starts.
fn requires_taint_escalation(tool_norm: &str, risk: RiskClass, _proposal: &ToolProposal) -> bool {
    if matches!(
        risk,
        RiskClass::External | RiskClass::Write | RiskClass::Destructive
    ) {
        return true;
    }

    matches!(
        tool_norm,
        "file_read" | "read_file" | "search_files" | "load_skill"
    )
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
        | "handoff" | "dispatch_handoff" | "memory_read" | "tool_search" | "load_skill"
        | "git_status" | "git_diff" | "git_log" => Ok((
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
        | "network" | "web_search" | "browser_control" | "mcp_call" => Ok((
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

/// Internal policy evaluation outcome prior to repaired-call re-approval and token handling.
enum BaseOutcome {
    Allow,
    Ask(String),
    Deny(String),
}

/// Evaluates `RiskClass::External` actions using Tier-1 (auto-allow) vs. Tier-2 (`Ask`) rules.
fn evaluate_external_action(
    bot_config: &BotConfig,
    tool_norm: &str,
    proposal: &ToolProposal,
    is_lead: bool,
    is_power_user: bool,
) -> BaseOutcome {
    let allow_public_web = bot_config.permissions.allow_public_web;
    let allowlist = &bot_config.permissions.network_allowlist;

    if tool_norm == "mcp_call" {
        if bot_config.mcp_servers.is_empty() {
            return BaseOutcome::Deny(format!(
                "mcp_call denied: no MCP servers configured for bot '{}'",
                bot_config.bot.id
            ));
        }
        let target_server = proposal
            .raw_args
            .as_object()
            .and_then(|obj| obj.get("server"))
            .and_then(|v| v.as_str())
            .map(str::trim)
            .filter(|s| !s.is_empty());
        let Some(server_name) = target_server else {
            return BaseOutcome::Deny(
                "mcp_call denied: missing required 'server' argument (fail-closed)".to_string(),
            );
        };
        let is_configured = bot_config
            .mcp_servers
            .iter()
            .any(|s| s.name == server_name);
        if !is_configured {
            return BaseOutcome::Deny(format!(
                "mcp_call denied: MCP server '{server_name}' is not configured for bot '{}'",
                bot_config.bot.id
            ));
        }
        return BaseOutcome::Ask(format!(
            "MCP tool call on server '{server_name}' requires human approval"
        ));
    }

    if tool_norm == "web_search" {
        let search_provider_allowed = is_host_allowed("html.duckduckgo.com", allowlist)
            || is_host_allowed("html.duckduckgo.com:443", allowlist)
            || is_host_allowed("api.search.brave.com", allowlist)
            || is_host_allowed("api.search.brave.com:443", allowlist);
        if allow_public_web || search_provider_allowed {
            return BaseOutcome::Allow;
        }
        if is_power_user {
            return BaseOutcome::Ask(
                "external web_search requires human approval (power_user)".to_string(),
            );
        }
        return BaseOutcome::Deny(
            "web_search denied: neither 'html.duckduckgo.com' nor 'api.search.brave.com' is in network_allowlist and allow_public_web is false"
                .to_string(),
        );
    }

    if tool_norm == "browser_control" {
        if is_read_only_browser_action(proposal) {
            if allow_public_web || !allowlist.is_empty() {
                return BaseOutcome::Allow;
            }
            if is_power_user {
                return BaseOutcome::Ask(
                    "browser_control read-only action requires human approval (power_user)"
                        .to_string(),
                );
            }
            return BaseOutcome::Deny(
                "browser_control denied: network_allowlist is empty and allow_public_web is false"
                    .to_string(),
            );
        }

        if is_browser_non_navigate_action(proposal) {
            if allow_public_web || !allowlist.is_empty() || is_power_user {
                return BaseOutcome::Ask(
                    "browser_control state-changing action requires human approval".to_string(),
                );
            }
            return BaseOutcome::Deny(
                "browser_control denied: network_allowlist is empty and allow_public_web is false"
                    .to_string(),
            );
        }

        let target_host = extract_target_host(proposal);
        return match target_host {
            Some(ref host) if is_host_allowed(host, allowlist) => BaseOutcome::Ask(format!(
                "browser_control navigate to allowlisted host '{host}' requires human approval"
            )),
            Some(ref host) if allow_public_web => BaseOutcome::Ask(format!(
                "browser_control navigate to public-web host '{host}' requires human approval"
            )),
            None if allow_public_web => BaseOutcome::Ask(
                "browser_control action (allow_public_web=true) requires human approval"
                    .to_string(),
            ),
            _ if is_power_user => BaseOutcome::Ask(
                "external browser_control action requires human approval".to_string(),
            ),
            Some(host) => BaseOutcome::Deny(format!(
                "external host '{host}' is not in network_allowlist"
            )),
            None => BaseOutcome::Deny(
                "external action without verifiable allowlisted host is denied (fail-closed)"
                    .to_string(),
            ),
        };
    }

    let read_only_http = is_read_only_http_method(proposal);
    if !read_only_http {
        if is_lead {
            return BaseOutcome::Deny(format!(
                "lead coordinator denies non-GET HTTP write via '{tool_norm}'"
            ));
        }
        let target_host = extract_target_host(proposal);
        return match target_host {
            Some(ref host) if is_host_allowed(host, allowlist) => BaseOutcome::Ask(format!(
                "non-GET HTTP request to allowlisted host '{host}' requires human approval"
            )),
            Some(ref host) if allow_public_web => BaseOutcome::Ask(format!(
                "non-GET HTTP request to public-web host '{host}' requires human approval"
            )),
            None if allow_public_web => BaseOutcome::Ask(format!(
                "non-GET HTTP request via '{tool_norm}' (allow_public_web=true) requires human approval"
            )),
            _ if is_power_user => BaseOutcome::Ask(format!(
                "non-GET HTTP request via '{tool_norm}' requires human approval"
            )),
            Some(host) => BaseOutcome::Deny(format!(
                "external host '{host}' is not in network_allowlist"
            )),
            None => BaseOutcome::Deny(
                "external action without verifiable allowlisted host is denied (fail-closed)"
                    .to_string(),
            ),
        };
    }

    let target_host = extract_target_host(proposal);
    match target_host {
        Some(ref host) if is_host_allowed(host, allowlist) => {
            if matches!(tool_norm, "web_fetch" | "http_get" | "fetch") {
                BaseOutcome::Allow
            } else {
                BaseOutcome::Ask(format!(
                    "external access to allowlisted host '{host}' requires human approval"
                ))
            }
        }
        Some(ref host) if allow_public_web => BaseOutcome::Ask(format!(
            "external fetch to public-web host '{host}' (not in network_allowlist) requires human approval"
        )),
        None if allow_public_web => BaseOutcome::Ask(format!(
            "external web action '{tool_norm}' (allow_public_web=true) requires human approval"
        )),
        _ if is_power_user => BaseOutcome::Ask(format!(
            "external action '{tool_norm}' requires human approval"
        )),
        Some(host) => BaseOutcome::Deny(format!(
            "external host '{host}' is not in network_allowlist"
        )),
        None => BaseOutcome::Deny(
            "external action without verifiable allowlisted host is denied (fail-closed)"
                .to_string(),
        ),
    }
}

/// Returns `true` if `raw_args.get("method")` is absent/null or `"GET"` / `"HEAD"` (case-insensitive),
/// and the tool is not explicitly a mutating HTTP tool like `http_post`.
fn is_read_only_http_method(proposal: &ToolProposal) -> bool {
    if proposal.tool_name.trim().eq_ignore_ascii_case("http_post") {
        return false;
    }
    match proposal
        .raw_args
        .as_object()
        .and_then(|obj| obj.get("method"))
    {
        None | Some(serde_json::Value::Null) => true,
        Some(serde_json::Value::String(method)) => {
            let upper = method.trim().to_ascii_uppercase();
            upper.is_empty() || upper == "GET" || upper == "HEAD"
        }
        Some(_) => false,
    }
}

/// Returns `true` for read-only `browser_control` observation actions
/// (`snapshot`, `get_text`, `scroll`, `screenshot`); `false` for `navigate`, `click`, `type_text`, or unknown actions.
fn is_read_only_browser_action(proposal: &ToolProposal) -> bool {
    proposal
        .raw_args
        .as_object()
        .and_then(|obj| obj.get("action"))
        .and_then(|v| v.as_str())
        .map(|s| s.trim().to_ascii_lowercase())
        .is_some_and(|action| {
            matches!(
                action.as_str(),
                "snapshot" | "get_text" | "scroll" | "screenshot"
            )
        })
}

/// Returns `true` if `proposal` is a non-navigate `browser_control` action
/// (`snapshot`, `click`, `type_text`, `scroll`, `get_text`, `screenshot`) that has no `url` argument.
fn is_browser_non_navigate_action(proposal: &ToolProposal) -> bool {
    proposal
        .raw_args
        .as_object()
        .and_then(|obj| obj.get("action"))
        .and_then(|v| v.as_str())
        .map(|s| s.trim().to_ascii_lowercase())
        .is_some_and(|action| {
            matches!(
                action.as_str(),
                "snapshot" | "click" | "type_text" | "scroll" | "get_text" | "screenshot"
            )
        })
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
            schema_version: nirmata_core::BOT_CONFIG_SCHEMA_VERSION,
            bot: BotMetadata {
                id: id.to_string(),
                name: format!("Bot {id}"),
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
                enabled: enabled_tools.into_iter().map(String::from).collect(),
                progressive_skills: true,
            },
            permissions: PermissionsConfig {
                profile,
                allowed_paths,
                network_allowlist: network_allowlist.into_iter().map(String::from).collect(),
                allow_public_web: false,
                allowed_interpreters: Vec::new(),
                allow_rules: Vec::new(),
                block_rules: Vec::new(),
            },
            budgets: BudgetsConfig::default(),
            mcp_servers: Vec::new(),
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
            vec!["http_get", "web_fetch"],
            vec![workspace],
            vec!["docs.rs", "crates.io:443"],
        );
        let engine = PolicyEngine::new();

        // Tier 1: read-only GET to allowlisted host -> Allow
        let allowed_req = ToolProposal {
            tool_name: "http_get".to_string(),
            argv: None,
            resolved_paths: vec![],
            raw_args: json!({"url": "https://docs.rs/serde/latest"}),
            is_repaired: false,
        };
        assert_eq!(
            engine.evaluate(&cfg, &bot_dir, &allowed_req, true, None),
            PolicyDecision::Allow
        );

        // Tier 2: non-GET (POST) to allowlisted host -> Ask
        let post_req = ToolProposal {
            tool_name: "web_fetch".to_string(),
            argv: None,
            resolved_paths: vec![],
            raw_args: json!({"url": "https://docs.rs/api", "method": "POST"}),
            is_repaired: false,
        };
        assert!(engine.evaluate(&cfg, &bot_dir, &post_req, true, None).is_ask());

        // Non-allowlisted host (allow_public_web=false) -> Deny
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

    #[test]
    fn workspace_writer_allow_public_web_tier1_auto_allow_vs_tier2_ask() {
        let (_tmp, workspace, bot_dir) = setup_dirs();
        let mut cfg = make_bot_config(
            "w1",
            BotRole::Worker,
            PermissionProfile::WorkspaceWriter,
            vec!["web_search", "browser_control", "web_fetch"],
            vec![workspace],
            vec!["docs.rs"],
        );
        cfg.permissions.allow_public_web = true;
        let engine = PolicyEngine::new();

        // Tier 1: web_search with allow_public_web=true -> Allow
        let search_prop = ToolProposal {
            tool_name: "web_search".to_string(),
            argv: None,
            resolved_paths: vec![],
            raw_args: json!({"query": "rust tokio tutorial"}),
            is_repaired: false,
        };
        assert_eq!(
            engine.evaluate(&cfg, &bot_dir, &search_prop, true, None),
            PolicyDecision::Allow
        );

        // Repaired Tier-1 call STILL re-triggers Ask!
        let mut repaired_search = search_prop.clone();
        repaired_search.is_repaired = true;
        assert!(
            engine
                .evaluate(&cfg, &bot_dir, &repaired_search, true, None)
                .is_ask()
        );

        // Tier 1: web_fetch GET/HEAD to allowlisted host -> Allow
        for method in [None, Some("get"), Some("HEAD")] {
            let raw_args = match method {
                Some(m) => json!({"url": "https://docs.rs/tokio", "method": m}),
                None => json!({"url": "https://docs.rs/tokio"}),
            };
            let fetch_allow = ToolProposal {
                tool_name: "web_fetch".to_string(),
                argv: None,
                resolved_paths: vec![],
                raw_args,
                is_repaired: false,
            };
            assert_eq!(
                engine.evaluate(&cfg, &bot_dir, &fetch_allow, true, None),
                PolicyDecision::Allow
            );
        }

        // Tier 2: web_fetch to public-web host NOT in network_allowlist -> Ask
        let fetch_public = ToolProposal {
            tool_name: "web_fetch".to_string(),
            argv: None,
            resolved_paths: vec![],
            raw_args: json!({"url": "https://example.org/docs"}),
            is_repaired: false,
        };
        assert!(
            engine
                .evaluate(&cfg, &bot_dir, &fetch_public, true, None)
                .is_ask()
        );

        // Tier 2: non-GET web_fetch (POST/PUT/PATCH/DELETE) -> Ask
        for method in ["POST", "PUT", "PATCH", "DELETE"] {
            let fetch_write = ToolProposal {
                tool_name: "web_fetch".to_string(),
                argv: None,
                resolved_paths: vec![],
                raw_args: json!({"url": "https://docs.rs/submit", "method": method}),
                is_repaired: false,
            };
            assert!(
                engine
                    .evaluate(&cfg, &bot_dir, &fetch_write, true, None)
                    .is_ask(),
                "expected Ask for web_fetch method '{method}'"
            );
        }

        // Tier 2: browser_control navigate (even to allowlisted host) -> Ask
        let nav_prop = ToolProposal {
            tool_name: "browser_control".to_string(),
            argv: None,
            resolved_paths: vec![],
            raw_args: json!({"action": "navigate", "url": "https://docs.rs/tokio"}),
            is_repaired: false,
        };
        assert!(
            engine
                .evaluate(&cfg, &bot_dir, &nav_prop, true, None)
                .is_ask()
        );

        // Tier 1: read-only browser_control actions -> Allow
        for action in ["snapshot", "get_text", "scroll", "screenshot"] {
            let prop = ToolProposal {
                tool_name: "browser_control".to_string(),
                argv: None,
                resolved_paths: vec![],
                raw_args: json!({"action": action}),
                is_repaired: false,
            };
            assert_eq!(
                engine.evaluate(&cfg, &bot_dir, &prop, true, None),
                PolicyDecision::Allow,
                "expected Allow for read-only browser_control action '{action}'"
            );
        }

        // Tier 2: state-changing browser_control actions -> Ask
        for action in ["click", "type_text"] {
            let prop = ToolProposal {
                tool_name: "browser_control".to_string(),
                argv: None,
                resolved_paths: vec![],
                raw_args: json!({"action": action}),
                is_repaired: false,
            };
            assert!(
                engine.evaluate(&cfg, &bot_dir, &prop, true, None).is_ask(),
                "expected Ask for state-changing browser_control action '{action}'"
            );
        }
    }

    #[test]
    fn workspace_writer_without_public_web_checks_search_providers_and_browser_actions() {
        let (_tmp, workspace, bot_dir) = setup_dirs();
        let engine = PolicyEngine::new();

        // 1. Empty allowlist + allow_public_web=false -> Deny for both web_search and browser_control
        let empty_cfg = make_bot_config(
            "w1",
            BotRole::Worker,
            PermissionProfile::WorkspaceWriter,
            vec!["web_search", "browser_control"],
            vec![workspace.clone()],
            vec![],
        );
        let search_prop = ToolProposal {
            tool_name: "web_search".to_string(),
            argv: None,
            resolved_paths: vec![],
            raw_args: json!({"query": "rust"}),
            is_repaired: false,
        };
        assert!(
            engine
                .evaluate(&empty_cfg, &bot_dir, &search_prop, true, None)
                .is_deny()
        );
        let snap_prop = ToolProposal {
            tool_name: "browser_control".to_string(),
            argv: None,
            resolved_paths: vec![],
            raw_args: json!({"action": "snapshot"}),
            is_repaired: false,
        };
        assert!(
            engine
                .evaluate(&empty_cfg, &bot_dir, &snap_prop, true, None)
                .is_deny()
        );

        // 2. Allowlist with docs.rs only -> read-only snapshot Allow, click Ask,
        //    navigate to docs.rs Ask, navigate to evil.com Deny, web_search Deny
        let docs_cfg = make_bot_config(
            "w1",
            BotRole::Worker,
            PermissionProfile::WorkspaceWriter,
            vec!["web_search", "browser_control"],
            vec![workspace.clone()],
            vec!["docs.rs"],
        );
        assert_eq!(
            engine.evaluate(&docs_cfg, &bot_dir, &snap_prop, true, None),
            PolicyDecision::Allow
        );
        let click_prop = ToolProposal {
            tool_name: "browser_control".to_string(),
            argv: None,
            resolved_paths: vec![],
            raw_args: json!({"action": "click", "selector": "#submit"}),
            is_repaired: false,
        };
        assert!(
            engine
                .evaluate(&docs_cfg, &bot_dir, &click_prop, true, None)
                .is_ask()
        );
        let nav_ok = ToolProposal {
            tool_name: "browser_control".to_string(),
            argv: None,
            resolved_paths: vec![],
            raw_args: json!({"action": "navigate", "url": "https://docs.rs/serde"}),
            is_repaired: false,
        };
        assert!(
            engine
                .evaluate(&docs_cfg, &bot_dir, &nav_ok, true, None)
                .is_ask()
        );
        let nav_bad = ToolProposal {
            tool_name: "browser_control".to_string(),
            argv: None,
            resolved_paths: vec![],
            raw_args: json!({"action": "navigate", "url": "https://evil.example.com"}),
            is_repaired: false,
        };
        assert!(
            engine
                .evaluate(&docs_cfg, &bot_dir, &nav_bad, true, None)
                .is_deny()
        );
        assert!(
            engine
                .evaluate(&docs_cfg, &bot_dir, &search_prop, true, None)
                .is_deny()
        );

        // 3. Allowlist with html.duckduckgo.com or api.search.brave.com -> Tier-1 web_search Allow
        for provider in ["html.duckduckgo.com", "api.search.brave.com"] {
            let search_cfg = make_bot_config(
                "w1",
                BotRole::Worker,
                PermissionProfile::WorkspaceWriter,
                vec!["web_search"],
                vec![workspace.clone()],
                vec![provider],
            );
            assert_eq!(
                engine.evaluate(&search_cfg, &bot_dir, &search_prop, true, None),
                PolicyDecision::Allow,
                "expected Allow for web_search with allowlisted provider '{provider}'"
            );
        }
    }

    #[test]
    fn lead_bot_allows_governed_web_research_and_still_denies_write_shell_python_destructive() {
        let (_tmp, workspace, bot_dir) = setup_dirs();
        let mut cfg = make_bot_config(
            "coordinator",
            BotRole::Lead,
            PermissionProfile::LeadCoordinator,
            vec![
                "file_read",
                "handoff",
                "web_search",
                "web_fetch",
                "browser_control",
                "file_write",
                "delete_file",
            ],
            vec![workspace.clone()],
            vec!["docs.rs", "html.duckduckgo.com"],
        );
        cfg.permissions.allow_public_web = true;
        let engine = PolicyEngine::new();

        // Tier 1: web_search -> Allow
        let search_prop = ToolProposal {
            tool_name: "web_search".to_string(),
            argv: None,
            resolved_paths: vec![],
            raw_args: json!({"query": "rust async book"}),
            is_repaired: false,
        };
        assert_eq!(
            engine.evaluate(&cfg, &bot_dir, &search_prop, true, None),
            PolicyDecision::Allow
        );

        // Tier 1: web_fetch GET to allowlisted host -> Allow
        let fetch_allow = ToolProposal {
            tool_name: "web_fetch".to_string(),
            argv: None,
            resolved_paths: vec![],
            raw_args: json!({"url": "https://docs.rs/serde"}),
            is_repaired: false,
        };
        assert_eq!(
            engine.evaluate(&cfg, &bot_dir, &fetch_allow, true, None),
            PolicyDecision::Allow
        );

        // Tier 2: web_fetch GET to public-web host -> Ask
        let fetch_public = ToolProposal {
            tool_name: "web_fetch".to_string(),
            argv: None,
            resolved_paths: vec![],
            raw_args: json!({"url": "https://example.com/article"}),
            is_repaired: false,
        };
        assert!(
            engine
                .evaluate(&cfg, &bot_dir, &fetch_public, true, None)
                .is_ask()
        );

        // LeadCoordinator strictly denies non-GET HTTP writes!
        let fetch_post = ToolProposal {
            tool_name: "web_fetch".to_string(),
            argv: None,
            resolved_paths: vec![],
            raw_args: json!({"url": "https://docs.rs/api", "method": "POST"}),
            is_repaired: false,
        };
        assert!(
            engine
                .evaluate(&cfg, &bot_dir, &fetch_post, true, None)
                .is_deny()
        );

        // Tier 1: read-only browser_control -> Allow; Tier 2: navigate / click -> Ask
        let snap = ToolProposal {
            tool_name: "browser_control".to_string(),
            argv: None,
            resolved_paths: vec![],
            raw_args: json!({"action": "snapshot"}),
            is_repaired: false,
        };
        assert_eq!(
            engine.evaluate(&cfg, &bot_dir, &snap, true, None),
            PolicyDecision::Allow
        );
        let nav = ToolProposal {
            tool_name: "browser_control".to_string(),
            argv: None,
            resolved_paths: vec![],
            raw_args: json!({"action": "navigate", "url": "https://docs.rs/tokio"}),
            is_repaired: false,
        };
        assert!(engine.evaluate(&cfg, &bot_dir, &nav, true, None).is_ask());
        let click = ToolProposal {
            tool_name: "browser_control".to_string(),
            argv: None,
            resolved_paths: vec![],
            raw_args: json!({"action": "click"}),
            is_repaired: false,
        };
        assert!(engine.evaluate(&cfg, &bot_dir, &click, true, None).is_ask());

        // Lead strictly denies file_write, delete_file, shell, python
        let write_prop = ToolProposal {
            tool_name: "file_write".to_string(),
            argv: None,
            resolved_paths: vec![workspace.join("main.rs")],
            raw_args: json!({"path": "main.rs", "content": "x"}),
            is_repaired: false,
        };
        assert!(
            engine
                .evaluate(&cfg, &bot_dir, &write_prop, true, None)
                .is_deny()
        );

        let del_prop = ToolProposal {
            tool_name: "delete_file".to_string(),
            argv: None,
            resolved_paths: vec![workspace.join("main.rs")],
            raw_args: json!({"path": "main.rs"}),
            is_repaired: false,
        };
        assert!(
            engine
                .evaluate(&cfg, &bot_dir, &del_prop, true, None)
                .is_deny()
        );

        for forbidden in ["shell", "python"] {
            let prop = ToolProposal {
                tool_name: forbidden.to_string(),
                argv: Some(vec!["ls".to_string()]),
                resolved_paths: vec![workspace.clone()],
                raw_args: json!({"cmd": "ls"}),
                is_repaired: false,
            };
            assert!(
                engine.evaluate(&cfg, &bot_dir, &prop, true, None).is_deny(),
                "expected Deny for Lead bot calling '{forbidden}'"
            );
        }
    }

    #[test]
    fn power_user_external_tier1_auto_allow_vs_tier2_ask() {
        let (_tmp, workspace, bot_dir) = setup_dirs();
        let mut cfg = make_bot_config(
            "pu-1",
            BotRole::Worker,
            PermissionProfile::PowerUser,
            vec!["web_search", "web_fetch", "browser_control"],
            vec![workspace],
            vec!["docs.rs"],
        );
        cfg.permissions.allow_public_web = true;
        let engine = PolicyEngine::new();

        let search_prop = ToolProposal {
            tool_name: "web_search".to_string(),
            argv: None,
            resolved_paths: vec![],
            raw_args: json!({"query": "rust"}),
            is_repaired: false,
        };
        assert_eq!(
            engine.evaluate(&cfg, &bot_dir, &search_prop, true, None),
            PolicyDecision::Allow
        );

        let fetch_get = ToolProposal {
            tool_name: "web_fetch".to_string(),
            argv: None,
            resolved_paths: vec![],
            raw_args: json!({"url": "https://docs.rs/serde"}),
            is_repaired: false,
        };
        assert_eq!(
            engine.evaluate(&cfg, &bot_dir, &fetch_get, true, None),
            PolicyDecision::Allow
        );

        let fetch_post = ToolProposal {
            tool_name: "web_fetch".to_string(),
            argv: None,
            resolved_paths: vec![],
            raw_args: json!({"url": "https://docs.rs/serde", "method": "POST"}),
            is_repaired: false,
        };
        assert!(
            engine
                .evaluate(&cfg, &bot_dir, &fetch_post, true, None)
                .is_ask()
        );

        let snap = ToolProposal {
            tool_name: "browser_control".to_string(),
            argv: None,
            resolved_paths: vec![],
            raw_args: json!({"action": "get_text"}),
            is_repaired: false,
        };
        assert_eq!(
            engine.evaluate(&cfg, &bot_dir, &snap, true, None),
            PolicyDecision::Allow
        );

        let type_text = ToolProposal {
            tool_name: "browser_control".to_string(),
            argv: None,
            resolved_paths: vec![],
            raw_args: json!({"action": "type_text", "text": "hello"}),
            is_repaired: false,
        };
        assert!(
            engine
                .evaluate(&cfg, &bot_dir, &type_text, true, None)
                .is_ask()
        );
    }

    #[test]
    fn tainted_session_escalates_external_and_write_and_sensitive_reads_but_never_relaxes_deny() {
        let (_tmp, workspace, bot_dir) = setup_dirs();
        fs::write(workspace.join(".env"), "API_KEY=supersecret").unwrap();
        fs::write(workspace.join("id_rsa.pem"), "-----BEGIN KEY-----").unwrap();

        let cfg = make_bot_config(
            "taint-worker",
            BotRole::Worker,
            PermissionProfile::WorkspaceWriter,
            vec!["web_search", "web_fetch", "write_file", "read_file", "search_files"],
            vec![workspace.clone()],
            vec!["docs.rs", "html.duckduckgo.com"],
        );
        let engine = PolicyEngine::new();
        let clean_ctx = PolicyContext::new(true);
        let tainted_ctx = PolicyContext::new(true).with_session_tainted(true);

        // 1. Tier-1 web_search: Allow when clean, Ask with taint reason when tainted.
        let search_prop = ToolProposal {
            tool_name: "web_search".to_string(),
            argv: None,
            resolved_paths: vec![],
            raw_args: json!({"query": "rust tokio"}),
            is_repaired: false,
        };
        assert_eq!(
            engine.evaluate_with_context(&cfg, &bot_dir, &search_prop, clean_ctx, None),
            PolicyDecision::Allow
        );
        let tainted_search =
            engine.evaluate_with_context(&cfg, &bot_dir, &search_prop, tainted_ctx, None);
        assert!(
            matches!(
                tainted_search,
                PolicyDecision::Ask { ref reason, .. }
                    if reason.contains("session tainted by untrusted external data")
            ),
            "expected tainted web_search Ask, got {tainted_search:?}"
        );

        // Approving the issued token permits execution even while tainted.
        if let PolicyDecision::Ask { approval_token, .. } = tainted_search {
            engine.approvals().approve(&approval_token).unwrap();
            assert_eq!(
                engine.evaluate_with_context(
                    &cfg,
                    &bot_dir,
                    &search_prop,
                    tainted_ctx,
                    Some(&approval_token),
                ),
                PolicyDecision::Allow
            );
        }

        // 2. Tier-1 allowlisted GET web_fetch: Allow when clean, Ask when tainted.
        let fetch_prop = ToolProposal {
            tool_name: "web_fetch".to_string(),
            argv: None,
            resolved_paths: vec![],
            raw_args: json!({"url": "https://docs.rs/serde"}),
            is_repaired: false,
        };
        assert_eq!(
            engine.evaluate_with_context(&cfg, &bot_dir, &fetch_prop, clean_ctx, None),
            PolicyDecision::Allow
        );
        let tainted_fetch =
            engine.evaluate_with_context(&cfg, &bot_dir, &fetch_prop, tainted_ctx, None);
        assert!(matches!(
            tainted_fetch,
            PolicyDecision::Ask { ref reason, .. }
                if reason.contains("session tainted by untrusted external data")
        ));

        // 3. Workspace write: Allow when clean, Ask when tainted.
        let write_prop = ToolProposal {
            tool_name: "write_file".to_string(),
            argv: None,
            resolved_paths: vec![workspace.join("main.rs")],
            raw_args: json!({"path": "main.rs", "content": "fn main() {}"}),
            is_repaired: false,
        };
        assert_eq!(
            engine.evaluate_with_context(&cfg, &bot_dir, &write_prop, clean_ctx, None),
            PolicyDecision::Allow
        );
        assert!(matches!(
            engine.evaluate_with_context(&cfg, &bot_dir, &write_prop, tainted_ctx, None),
            PolicyDecision::Ask { ref reason, .. }
                if reason.contains("session tainted by untrusted external data")
        ));

        // 4. Lethal-trifecta defense: ANY read (even ordinary workspace files) and `load_skill`
        // escalate to Ask when the session is tainted, while remaining Allow when clean.
        let workspace_read = ToolProposal {
            tool_name: "read_file".to_string(),
            argv: None,
            resolved_paths: vec![workspace.join("main.rs")],
            raw_args: json!({"path": "main.rs"}),
            is_repaired: false,
        };
        assert_eq!(
            engine.evaluate_with_context(&cfg, &bot_dir, &workspace_read, clean_ctx, None),
            PolicyDecision::Allow
        );
        assert!(matches!(
            engine.evaluate_with_context(&cfg, &bot_dir, &workspace_read, tainted_ctx, None),
            PolicyDecision::Ask { ref reason, .. }
                if reason.contains("session tainted by untrusted external data")
        ));

        let skill_read = ToolProposal {
            tool_name: "load_skill".to_string(),
            argv: None,
            resolved_paths: vec![],
            raw_args: json!({"name": "rust-engineering"}),
            is_repaired: false,
        };
        assert_eq!(
            engine.evaluate_with_context(&cfg, &bot_dir, &skill_read, clean_ctx, None),
            PolicyDecision::Allow
        );
        assert!(matches!(
            engine.evaluate_with_context(&cfg, &bot_dir, &skill_read, tainted_ctx, None),
            PolicyDecision::Ask { ref reason, .. }
                if reason.contains("session tainted by untrusted external data")
        ));

        for sensitive_file in [".env", "id_rsa.pem"] {
            let sensitive_read = ToolProposal {
                tool_name: "read_file".to_string(),
                argv: None,
                resolved_paths: vec![workspace.join(sensitive_file)],
                raw_args: json!({"path": sensitive_file}),
                is_repaired: false,
            };
            assert_eq!(
                engine.evaluate_with_context(&cfg, &bot_dir, &sensitive_read, clean_ctx, None),
                PolicyDecision::Allow
            );
            assert!(matches!(
                engine.evaluate_with_context(&cfg, &bot_dir, &sensitive_read, tainted_ctx, None),
                PolicyDecision::Ask { ref reason, .. }
                    if reason.contains("session tainted by untrusted external data")
            ));
        }

        // 5. Deny MUST remain Deny under taint (taint never relaxes a denial).
        let disallowed_fetch = ToolProposal {
            tool_name: "web_fetch".to_string(),
            argv: None,
            resolved_paths: vec![],
            raw_args: json!({"url": "https://evil.example/steal"}),
            is_repaired: false,
        };
        assert!(engine
            .evaluate_with_context(&cfg, &bot_dir, &disallowed_fetch, tainted_ctx, None)
            .is_deny());
    }

    #[test]
    fn load_skill_allowed_for_worker_and_lead_as_builtin_readonly() {
        let dir = TempDir::new().unwrap();
        let bot_dir = dir.path().join("bot");
        fs::create_dir_all(&bot_dir).unwrap();
        let engine = PolicyEngine::new();

        let proposal = ToolProposal {
            tool_name: "load_skill".to_string(),
            argv: None,
            resolved_paths: vec![],
            raw_args: json!({"name": "rust"}),
            is_repaired: false,
        };

        // Worker with ReadOnly profile and empty tools.enabled is still allowed `load_skill`.
        let worker_cfg = make_bot_config(
            "worker-ro",
            BotRole::Worker,
            PermissionProfile::ReadOnly,
            vec![],
            vec![],
            vec![],
        );
        assert_eq!(
            engine.evaluate(&worker_cfg, &bot_dir, &proposal, false, None),
            PolicyDecision::Allow
        );

        // Lead coordinator with no shell/write permissions is also allowed `load_skill`.
        let lead_cfg = make_bot_config(
            "lead-1",
            BotRole::Lead,
            PermissionProfile::LeadCoordinator,
            vec!["handoff"],
            vec![],
            vec![],
        );
        assert_eq!(
            engine.evaluate(&lead_cfg, &bot_dir, &proposal, false, None),
            PolicyDecision::Allow
        );
    }

    #[test]
    fn mcp_call_policy_denies_unconfigured_and_asks_for_configured_server() {
        let dir = TempDir::new().unwrap();
        let bot_dir = dir.path().join("bot");
        fs::create_dir_all(&bot_dir).unwrap();
        let engine = PolicyEngine::new();

        let mut cfg = make_bot_config(
            "worker-mcp",
            BotRole::Worker,
            PermissionProfile::WorkspaceWriter,
            vec!["mcp_call"],
            vec![],
            vec![],
        );

        let proposal = ToolProposal {
            tool_name: "mcp_call".to_string(),
            argv: None,
            resolved_paths: vec![],
            raw_args: json!({"server": "docs", "tool": "search", "arguments": {}}),
            is_repaired: false,
        };

        // 1. Empty mcp_servers -> Deny
        assert!(engine
            .evaluate(&cfg, &bot_dir, &proposal, true, None)
            .is_deny());

        // 2. Different server configured -> Deny
        cfg.mcp_servers.push(nirmata_core::McpServerConfig {
            name: "other".to_string(),
            transport: nirmata_core::McpTransport::Http,
            command: None,
            args: Vec::new(),
            url: Some("https://mcp.example.com/rpc".to_string()),
            allowed_tools: Vec::new(),
            pinned_tool_hashes: std::collections::BTreeMap::new(),
        });
        assert!(engine
            .evaluate(&cfg, &bot_dir, &proposal, true, None)
            .is_deny());

        // 3. Target server configured -> Tier-2 Ask, then Allow with single-use token
        cfg.mcp_servers.push(nirmata_core::McpServerConfig {
            name: "docs".to_string(),
            transport: nirmata_core::McpTransport::Http,
            command: None,
            args: Vec::new(),
            url: Some("https://docs.example.com/rpc".to_string()),
            allowed_tools: Vec::new(),
            pinned_tool_hashes: std::collections::BTreeMap::new(),
        });
        let decision = engine.evaluate(&cfg, &bot_dir, &proposal, true, None);
        let token = match decision {
            PolicyDecision::Ask { approval_token, .. } => approval_token,
            other => panic!("expected PolicyDecision::Ask, got {other:?}"),
        };
        engine.approvals().approve(&token).unwrap();
        assert_eq!(
            engine.evaluate(&cfg, &bot_dir, &proposal, true, Some(&token)),
            PolicyDecision::Allow
        );

        // 4. ReadOnly profile denies mcp_call even when configured
        let mut ro_cfg = cfg.clone();
        ro_cfg.permissions.profile = PermissionProfile::ReadOnly;
        assert!(engine
            .evaluate(&ro_cfg, &bot_dir, &proposal, true, None)
            .is_deny());
    }
}
