//! Restricted argv execution and opt-in sandboxed shell / Python tools.

use std::fs;
use std::path::{Path, PathBuf};

use async_trait::async_trait;
use nirmata_core::RiskClass;
use nirmata_policy::{classify_argv, resolve_and_check_path, restricted_argv_violation, ToolProposal};
use nirmata_sandbox::{CommandSpec, SandboxCapability, SandboxOutput};
use serde_json::json;

use crate::error::ToolError;
use crate::registry::{anchor_path, Tool, ToolContext, ToolOutput, ToolSpec};

/// Default command timeout in milliseconds (30 seconds).
const DEFAULT_TIMEOUT_MS: u64 = 30_000;
/// Maximum allowed command timeout in milliseconds (5 minutes).
const MAX_TIMEOUT_MS: u64 = 300_000;

/// Extracts a string array `argv` from `proposal.argv` or `proposal.raw_args["argv"]`.
fn extract_argv(proposal: &ToolProposal) -> Result<Vec<String>, ToolError> {
    if let Some(ref argv) = proposal.argv {
        if argv.is_empty() {
            return Err(ToolError::InvalidArguments(
                "'argv' must not be empty".to_string(),
            ));
        }
        return Ok(argv.clone());
    }

    let arr = proposal
        .raw_args
        .get("argv")
        .and_then(|v| v.as_array())
        .ok_or_else(|| {
            ToolError::InvalidArguments(
                "missing required non-empty string array parameter 'argv'".to_string(),
            )
        })?;

    if arr.is_empty() {
        return Err(ToolError::InvalidArguments(
            "'argv' must not be empty".to_string(),
        ));
    }

    let mut out = Vec::with_capacity(arr.len());
    for item in arr {
        let s = item.as_str().ok_or_else(|| {
            ToolError::InvalidArguments("all elements of 'argv' must be strings".to_string())
        })?;
        out.push(s.to_string());
    }
    Ok(out)
}

/// Extracts optional `cwd` from `proposal.raw_args["cwd"]` (anchored to `workspace_root`).
fn extract_cwd(ctx: &ToolContext, proposal: &ToolProposal) -> PathBuf {
    if let Some(cwd_str) = proposal.raw_args.get("cwd").and_then(|v| v.as_str()) {
        return anchor_path(Path::new(cwd_str), &ctx.workspace_root);
    }
    ctx.workspace_root.clone()
}

/// Extracts optional `timeout_ms` clamped to `1..=MAX_TIMEOUT_MS`.
fn extract_timeout_ms(proposal: &ToolProposal) -> u64 {
    proposal
        .raw_args
        .get("timeout_ms")
        .and_then(serde_json::Value::as_u64)
        .unwrap_or(DEFAULT_TIMEOUT_MS)
        .clamp(1, MAX_TIMEOUT_MS)
}

/// Canonicalizes `ctx.bot_config.permissions.allowed_paths` for sandbox ACL mounts,
/// skipping any path that cannot be canonicalized.
fn canonical_allowed_paths(ctx: &ToolContext) -> Vec<PathBuf> {
    ctx.bot_config
        .permissions
        .allowed_paths
        .iter()
        .filter_map(|p| fs::canonicalize(p).ok())
        .collect()
}

/// Formats captured `SandboxOutput` stdout/stderr into a single tool output string.
fn format_sandbox_output(out: &SandboxOutput) -> String {
    let stdout = String::from_utf8_lossy(&out.stdout);
    let stderr = String::from_utf8_lossy(&out.stderr);
    match (stdout.is_empty(), stderr.is_empty()) {
        (true, true) => String::new(),
        (false, true) => stdout.into_owned(),
        (true, false) => format!("[stderr]\n{stderr}"),
        (false, false) => format!("{stdout}\n[stderr]\n{stderr}"),
    }
}

/// Builds the platform-native shell invocation `argv` for a command string.
fn platform_shell_argv(command: &str) -> Vec<String> {
    #[cfg(windows)]
    {
        vec![
            "cmd.exe".to_string(),
            "/C".to_string(),
            command.to_string(),
        ]
    }
    #[cfg(not(windows))]
    {
        vec!["/bin/sh".to_string(), "-c".to_string(), command.to_string()]
    }
}

/// Builds the platform-native Python invocation `argv` for an inline script.
fn platform_python_argv(code: &str) -> Vec<String> {
    #[cfg(windows)]
    {
        vec!["python".to_string(), "-c".to_string(), code.to_string()]
    }
    #[cfg(not(windows))]
    {
        vec!["python3".to_string(), "-c".to_string(), code.to_string()]
    }
}

/// Ensures `ctx.sandbox.capability()` is [`SandboxCapability::Enforced`], returning
/// `Err(ToolError::SandboxNotEnforced(_))` otherwise (fail-closed).
fn require_enforced_sandbox(ctx: &ToolContext) -> Result<(), ToolError> {
    match ctx.sandbox.capability() {
        SandboxCapability::Enforced { .. } => Ok(()),
        SandboxCapability::Unavailable { reason } => Err(ToolError::SandboxNotEnforced(reason)),
    }
}

/// Restricted direct `argv` executor that rejects shell interpreters and shell metacharacters
/// and executes commands inside [`nirmata_sandbox::SandboxBackend`].
#[derive(Debug, Default, Clone, Copy)]
pub struct ArgvExecTool;

#[async_trait]
impl Tool for ArgvExecTool {
    fn spec(&self) -> ToolSpec {
        ToolSpec {
            name: "argv_exec".to_string(),
            description: "Execute a single command via explicit argv inside the OS sandbox (shell interpreters and shell metacharacters are strictly forbidden)."
                .to_string(),
            risk_class: RiskClass::Write,
            parameters_schema: json!({
                "type": "object",
                "properties": {
                    "argv": {
                        "type": "array",
                        "items": { "type": "string" },
                        "minItems": 1,
                        "description": "Direct executable and arguments without shell expansion."
                    },
                    "cwd": {
                        "type": "string",
                        "description": "Optional working directory inside allowed workspace paths."
                    },
                    "timeout_ms": {
                        "type": "integer",
                        "minimum": 1,
                        "maximum": 300000,
                        "default": 30000,
                        "description": "Hard wall-clock timeout in milliseconds."
                    }
                },
                "required": ["argv"],
                "additionalProperties": false
            }),
            tags: vec![
                "exec".to_string(),
                "command".to_string(),
                "argv".to_string(),
                "process".to_string(),
                "sandbox".to_string(),
            ],
        }
    }

    fn prepare_proposal(
        &self,
        ctx: &ToolContext,
        proposal: &ToolProposal,
    ) -> Result<ToolProposal, ToolError> {
        let argv = extract_argv(proposal)?;
        let cwd = extract_cwd(ctx, proposal);
        let mut prepared = proposal.clone();
        prepared.argv = Some(argv);
        if prepared.resolved_paths.is_empty() {
            prepared.resolved_paths.push(cwd);
        }
        Ok(prepared)
    }

    async fn execute(
        &self,
        ctx: &ToolContext,
        proposal: &ToolProposal,
    ) -> Result<ToolOutput, ToolError> {
        let argv = extract_argv(proposal)?;

        // Defense-in-depth: reject shell interpreters and metacharacters even if called directly.
        if let Some(violation) = restricted_argv_violation(&argv) {
            return Err(ToolError::InvalidArguments(violation));
        }
        let classification = classify_argv(&argv, false);

        let cwd_raw = extract_cwd(ctx, proposal);
        let canonical_cwd = resolve_and_check_path(
            &cwd_raw,
            &ctx.bot_config.permissions.allowed_paths,
            &ctx.bot_folder_root,
            false,
        )?;

        let allowed_paths = canonical_allowed_paths(ctx);
        let allowed_write_paths = if classification.risk == RiskClass::ReadOnly {
            Vec::new()
        } else {
            allowed_paths.clone()
        };

        let raw_program = PathBuf::from(&argv[0]);
        let resolved_program = if raw_program.is_absolute()
            || argv[0].contains('/')
            || argv[0].contains('\\')
        {
            let anchored = anchor_path(&raw_program, &canonical_cwd);
            fs::canonicalize(&anchored).unwrap_or(anchored)
        } else {
            raw_program
        };

        let spec = CommandSpec {
            program: resolved_program,
            args: argv[1..].to_vec(),
            cwd: canonical_cwd,
            allowed_read_paths: allowed_paths,
            allowed_write_paths,
            env_allowlist: Vec::new(),
            network: ctx.network_mode(),
            timeout_ms: extract_timeout_ms(proposal),
        };

        let out = ctx.sandbox.run(&spec, ctx.kill_rx.clone()).await?;

        Ok(ToolOutput {
            success: out.exit_code == 0 && !out.killed,
            output: format_sandbox_output(&out),
            exit_code: Some(out.exit_code),
            changed_files: Vec::new(),
            risk_class: classification.risk,
            screenshot_base64: None,
        })
    }
}

/// Opt-in destructive shell executor strictly requiring an enforced OS sandbox and human approval.
#[derive(Debug, Default, Clone, Copy)]
pub struct ShellTool;

#[async_trait]
impl Tool for ShellTool {
    fn spec(&self) -> ToolSpec {
        ToolSpec {
            name: "shell".to_string(),
            description: "Opt-in destructive shell execution strictly requiring an enforced OS sandbox and PolicyEngine approval."
                .to_string(),
            risk_class: RiskClass::Destructive,
            parameters_schema: json!({
                "type": "object",
                "properties": {
                    "command": {
                        "type": "string",
                        "description": "Shell command string to execute inside the enforced OS sandbox."
                    },
                    "cwd": {
                        "type": "string",
                        "description": "Optional working directory inside allowed workspace paths."
                    },
                    "timeout_ms": {
                        "type": "integer",
                        "minimum": 1,
                        "maximum": 300000,
                        "default": 30000,
                        "description": "Hard wall-clock timeout in milliseconds."
                    }
                },
                "required": ["command"],
                "additionalProperties": false
            }),
            tags: vec![
                "exec".to_string(),
                "shell".to_string(),
                "destructive".to_string(),
                "opt-in".to_string(),
                "sandbox".to_string(),
            ],
        }
    }

    fn prepare_proposal(
        &self,
        ctx: &ToolContext,
        proposal: &ToolProposal,
    ) -> Result<ToolProposal, ToolError> {
        let argv = if let Some(ref existing) = proposal.argv {
            if existing.is_empty() {
                return Err(ToolError::InvalidArguments(
                    "'argv' must not be empty".to_string(),
                ));
            }
            existing.clone()
        } else {
            let cmd = proposal
                .raw_args
                .get("command")
                .and_then(|v| v.as_str())
                .filter(|s| !s.trim().is_empty())
                .ok_or_else(|| {
                    ToolError::InvalidArguments(
                        "missing required non-empty string parameter 'command'".to_string(),
                    )
                })?;
            platform_shell_argv(cmd)
        };

        let cwd = extract_cwd(ctx, proposal);
        let mut prepared = proposal.clone();
        prepared.argv = Some(argv);
        if prepared.resolved_paths.is_empty() {
            prepared.resolved_paths.push(cwd);
        }
        Ok(prepared)
    }

    async fn execute(
        &self,
        ctx: &ToolContext,
        proposal: &ToolProposal,
    ) -> Result<ToolOutput, ToolError> {
        require_enforced_sandbox(ctx)?;

        let argv = extract_argv(proposal)?;
        let cwd_raw = extract_cwd(ctx, proposal);
        let canonical_cwd = resolve_and_check_path(
            &cwd_raw,
            &ctx.bot_config.permissions.allowed_paths,
            &ctx.bot_folder_root,
            false,
        )?;

        let allowed_paths = canonical_allowed_paths(ctx);
        let raw_program = PathBuf::from(&argv[0]);
        let resolved_program = if raw_program.is_absolute()
            || argv[0].contains('/')
            || argv[0].contains('\\')
        {
            let anchored = anchor_path(&raw_program, &canonical_cwd);
            fs::canonicalize(&anchored).unwrap_or(anchored)
        } else {
            raw_program
        };

        let spec = CommandSpec {
            program: resolved_program,
            args: argv[1..].to_vec(),
            cwd: canonical_cwd,
            allowed_read_paths: allowed_paths.clone(),
            allowed_write_paths: allowed_paths,
            env_allowlist: Vec::new(),
            network: ctx.network_mode(),
            timeout_ms: extract_timeout_ms(proposal),
        };

        let out = ctx.sandbox.run(&spec, ctx.kill_rx.clone()).await?;

        Ok(ToolOutput {
            success: out.exit_code == 0 && !out.killed,
            output: format_sandbox_output(&out),
            exit_code: Some(out.exit_code),
            changed_files: Vec::new(),
            risk_class: RiskClass::Destructive,
            screenshot_base64: None,
        })
    }
}

/// Opt-in destructive Python executor strictly requiring an enforced OS sandbox and human approval.
#[derive(Debug, Default, Clone, Copy)]
pub struct PythonTool;

#[async_trait]
impl Tool for PythonTool {
    fn spec(&self) -> ToolSpec {
        ToolSpec {
            name: "python".to_string(),
            description: "Opt-in destructive Python execution strictly requiring an enforced OS sandbox and PolicyEngine approval."
                .to_string(),
            risk_class: RiskClass::Destructive,
            parameters_schema: json!({
                "type": "object",
                "properties": {
                    "code": {
                        "type": "string",
                        "description": "Python code to execute inside the enforced OS sandbox."
                    },
                    "cwd": {
                        "type": "string",
                        "description": "Optional working directory inside allowed workspace paths."
                    },
                    "timeout_ms": {
                        "type": "integer",
                        "minimum": 1,
                        "maximum": 300000,
                        "default": 30000,
                        "description": "Hard wall-clock timeout in milliseconds."
                    }
                },
                "required": ["code"],
                "additionalProperties": false
            }),
            tags: vec![
                "exec".to_string(),
                "python".to_string(),
                "script".to_string(),
                "destructive".to_string(),
                "opt-in".to_string(),
                "sandbox".to_string(),
            ],
        }
    }

    fn prepare_proposal(
        &self,
        ctx: &ToolContext,
        proposal: &ToolProposal,
    ) -> Result<ToolProposal, ToolError> {
        let argv = if let Some(ref existing) = proposal.argv {
            if existing.is_empty() {
                return Err(ToolError::InvalidArguments(
                    "'argv' must not be empty".to_string(),
                ));
            }
            existing.clone()
        } else {
            let code = proposal
                .raw_args
                .get("code")
                .and_then(|v| v.as_str())
                .filter(|s| !s.trim().is_empty())
                .ok_or_else(|| {
                    ToolError::InvalidArguments(
                        "missing required non-empty string parameter 'code'".to_string(),
                    )
                })?;
            platform_python_argv(code)
        };

        let cwd = extract_cwd(ctx, proposal);
        let mut prepared = proposal.clone();
        prepared.argv = Some(argv);
        if prepared.resolved_paths.is_empty() {
            prepared.resolved_paths.push(cwd);
        }
        Ok(prepared)
    }

    async fn execute(
        &self,
        ctx: &ToolContext,
        proposal: &ToolProposal,
    ) -> Result<ToolOutput, ToolError> {
        require_enforced_sandbox(ctx)?;

        let argv = extract_argv(proposal)?;
        let cwd_raw = extract_cwd(ctx, proposal);
        let canonical_cwd = resolve_and_check_path(
            &cwd_raw,
            &ctx.bot_config.permissions.allowed_paths,
            &ctx.bot_folder_root,
            false,
        )?;

        let allowed_paths = canonical_allowed_paths(ctx);
        let raw_program = PathBuf::from(&argv[0]);
        let resolved_program = if raw_program.is_absolute()
            || argv[0].contains('/')
            || argv[0].contains('\\')
        {
            let anchored = anchor_path(&raw_program, &canonical_cwd);
            fs::canonicalize(&anchored).unwrap_or(anchored)
        } else {
            raw_program
        };

        let spec = CommandSpec {
            program: resolved_program,
            args: argv[1..].to_vec(),
            cwd: canonical_cwd,
            allowed_read_paths: allowed_paths.clone(),
            allowed_write_paths: allowed_paths,
            env_allowlist: Vec::new(),
            network: ctx.network_mode(),
            timeout_ms: extract_timeout_ms(proposal),
        };

        let out = ctx.sandbox.run(&spec, ctx.kill_rx.clone()).await?;

        Ok(ToolOutput {
            success: out.exit_code == 0 && !out.killed,
            output: format_sandbox_output(&out),
            exit_code: Some(out.exit_code),
            changed_files: Vec::new(),
            risk_class: RiskClass::Destructive,
            screenshot_base64: None,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn extract_argv_rejects_empty_and_non_string_entries() {
        let empty = ToolProposal {
            tool_name: "argv_exec".to_string(),
            argv: Some(vec![]),
            resolved_paths: vec![],
            raw_args: json!({}),
            is_repaired: false,
        };
        assert!(matches!(
            extract_argv(&empty),
            Err(ToolError::InvalidArguments(_))
        ));

        let non_str = ToolProposal {
            tool_name: "argv_exec".to_string(),
            argv: None,
            resolved_paths: vec![],
            raw_args: json!({ "argv": ["echo", 123] }),
            is_repaired: false,
        };
        assert!(matches!(
            extract_argv(&non_str),
            Err(ToolError::InvalidArguments(_))
        ));
    }

    #[test]
    fn extract_timeout_clamps_to_bounds() {
        let low = ToolProposal {
            tool_name: "argv_exec".to_string(),
            argv: None,
            resolved_paths: vec![],
            raw_args: json!({ "timeout_ms": 0 }),
            is_repaired: false,
        };
        assert_eq!(extract_timeout_ms(&low), 1);

        let high = ToolProposal {
            tool_name: "argv_exec".to_string(),
            argv: None,
            resolved_paths: vec![],
            raw_args: json!({ "timeout_ms": 9_999_999 }),
            is_repaired: false,
        };
        assert_eq!(extract_timeout_ms(&high), MAX_TIMEOUT_MS);
    }
}
