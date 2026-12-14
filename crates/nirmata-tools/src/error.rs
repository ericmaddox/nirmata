//! Error types for tool registration, validation, and execution.

use nirmata_egress::EgressError;
use nirmata_policy::PolicyError;
use nirmata_sandbox::SandboxError;
use thiserror::Error;

/// Errors returned by `nirmata-tools`.
#[derive(Debug, Error)]
pub enum ToolError {
    /// Requested tool name is not registered in the [`crate::ToolRegistry`].
    #[error("tool '{0}' is not registered")]
    ToolNotFound(String),

    /// Tool arguments failed schema or semantic validation.
    #[error("invalid arguments: {0}")]
    InvalidArguments(String),

    /// Policy or path-containment validation failed.
    #[error("policy error: {0}")]
    Policy(#[from] PolicyError),

    /// OS sandbox execution failed.
    #[error("sandbox error: {0}")]
    Sandbox(#[from] SandboxError),

    /// Egress client request or allowlist check failed.
    #[error("egress error: {0}")]
    Egress(#[from] EgressError),

    /// Network tool invoked without a configured [`nirmata_egress::EgressClient`] (fail-closed).
    #[error("egress client is not configured (fail-closed)")]
    EgressNotConfigured,

    /// Destructive execution tool invoked without an enforced OS sandbox (fail-closed).
    #[error("OS sandbox is not enforced: {0}")]
    SandboxNotEnforced(String),

    /// Underlying filesystem or process I/O error.
    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),

    /// Tool execution failed with a descriptive error.
    #[error("tool execution failed: {0}")]
    ExecutionFailed(String),

    /// MCP tool schema-hash pinning check failed (fail-closed).
    #[error("MCP schema pin error: {0}")]
    McpPin(#[from] crate::mcp_client::McpPinError),
}
