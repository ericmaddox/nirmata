//! Structured file/edit tools, restricted argv executor, lazy tool search,
//! opt-in sandboxed shell/Python, egress-gated web fetch and browser control,
//! and VM-isolated computer control.

pub mod browser_tool;
pub mod computer_control;
pub mod error;
pub mod exec_tools;
pub mod fs_tools;
pub mod handoff_tool;
pub mod mcp_client;
pub mod registry;
pub mod skill_tool;
pub mod web_tools;

pub use browser_tool::{
    find_chrome_binary, BrowserAction, BrowserDriver, BrowserStepResult, BrowserTool,
    CdpBrowserDriver, MockBrowserDriver,
};
pub use computer_control::{
    ComputerAction, ComputerControlTool, InputDriver, MockInputDriver, MouseButton,
    UnavailableInputDriver, VmIsolationStatus,
};
pub use error::ToolError;
pub use exec_tools::{ArgvExecTool, PythonTool, ShellTool};
pub use fs_tools::{FileEditTool, FileReadTool, FileWriteTool, SearchFilesTool};
pub use handoff_tool::HandoffTool;
pub use mcp_client::{
    compute_mcp_tool_schema_hash, inspect_mcp_tool_pin, verify_mcp_tool_pin, McpCallTool,
    McpClient, McpPinError, McpPinStatus, McpToolDefinition, DEFAULT_MCP_TIMEOUT,
};
pub use registry::{
    compute_bytes_sha256, compute_file_sha256, Tool, ToolContext, ToolExecutionOutcome,
    ToolOutput, ToolRegistry, ToolSpec,
};
pub use skill_tool::LoadSkillTool;
pub use web_tools::{sanitize_html_to_text, wrap_untrusted_web, WebFetchTool, WebSearchTool};
