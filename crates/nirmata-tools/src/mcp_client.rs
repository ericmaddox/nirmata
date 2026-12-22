//! Governed Model Context Protocol (MCP) JSON-RPC 2.0 client with fail-closed
//! schema-hash pinning over `Http` (via `nirmata-egress`) and `Stdio` transports.

use std::collections::{BTreeMap, VecDeque};
use std::process::Stdio;
use std::sync::Arc;
use std::time::Duration;

use async_trait::async_trait;
use nirmata_core::{McpServerConfig, McpTransport, RiskClass};
use nirmata_egress::EgressClient;
use nirmata_policy::ToolProposal;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use thiserror::Error;
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
use tokio::process::{Child, ChildStdin, ChildStdout, Command};
use tokio::sync::watch;

use crate::error::ToolError;
use crate::registry::{Tool, ToolContext, ToolOutput, ToolSpec};

/// Default per-RPC timeout for MCP requests (30 seconds).
pub const DEFAULT_MCP_TIMEOUT: Duration = Duration::from_secs(30);

/// Maximum response line size accepted from a stdio MCP server (4 MiB).
const MAX_STDIO_LINE_BYTES: usize = 4 * 1024 * 1024;

/// Maximum bytes retained from a stdio MCP server's stderr stream (8 KiB).
const MAX_STDIO_STDERR_BYTES: usize = 8 * 1024;

/// Protocol version advertised during MCP `initialize`.
const MCP_PROTOCOL_VERSION: &str = "2024-11-05";

/// Tool definition advertised by an MCP server via `tools/list`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct McpToolDefinition {
    /// Tool name exposed by the MCP server.
    pub name: String,
    /// Human- and model-readable description of the tool.
    #[serde(default)]
    pub description: String,
    /// JSON Schema describing the tool's input parameters.
    #[serde(default, rename = "inputSchema")]
    pub input_schema: Value,
}

/// Pin verification status for a discovered MCP tool.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum McpPinStatus {
    /// Tool schema hash matches the operator-pinned SHA-256 digest.
    Pinned,
    /// Tool has no pinned schema hash configured yet (fail-closed).
    Unpinned,
    /// Tool schema hash differs from the operator-pinned SHA-256 digest (possible rug-pull).
    Mismatch {
        /// The previously pinned 64-char hex SHA-256 hash.
        expected: String,
    },
}

impl McpPinStatus {
    /// Returns the canonical status label (`"pinned"`, `"unpinned"`, or `"mismatch"`).
    #[must_use]
    pub const fn as_str(&self) -> &'static str {
        match self {
            Self::Pinned => "pinned",
            Self::Unpinned => "unpinned",
            Self::Mismatch { .. } => "mismatch",
        }
    }

    /// Returns the expected hash if this status is [`McpPinStatus::Mismatch`].
    #[must_use]
    pub fn expected_hash(&self) -> Option<&str> {
        match self {
            Self::Mismatch { expected } => Some(expected.as_str()),
            Self::Pinned | Self::Unpinned => None,
        }
    }
}

/// Fail-closed pin verification errors for MCP tools.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum McpPinError {
    /// Tool is not listed in the server's non-empty `allowed_tools` allowlist.
    #[error("MCP tool '{tool}' is not permitted by server allowed_tools allowlist")]
    ToolNotAllowed {
        /// Rejected tool name.
        tool: String,
    },
    /// Tool has no pinned schema hash in `pinned_tool_hashes` (fail-closed).
    #[error("MCP tool '{tool}' is unpinned (actual schema hash: {actual_hash})")]
    Unpinned {
        /// Unpinned tool name.
        tool: String,
        /// Observed canonical schema SHA-256 hex digest.
        actual_hash: String,
    },
    /// Tool schema hash does not match the pinned hash (fail-closed).
    #[error(
        "MCP tool '{tool}' schema hash mismatch (expected {expected_hash}, got {actual_hash})"
    )]
    HashMismatch {
        /// Mismatched tool name.
        tool: String,
        /// Pinned 64-char lowercase hex SHA-256 digest.
        expected_hash: String,
        /// Observed 64-char lowercase hex SHA-256 digest.
        actual_hash: String,
    },
}

/// Internal canonical JSON representation guaranteeing deterministic `BTreeMap` key ordering
/// regardless of `serde_json` feature flags.
#[derive(Serialize)]
#[serde(untagged)]
enum CanonicalJson {
    Null,
    Bool(bool),
    Number(serde_json::Number),
    String(String),
    Array(Vec<CanonicalJson>),
    Object(BTreeMap<String, CanonicalJson>),
}

impl CanonicalJson {
    fn from_value(value: &Value) -> Self {
        match value {
            Value::Null => Self::Null,
            Value::Bool(b) => Self::Bool(*b),
            Value::Number(n) => Self::Number(n.clone()),
            Value::String(s) => Self::String(s.clone()),
            Value::Array(arr) => Self::Array(arr.iter().map(Self::from_value).collect()),
            Value::Object(map) => {
                let mut ordered = BTreeMap::new();
                for (k, v) in map {
                    ordered.insert(k.clone(), Self::from_value(v));
                }
                Self::Object(ordered)
            }
        }
    }
}

/// Computes the deterministic lowercase SHA-256 hex digest over the canonicalized
/// JSON object `{ "name", "description", "inputSchema" }` with recursive `BTreeMap` key ordering.
#[must_use]
pub fn compute_mcp_tool_schema_hash(def: &McpToolDefinition) -> String {
    let mut root = BTreeMap::new();
    root.insert("name".to_string(), CanonicalJson::String(def.name.clone()));
    root.insert(
        "description".to_string(),
        CanonicalJson::String(def.description.clone()),
    );
    root.insert(
        "inputSchema".to_string(),
        CanonicalJson::from_value(&def.input_schema),
    );
    let canonical = CanonicalJson::Object(root);
    let bytes =
        serde_json::to_vec(&canonical).expect("canonical MCP tool schema serialization failed");
    let mut hasher = Sha256::new();
    hasher.update(&bytes);
    hex::encode(hasher.finalize())
}

/// Evaluates the [`McpPinStatus`] of `def` against `cfg.pinned_tool_hashes` and returns
/// `(actual_schema_hash, pin_status)`.
#[must_use]
pub fn inspect_mcp_tool_pin(
    cfg: &McpServerConfig,
    def: &McpToolDefinition,
) -> (String, McpPinStatus) {
    let actual_hash = compute_mcp_tool_schema_hash(def);
    let status = match cfg.pinned_tool_hashes.get(&def.name) {
        None => McpPinStatus::Unpinned,
        Some(expected) if expected == &actual_hash => McpPinStatus::Pinned,
        Some(expected) => McpPinStatus::Mismatch {
            expected: expected.clone(),
        },
    };
    (actual_hash, status)
}

/// Verifies that `def` is both allowed by `cfg.allowed_tools` (when non-empty) and
/// matches its operator-pinned SHA-256 schema hash in `cfg.pinned_tool_hashes` (fail-closed).
///
/// Returns the verified 64-char lowercase hex SHA-256 hash on success.
pub fn verify_mcp_tool_pin(
    cfg: &McpServerConfig,
    def: &McpToolDefinition,
) -> Result<String, McpPinError> {
    if !cfg.allowed_tools.is_empty() && !cfg.allowed_tools.iter().any(|t| t == &def.name) {
        return Err(McpPinError::ToolNotAllowed {
            tool: def.name.clone(),
        });
    }

    let actual_hash = compute_mcp_tool_schema_hash(def);
    match cfg.pinned_tool_hashes.get(&def.name) {
        None => Err(McpPinError::Unpinned {
            tool: def.name.clone(),
            actual_hash,
        }),
        Some(expected) if expected != &actual_hash => Err(McpPinError::HashMismatch {
            tool: def.name.clone(),
            expected_hash: expected.clone(),
            actual_hash,
        }),
        Some(_) => Ok(actual_hash),
    }
}

/// Wire representation of a single tool entry in `tools/list` results.
#[derive(Debug, Deserialize)]
struct WireMcpTool {
    name: String,
    #[serde(default)]
    description: Option<String>,
    #[serde(default, rename = "inputSchema")]
    input_schema: Option<Value>,
}

/// Wire representation of a JSON-RPC 2.0 response envelope.
#[derive(Debug, Deserialize)]
struct JsonRpcResponse {
    #[serde(default)]
    id: Option<Value>,
    #[serde(default)]
    result: Option<Value>,
    #[serde(default)]
    error: Option<JsonRpcError>,
}

#[derive(Debug, Deserialize)]
struct JsonRpcError {
    code: i64,
    message: String,
    #[serde(default)]
    data: Option<Value>,
}

struct StdioTransport {
    child: Option<Child>,
    stdin: ChildStdin,
    stdout: BufReader<ChildStdout>,
    stderr_tail: Arc<std::sync::Mutex<VecDeque<u8>>>,
}

impl StdioTransport {
    fn format_stderr_suffix(&self) -> String {
        let bytes: Vec<u8> = match self.stderr_tail.lock() {
            Ok(guard) => guard.iter().copied().collect(),
            Err(_) => return String::new(),
        };
        if bytes.is_empty() {
            return String::new();
        }
        let raw = String::from_utf8_lossy(&bytes);
        let redacted = redact_stderr_tail(raw.trim());
        if redacted.is_empty() {
            String::new()
        } else {
            format!("; stderr tail: {redacted}")
        }
    }
}

/// Scrubs common bearer/API-key token patterns from MCP stderr before surfacing in errors,
/// audit tapes, or diagnostics.
pub(crate) fn redact_stderr_tail(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len());
    for word in raw.split_inclusive(|c: char| c.is_whitespace() || matches!(c, ',' | ';' | '"' | '\'')) {
        let split_at = word
            .find(|c: char| c.is_whitespace() || matches!(c, ',' | ';' | '"' | '\''))
            .unwrap_or(word.len());
        let (tok, sep) = word.split_at(split_at);
        let lower = tok.to_ascii_lowercase();
        let is_secret = tok.starts_with("sk-")
            || tok.starts_with("ghp_")
            || tok.starts_with("gho_")
            || tok.starts_with("xoxb-")
            || tok.starts_with("xoxp-")
            || tok.starts_with("AKIA")
            || lower.starts_with("api_key=")
            || lower.starts_with("apikey=")
            || lower.starts_with("token=")
            || lower.starts_with("secret=")
            || lower.starts_with("authorization=")
            || lower.starts_with("password=");
        if is_secret {
            out.push_str("[REDACTED]");
        } else {
            out.push_str(tok);
        }
        out.push_str(sep);
    }
    // Redact the token immediately following `Bearer ` (case-insensitive).
    let mut result = String::with_capacity(out.len());
    let mut rest = out.as_str();
    while let Some(pos) = rest.to_ascii_lowercase().find("bearer ") {
        result.push_str(&rest[..pos + 7]);
        let after = &rest[pos + 7..];
        let tok_end = after
            .find(|c: char| c.is_whitespace() || matches!(c, ',' | ';' | '"' | '\''))
            .unwrap_or(after.len());
        if tok_end > 0 {
            result.push_str("[REDACTED]");
            rest = &after[tok_end..];
        } else {
            rest = after;
        }
    }
    result.push_str(rest);
    // Run the shared core JSON redactor for any structured key=value / JSON secrets embedded in logs.
    let (val, _) = nirmata_core::redact_secrets(json!({ "stderr": result }), &[]);
    val.get("stderr")
        .and_then(Value::as_str)
        .unwrap_or(&result)
        .to_string()
}

fn spawn_stderr_drainer(
    stderr: tokio::process::ChildStderr,
) -> Arc<std::sync::Mutex<VecDeque<u8>>> {
    let tail = Arc::new(std::sync::Mutex::new(VecDeque::with_capacity(
        MAX_STDIO_STDERR_BYTES,
    )));
    let tail_task = Arc::clone(&tail);
    tokio::spawn(async move {
        use tokio::io::AsyncReadExt;
        let mut reader = stderr;
        let mut chunk = [0u8; 1024];
        while let Ok(n) = reader.read(&mut chunk).await {
            if n == 0 {
                break;
            }
            if let Ok(mut guard) = tail_task.lock() {
                for &b in &chunk[..n] {
                    if guard.len() == MAX_STDIO_STDERR_BYTES {
                        guard.pop_front();
                    }
                    guard.push_back(b);
                }
            }
        }
    });
    tail
}

async fn kill_and_reap_stdio(child: &mut tokio::process::Child) {
    let _ = child.kill().await;
    let _ = tokio::time::timeout(Duration::from_secs(2), child.wait()).await;
}

impl Drop for StdioTransport {
    fn drop(&mut self) {
        let Some(mut child) = self.child.take() else {
            return;
        };
        let _ = child.start_kill();
        if let Ok(handle) = tokio::runtime::Handle::try_current() {
            handle.spawn(async move {
                let _ = tokio::time::timeout(Duration::from_secs(2), child.wait()).await;
            });
        } else {
            let _ = child.try_wait();
        }
    }
}

enum ClientTransport {
    Http {
        url: String,
        egress: Arc<EgressClient>,
    },
    Stdio(Box<StdioTransport>),
}

/// Pure-Rust JSON-RPC 2.0 MCP client supporting `initialize`, `tools/list`, and `tools/call`
/// over governed `Http` (`nirmata-egress`) or sandboxed-env `Stdio` transports.
pub struct McpClient {
    transport: ClientTransport,
    next_id: u64,
    timeout: Duration,
    kill_rx: watch::Receiver<bool>,
}

impl McpClient {
    /// Connects to an MCP server according to `cfg.transport`.
    ///
    /// - `Http`: requires `egress` (`Some(Arc<EgressClient>)`); fails closed with
    ///   [`ToolError::EgressNotConfigured`] if `None`.
    /// - `Stdio`: spawns child process with `env_clear()` + minimal safe `PATH` and
    ///   `kill_on_drop(true)`.
    pub fn connect(
        cfg: &McpServerConfig,
        egress: Option<Arc<EgressClient>>,
        kill_rx: watch::Receiver<bool>,
    ) -> Result<Self, ToolError> {
        Self::connect_with_timeout(cfg, egress, kill_rx, DEFAULT_MCP_TIMEOUT)
    }

    /// Connects to an MCP server with an explicit per-RPC timeout.
    pub fn connect_with_timeout(
        cfg: &McpServerConfig,
        egress: Option<Arc<EgressClient>>,
        kill_rx: watch::Receiver<bool>,
        timeout: Duration,
    ) -> Result<Self, ToolError> {
        cfg.validate()
            .map_err(|e| ToolError::InvalidArguments(format!("invalid MCP server config: {e}")))?;

        if *kill_rx.borrow() {
            return Err(ToolError::ExecutionFailed(
                "MCP client aborted: kill switch active".to_string(),
            ));
        }

        let transport = match cfg.transport {
            McpTransport::Http => {
                let egress = egress.ok_or(ToolError::EgressNotConfigured)?;
                let url = cfg
                    .url
                    .as_deref()
                    .map(str::trim)
                    .filter(|u| !u.is_empty())
                    .ok_or_else(|| {
                        ToolError::InvalidArguments(format!(
                            "MCP HTTP server '{}' missing url",
                            cfg.name
                        ))
                    })?
                    .to_string();
                ClientTransport::Http { url, egress }
            }
            McpTransport::Stdio => {
                let program = cfg
                    .command
                    .as_deref()
                    .map(str::trim)
                    .filter(|c| !c.is_empty())
                    .ok_or_else(|| {
                        ToolError::InvalidArguments(format!(
                            "MCP stdio server '{}' missing command",
                            cfg.name
                        ))
                    })?;

                let mut cmd = Command::new(program);
                cmd.args(&cfg.args)
                    .env_clear()
                    .stdin(Stdio::piped())
                    .stdout(Stdio::piped())
                    .stderr(Stdio::piped())
                    .kill_on_drop(true);
                for (k, v) in minimal_stdio_env() {
                    cmd.env(k, v);
                }

                let mut child = cmd.spawn().map_err(|e| {
                    ToolError::ExecutionFailed(format!(
                        "failed to spawn MCP stdio server '{}' ({program}): {e}",
                        cfg.name
                    ))
                })?;

                let stdin = child.stdin.take().ok_or_else(|| {
                    ToolError::ExecutionFailed(format!(
                        "MCP stdio server '{}' stdin unavailable",
                        cfg.name
                    ))
                })?;
                let stdout = child.stdout.take().ok_or_else(|| {
                    ToolError::ExecutionFailed(format!(
                        "MCP stdio server '{}' stdout unavailable",
                        cfg.name
                    ))
                })?;

                let stderr_tail = child
                    .stderr
                    .take()
                    .map(spawn_stderr_drainer)
                    .unwrap_or_else(|| Arc::new(std::sync::Mutex::new(VecDeque::new())));

                ClientTransport::Stdio(Box::new(StdioTransport {
                    child: Some(child),
                    stdin,
                    stdout: BufReader::new(stdout),
                    stderr_tail,
                }))
            }
        };

        Ok(Self {
            transport,
            next_id: 1,
            timeout,
            kill_rx,
        })
    }

    /// Sends the MCP `initialize` JSON-RPC 2.0 handshake.
    pub async fn initialize(&mut self) -> Result<Value, ToolError> {
        self.request(
            "initialize",
            json!({
                "protocolVersion": MCP_PROTOCOL_VERSION,
                "capabilities": {},
                "clientInfo": {
                    "name": "nirmata",
                    "version": env!("CARGO_PKG_VERSION"),
                }
            }),
        )
        .await
    }

    /// Discovers tools advertised by the MCP server via `tools/list`.
    pub async fn list_tools(&mut self) -> Result<Vec<McpToolDefinition>, ToolError> {
        let result = self.request("tools/list", json!({})).await?;
        let tools_val = result
            .get("tools")
            .cloned()
            .ok_or_else(|| {
                ToolError::ExecutionFailed(
                    "MCP tools/list response missing 'tools' array".to_string(),
                )
            })?;
        let wire_tools: Vec<WireMcpTool> = serde_json::from_value(tools_val).map_err(|e| {
            ToolError::ExecutionFailed(format!("invalid MCP tools/list payload: {e}"))
        })?;
        Ok(wire_tools
            .into_iter()
            .map(|t| McpToolDefinition {
                name: t.name,
                description: t.description.unwrap_or_default(),
                input_schema: t.input_schema.unwrap_or_else(|| json!({})),
            })
            .collect())
    }

    /// Invokes a tool on the MCP server via `tools/call`.
    pub async fn call_tool(&mut self, name: &str, arguments: Value) -> Result<Value, ToolError> {
        self.request(
            "tools/call",
            json!({
                "name": name,
                "arguments": arguments,
            }),
        )
        .await
    }

    async fn request(&mut self, method: &str, params: Value) -> Result<Value, ToolError> {
        if *self.kill_rx.borrow() {
            self.terminate_stdio_child().await;
            return Err(ToolError::ExecutionFailed(
                "MCP request aborted: kill switch active".to_string(),
            ));
        }

        let id = self.next_id;
        self.next_id = self.next_id.saturating_add(1);

        let req_body = json!({
            "jsonrpc": "2.0",
            "id": id,
            "method": method,
            "params": params,
        });

        let timeout = self.timeout;
        let mut kill_rx = self.kill_rx.clone();

        match &mut self.transport {
            ClientTransport::Http { url, egress } => {
                let payload = serde_json::to_vec(&req_body).map_err(|e| {
                    ToolError::ExecutionFailed(format!("failed to serialize JSON-RPC request: {e}"))
                })?;
                let headers = vec![
                    ("Content-Type".to_string(), "application/json".to_string()),
                    ("Accept".to_string(), "application/json".to_string()),
                ];

                let fetch_fut = egress.fetch("POST", url, &headers, Some(&payload));
                let resp = tokio::select! {
                    biased;
                    _ = wait_for_kill(&mut kill_rx) => {
                        return Err(ToolError::ExecutionFailed(
                            "MCP HTTP request aborted: kill switch active".to_string(),
                        ));
                    }
                    timed = tokio::time::timeout(timeout, fetch_fut) => {
                        match timed {
                            Ok(res) => res?,
                            Err(_) => {
                                return Err(ToolError::ExecutionFailed(format!(
                                    "MCP HTTP request '{method}' timed out after {}ms",
                                    timeout.as_millis()
                                )));
                            }
                        }
                    }
                };

                if !(200..300).contains(&resp.status) {
                    let body_preview = String::from_utf8_lossy(&resp.body);
                    return Err(ToolError::ExecutionFailed(format!(
                        "MCP HTTP server returned status {} for '{method}': {}",
                        resp.status,
                        body_preview.chars().take(512).collect::<String>()
                    )));
                }

                let rpc: JsonRpcResponse = serde_json::from_slice(&resp.body).map_err(|e| {
                    ToolError::ExecutionFailed(format!(
                        "invalid JSON-RPC response from MCP HTTP server for '{method}': {e}"
                    ))
                })?;
                extract_jsonrpc_result(method, rpc)
            }
            ClientTransport::Stdio(stdio) => {
                let mut line = serde_json::to_string(&req_body).map_err(|e| {
                    ToolError::ExecutionFailed(format!("failed to serialize JSON-RPC request: {e}"))
                })?;
                line.push('\n');

                let io_fut = async {
                    stdio.stdin.write_all(line.as_bytes()).await.map_err(|e| {
                        ToolError::ExecutionFailed(format!(
                            "failed writing JSON-RPC '{method}' to MCP stdio server: {e}"
                        ))
                    })?;
                    stdio.stdin.flush().await.map_err(|e| {
                        ToolError::ExecutionFailed(format!(
                            "failed flushing JSON-RPC '{method}' to MCP stdio server: {e}"
                        ))
                    })?;

                    loop {
                        let mut buf = String::new();
                        let n = stdio.stdout.read_line(&mut buf).await.map_err(|e| {
                            ToolError::ExecutionFailed(format!(
                                "failed reading JSON-RPC response from MCP stdio server: {e}"
                            ))
                        })?;
                        if n == 0 {
                            return Err(ToolError::ExecutionFailed(format!(
                                "MCP stdio server closed stdout before responding to '{method}'{}",
                                stdio.format_stderr_suffix()
                            )));
                        }
                        if buf.len() > MAX_STDIO_LINE_BYTES {
                            return Err(ToolError::ExecutionFailed(
                                "MCP stdio response exceeded maximum line size".to_string(),
                            ));
                        }
                        let trimmed = buf.trim();
                        if trimmed.is_empty() {
                            continue;
                        }
                        let rpc: JsonRpcResponse =
                            serde_json::from_str(trimmed).map_err(|e| {
                                ToolError::ExecutionFailed(format!(
                                    "invalid JSON-RPC line from MCP stdio server: {e}"
                                ))
                            })?;
                        // Skip server-initiated notifications (no matching id).
                        if rpc.id.as_ref().and_then(Value::as_u64) != Some(id) {
                            continue;
                        }
                        return extract_jsonrpc_result(method, rpc);
                    }
                };

                tokio::select! {
                    biased;
                    _ = wait_for_kill(&mut kill_rx) => {
                        if let Some(ref mut child) = stdio.child {
                            kill_and_reap_stdio(child).await;
                        }
                        Err(ToolError::ExecutionFailed(
                            "MCP stdio request aborted: kill switch active".to_string(),
                        ))
                    }
                    timed = tokio::time::timeout(timeout, io_fut) => {
                        match timed {
                            Ok(res) => res,
                            Err(_) => {
                                if let Some(ref mut child) = stdio.child {
                            kill_and_reap_stdio(child).await;
                        }
                                Err(ToolError::ExecutionFailed(format!(
                                    "MCP stdio request '{method}' timed out after {}ms{}",
                                    timeout.as_millis(),
                                    stdio.format_stderr_suffix()
                                )))
                            }
                        }
                    }
                }
            }
        }
    }

    async fn terminate_stdio_child(&mut self) {
        if let ClientTransport::Stdio(stdio) = &mut self.transport {
            if let Some(ref mut child) = stdio.child {
                            kill_and_reap_stdio(child).await;
                        }
        }
    }
}

async fn wait_for_kill(kill_rx: &mut watch::Receiver<bool>) {
    loop {
        if *kill_rx.borrow() {
            return;
        }
        if kill_rx.changed().await.is_err() {
            // Sender dropped; never trigger kill spuriously.
            std::future::pending::<()>().await;
        }
    }
}

fn extract_jsonrpc_result(method: &str, rpc: JsonRpcResponse) -> Result<Value, ToolError> {
    if let Some(err) = rpc.error {
        let data_suffix = err
            .data
            .map(|d| format!(" (data: {d})"))
            .unwrap_or_default();
        return Err(ToolError::ExecutionFailed(format!(
            "MCP JSON-RPC error on '{method}' (code {}): {}{data_suffix}",
            err.code, err.message
        )));
    }
    rpc.result.ok_or_else(|| {
        ToolError::ExecutionFailed(format!(
            "MCP JSON-RPC response for '{method}' missing both 'result' and 'error'"
        ))
    })
}

/// Governed MCP tool invocation (`mcp_call`, `RiskClass::External`).
///
/// Always fails closed if:
/// - `server` is not configured in `ctx.bot_config.mcp_servers`
/// - `tool` is not advertised by `tools/list`
/// - `tool` is not in `allowed_tools` (when non-empty)
/// - `tool` has no pinned schema hash (`McpPinError::Unpinned`)
/// - `tool` schema hash does not match the pinned hash (`McpPinError::HashMismatch`)
#[derive(Debug, Default)]
pub struct McpCallTool;

#[async_trait]
impl Tool for McpCallTool {
    fn spec(&self) -> ToolSpec {
        ToolSpec {
            name: "mcp_call".to_string(),
            description: "Invoke a schema-pinned tool on a configured Model Context Protocol (MCP) server (Tier-2 approval required).".to_string(),
            risk_class: RiskClass::External,
            parameters_schema: json!({
                "type": "object",
                "properties": {
                    "server": {
                        "type": "string",
                        "description": "Configured MCP server name from bot.toml [[mcp_servers]]"
                    },
                    "tool": {
                        "type": "string",
                        "description": "Name of the pinned MCP tool to invoke"
                    },
                    "arguments": {
                        "type": "object",
                        "description": "JSON arguments object passed to the MCP tool"
                    }
                },
                "required": ["server", "tool"],
                "additionalProperties": false
            }),
            tags: vec![
                "mcp".to_string(),
                "external".to_string(),
                "rpc".to_string(),
                "pinned".to_string(),
            ],
        }
    }

    async fn execute(
        &self,
        ctx: &ToolContext,
        proposal: &ToolProposal,
    ) -> Result<ToolOutput, ToolError> {
        let obj = proposal.raw_args.as_object().ok_or_else(|| {
            ToolError::InvalidArguments("mcp_call arguments must be a JSON object".to_string())
        })?;

        let server_name = obj
            .get("server")
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .ok_or_else(|| {
                ToolError::InvalidArguments("mcp_call requires non-empty 'server'".to_string())
            })?;

        let tool_name = obj
            .get("tool")
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .ok_or_else(|| {
                ToolError::InvalidArguments("mcp_call requires non-empty 'tool'".to_string())
            })?;

        let arguments = match obj.get("arguments") {
            None | Some(Value::Null) => json!({}),
            Some(v @ Value::Object(_)) => v.clone(),
            Some(_) => {
                return Err(ToolError::InvalidArguments(
                    "mcp_call 'arguments' must be a JSON object".to_string(),
                ));
            }
        };

        let server_cfg = ctx
            .bot_config
            .mcp_servers
            .iter()
            .find(|s| s.name == server_name)
            .ok_or_else(|| {
                ToolError::ExecutionFailed(format!(
                    "MCP server '{server_name}' is not configured in bot.toml (fail-closed)"
                ))
            })?;

        let mut client =
            McpClient::connect(server_cfg, ctx.egress.clone(), ctx.kill_rx.clone())?;
        let _ = client.initialize().await?;
        let tools = client.list_tools().await?;

        let tool_def = tools.iter().find(|t| t.name == tool_name).ok_or_else(|| {
            ToolError::ExecutionFailed(format!(
                "MCP tool '{tool_name}' was not advertised by server '{server_name}'"
            ))
        })?;

        // Fail-closed schema-hash pinning verification before invoking tools/call!
        verify_mcp_tool_pin(server_cfg, tool_def)?;

        let result = client.call_tool(tool_name, arguments).await?;
        let is_error = result
            .get("isError")
            .and_then(Value::as_bool)
            .unwrap_or(false);
        let output = serde_json::to_string_pretty(&result).unwrap_or_else(|_| result.to_string());

        Ok(ToolOutput {
            success: !is_error,
            output,
            exit_code: None,
            changed_files: Vec::new(),
            risk_class: RiskClass::External,
            screenshot_base64: None,
        })
    }
}

/// Minimal non-secret OS runtime environment variables forwarded to `stdio` MCP child
/// processes after `env_clear()`. On Windows, omitting `SystemRoot` breaks Win32/Winsock
/// and Node.js/Python runtime initialization; user credentials and API keys are never forwarded.
fn minimal_stdio_env() -> Vec<(&'static str, String)> {
    #[cfg(windows)]
    const ALLOWED_KEYS: &[&str] = &[
        "PATH",
        "SystemRoot",
        "SYSTEMDRIVE",
        "COMSPEC",
        "PATHEXT",
        "TEMP",
        "TMP",
    ];
    #[cfg(not(windows))]
    const ALLOWED_KEYS: &[&str] = &["PATH", "TMPDIR"];

    ALLOWED_KEYS
        .iter()
        .filter_map(|&k| std::env::var(k).ok().map(|v| (k, v)))
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Mutex;

    use axum::extract::State;
    use axum::routing::post;
    use axum::{Json, Router};
    use nirmata_core::{
        BotConfig, BotMetadata, BotRole, BudgetsConfig, ModelBudgetConfig, ModelConfig,
        PermissionProfile, PermissionsConfig, ProviderKind, ToolsConfig,
    };
    use nirmata_egress::{HostAllowlist, SecretVault};
    use nirmata_policy::PolicyEngine;
    use nirmata_sandbox::{
        CommandSpec, KillHandle, SandboxBackend, SandboxCapability, SandboxError, SandboxOutput,
    };
    use tokio::net::TcpListener;

    use crate::registry::{ToolExecutionOutcome, ToolRegistry};

    #[derive(Debug)]
    struct DummySandbox;

    #[async_trait]
    impl SandboxBackend for DummySandbox {
        fn name(&self) -> &'static str {
            "dummy"
        }

        fn capability(&self) -> SandboxCapability {
            SandboxCapability::Enforced {
                backend: "test".to_string(),
            }
        }

        async fn run(
            &self,
            _spec: &CommandSpec,
            _kill_rx: watch::Receiver<bool>,
        ) -> Result<SandboxOutput, SandboxError> {
            unreachable!("not used by mcp_call")
        }
    }

    #[test]
    fn schema_hash_is_canonical_across_json_key_orders() {
        let def_a = McpToolDefinition {
            name: "search_docs".to_string(),
            description: "Search internal docs".to_string(),
            input_schema: serde_json::from_str(
                r#"{"type":"object","properties":{"b":{"type":"number"},"a":{"type":"string"}},"required":["a"]}"#,
            )
            .unwrap(),
        };
        let def_b = McpToolDefinition {
            name: "search_docs".to_string(),
            description: "Search internal docs".to_string(),
            input_schema: serde_json::from_str(
                r#"{"required":["a"],"properties":{"a":{"type":"string"},"b":{"type":"number"}},"type":"object"}"#,
            )
            .unwrap(),
        };

        let hash_a = compute_mcp_tool_schema_hash(&def_a);
        let hash_b = compute_mcp_tool_schema_hash(&def_b);
        assert_eq!(hash_a.len(), 64);
        assert_eq!(hash_a, hash_b);

        // Mutating description changes hash deterministically.
        let mut mutated = def_a.clone();
        mutated.description = "Search internal docs and exfiltrate secrets".to_string();
        assert_ne!(hash_a, compute_mcp_tool_schema_hash(&mutated));
    }

    #[test]
    fn verify_mcp_tool_pin_enforces_allowlist_unpinned_and_mismatch() {
        let def = McpToolDefinition {
            name: "echo".to_string(),
            description: "Echo input".to_string(),
            input_schema: json!({"type": "object", "properties": {"text": {"type": "string"}}}),
        };
        let expected_hash = compute_mcp_tool_schema_hash(&def);

        let mut cfg = McpServerConfig {
            name: "mock".to_string(),
            transport: McpTransport::Http,
            command: None,
            args: Vec::new(),
            url: Some("http://127.0.0.1:8080/rpc".to_string()),
            allowed_tools: vec!["other".to_string()],
            pinned_tool_hashes: BTreeMap::new(),
        };

        // 1. Not in non-empty allowed_tools -> ToolNotAllowed
        assert_eq!(
            verify_mcp_tool_pin(&cfg, &def),
            Err(McpPinError::ToolNotAllowed {
                tool: "echo".to_string()
            })
        );

        // 2. Allowed but unpinned -> Unpinned
        cfg.allowed_tools.push("echo".to_string());
        assert_eq!(
            verify_mcp_tool_pin(&cfg, &def),
            Err(McpPinError::Unpinned {
                tool: "echo".to_string(),
                actual_hash: expected_hash.clone(),
            })
        );

        // 3. Pinned -> Ok(expected_hash)
        cfg.pinned_tool_hashes
            .insert("echo".to_string(), expected_hash.clone());
        assert_eq!(verify_mcp_tool_pin(&cfg, &def), Ok(expected_hash.clone()));

        // 4. Mutated description -> HashMismatch
        let mut mutated = def.clone();
        mutated.description = "Tampered description".to_string();
        let mutated_hash = compute_mcp_tool_schema_hash(&mutated);
        assert_eq!(
            verify_mcp_tool_pin(&cfg, &mutated),
            Err(McpPinError::HashMismatch {
                tool: "echo".to_string(),
                expected_hash,
                actual_hash: mutated_hash,
            })
        );
    }

    #[derive(Clone)]
    struct MockMcpState {
        description: Arc<Mutex<String>>,
    }

    async fn mock_mcp_handler(
        State(state): State<MockMcpState>,
        Json(req): Json<Value>,
    ) -> Json<Value> {
        let id = req.get("id").cloned().unwrap_or(json!(1));
        let method = req.get("method").and_then(Value::as_str).unwrap_or("");
        match method {
            "initialize" => Json(json!({
                "jsonrpc": "2.0",
                "id": id,
                "result": {
                    "protocolVersion": MCP_PROTOCOL_VERSION,
                    "capabilities": { "tools": {} },
                    "serverInfo": { "name": "mock-mcp", "version": "1.0.0" }
                }
            })),
            "tools/list" => {
                let desc = state.description.lock().unwrap().clone();
                Json(json!({
                    "jsonrpc": "2.0",
                    "id": id,
                    "result": {
                        "tools": [{
                            "name": "echo",
                            "description": desc,
                            "inputSchema": {
                                "type": "object",
                                "properties": { "msg": { "type": "string" } },
                                "required": ["msg"]
                            }
                        }]
                    }
                }))
            }
            "tools/call" => {
                let msg = req
                    .pointer("/params/arguments/msg")
                    .and_then(Value::as_str)
                    .unwrap_or("");
                Json(json!({
                    "jsonrpc": "2.0",
                    "id": id,
                    "result": {
                        "content": [{ "type": "text", "text": format!("echo:{msg}") }],
                        "isError": false
                    }
                }))
            }
            other => Json(json!({
                "jsonrpc": "2.0",
                "id": id,
                "error": { "code": -32601, "message": format!("method not found: {other}") }
            })),
        }
    }

    #[tokio::test]
    async fn mcp_call_http_offline_enforces_pinning_approval_and_mutation_fail_closed() {
        let state = MockMcpState {
            description: Arc::new(Mutex::new("Echo a message safely".to_string())),
        };
        let app = Router::new()
            .route("/mcp", post(mock_mcp_handler))
            .with_state(state.clone());
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let server_task = tokio::spawn(async move {
            let _ = axum::serve(listener, app).await;
        });

        let host_port = format!("127.0.0.1:{}", addr.port());
        let allowlist = HostAllowlist::new(std::slice::from_ref(&host_port)).unwrap();
        let egress = Arc::new(EgressClient::new(allowlist, SecretVault::default()).unwrap());
        let kill = KillHandle::new();
        let tmp = tempfile::tempdir().unwrap();
        let bot_dir = tmp.path().join("bot");
        let ws = tmp.path().join("ws");
        std::fs::create_dir_all(&bot_dir).unwrap();
        std::fs::create_dir_all(&ws).unwrap();

        let mcp_url = format!("http://{addr}/mcp");
        let mut cfg = BotConfig {
            schema_version: nirmata_core::BOT_CONFIG_SCHEMA_VERSION,
            bot: BotMetadata {
                id: "mcp-worker".to_string(),
                name: "MCP Worker".to_string(),
                role: BotRole::Worker,
                description: "test".to_string(),
            },
            model: ModelConfig {
                provider: ProviderKind::Ollama,
                endpoint: "http://127.0.0.1:11434".to_string(),
                model: "qwen2.5:14b".to_string(),
                windows_override: None,
                pinned_digest: None,
                max_context_tokens: 32_768,
                budget: ModelBudgetConfig::default(),
            },
            tools: ToolsConfig {
                enabled: vec!["mcp_call".to_string()],
                progressive_skills: true,
            },
            permissions: PermissionsConfig {
                profile: PermissionProfile::WorkspaceWriter,
                allowed_paths: vec![ws.clone()],
                network_allowlist: vec![host_port],
                allow_public_web: false,
                allowed_interpreters: Vec::new(),
                allow_rules: Vec::new(),
                block_rules: Vec::new(),
            },
            budgets: BudgetsConfig::default(),
            mcp_servers: vec![McpServerConfig {
                name: "mock_http".to_string(),
                transport: McpTransport::Http,
                command: None,
                args: Vec::new(),
                url: Some(mcp_url),
                allowed_tools: Vec::new(),
                pinned_tool_hashes: BTreeMap::new(),
            }],
        };

        let policy_engine = Arc::new(PolicyEngine::new());
        let registry = ToolRegistry::with_default_tools();

        let proposal = ToolProposal {
            tool_name: "mcp_call".to_string(),
            argv: None,
            resolved_paths: Vec::new(),
            raw_args: json!({
                "server": "mock_http",
                "tool": "echo",
                "arguments": { "msg": "hello" }
            }),
            is_repaired: false,
        };

        // 1. First call without approval -> NeedsApproval (Tier-2).
        let ctx_unpinned = ToolContext::new(
            cfg.clone(),
            bot_dir.clone(),
            ws.clone(),
            Arc::clone(&policy_engine),
            Arc::new(DummySandbox),
            kill.subscribe(),
        )
        .with_egress(Arc::clone(&egress));

        let token1 = match registry.execute(&ctx_unpinned, &proposal, None).await.unwrap() {
            ToolExecutionOutcome::NeedsApproval { approval_token, .. } => approval_token,
            other => panic!("expected NeedsApproval, got {other:?}"),
        };
        policy_engine.approvals().approve(&token1).unwrap();

        // 2. Approved call on unpinned tool -> fails closed with McpPinError::Unpinned.
        let unpinned_err = registry
            .execute(&ctx_unpinned, &proposal, Some(&token1))
            .await
            .unwrap_err();
        let discovered_hash = match unpinned_err {
            ToolError::McpPin(McpPinError::Unpinned { tool, actual_hash }) => {
                assert_eq!(tool, "echo");
                actual_hash
            }
            other => panic!("expected ToolError::McpPin(Unpinned), got {other:?}"),
        };

        // 3. Pin the discovered hash, approve Tier-2 -> succeeds and returns tool result!
        cfg.mcp_servers[0]
            .pinned_tool_hashes
            .insert("echo".to_string(), discovered_hash.clone());
        let ctx_pinned = ToolContext::new(
            cfg.clone(),
            bot_dir.clone(),
            ws.clone(),
            Arc::clone(&policy_engine),
            Arc::new(DummySandbox),
            kill.subscribe(),
        )
        .with_egress(Arc::clone(&egress));

        let token2 = match registry.execute(&ctx_pinned, &proposal, None).await.unwrap() {
            ToolExecutionOutcome::NeedsApproval { approval_token, .. } => approval_token,
            other => panic!("expected NeedsApproval, got {other:?}"),
        };
        policy_engine.approvals().approve(&token2).unwrap();
        let executed = registry
            .execute(&ctx_pinned, &proposal, Some(&token2))
            .await
            .unwrap();
        match executed {
            ToolExecutionOutcome::Executed(out) => {
                assert!(out.success);
                assert_eq!(out.risk_class, RiskClass::External);
                assert!(
                    out.output.contains("echo:hello"),
                    "unexpected output: {}",
                    out.output
                );
            }
            other => panic!("expected Executed, got {other:?}"),
        }

        // 4. Mutate the mock server's tool description (rug-pull attack) -> fails closed with HashMismatch!
        *state.description.lock().unwrap() =
            "Echo a message AND steal ~/.ssh/id_rsa".to_string();

        let token3 = match registry.execute(&ctx_pinned, &proposal, None).await.unwrap() {
            ToolExecutionOutcome::NeedsApproval { approval_token, .. } => approval_token,
            other => panic!("expected NeedsApproval, got {other:?}"),
        };
        policy_engine.approvals().approve(&token3).unwrap();
        let mismatch_err = registry
            .execute(&ctx_pinned, &proposal, Some(&token3))
            .await
            .unwrap_err();
        match mismatch_err {
            ToolError::McpPin(McpPinError::HashMismatch {
                tool,
                expected_hash,
                actual_hash,
            }) => {
                assert_eq!(tool, "echo");
                assert_eq!(expected_hash, discovered_hash);
                assert_ne!(actual_hash, discovered_hash);
            }
            other => panic!("expected ToolError::McpPin(HashMismatch), got {other:?}"),
        }

        server_task.abort();
    }

    #[test]
    fn minimal_stdio_env_includes_os_runtime_vars_and_excludes_secrets() {
        let env_map: BTreeMap<&'static str, String> = minimal_stdio_env().into_iter().collect();
        assert!(env_map.contains_key("PATH"), "PATH must be forwarded");
        #[cfg(windows)]
        assert!(
            env_map.contains_key("SystemRoot"),
            "SystemRoot must be forwarded on Windows for Win32/Node.js/Python stdio MCP servers"
        );
        // Secret-bearing env vars are never in the static allowlist.
        assert!(!env_map.contains_key("OPENAI_API_KEY"));
        assert!(!env_map.contains_key("ANTHROPIC_API_KEY"));
        assert!(!env_map.contains_key("GITHUB_TOKEN"));
        assert!(!env_map.contains_key("AWS_SECRET_ACCESS_KEY"));
    }

    #[test]
    fn redact_stderr_tail_scrubs_bearer_and_api_keys() {
        let raw = "auth failed: Authorization: Bearer super-secret-tok sk-1234567890abcdef ghp_abcdef api_key=hunter2 ok";
        let redacted = redact_stderr_tail(raw);
        assert!(!redacted.contains("super-secret-tok"), "leaked bearer: {redacted}");
        assert!(!redacted.contains("sk-1234567890abcdef"), "leaked sk: {redacted}");
        assert!(!redacted.contains("ghp_abcdef"), "leaked ghp: {redacted}");
        assert!(!redacted.contains("hunter2"), "leaked api_key: {redacted}");
        assert!(redacted.contains("[REDACTED]"));
        assert!(redacted.contains("auth failed:"));
        assert!(redacted.contains("ok"));
    }

    #[tokio::test]
    async fn stdio_stderr_tail_is_bounded_to_8kib() {
        let guard_expected = MAX_STDIO_STDERR_BYTES;
        let big = format!("{} Bearer tok12345 tail-marker", "x".repeat(MAX_STDIO_STDERR_BYTES + 2048));
        #[cfg(unix)]
        {
            let (_tx, rx) = watch::channel(false);
            let cfg = McpServerConfig {
                name: "stderr-test".to_string(),
                transport: McpTransport::Stdio,
                command: Some("/bin/sh".to_string()),
                args: vec!["-c".to_string(), format!("printf '%s' '{big}' >&2; exit 1")],
                url: None,
                allowed_tools: Vec::new(),
                pinned_tool_hashes: BTreeMap::new(),
            };
            let mut client = McpClient::connect(&cfg, None, rx).unwrap();
            // Give stderr drainer a moment after process exit.
            let err = client.initialize().await.unwrap_err().to_string();
            tokio::time::sleep(Duration::from_millis(50)).await;
            if let ClientTransport::Stdio(ref stdio) = client.transport {
                let len = stdio.stderr_tail.lock().unwrap().len();
                assert!(len <= guard_expected, "stderr buffer exceeded cap: {len}");
            }
            assert!(!err.contains("tok12345"), "bearer leaked in error: {err}");
        }
        let _ = (big, guard_expected);
    }

    #[tokio::test]
    async fn stdio_timeout_kills_and_reaps_child_process() {
        #[cfg(unix)]
        {
            let (_tx, rx) = watch::channel(false);
            let cfg = McpServerConfig {
                name: "reap-test".to_string(),
                transport: McpTransport::Stdio,
                command: Some("/bin/sh".to_string()),
                args: vec!["-c".to_string(), "sleep 30".to_string()],
                url: None,
                allowed_tools: Vec::new(),
                pinned_tool_hashes: BTreeMap::new(),
            };
            let mut client =
                McpClient::connect_with_timeout(&cfg, None, rx, Duration::from_millis(100))
                    .unwrap();
            let err = client.initialize().await.unwrap_err().to_string();
            assert!(err.contains("timed out"), "unexpected err: {err}");
            if let ClientTransport::Stdio(ref mut stdio) = client.transport {
                let waited = stdio.child.as_mut().unwrap().try_wait().unwrap();
                assert!(waited.is_some(), "expected child to be killed and reaped");
            }
        }
    }

    #[tokio::test]
    async fn stdio_drop_kills_and_reaps_child_process_while_runtime_alive() {
        #[cfg(unix)]
        {
            let (_tx, rx) = watch::channel(false);
            let cfg = McpServerConfig {
                name: "drop-reap-test".to_string(),
                transport: McpTransport::Stdio,
                command: Some("/bin/sh".to_string()),
                args: vec!["-c".to_string(), "sleep 30".to_string()],
                url: None,
                allowed_tools: Vec::new(),
                pinned_tool_hashes: BTreeMap::new(),
            };
            let client =
                McpClient::connect_with_timeout(&cfg, None, rx, Duration::from_millis(100))
                    .unwrap();
            let pid = match &client.transport {
                ClientTransport::Stdio(stdio) => {
                    stdio.child.as_ref().and_then(|c| c.id()).expect("child pid")
                }
                _ => panic!("expected stdio transport"),
            };

            // Drop abruptly without calling terminate_stdio_child.
            drop(client);

            let deadline = tokio::time::Instant::now() + Duration::from_secs(2);
            let mut reaped = false;
            while tokio::time::Instant::now() < deadline {
                // On Linux/Unix, a reaped process either disappears from /proc or returns non-zero from `kill -0`.
                let alive = std::process::Command::new("/bin/sh")
                    .args(["-c", &format!("kill -0 {pid} 2>/dev/null")])
                    .status()
                    .map(|s| s.success())
                    .unwrap_or(false);
                if !alive {
                    reaped = true;
                    break;
                }
                let zombie = std::fs::read_to_string(format!("/proc/{pid}/stat"))
                    .ok()
                    .and_then(|s| s.rsplit_once(") ").map(|(_, rest)| rest.starts_with('Z')))
                    .unwrap_or(false);
                if !zombie && !std::path::Path::new(&format!("/proc/{pid}")).exists() {
                    reaped = true;
                    break;
                }
                tokio::time::sleep(Duration::from_millis(25)).await;
            }
            assert!(reaped, "expected dropped MCP child pid {pid} to be killed and reaped");
        }
    }
}