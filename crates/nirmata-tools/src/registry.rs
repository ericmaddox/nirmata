//! Tool registry, execution context, lazy tool search, and policy-gated dispatch.

use std::collections::{BTreeSet, HashMap};
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use async_trait::async_trait;
use nirmata_core::{BotConfig, ChangedFile, PolicyDecision, RiskClass};
use nirmata_egress::EgressClient;
use nirmata_policy::{PolicyContext, PolicyEngine, ToolProposal};
use nirmata_sandbox::{NetworkMode, SandboxBackend, SandboxCapability};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use tokio::sync::watch;
use tracing::{debug, warn};

use crate::browser_tool::BrowserTool;
use crate::computer_control::{ComputerControlTool, VmIsolationStatus};
use crate::error::ToolError;
use crate::exec_tools::{ArgvExecTool, PythonTool, ShellTool};
use crate::fs_tools::{FileEditTool, FileReadTool, FileWriteTool, SearchFilesTool};
use crate::handoff_tool::HandoffTool;
use crate::mcp_client::McpCallTool;
use crate::skill_tool::LoadSkillTool;
use crate::web_tools::{WebFetchTool, WebSearchTool};

/// Declarative metadata and JSON Schema for a registered tool.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ToolSpec {
    /// Canonical tool identifier (e.g., `file_read`, `file_edit`, `argv_exec`).
    pub name: String,
    /// Concise human- and model-readable description of what the tool does.
    pub description: String,
    /// Baseline risk classification for the tool.
    pub risk_class: RiskClass,
    /// JSON Schema describing the tool's input parameters.
    pub parameters_schema: serde_json::Value,
    /// Searchable tags used by lazy [`ToolRegistry::tool_search`].
    pub tags: Vec<String>,
}

/// Callback invoked only after policy returns `Allow`, immediately before `tool.execute`.
pub type PreExecuteHook = Arc<dyn Fn(&str, RiskClass) -> Result<(), String> + Send + Sync>;

/// Execution context passed to every tool invocation.
#[derive(Clone)]
pub struct ToolContext {
    /// Validated bot configuration (role, enabled tools, allowed paths, egress allowlist).
    pub bot_config: BotConfig,
    /// Canonical root directory of the bot folder (unconditionally write-protected).
    pub bot_folder_root: PathBuf,
    /// Primary workspace root directory for anchoring relative paths and default `cwd`.
    pub workspace_root: PathBuf,
    /// Fail-closed policy engine evaluated before every tool execution.
    pub policy_engine: Arc<PolicyEngine>,
    /// OS-level sandbox backend for subprocess execution tools.
    pub sandbox: Arc<dyn SandboxBackend>,
    /// Optional local egress client enforcing host allowlist and secret scoping.
    pub egress: Option<Arc<EgressClient>>,
    /// Optional loopback egress proxy port for sandboxed subprocesses (`NetworkMode::LoopbackProxy`).
    pub egress_proxy_port: Option<u16>,
    /// Verified disposable VM isolation status (defaults to `HostBareMetal`, fail-closed).
    pub vm_isolation: VmIsolationStatus,
    /// Whether the current bot session has been tainted by untrusted external data.
    pub session_tainted: bool,
    /// Optional set of currently enabled skill names (enforced by `load_skill`).
    pub enabled_skills: Option<BTreeSet<String>>,
    /// Optional hook invoked ONLY after policy returns `Allow`, immediately before `tool.execute`.
    /// Used by the daemon to capture pre-write workspace snapshots right before execution.
    pub pre_execute_hook: Option<PreExecuteHook>,
    /// Kill-switch receiver that terminates active sandboxed processes when `true`.
    pub kill_rx: watch::Receiver<bool>,
}

impl std::fmt::Debug for ToolContext {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ToolContext")
            .field("bot_id", &self.bot_config.bot.id)
            .field("bot_folder_root", &self.bot_folder_root)
            .field("workspace_root", &self.workspace_root)
            .field("sandbox_backend", &self.sandbox.name())
            .field("sandbox_capability", &self.sandbox.capability())
            .field("egress_configured", &self.egress.is_some())
            .field("egress_proxy_port", &self.egress_proxy_port)
            .field("vm_isolation", &self.vm_isolation)
            .field("session_tainted", &self.session_tainted)
            .field("enabled_skills", &self.enabled_skills)
            .finish()
    }
}

impl ToolContext {
    /// Constructs a new [`ToolContext`] with `egress: None` and `egress_proxy_port: None`.
    #[must_use]
    pub fn new(
        bot_config: BotConfig,
        bot_folder_root: PathBuf,
        workspace_root: PathBuf,
        policy_engine: Arc<PolicyEngine>,
        sandbox: Arc<dyn SandboxBackend>,
        kill_rx: watch::Receiver<bool>,
    ) -> Self {
        Self {
            bot_config,
            bot_folder_root,
            workspace_root,
            policy_engine,
            sandbox,
            egress: None,
            egress_proxy_port: None,
            vm_isolation: VmIsolationStatus::HostBareMetal,
            session_tainted: false,
            enabled_skills: None,
            pre_execute_hook: None,
            kill_rx,
        }
    }

    /// Attaches an [`EgressClient`] to this context.
    #[must_use]
    pub fn with_egress(mut self, egress: Arc<EgressClient>) -> Self {
        self.egress = Some(egress);
        self
    }

    /// Configures a loopback egress proxy port for sandboxed subprocesses.
    #[must_use]
    pub fn with_egress_proxy_port(mut self, port: u16) -> Self {
        self.egress_proxy_port = Some(port);
        self
    }

    /// Configures the verified VM isolation status for this execution context.
    #[must_use]
    pub fn with_vm_isolation(mut self, vm_isolation: VmIsolationStatus) -> Self {
        self.vm_isolation = vm_isolation;
        self
    }

    /// Configures whether the current session is tainted by untrusted external data.
    #[must_use]
    pub fn with_session_tainted(mut self, tainted: bool) -> Self {
        self.session_tainted = tainted;
        self
    }

    /// Configures the set of enabled skill names permitted for `load_skill`.
    #[must_use]
    pub fn with_enabled_skills(mut self, skills: BTreeSet<String>) -> Self {
        self.enabled_skills = Some(skills);
        self
    }

    /// Attaches a hook invoked ONLY after policy returns `Allow`, immediately before `tool.execute`.
    #[must_use]
    pub fn with_pre_execute_hook<F>(mut self, hook: F) -> Self
    where
        F: Fn(&str, RiskClass) -> Result<(), String> + Send + Sync + 'static,
    {
        self.pre_execute_hook = Some(Arc::new(hook));
        self
    }

    /// Returns `true` if the configured sandbox backend reports [`SandboxCapability::Enforced`].
    #[must_use]
    pub fn sandbox_enforced(&self) -> bool {
        matches!(self.sandbox.capability(), SandboxCapability::Enforced { .. })
    }

    /// Returns the [`NetworkMode`] to apply to sandboxed subprocesses.
    #[must_use]
    pub fn network_mode(&self) -> NetworkMode {
        match self.egress_proxy_port {
            Some(port) => NetworkMode::LoopbackProxy { port },
            None => NetworkMode::Disabled,
        }
    }
}

/// Structured output returned when a tool executes.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ToolOutput {
    /// Whether the tool completed its intended operation successfully.
    pub success: bool,
    /// Human- and model-readable output payload (file contents, stdout/stderr, matches, etc.).
    pub output: String,
    /// Optional process exit code for execution tools.
    pub exit_code: Option<i32>,
    /// Files modified by this tool call along with post-write SHA-256 digests.
    pub changed_files: Vec<ChangedFile>,
    /// Effective risk class of the executed tool invocation.
    pub risk_class: RiskClass,
    /// Optional Base64-encoded PNG screenshot captured by browser/UI tools.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub screenshot_base64: Option<String>,
}

/// Policy-gated outcome of [`ToolRegistry::execute`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "outcome", rename_all = "snake_case")]
pub enum ToolExecutionOutcome {
    /// Policy permitted execution and the tool ran to completion.
    Executed(ToolOutput),
    /// Policy requires explicit human approval carrying `approval_token` before execution.
    NeedsApproval {
        /// Single-use, argument-bound approval token issued by [`PolicyEngine`].
        approval_token: String,
        /// Explanation of why human approval is required.
        reason: String,
    },
    /// Policy denied the tool invocation (fail-closed).
    Denied {
        /// Explanation of why the invocation was denied.
        reason: String,
    },
}

/// Async trait implemented by all Nirmata tools registered in [`ToolRegistry`].
#[async_trait]
pub trait Tool: Send + Sync {
    /// Returns the tool's declarative [`ToolSpec`].
    fn spec(&self) -> ToolSpec;

    /// Normalizes/extracts structured fields (`resolved_paths`, `argv`) from `raw_args`
    /// BEFORE [`PolicyEngine::evaluate`] runs so policy checks are always argument-aware.
    fn prepare_proposal(
        &self,
        _ctx: &ToolContext,
        proposal: &ToolProposal,
    ) -> Result<ToolProposal, ToolError> {
        Ok(proposal.clone())
    }

    /// Async version of [`Tool::prepare_proposal`] invoked by [`ToolRegistry::execute`]
    /// and the daemon agent loop before policy evaluation. Defaults to calling the
    /// synchronous [`Tool::prepare_proposal`].
    async fn prepare_proposal_async(
        &self,
        ctx: &ToolContext,
        proposal: &ToolProposal,
    ) -> Result<ToolProposal, ToolError> {
        self.prepare_proposal(ctx, proposal)
    }

    /// Executes the tool after policy approval has been granted.
    async fn execute(
        &self,
        ctx: &ToolContext,
        proposal: &ToolProposal,
    ) -> Result<ToolOutput, ToolError>;
}

/// Computes the hex-encoded SHA-256 digest of a byte slice.
#[must_use]
pub fn compute_bytes_sha256(bytes: &[u8]) -> String {
    let mut hasher = Sha256::new();
    hasher.update(bytes);
    hex::encode(hasher.finalize())
}

/// Reads a file from disk and computes its hex-encoded SHA-256 digest.
pub fn compute_file_sha256(path: &Path) -> Result<String, ToolError> {
    let bytes = fs::read(path)?;
    Ok(compute_bytes_sha256(&bytes))
}

/// Anchors a raw path against `workspace_root` if it is relative, while preserving
/// empty paths, absolute paths, and UNC/device prefixes verbatim so `nirmata-policy`
/// can reject forbidden prefixes fail-closed.
pub(crate) fn anchor_path(raw: &Path, workspace_root: &Path) -> PathBuf {
    if raw.as_os_str().is_empty() {
        return PathBuf::new();
    }
    let lossy = raw.to_string_lossy();
    // Map common local-model virtual workspace aliases (`/workspace` or `/workspace/...`)
    // onto `workspace_root` before `nirmata-policy` runs full symlink/traversal checks.
    if lossy == "/workspace" || lossy == r"\workspace" {
        return workspace_root.to_path_buf();
    }
    if let Some(rest) = lossy
        .strip_prefix("/workspace/")
        .or_else(|| lossy.strip_prefix(r"\workspace\"))
    {
        return workspace_root.join(rest);
    }
    if raw.is_absolute() || lossy.starts_with(r"\\") || lossy.starts_with("//") {
        raw.to_path_buf()
    } else {
        workspace_root.join(raw)
    }
}

/// Formats a canonical modified path as a workspace-relative path when inside
/// `workspace_root`, falling back to the canonical display string.
pub(crate) fn format_changed_path(canonical_file: &Path, workspace_root: &Path) -> String {
    let canonical_ws = fs::canonicalize(workspace_root).unwrap_or_else(|_| workspace_root.to_path_buf());
    let file_norm = strip_windows_verbatim(canonical_file);
    let ws_norm = strip_windows_verbatim(&canonical_ws);

    if let Ok(rel) = file_norm.strip_prefix(&ws_norm) {
        return rel.to_string_lossy().replace('\\', "/");
    }

    #[cfg(windows)]
    {
        let file_lower = file_norm.to_string_lossy().to_lowercase();
        let ws_lower = ws_norm.to_string_lossy().to_lowercase();
        let ws_prefix = if ws_lower.ends_with('\\') {
            ws_lower
        } else {
            format!("{ws_lower}\\")
        };
        if file_lower.starts_with(&ws_prefix) {
            let file_str = file_norm.to_string_lossy();
            if let Some(tail) = file_str.get(ws_prefix.len()..) {
                return tail.replace('\\', "/");
            }
        }
    }

    file_norm.to_string_lossy().into_owned()
}

fn strip_windows_verbatim(path: &Path) -> PathBuf {
    #[cfg(windows)]
    {
        let s = path.to_string_lossy();
        if let Some(stripped) = s.strip_prefix(r"\\?\") {
            return PathBuf::from(stripped);
        }
    }
    path.to_path_buf()
}

/// Maps `nirmata-tools` canonical names (`file_read`, `file_write`) to the names
/// recognized by `nirmata-policy::PolicyEngine` when the requested tool is explicitly
/// enabled in `bot_config.tools.enabled`.
fn normalize_for_policy(
    bot_config: &BotConfig,
    proposal: &ToolProposal,
) -> (BotConfig, ToolProposal) {
    let req_norm = proposal.tool_name.trim().to_ascii_lowercase();
    let is_enabled = bot_config
        .tools
        .enabled
        .iter()
        .any(|t| t.trim().eq_ignore_ascii_case(&req_norm));

    if !is_enabled {
        return (bot_config.clone(), proposal.clone());
    }

    let mapped = match req_norm.as_str() {
        "file_read" => Some("read_file"),
        "file_write" => Some("write_file"),
        _ => None,
    };

    let Some(policy_tool_name) = mapped else {
        return (bot_config.clone(), proposal.clone());
    };

    let mut cfg = bot_config.clone();
    for entry in &mut cfg.tools.enabled {
        if entry.trim().eq_ignore_ascii_case(&req_norm) {
            *entry = policy_tool_name.to_string();
        }
    }

    let mut prop = proposal.clone();
    prop.tool_name = policy_tool_name.to_string();
    (cfg, prop)
}

/// Central registry of Nirmata tools with lazy schema discovery and mandatory
/// fail-closed [`PolicyEngine`] evaluation before every execution.
#[derive(Default)]
pub struct ToolRegistry {
    tools: HashMap<String, Arc<dyn Tool>>,
}

impl std::fmt::Debug for ToolRegistry {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let mut names: Vec<&String> = self.tools.keys().collect();
        names.sort();
        f.debug_struct("ToolRegistry").field("tools", &names).finish()
    }
}

impl ToolRegistry {
    /// Creates an empty [`ToolRegistry`].
    #[must_use]
    pub fn new() -> Self {
        Self {
            tools: HashMap::new(),
        }
    }

    /// Creates a [`ToolRegistry`] pre-populated with all built-in Nirmata tools:
    /// `file_read`, `file_write`, `file_edit`, `search_files`, `argv_exec`,
    /// `shell`, `python`, `web_fetch`, `web_search`, `browser_control`,
    /// `computer_control`, and `handoff`.
    ///
    /// Note: `browser_control` and `computer_control` are opt-in External/Destructive
    /// tools and are never enabled in default worker bot profiles.
    #[must_use]
    pub fn with_default_tools() -> Self {
        let mut registry = Self::new();
        registry.register(Arc::new(FileReadTool));
        registry.register(Arc::new(FileWriteTool));
        registry.register(Arc::new(FileEditTool));
        registry.register(Arc::new(SearchFilesTool));
        registry.register(Arc::new(ArgvExecTool));
        registry.register(Arc::new(ShellTool));
        registry.register(Arc::new(PythonTool));
        registry.register(Arc::new(WebFetchTool));
        registry.register(Arc::new(WebSearchTool::default()));
        registry.register(Arc::new(BrowserTool::with_cdp_auto()));
        registry.register(Arc::new(ComputerControlTool::with_unavailable_driver()));
        registry.register(Arc::new(HandoffTool));
        registry.register(Arc::new(LoadSkillTool));
        registry.register(Arc::new(McpCallTool));
        registry
    }

    /// Registers a tool under its canonical lowercase [`ToolSpec::name`].
    pub fn register(&mut self, tool: Arc<dyn Tool>) {
        let key = tool.spec().name.trim().to_ascii_lowercase();
        self.tools.insert(key, tool);
    }

    /// Looks up a registered tool by name (case-insensitive).
    #[must_use]
    pub fn get(&self, name: &str) -> Option<Arc<dyn Tool>> {
        let key = name.trim().to_ascii_lowercase();
        self.tools.get(&key).cloned()
    }

    /// Returns the [`ToolSpec`] for a registered tool by name.
    #[must_use]
    pub fn spec(&self, name: &str) -> Option<ToolSpec> {
        self.get(name).map(|t| t.spec())
    }

    /// Lazily searches registered tools matching `query`, strictly filtered to tools
    /// listed in `enabled`.
    ///
    /// This allows the model to discover and load only the tool schemas it needs
    /// instead of dumping every tool schema into the prompt on every turn.
    #[must_use]
    pub fn tool_search(&self, query: &str, enabled: &[String]) -> Vec<ToolSpec> {
        let enabled_norm: Vec<String> = enabled
            .iter()
            .map(|s| s.trim().to_ascii_lowercase())
            .filter(|s| !s.is_empty())
            .collect();

        if enabled_norm.is_empty() {
            return Vec::new();
        }

        let terms: Vec<String> = query
            .split_whitespace()
            .map(|t| t.to_ascii_lowercase())
            .filter(|t| !t.is_empty())
            .collect();

        let mut scored: Vec<(u8, ToolSpec)> = Vec::new();

        for (key, tool) in &self.tools {
            if !enabled_norm.iter().any(|e| e == key) {
                continue;
            }
            let spec = tool.spec();

            if terms.is_empty() {
                scored.push((0, spec));
                continue;
            }

            let name_lower = spec.name.to_ascii_lowercase();
            let desc_lower = spec.description.to_ascii_lowercase();
            let tags_lower: Vec<String> = spec
                .tags
                .iter()
                .map(|t| t.to_ascii_lowercase())
                .collect();

            let all_match = terms.iter().all(|term| {
                name_lower.contains(term)
                    || desc_lower.contains(term)
                    || tags_lower.iter().any(|tag| tag.contains(term))
            });

            if !all_match {
                continue;
            }

            let rank = if terms.len() == 1 && name_lower == terms[0] {
                0
            } else if terms.iter().any(|term| name_lower.contains(term)) {
                1
            } else if terms
                .iter()
                .any(|term| tags_lower.iter().any(|tag| tag.contains(term)))
            {
                2
            } else {
                3
            };

            scored.push((rank, spec));
        }

        scored.sort_by(|a, b| a.0.cmp(&b.0).then_with(|| a.1.name.cmp(&b.1.name)));
        scored.into_iter().map(|(_, spec)| spec).collect()
    }

    /// Evaluates policy and, if permitted, executes the proposed tool invocation.
    ///
    /// Invariants:
    /// 1. ALWAYS calls [`PolicyEngine::evaluate`] BEFORE executing any tool.
    /// 2. Returns [`ToolExecutionOutcome::NeedsApproval`] when policy returns `Ask`.
    /// 3. Returns [`ToolExecutionOutcome::Denied`] when policy returns `Deny`.
    /// 4. Ensures SHA-256 digests are populated on all returned [`ChangedFile`] entries.
    pub async fn execute(
        &self,
        ctx: &ToolContext,
        proposal: &ToolProposal,
        approval_token: Option<&str>,
    ) -> Result<ToolExecutionOutcome, ToolError> {
        let tool_opt = self.get(&proposal.tool_name);

        let prepared = match &tool_opt {
            Some(tool) => tool.prepare_proposal_async(ctx, proposal).await?,
            None => proposal.clone(),
        };

        let sandbox_enforced = ctx.sandbox_enforced();
        let (policy_cfg, policy_proposal) = normalize_for_policy(&ctx.bot_config, &prepared);
        let policy_ctx =
            PolicyContext::new(sandbox_enforced).with_session_tainted(ctx.session_tainted);

        let decision = ctx.policy_engine.evaluate_with_context(
            &policy_cfg,
            &ctx.bot_folder_root,
            &policy_proposal,
            policy_ctx,
            approval_token,
        );

        match decision {
            PolicyDecision::Deny { reason } => {
                warn!(
                    bot_id = %ctx.bot_config.bot.id,
                    tool = %proposal.tool_name,
                    reason = %reason,
                    "tool execution denied by policy engine"
                );
                return Ok(ToolExecutionOutcome::Denied { reason });
            }
            PolicyDecision::Ask {
                approval_token,
                reason,
            } => {
                debug!(
                    bot_id = %ctx.bot_config.bot.id,
                    tool = %proposal.tool_name,
                    reason = %reason,
                    "tool execution requires human approval"
                );
                return Ok(ToolExecutionOutcome::NeedsApproval {
                    approval_token,
                    reason,
                });
            }
            PolicyDecision::Allow => {}
        }

        let tool = tool_opt.ok_or_else(|| ToolError::ToolNotFound(proposal.tool_name.clone()))?;

        if let Some(hook) = &ctx.pre_execute_hook {
            let spec = tool.spec();
            hook(&spec.name, spec.risk_class).map_err(|msg| {
                ToolError::ExecutionFailed(format!("pre-execute hook failed: {msg}"))
            })?;
        }

        let mut output = tool.execute(ctx, &prepared).await?;

        // Ensure every reported ChangedFile carries a verified SHA-256 digest.
        for changed in &mut output.changed_files {
            if changed.sha256.is_empty() {
                let target = anchor_path(Path::new(&changed.path), &ctx.workspace_root);
                changed.sha256 = compute_file_sha256(&target)?;
            }
        }

        Ok(ToolExecutionOutcome::Executed(output))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn compute_bytes_sha256_matches_known_vector() {
        // SHA-256("abc") = ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad
        assert_eq!(
            compute_bytes_sha256(b"abc"),
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        );
    }

    #[test]
    fn anchor_path_preserves_empty_and_device_prefixes() {
        let ws = Path::new("/workspace");
        assert_eq!(anchor_path(Path::new(""), ws), PathBuf::new());
        assert_eq!(
            anchor_path(Path::new(r"\\.\PhysicalDrive0"), ws),
            PathBuf::from(r"\\.\PhysicalDrive0")
        );
        assert_eq!(
            anchor_path(Path::new("//server/share/file"), ws),
            PathBuf::from("//server/share/file")
        );
        assert_eq!(
            anchor_path(Path::new("src/lib.rs"), ws),
            ws.join("src/lib.rs")
        );
    }

    #[test]
    fn tool_search_ranks_exact_name_match_first() {
        let registry = ToolRegistry::with_default_tools();
        let enabled: Vec<String> = [
            "file_read",
            "file_write",
            "file_edit",
            "search_files",
            "argv_exec",
            "shell",
            "python",
            "web_fetch",
        ]
        .into_iter()
        .map(String::from)
        .collect();

        let results = registry.tool_search("shell", &enabled);
        assert!(!results.is_empty());
        assert_eq!(results[0].name, "shell");

        let multi = registry.tool_search("fs edit", &enabled);
        assert_eq!(multi.len(), 1);
        assert_eq!(multi[0].name, "file_edit");
    }
}
