//! Thread-safe daemon runtime state, bot sessions, workbench state, approvals, and event bus.

use std::collections::{BTreeSet, HashMap};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, RwLock};

use nirmata_core::{
    BotFolder, ChangedFile, HandoffRequest, ModelBudgetConfig, NewTapeEvent, PrivateMemoryStore,
    ProviderKind, RiskClass, TaintState, TapeEventType, TapeLog,
};
use nirmata_egress::{
    EgressClient, EgressProxy, HostAllowlist, InMemoryKeychain, KeychainStore, SecretVault,
};
use nirmata_model::{
    ChatMessage, ContextBudget, LoopBreaker, ModelClient, SpendTracker, ToolCall,
};
use nirmata_policy::{PolicyEngine, ToolProposal};
use nirmata_sandbox::{KillHandle, SandboxBackend};
use nirmata_tools::{ToolContext, ToolRegistry};
use serde::{Deserialize, Serialize};
use serde_json::json;
use tokio::sync::{broadcast, watch};

use crate::error::DaemonError;
use crate::scheduler::Scheduler;
use crate::snapshots::{RollbackResult, WorkspaceSnapshotStore, WorkspaceSnapshotSummary};

/// Default capacity of the WebSocket [`DaemonEvent`] broadcast channel.
const EVENT_CHANNEL_CAPACITY: usize = 256;

/// Keychain key prefix for cloud model provider API keys.
const PROVIDER_KEY_PREFIX: &str = "provider_api_key:";

fn provider_vault_key(provider: ProviderKind) -> String {
    format!("{PROVIDER_KEY_PREFIX}{}", provider.as_str())
}

fn default_provider_key_store() -> Arc<dyn KeychainStore> {
    #[cfg(test)]
    {
        Arc::new(InMemoryKeychain::new())
    }
    #[cfg(not(test))]
    {
        #[cfg(any(target_os = "macos", windows))]
        {
            Arc::new(nirmata_egress::OsKeychain::new())
        }
        #[cfg(not(any(target_os = "macos", windows)))]
        {
            Arc::new(InMemoryKeychain::new())
        }
    }
}

/// Lifecycle state of a bot runtime.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum BotStatus {
    /// Ready to accept user prompts or handoffs.
    Idle,
    /// Actively executing a turn (model inference or tool calls).
    Working,
    /// Paused awaiting explicit human approval for a bound tool proposal.
    WaitingApproval,
    /// Running in scheduled overnight autonomous mode.
    Overnight,
    /// Paused by operator or budget guardrail.
    Paused,
    /// Terminated by per-bot or global kill switch.
    Killed,
}

/// Operator-selected approval mode for a bot's interactive runs.
///
/// - `Ask` (default): `PolicyDecision::Ask` prompts pause for explicit human approval.
/// - `Auto`: `DeterministicIntentGate` evaluates `PolicyDecision::Ask` requests against the
///   user's intent; aligned actions auto-approve, anything uncertain or held falls back to `Ask`.
/// - `Turbo`: `PolicyDecision::Ask` prompts are automatically approved and executed inside
///   the enforced OS sandbox (with full audit-tape provenance). Hard `PolicyDecision::Deny`
///   boundaries and explicit `block_rules` remain strictly enforced in all modes.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ApprovalMode {
    /// Prompt the user for explicit approval on `PolicyDecision::Ask` (fail-closed default).
    #[default]
    Ask,
    /// Evaluate `PolicyDecision::Ask` with `DeterministicIntentGate`; fall back to `Ask` when unsure.
    Auto,
    /// Auto-approve `PolicyDecision::Ask` inside the OS sandbox while keeping all hard denies.
    Turbo,
}

/// TTL for unattended approval requests (30 minutes) before fail-closed expiry.
pub const UNATTENDED_APPROVAL_TTL_MS: u64 = 30 * 60 * 1000;

/// Derives the broad rule key for a block target (`host:<hostname>` for web/browser URL
/// actions, otherwise the exact lowercased tool name).
#[must_use]
pub fn rule_target_for_proposal(tool_name: &str, raw_args: &serde_json::Value) -> String {
    let tool = tool_name.trim().to_ascii_lowercase();
    if matches!(tool.as_str(), "web_fetch" | "browser_control") {
        if let Some(raw_url) = raw_args.get("url").and_then(|v| v.as_str()) {
            if let Ok(parsed) = url::Url::parse(raw_url.trim()) {
                if let Some(host) = parsed.host_str() {
                    let host_clean = host.trim().to_ascii_lowercase();
                    if !host_clean.is_empty() {
                        return format!("host:{host_clean}");
                    }
                }
            }
        }
    }
    tool
}

fn short_sha256_hex(input: &str) -> String {
    use sha2::{Digest, Sha256};
    let digest = Sha256::digest(input.as_bytes());
    hex::encode(digest)[..16].to_string()
}

fn canonical_json_string(value: &serde_json::Value) -> String {
    match value {
        serde_json::Value::Object(map) => {
            let mut entries: Vec<(&String, &serde_json::Value)> = map.iter().collect();
            entries.sort_by_key(|(a, _)| *a);
            let inner: Vec<String> = entries
                .into_iter()
                .map(|(k, v)| {
                    format!(
                        "{}:{}",
                        serde_json::to_string(k).unwrap_or_default(),
                        canonical_json_string(v)
                    )
                })
                .collect();
            format!("{{{}}}", inner.join(","))
        }
        serde_json::Value::Array(items) => {
            let inner: Vec<String> = items.iter().map(canonical_json_string).collect();
            format!("[{}]", inner.join(","))
        }
        other => other.to_string(),
    }
}

fn resolve_python_script_sha256(
    raw_args: &serde_json::Value,
    workspace_root: Option<&Path>,
) -> Option<String> {
    let script_path = raw_args
        .get("script_path")
        .and_then(|v| v.as_str())
        .map(str::trim)
        .filter(|s| !s.is_empty())?;

    let ws = workspace_root?;
    let cwd = raw_args
        .get("cwd")
        .and_then(|v| v.as_str())
        .map(str::trim)
        .filter(|s| !s.is_empty());

    let candidate = {
        let p = PathBuf::from(script_path);
        if p.is_absolute() {
            p
        } else if let Some(cwd_str) = cwd {
            let cwd_path = PathBuf::from(cwd_str);
            let base = if cwd_path.is_absolute() {
                cwd_path
            } else {
                ws.join(cwd_path)
            };
            let under_cwd = base.join(&p);
            if under_cwd.exists() {
                under_cwd
            } else {
                ws.join(&p)
            }
        } else {
            ws.join(&p)
        }
    };

    let bytes = std::fs::read(&candidate).ok()?;
    use sha2::{Digest, Sha256};
    Some(hex::encode(Sha256::digest(&bytes)))
}

/// Derives a tightly scoped allow-rule key bound to the exact command, script contents,
/// interpreter, cwd, env, path, or host+action.
///
/// Unlike broad `block_rules`, an allow rule for `python`, `shell`, or `argv_exec` hashes the
/// full canonicalized `raw_args` (and for `python` `script_path`, the live `script_sha256`) so
/// modifying a script, cwd, interpreter, or env invalidates the rule and forces re-approval.
#[must_use]
pub fn scoped_allow_rule_for_proposal_in_workspace(
    tool_name: &str,
    raw_args: &serde_json::Value,
    workspace_root: Option<&Path>,
) -> String {
    let tool = tool_name.trim().to_ascii_lowercase();
    match tool.as_str() {
        "python" => {
            let canon = canonical_json_string(raw_args);
            let has_script = raw_args
                .get("script_path")
                .and_then(|v| v.as_str())
                .is_some_and(|s| !s.trim().is_empty());
            let script_part = if has_script {
                resolve_python_script_sha256(raw_args, workspace_root)
                    .unwrap_or_else(|| format!("unreadable:{}", uuid::Uuid::new_v4()))
            } else {
                String::new()
            };
            let digest = short_sha256_hex(&format!("args={canon}\0script_sha256={script_part}"));
            format!("python:{digest}")
        }
        "shell" | "argv_exec" => {
            let canon = canonical_json_string(raw_args);
            let digest = short_sha256_hex(&canon);
            format!("{tool}:{digest}")
        }
        "file_write" | "file_edit" | "file_read" => {
            let path = raw_args
                .get("path")
                .and_then(|v| v.as_str())
                .unwrap_or("")
                .trim()
                .replace('\\', "/");
            if path.is_empty() {
                format!("{tool}:{}", short_sha256_hex(&canonical_json_string(raw_args)))
            } else {
                format!("{tool}:{path}")
            }
        }
        "web_fetch" => {
            let host = raw_args
                .get("url")
                .and_then(|v| v.as_str())
                .and_then(|u| url::Url::parse(u.trim()).ok())
                .and_then(|p| p.host_str().map(|h| h.trim().to_ascii_lowercase()))
                .unwrap_or_default();
            let method = raw_args
                .get("method")
                .and_then(|v| v.as_str())
                .unwrap_or("get")
                .trim()
                .to_ascii_lowercase();
            if host.is_empty() {
                format!("web_fetch:{}", short_sha256_hex(&canonical_json_string(raw_args)))
            } else {
                format!("web_fetch:host:{host}:{method}")
            }
        }
        "browser_control" => {
            let host = raw_args
                .get("url")
                .and_then(|v| v.as_str())
                .and_then(|u| url::Url::parse(u.trim()).ok())
                .and_then(|p| p.host_str().map(|h| h.trim().to_ascii_lowercase()))
                .unwrap_or_default();
            let action = raw_args
                .get("action")
                .and_then(|v| v.as_str())
                .unwrap_or("navigate")
                .trim()
                .to_ascii_lowercase();
            if host.is_empty() {
                format!(
                    "browser_control:{action}:{}",
                    short_sha256_hex(&canonical_json_string(raw_args))
                )
            } else {
                format!("browser_control:host:{host}:{action}")
            }
        }
        _ => format!("{tool}:{}", short_sha256_hex(&canonical_json_string(raw_args))),
    }
}

/// Convenience wrapper for [`scoped_allow_rule_for_proposal_in_workspace`] without a workspace root.
#[must_use]
pub fn scoped_allow_rule_for_proposal(tool_name: &str, raw_args: &serde_json::Value) -> String {
    scoped_allow_rule_for_proposal_in_workspace(tool_name, raw_args, None)
}

fn normalize_scoped_rule_for_match(rule: &str) -> String {
    let trimmed = rule.trim();
    if let Some((prefix, rest)) = trimmed.split_once(':') {
        let lower_prefix = prefix.to_ascii_lowercase();
        if matches!(lower_prefix.as_str(), "file_write" | "file_edit" | "file_read") {
            format!("{lower_prefix}:{rest}")
        } else {
            trimmed.to_ascii_lowercase()
        }
    } else {
        trimmed.to_ascii_lowercase()
    }
}

/// Returns `true` if `block_rules` blocks the proposed tool call (matching broad tool name,
/// `host:<hostname>`, or exact scoped target).
#[must_use]
pub fn matches_block_rule(
    tool_name: &str,
    raw_args: &serde_json::Value,
    block_rules: &[String],
) -> bool {
    let tool = tool_name.trim().to_ascii_lowercase();
    let broad_target = rule_target_for_proposal(tool_name, raw_args);
    let scoped_target = normalize_scoped_rule_for_match(&scoped_allow_rule_for_proposal(
        tool_name, raw_args,
    ));
    block_rules.iter().any(|r| {
        let norm_lower = r.trim().to_ascii_lowercase();
        let norm_scoped = normalize_scoped_rule_for_match(r);
        !norm_lower.is_empty()
            && (norm_lower == broad_target || norm_lower == tool || norm_scoped == scoped_target)
    })
}

/// Evaluates exact per-bot rule overrides with strict precedence:
/// `block_rules` (`Some(false)`) > scoped `allow_rules` (`Some(true)`) > none (`None`).
#[must_use]
pub fn evaluate_rule_override_in_workspace(
    tool_name: &str,
    raw_args: &serde_json::Value,
    workspace_root: Option<&Path>,
    allow_rules: &[String],
    block_rules: &[String],
) -> Option<bool> {
    if matches_block_rule(tool_name, raw_args, block_rules) {
        return Some(false);
    }
    let scoped_target = normalize_scoped_rule_for_match(
        &scoped_allow_rule_for_proposal_in_workspace(tool_name, raw_args, workspace_root),
    );
    if allow_rules.iter().any(|r| {
        let norm = normalize_scoped_rule_for_match(r);
        !norm.is_empty() && norm == scoped_target
    }) {
        return Some(true);
    }
    None
}

/// Convenience wrapper for [`evaluate_rule_override_in_workspace`] without a workspace root.
#[must_use]
pub fn evaluate_rule_override(
    tool_name: &str,
    raw_args: &serde_json::Value,
    allow_rules: &[String],
    block_rules: &[String],
) -> Option<bool> {
    evaluate_rule_override_in_workspace(tool_name, raw_args, None, allow_rules, block_rules)
}

/// Human-reviewable approval request bound to an exact [`ToolProposal`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PendingApproval {
    /// Single-use token identifier issued by [`PolicyEngine`].
    pub token_id: String,
    /// Identifier of the bot awaiting approval.
    pub bot_id: String,
    /// Canonical tool name proposed by the model.
    pub tool_name: String,
    /// Optional command argv for execution tools.
    pub argv: Option<Vec<String>>,
    /// Resolved target paths referenced by the proposal.
    pub resolved_paths: Vec<PathBuf>,
    /// Raw (or post-repair) JSON arguments.
    pub raw_args: serde_json::Value,
    /// Human-readable explanation of why approval is required.
    pub reason: String,
    /// Whether JSON repair modified the tool arguments before policy evaluation.
    pub is_repaired: bool,
    /// Exact [`ToolProposal`] bound to `token_id`.
    pub proposal: ToolProposal,
    /// Optional ID of the [`ToolCard`] awaiting this approval so the UI can anchor controls inline.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub card_id: Option<String>,
}

/// Internal record stored alongside [`PendingApproval`] so `resolve_approval` can
/// seamlessly execute the bound proposal and resume the interrupted turn.
#[derive(Debug, Clone)]
pub(crate) struct PendingApprovalRecord {
    pub approval: PendingApproval,
    pub tool_call_id: String,
    pub card_id: String,
    pub remaining_tool_calls: Vec<ToolCall>,
    pub collected_changed_files: Vec<ChangedFile>,
    pub allowed_paths_override: Option<Vec<PathBuf>>,
    pub tool_scope_override: Option<Vec<String>>,
    pub is_delegated: bool,
    pub run_id: Option<String>,
    /// Start index into `bot.messages` for isolated delegated handoff turns so
    /// resuming after approval keeps the exact same scoped prompt window.
    pub message_start_idx: Option<usize>,
    /// Delegating Lead bot ID if this turn inherited scoped Turbo mode for a single handoff.
    pub delegated_turbo_from: Option<String>,
    /// When `true`, approval-resume stays pinned to `ApprovalMode::Ask` (e.g. webhook-originated turns).
    pub force_ask: bool,
}

/// Tracks an in-flight 1-hop handoff paused awaiting human approval on `to_bot`,
/// enabling deduplication, surfacing the worker's approval in `from_bot`'s session,
/// and reporting the worker's final result back into `from_bot`'s transcript upon resolution.
#[derive(Debug, Clone)]
pub(crate) struct PendingHandoffRecord {
    pub normalized_key: (String, String, String),
    pub approval_token: String,
    pub from_card_id: Option<String>,
    pub from_tool_call_id: Option<String>,
    pub start_seq: u64,
    /// Worker tool-card count when the handoff dispatched (failure scan base).
    pub cards_before: usize,
    pub request: nirmata_core::HandoffRequest,
}

/// Normalizes `(from_bot, to_bot, assignment)` for in-flight handoff deduplication.
pub(crate) fn normalize_handoff_key(
    from_bot: &str,
    to_bot: &str,
    assignment: &str,
) -> (String, String, String) {
    let norm_assignment = assignment
        .split_whitespace()
        .collect::<Vec<_>>()
        .join(" ")
        .to_ascii_lowercase();
    (
        from_bot.trim().to_ascii_lowercase(),
        to_bot.trim().to_ascii_lowercase(),
        norm_assignment,
    )
}

/// Returns current UNIX epoch time in milliseconds.
pub(crate) fn now_epoch_ms() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| d.as_millis().min(u128::from(u64::MAX)) as u64)
}

/// Visual card representing a single tool invocation in the workbench/chat timeline.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ToolCard {
    /// Unique identifier for this tool card.
    pub id: String,
    /// Name of the invoked tool.
    pub tool_name: String,
    /// Parsed JSON arguments passed to the tool.
    pub args: serde_json::Value,
    /// Current status: `running` | `completed` | `denied` | `needs_approval` | `error`.
    pub status: String,
    /// Tool output or denial/error message once available.
    pub output: Option<String>,
    /// Process exit code, if applicable.
    pub exit_code: Option<i32>,
    /// Files modified by this tool invocation with verified SHA-256 digests.
    pub changed_files: Vec<ChangedFile>,
    /// Effective risk classification of this tool invocation.
    pub risk_class: RiskClass,
    /// Identifier grouping all tool cards produced by a single bot run/turn.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub run_id: Option<String>,
    /// UNIX epoch timestamp (ms) when this tool invocation began.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub started_at_ms: Option<u64>,
    /// UNIX epoch timestamp (ms) when this tool invocation reached a terminal state.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub completed_at_ms: Option<u64>,
    /// Whether JSON argument repair or content-extraction repair was required.
    #[serde(default)]
    pub is_repaired: bool,
    /// Optional model `tool_call.id` linking this card to the exact assistant message in the transcript.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tool_call_id: Option<String>,
    /// `true` when this tool call was automatically approved under Turbo mode.
    #[serde(default)]
    pub auto_approved: bool,
}

/// Preview of a file modified during a bot session.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FileDiff {
    /// Workspace-relative or canonical file path.
    pub path: String,
    /// Hex-encoded SHA-256 digest of the file after modification.
    pub sha256: String,
    /// Short text preview of the modified file.
    pub preview: String,
}

/// Deterministic prefix-cache and progressive-skill telemetry for a bot session.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct PromptLayerStats {
    /// Estimated token count (`chars / 4`) of the byte-stable static prefix (Layer 0 + Layer 1).
    #[serde(default)]
    pub prefix_tokens: usize,
    /// Estimated token count (`chars / 4`) of semi-static + dynamic context (Layer 2 + Layer 3).
    #[serde(default)]
    pub dynamic_tokens: usize,
    /// Number of currently enabled skills available to this bot.
    #[serde(default)]
    pub skills_available: usize,
    /// Sorted list of skill names loaded on demand via `load_skill` during this session.
    #[serde(default)]
    pub skills_loaded: Vec<String>,
    /// Whether progressive skill disclosure is enabled for this bot.
    #[serde(default)]
    pub progressive_skills: bool,
}

/// Live workbench telemetry and artifact state for a bot session.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct WorkbenchState {
    /// Modified files tracked during the session.
    pub diffs: Vec<FileDiff>,
    /// Captured terminal output lines from execution tools.
    pub terminal_lines: Vec<String>,
    /// Optional base64-encoded browser screenshot.
    pub browser_screenshot_b64: Option<String>,
    /// Cumulative prompt tokens recorded in the current context window.
    pub prompt_tokens: usize,
    /// Cumulative visible completion tokens recorded in the current context window.
    pub completion_tokens: usize,
    /// Cumulative hidden reasoning tokens recorded in the current context window.
    pub reasoning_tokens: usize,
    /// Maximum context window limit for this bot's model.
    pub max_context_tokens: usize,
    /// Most recent observed generation throughput in tokens/sec.
    pub tokens_per_sec: f64,
    /// Deterministic prompt layer & progressive skill disclosure telemetry.
    #[serde(flatten)]
    pub prompt_layers: PromptLayerStats,
}

impl WorkbenchState {
    /// Creates an empty [`WorkbenchState`] with the given `max_context_tokens`.
    #[must_use]
    pub fn new(max_context_tokens: usize) -> Self {
        Self {
            diffs: Vec::new(),
            terminal_lines: Vec::new(),
            browser_screenshot_b64: None,
            prompt_tokens: 0,
            completion_tokens: 0,
            reasoning_tokens: 0,
            max_context_tokens,
            tokens_per_sec: 0.0,
            prompt_layers: PromptLayerStats::default(),
        }
    }

    /// Inserts or updates a [`FileDiff`] entry by path.
    pub fn upsert_diff(&mut self, diff: FileDiff) {
        if let Some(existing) = self.diffs.iter_mut().find(|d| d.path == diff.path) {
            *existing = diff;
        } else {
            self.diffs.push(diff);
        }
    }
}

/// Real-time events broadcast over the daemon WebSocket (`/api/ws`).
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum DaemonEvent {
    /// A bot transitioned between lifecycle states.
    BotStatusChanged {
        /// Bot identifier.
        bot_id: String,
        /// New lifecycle status.
        status: BotStatus,
    },
    /// A bot's interactive approval mode (`ask` | `turbo`) changed.
    ApprovalModeChanged {
        /// Bot identifier.
        bot_id: String,
        /// New approval mode.
        approval_mode: ApprovalMode,
    },
    /// A new message was appended to a bot's conversation history.
    ChatMessageAdded {
        /// Bot identifier.
        bot_id: String,
        /// Appended message.
        message: ChatMessage,
    },
    /// A live token delta streamed from the model for a bot's active turn.
    TokenDelta {
        /// Bot identifier.
        bot_id: String,
        /// Incremental text delta (`""` when `done == true`).
        delta: String,
        /// `true` once the current model completion stream finishes.
        done: bool,
    },
    /// A tool card was created or updated.
    ToolCardUpdated {
        /// Bot identifier.
        bot_id: String,
        /// Updated tool card snapshot.
        card: ToolCard,
    },
    /// A tool proposal requires explicit human approval.
    ApprovalRequested {
        /// Approval request details.
        approval: PendingApproval,
    },
    /// A pending approval was approved or denied.
    ApprovalResolved {
        /// Approval token identifier.
        token_id: String,
        /// Bot identifier.
        bot_id: String,
        /// Whether the operator approved (`true`) or denied (`false`).
        approved: bool,
    },
    /// Workbench diffs, terminal output, or token counters changed.
    WorkbenchUpdated {
        /// Bot identifier.
        bot_id: String,
        /// Updated workbench snapshot.
        workbench: WorkbenchState,
    },
    /// A per-bot or global kill switch was triggered.
    KillSwitchTriggered {
        /// `Some(bot_id)` for a single bot kill, or `None` for global kill-all.
        bot_id: Option<String>,
        /// Human-readable reason for the kill switch activation.
        reason: String,
    },
    /// An inter-bot handoff finished executing.
    HandoffCompleted {
        /// Completed handoff request containing its populated [`nirmata_core::HandoffResult`].
        handoff: HandoffRequest,
    },
    /// The daemon's bot roster changed (e.g., a new bot was created and hot-loaded).
    BotsUpdated,
    /// A bot's session taint state changed (marked tainted or cleared).
    TaintStateChanged {
        /// Bot identifier.
        bot_id: String,
        /// Updated session taint state.
        taint_state: TaintState,
    },
    /// A new message was appended to the shared Team Room transcript.
    TeamMessageAdded {
        /// Persisted Team Room message.
        message: crate::team_room::TeamRoomMessage,
    },
    /// The shared Team Room transcript was cleared.
    TeamRoomReset,
}

/// Per-bot mutable runtime state managed by [`DaemonState`].
#[derive(Debug)]
pub struct BotRuntime {
    /// Loaded and validated on-disk bot folder (`bot.toml`, `SOUL.md`, `skills/`).
    pub folder: BotFolder,
    /// Current lifecycle status.
    pub status: BotStatus,
    /// Per-bot private SQLite FTS5 memory store with fail-closed provenance/trust levels.
    pub memory: PrivateMemoryStore,
    /// Per-bot tamper-evident hash-chained JSONL audit tape.
    pub tape: TapeLog,
    /// Context window token budget tracker.
    pub context_budget: ContextBudget,
    /// Loop-breaker guardrail ("Attack the premise" + step/refill/failure limits).
    pub loop_breaker: LoopBreaker,
    /// Per-bot kill handle wired to all sandboxed child processes.
    pub kill_handle: KillHandle,
    /// Anchored receiver ensuring `kill_handle.kill()` always updates the watch state
    /// even when no subprocess is currently active.
    _kill_rx: watch::Receiver<bool>,
    /// Conversation history (excluding the dynamically rebuilt leading system prompt).
    pub messages: Vec<ChatMessage>,
    /// Chronological list of tool execution cards for UI inspection.
    pub tool_cards: Vec<ToolCard>,
    /// Live workbench diffs, terminal lines, and token metrics.
    pub workbench: WorkbenchState,
    /// Runtime enable/disable toggles keyed by skill name.
    pub skill_toggles: HashMap<String, bool>,
    /// Set of skill names loaded on demand via `load_skill` in the current session.
    pub loaded_skills: BTreeSet<String>,
    /// Number of tool actions executed today against `budgets.daily_action_cap`.
    pub daily_actions: u32,
    /// Handoffs dispatched from this bot in the current user turn (retry budget). Reset per turn.
    pub handoffs_this_turn: u32,
    /// Primary workspace root used to anchor relative tool paths.
    pub workspace_root: PathBuf,
    /// Per-bot egress client built from `permissions.allow_public_web` / `network_allowlist`.
    pub egress_client: Option<Arc<EgressClient>>,
    /// Lazily spawned loopback egress proxy port for this bot (used by `browser_control`).
    pub egress_proxy_port: Option<u16>,
    /// Live loopback egress proxy handle kept alive for the lifetime of this bot runtime.
    egress_proxy: Option<EgressProxy>,
    /// Session-level taint state tracking exposure to untrusted external data.
    pub taint_state: TaintState,
    /// Interactive approval mode (`ask` default, `auto`, or `turbo`).
    pub approval_mode: ApprovalMode,
    /// Exact per-bot always-allow rules (scoped command/path/host+action).
    pub allow_rules: Vec<String>,
    /// Exact per-bot hard block rules (exact tool name, `host:<hostname>`, or scoped target). Overrides even Turbo.
    pub block_rules: Vec<String>,
    /// Allow rules explicitly deleted via API (prevents resurrection from `bot.toml` on restart).
    pub revoked_allow_rules: Vec<String>,
    /// Block rules explicitly deleted via API (prevents resurrection from `bot.toml` on restart).
    pub revoked_block_rules: Vec<String>,
    /// Memory isolation scope (`isolated` default or opt-in `shared`).
    pub memory_scope: crate::team_memory::MemoryScope,
}

impl BotRuntime {
    /// Initializes a [`BotRuntime`] from a validated [`BotFolder`] and `workspace_root`.
    ///
    /// Opens or creates the bot's private `memory/memory.db` (auto-migrating any legacy
    /// `memory/memory.jsonl`) and `memory/tape.jsonl`, verifies any existing tape hash
    /// chain (fail-closed), and logs `SessionStarted` when starting a fresh tape.
    pub fn from_folder(folder: BotFolder, workspace_root: PathBuf) -> Result<Self, DaemonError> {
        let memory_path = folder.memory_dir.join("memory.db");
        let tape_path = folder.memory_dir.join("tape.jsonl");

        let memory = PrivateMemoryStore::open(&memory_path)?;
        let mut tape = TapeLog::open(&tape_path)?;

        let max_ctx = folder.config.model.max_context_tokens;
        let context_budget = ContextBudget::new(max_ctx);
        let loop_breaker = LoopBreaker::from_budgets(&folder.config.budgets);
        let workbench = WorkbenchState::new(max_ctx);

        let mut skill_toggles = HashMap::with_capacity(folder.skills.len());
        for skill in &folder.skills {
            skill_toggles.insert(skill.name.clone(), skill.enabled);
        }

        if tape.events().is_empty() {
            tape.append(NewTapeEvent {
                bot_id: folder.config.bot.id.clone(),
                model_digest: folder.config.model.pinned_digest.clone(),
                event_type: TapeEventType::SessionStarted,
                payload: json!({
                    "bot_name": folder.config.bot.name,
                    "role": folder.config.bot.role,
                    "workspace_root": workspace_root.to_string_lossy(),
                }),
                redacted_fields: Vec::new(),
                passport_sig: None,
            })?;
        }

        let kill_handle = KillHandle::new();
        let _kill_rx = kill_handle.subscribe();

        let egress_client = if folder.config.permissions.allow_public_web
            || !folder.config.permissions.network_allowlist.is_empty()
        {
            let allowlist = if folder.config.permissions.allow_public_web {
                HostAllowlist::public_web_with_extra(&folder.config.permissions.network_allowlist)
            } else {
                HostAllowlist::new(&folder.config.permissions.network_allowlist)
            }
            .map_err(|e| {
                DaemonError::Internal(format!(
                    "failed to build egress allowlist for bot '{}': {e}",
                    folder.config.bot.id
                ))
            })?;
            let client = EgressClient::new(allowlist, SecretVault::new()).map_err(|e| {
                DaemonError::Internal(format!(
                    "failed to initialize egress client for bot '{}': {e}",
                    folder.config.bot.id
                ))
            })?;
            Some(Arc::new(client))
        } else {
            None
        };

        let initial_allow_rules = folder.config.permissions.allow_rules.clone();
        let initial_block_rules = folder.config.permissions.block_rules.clone();
        let mut runtime = Self {
            folder,
            status: BotStatus::Idle,
            memory,
            tape,
            context_budget,
            loop_breaker,
            kill_handle,
            _kill_rx,
            messages: Vec::new(),
            tool_cards: Vec::new(),
            workbench,
            skill_toggles,
            loaded_skills: BTreeSet::new(),
            daily_actions: 0,
            handoffs_this_turn: 0,
            workspace_root,
            egress_client,
            egress_proxy_port: None,
            egress_proxy: None,
            taint_state: TaintState::Clean,
            approval_mode: ApprovalMode::Ask,
            allow_rules: initial_allow_rules,
            block_rules: initial_block_rules,
            revoked_allow_rules: Vec::new(),
            revoked_block_rules: Vec::new(),
            memory_scope: crate::team_memory::MemoryScope::Isolated,
        };
        if let Ok(Some(persisted)) = crate::session_store::load_session(&runtime.folder.memory_dir)
        {
            runtime.messages = persisted.messages;
            runtime.tool_cards = persisted.tool_cards;
            runtime.workbench = persisted.workbench;
            runtime.workbench.max_context_tokens = max_ctx;
            runtime.loaded_skills = persisted.loaded_skills;
            runtime.taint_state = persisted.taint_state;
            runtime.daily_actions = persisted.daily_actions;
            runtime.approval_mode = persisted.approval_mode;
            runtime.memory_scope = persisted.memory_scope;
            runtime.revoked_allow_rules = persisted.revoked_allow_rules;
            runtime.revoked_block_rules = persisted.revoked_block_rules;
            for rule in persisted.allow_rules {
                if !runtime.allow_rules.iter().any(|r| r.eq_ignore_ascii_case(&rule)) {
                    runtime.allow_rules.push(rule);
                }
            }
            for rule in persisted.block_rules {
                if !runtime.block_rules.iter().any(|r| r.eq_ignore_ascii_case(&rule)) {
                    runtime.block_rules.push(rule);
                }
            }
            runtime.allow_rules.retain(|r| {
                !runtime
                    .revoked_allow_rules
                    .iter()
                    .any(|rev| rev.eq_ignore_ascii_case(r))
            });
            runtime.block_rules.retain(|r| {
                !runtime
                    .revoked_block_rules
                    .iter()
                    .any(|rev| rev.eq_ignore_ascii_case(r))
            });
        }
        runtime.workbench.prompt_layers =
            crate::agent_loop::compute_prompt_layer_stats(&runtime, &[]);
        Ok(runtime)
    }

    /// Atomically persists the active session state to `<memory_dir>/session.json`.
    pub fn persist_session(&self, secrets: &[&str]) -> Result<(), DaemonError> {
        let snapshot = crate::session_store::PersistedBotSession {
            schema_version: crate::session_store::SESSION_SCHEMA_VERSION,
            saved_at: chrono::Utc::now(),
            was_waiting_approval: self.status == BotStatus::WaitingApproval,
            messages: self.messages.clone(),
            tool_cards: self.tool_cards.clone(),
            workbench: self.workbench.clone(),
            loaded_skills: self.loaded_skills.clone(),
            taint_state: self.taint_state.clone(),
            daily_actions: self.daily_actions,
            approval_mode: self.approval_mode,
            allow_rules: self.allow_rules.clone(),
            block_rules: self.block_rules.clone(),
            revoked_allow_rules: self.revoked_allow_rules.clone(),
            revoked_block_rules: self.revoked_block_rules.clone(),
            memory_scope: self.memory_scope,
        };
        crate::session_store::save_session_atomic(&self.folder.memory_dir, &snapshot, secrets)
    }

    /// Returns the deterministic set of currently enabled skill names for this bot.
    #[must_use]
    pub fn enabled_skill_names(&self) -> BTreeSet<String> {
        self.folder
            .skills
            .iter()
            .filter(|s| {
                self.skill_toggles
                    .get(&s.name)
                    .copied()
                    .unwrap_or(s.enabled)
            })
            .map(|s| s.name.clone())
            .collect()
    }

    /// Appends a redacted event to this bot's hash-chained audit tape.
    pub fn log_tape(
        &mut self,
        event_type: TapeEventType,
        payload: serde_json::Value,
        secrets: &[&str],
    ) -> Result<u64, DaemonError> {
        let event = self.tape.append_redacted(
            NewTapeEvent {
                bot_id: self.folder.config.bot.id.clone(),
                model_digest: self.folder.config.model.pinned_digest.clone(),
                event_type,
                payload,
                redacted_fields: Vec::new(),
                passport_sig: None,
            },
            secrets,
        )?;
        Ok(event.seq)
    }

    /// Upserts a [`ToolCard`] in `self.tool_cards` by ID.
    pub fn upsert_tool_card(&mut self, mut card: ToolCard) -> ToolCard {
        if let Some(existing) = self.tool_cards.iter_mut().find(|c| c.id == card.id) {
            if card.run_id.is_none() {
                card.run_id = existing.run_id.clone();
            }
            if card.started_at_ms.is_none() {
                card.started_at_ms = existing.started_at_ms;
            }
            if card.tool_call_id.is_none() {
                card.tool_call_id = existing.tool_call_id.clone();
            }
            card.is_repaired = card.is_repaired || existing.is_repaired;
            if card.completed_at_ms.is_none() && card.status != "running" {
                card.completed_at_ms = Some(now_epoch_ms());
            }
            *existing = card.clone();
            card
        } else {
            if card.started_at_ms.is_none() {
                card.started_at_ms = Some(now_epoch_ms());
            }
            if card.completed_at_ms.is_none() && card.status != "running" {
                card.completed_at_ms = Some(now_epoch_ms());
            }
            self.tool_cards.push(card.clone());
            card
        }
    }
}

/// Per-routine replay cache, sliding-window rate limiter, and concurrency guard for webhooks.
pub(crate) struct WebhookGuard {
    inner: std::sync::Mutex<WebhookGuardState>,
}

struct WebhookGuardState {
    seen_replays: HashMap<String, std::time::Instant>,
    rate_windows: HashMap<String, Vec<std::time::Instant>>,
    in_flight: HashMap<String, usize>,
}

/// RAII lease releasing a routine's in-flight webhook concurrency slot on drop.
pub(crate) struct WebhookLease {
    guard: Arc<WebhookGuard>,
    routine_id: String,
}

impl Drop for WebhookLease {
    fn drop(&mut self) {
        if let Ok(mut st) = self.guard.inner.lock() {
            if let Some(count) = st.in_flight.get_mut(&self.routine_id) {
                *count = count.saturating_sub(1);
                if *count == 0 {
                    st.in_flight.remove(&self.routine_id);
                }
            }
        }
    }
}

const WEBHOOK_REPLAY_TTL: std::time::Duration = std::time::Duration::from_secs(300);
const WEBHOOK_MAX_REPLAY_ENTRIES: usize = 4096;
const WEBHOOK_RATE_WINDOW: std::time::Duration = std::time::Duration::from_secs(60);
const WEBHOOK_MAX_PER_WINDOW: usize = 10;
const WEBHOOK_MAX_CONCURRENT_PER_ROUTINE: usize = 1;

impl WebhookGuard {
    pub(crate) fn new() -> Self {
        Self {
            inner: std::sync::Mutex::new(WebhookGuardState {
                seen_replays: HashMap::new(),
                rate_windows: HashMap::new(),
                in_flight: HashMap::new(),
            }),
        }
    }

    /// Checks replay cache, per-routine rate limit, and concurrency cap atomically.
    pub(crate) fn acquire(
        self: &Arc<Self>,
        routine_id: &str,
        replay_key: &str,
    ) -> Result<WebhookLease, DaemonError> {
        let now = std::time::Instant::now();
        let mut st = self
            .inner
            .lock()
            .map_err(|_| DaemonError::Internal("webhook_guard lock poisoned".to_string()))?;

        // 1. Prune expired replay entries and reject duplicates within TTL.
        st.seen_replays
            .retain(|_, seen_at| now.duration_since(*seen_at) < WEBHOOK_REPLAY_TTL);
        let full_key = format!("{routine_id}:{replay_key}");
        if st.seen_replays.contains_key(&full_key) {
            return Err(DaemonError::Conflict(
                "duplicate webhook delivery rejected (replay protection)".to_string(),
            ));
        }

        // 2. Sliding-window per-routine rate limit.
        let window = st.rate_windows.entry(routine_id.to_string()).or_default();
        window.retain(|ts| now.duration_since(*ts) < WEBHOOK_RATE_WINDOW);
        if window.len() >= WEBHOOK_MAX_PER_WINDOW {
            return Err(DaemonError::TooManyRequests(
                "webhook rate limit exceeded".to_string(),
            ));
        }

        // 3. Per-routine concurrency cap.
        let active = st.in_flight.get(routine_id).copied().unwrap_or(0);
        if active >= WEBHOOK_MAX_CONCURRENT_PER_ROUTINE {
            return Err(DaemonError::TooManyRequests(
                "webhook concurrency limit exceeded".to_string(),
            ));
        }

        // Commit state.
        if st.seen_replays.len() >= WEBHOOK_MAX_REPLAY_ENTRIES {
            if let Some(oldest_key) = st
                .seen_replays
                .iter()
                .min_by_key(|(_, ts)| *ts)
                .map(|(k, _)| k.clone())
            {
                st.seen_replays.remove(&oldest_key);
            }
        }
        st.seen_replays.insert(full_key, now);
        st.rate_windows
            .entry(routine_id.to_string())
            .or_default()
            .push(now);
        *st.in_flight.entry(routine_id.to_string()).or_insert(0) += 1;

        Ok(WebhookLease {
            guard: Arc::clone(self),
            routine_id: routine_id.to_string(),
        })
    }
}

/// Shared, thread-safe state of the headless Nirmata daemon.
pub struct DaemonState {
    /// Loaded bot runtimes keyed by `bot_id`.
    pub bots: RwLock<HashMap<String, Arc<Mutex<BotRuntime>>>>,
    /// Shared fail-closed policy engine and single-use approval store.
    pub policy_engine: Arc<PolicyEngine>,
    /// Shared registry of built-in and custom tools.
    pub tool_registry: Arc<ToolRegistry>,
    /// OS-level sandbox backend for subprocess execution tools.
    pub sandbox: Arc<dyn SandboxBackend>,
    /// Injectable model client (live local Ollama/OpenAI-compatible server or mock).
    pub model_client: Arc<dyn ModelClient>,
    /// Optional egress client enforcing named-host allowlists and secret injection.
    pub egress: Option<Arc<EgressClient>>,
    /// Optional loopback egress proxy port for sandboxed subprocesses.
    pub egress_proxy_port: Option<u16>,
    /// Secret values that must always be redacted before writing to audit tapes.
    pub redaction_secrets: RwLock<Vec<String>>,
    /// Global kill switch handle; triggering it also kills every bot's [`KillHandle`].
    pub global_kill: KillHandle,
    /// Anchored receiver ensuring `global_kill.kill()` always updates the watch state.
    _global_kill_rx: watch::Receiver<bool>,
    /// Tracks whether `reset_all` has explicitly revived the daemon after a global kill.
    global_kill_revived: AtomicBool,
    /// Pending human approvals keyed by `token_id`.
    pub(crate) pending_approvals: RwLock<HashMap<String, PendingApprovalRecord>>,
    /// In-flight 1-hop handoffs awaiting worker approval, keyed by `approval_token`.
    pub(crate) pending_handoffs: RwLock<HashMap<String, PendingHandoffRecord>>,
    /// Broadcast channel streaming [`DaemonEvent`]s to WebSocket clients.
    pub event_tx: broadcast::Sender<DaemonEvent>,
    /// Per-bot recurring schedule manager with consecutive-failure auto-pause.
    pub scheduler: Arc<Scheduler>,
    /// Optional root directory where bot folders are stored and newly created bots are scaffolded.
    pub bots_dir: RwLock<Option<PathBuf>>,
    /// Daily UTC rolling spend and token usage tracker across all providers.
    pub spend_tracker: SpendTracker,
    /// Thread-safe secret store for cloud model provider API keys (never printed in `Debug`).
    provider_key_store: Arc<dyn KeychainStore>,
    /// Optional bearer token required on daemon API routes (except health).
    auth_token: RwLock<Option<String>>,
    /// Shared Team Room transcript store (`<bots_dir>/.nirmata/team_session.json`).
    pub team_room: crate::team_room::TeamRoomStore,
    /// Opt-in Shared Team Memory store (`<bots_dir>/.nirmata/team_memory.json`).
    pub team_memory: crate::team_memory::TeamMemoryStore,
    /// Replay protection, rate limiter, and concurrency guard for `POST /api/webhooks/{id}`.
    pub(crate) webhook_guard: Arc<WebhookGuard>,
}

impl std::fmt::Debug for DaemonState {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let bot_ids: Vec<String> = self
            .bots
            .read()
            .map(|guard| guard.keys().cloned().collect())
            .unwrap_or_default();
        f.debug_struct("DaemonState")
            .field("bots", &bot_ids)
            .field("sandbox", &self.sandbox.name())
            .field("global_killed", &self.is_global_killed())
            .finish()
    }
}

impl DaemonState {
    /// Constructs a new [`DaemonState`] with the given policy engine, tool registry,
    /// sandbox backend, and model client.
    #[must_use]
    pub fn new(
        policy_engine: Arc<PolicyEngine>,
        tool_registry: Arc<ToolRegistry>,
        sandbox: Arc<dyn SandboxBackend>,
        model_client: Arc<dyn ModelClient>,
    ) -> Self {
        let (event_tx, _rx) = broadcast::channel(EVENT_CHANNEL_CAPACITY);
        let global_kill = KillHandle::new();
        let _global_kill_rx = global_kill.subscribe();
        let provider_key_store = default_provider_key_store();
        let state = Self {
            bots: RwLock::new(HashMap::new()),
            policy_engine,
            tool_registry,
            sandbox,
            model_client,
            egress: None,
            egress_proxy_port: None,
            redaction_secrets: RwLock::new(Vec::new()),
            global_kill,
            _global_kill_rx,
            global_kill_revived: AtomicBool::new(false),
            pending_approvals: RwLock::new(HashMap::new()),
            pending_handoffs: RwLock::new(HashMap::new()),
            event_tx,
            scheduler: Arc::new(Scheduler::new()),
            bots_dir: RwLock::new(None),
            spend_tracker: SpendTracker::new(),
            provider_key_store,
            auth_token: RwLock::new(None),
            team_room: crate::team_room::TeamRoomStore::new(),
            team_memory: crate::team_memory::TeamMemoryStore::new(),
            webhook_guard: Arc::new(WebhookGuard::new()),
        };
        state.hydrate_vault_redaction_secrets();
        state
    }

    /// Loads all stored cloud provider API keys from `provider_key_store` and registers them
    /// for audit-tape redaction so keys persisted across restarts are scrubbed immediately.
    pub fn hydrate_vault_redaction_secrets(&self) {
        for provider in ProviderKind::ALL {
            if !provider.requires_key() {
                continue;
            }
            let vault_key = provider_vault_key(provider);
            if let Ok(Some(secret)) = self.provider_key_store.get_secret(&vault_key) {
                let trimmed = secret.trim();
                if !trimmed.is_empty() {
                    let _ = self.register_redaction_secret(trimmed);
                }
            }
        }
    }

    /// Sets the daemon API bearer token. Empty/whitespace clears auth.
    pub fn set_auth_token(&self, token: Option<String>) {
        let cleaned = token
            .map(|t| t.trim().to_string())
            .filter(|t| !t.is_empty());
        if let Some(ref secret) = cleaned {
            let _ = self.register_redaction_secret(secret);
        }
        if let Ok(mut guard) = self.auth_token.write() {
            *guard = cleaned;
        }
    }

    /// Returns the configured daemon API bearer token, if any.
    #[must_use]
    pub fn auth_token(&self) -> Option<String> {
        self.auth_token.read().ok().and_then(|g| g.clone())
    }

    /// Replaces the backing [`KeychainStore`] used for cloud model provider API keys
    /// and hydrates all existing vault keys into the redaction secret set.
    #[must_use]
    pub fn with_provider_key_store(mut self, store: Arc<dyn KeychainStore>) -> Self {
        self.provider_key_store = store;
        self.hydrate_vault_redaction_secrets();
        self
    }

    /// Configures an isolated [`InMemoryKeychain`] for provider API keys (recommended for tests
    /// so the host OS keychain is never touched).
    #[must_use]
    pub fn with_in_memory_provider_keys(self) -> Self {
        self.with_provider_key_store(Arc::new(InMemoryKeychain::new()))
    }

    /// Stores a cloud model provider API key in the secret vault (fail-closed against
    /// `ProviderKind::Ollama` and empty/whitespace-only keys) and registers it for audit tape
    /// redaction.
    pub fn set_provider_key(
        &self,
        provider: ProviderKind,
        api_key: &str,
    ) -> Result<(), DaemonError> {
        if !provider.requires_key() {
            return Err(DaemonError::InvalidRequest(format!(
                "provider '{}' does not accept an API key",
                provider.as_str()
            )));
        }
        let trimmed = api_key.trim();
        if trimmed.is_empty() {
            return Err(DaemonError::InvalidRequest(
                "api_key must not be empty".to_string(),
            ));
        }
        let vault_key = provider_vault_key(provider);
        self.provider_key_store
            .set_secret(&vault_key, trimmed)
            .map_err(|e| {
                DaemonError::Internal(format!(
                    "failed to store API key for provider '{}': {e}",
                    provider.as_str()
                ))
            })?;
        self.register_redaction_secret(trimmed)?;
        Ok(())
    }

    /// Deletes a cloud model provider API key from the secret vault (idempotent).
    pub fn delete_provider_key(&self, provider: ProviderKind) -> Result<(), DaemonError> {
        if !provider.requires_key() {
            return Err(DaemonError::InvalidRequest(format!(
                "provider '{}' does not use an API key",
                provider.as_str()
            )));
        }
        let vault_key = provider_vault_key(provider);
        self.provider_key_store
            .delete_secret(&vault_key)
            .map_err(|e| {
                DaemonError::Internal(format!(
                    "failed to delete API key for provider '{}': {e}",
                    provider.as_str()
                ))
            })?;
        Ok(())
    }

    /// Retrieves a stored cloud provider API key from the secret vault, if configured.
    pub fn get_provider_key(&self, provider: ProviderKind) -> Result<Option<String>, DaemonError> {
        if !provider.requires_key() {
            return Ok(None);
        }
        let vault_key = provider_vault_key(provider);
        self.provider_key_store
            .get_secret(&vault_key)
            .map_err(|e| {
                DaemonError::Internal(format!(
                    "failed to read API key for provider '{}': {e}",
                    provider.as_str()
                ))
            })
    }

    /// Returns `true` if `provider` is configured (`Ollama` is always configured; cloud providers
    /// require a non-empty key in the vault).
    #[must_use]
    pub fn is_provider_configured(&self, provider: ProviderKind) -> bool {
        if !provider.requires_key() {
            return true;
        }
        self.get_provider_key(provider)
            .ok()
            .flatten()
            .is_some_and(|k| !k.trim().is_empty())
    }

    /// Validates and updates a bot's `[model]` configuration in memory and persists it to
    /// `<bot_dir>/bot.toml` (fail-closed: validates before mutating state or disk).
    pub fn update_bot_model(
        &self,
        bot_id: &str,
        provider: ProviderKind,
        model: &str,
        endpoint: Option<&str>,
        budget: ModelBudgetConfig,
    ) -> Result<(ProviderKind, String, ModelBudgetConfig), DaemonError> {
        let trimmed_model = model.trim();
        if trimmed_model.is_empty() {
            return Err(DaemonError::InvalidRequest(
                "model must not be empty".to_string(),
            ));
        }

        let bot_arc = self.get_bot(bot_id)?;
        let (effective_model, updated_budget) = {
            let mut bot = bot_arc
                .lock()
                .map_err(|_| DaemonError::Internal("bot lock poisoned".to_string()))?;

            let mut candidate = bot.folder.config.clone();
            let provider_changed = candidate.model.provider != provider;
            candidate.model.provider = provider;
            candidate.model.model = trimmed_model.to_string();
            candidate.model.windows_override = None;

            if let Some(ep) = endpoint.map(str::trim).filter(|s| !s.is_empty()) {
                candidate.model.endpoint = ep.to_string();
            } else if provider_changed {
                candidate.model.endpoint = provider.default_endpoint().to_string();
            }

            candidate.model.budget = ModelBudgetConfig {
                daily_token_cap: budget.daily_token_cap,
                daily_usd_cap: budget.daily_usd_cap,
                escalation_provider: budget.escalation_provider,
                escalation_model: budget
                    .escalation_model
                    .map(|s| s.trim().to_string())
                    .filter(|s| !s.is_empty()),
            };

            candidate.validate()?;

            let toml_str = toml::to_string_pretty(&candidate).map_err(|e| {
                DaemonError::Internal(format!("failed to serialize bot.toml: {e}"))
            })?;
            let config_path = bot.folder.root.join("bot.toml");
            std::fs::write(&config_path, toml_str)?;

            let effective = candidate.effective_model().to_string();
            let saved_budget = candidate.model.budget.clone();
            bot.folder.config = candidate;
            (effective, saved_budget)
        };

        self.emit(DaemonEvent::BotsUpdated);
        Ok((provider, effective_model, updated_budget))
    }

    /// Validates and pins an MCP tool's SHA-256 schema hash in memory and persists it to
    /// `<bot_dir>/bot.toml`, recording [`TapeEventType::McpSchemaPinned`] on the audit tape.
    pub fn pin_mcp_tool(
        &self,
        bot_id: &str,
        server_name: &str,
        tool_name: &str,
        schema_hash: &str,
    ) -> Result<(String, String, String), DaemonError> {
        let trimmed_server = server_name.trim();
        let trimmed_tool = tool_name.trim();
        if trimmed_tool.is_empty() {
            return Err(DaemonError::InvalidRequest(
                "tool_name must not be empty".to_string(),
            ));
        }
        let normalized_hash = schema_hash.trim().to_ascii_lowercase();
        if !nirmata_core::is_valid_sha256_hex(&normalized_hash) {
            return Err(DaemonError::InvalidRequest(
                "schema_hash must be a valid 64-character hex SHA-256 digest".to_string(),
            ));
        }

        let bot_arc = self.get_bot(bot_id)?;
        let secrets = self.redaction_secrets_snapshot();
        let secret_refs: Vec<&str> = secrets.iter().map(String::as_str).collect();

        {
            let mut bot = bot_arc
                .lock()
                .map_err(|_| DaemonError::Internal("bot lock poisoned".to_string()))?;

            let mut candidate = bot.folder.config.clone();
            let Some(server) = candidate
                .mcp_servers
                .iter_mut()
                .find(|s| s.name == trimmed_server)
            else {
                return Err(DaemonError::Core(nirmata_core::CoreError::NotFound(
                    format!("MCP server '{trimmed_server}' not found in bot '{bot_id}'"),
                )));
            };

            server
                .pinned_tool_hashes
                .insert(trimmed_tool.to_string(), normalized_hash.clone());
            candidate.validate()?;

            let toml_str = toml::to_string_pretty(&candidate).map_err(|e| {
                DaemonError::Internal(format!("failed to serialize bot.toml: {e}"))
            })?;
            let config_path = bot.folder.root.join("bot.toml");
            std::fs::write(&config_path, toml_str)?;

            bot.folder.config = candidate;
            bot.log_tape(
                TapeEventType::McpSchemaPinned,
                json!({
                    "server": trimmed_server,
                    "tool_name": trimmed_tool,
                    "schema_hash": normalized_hash,
                }),
                &secret_refs,
            )?;
        }

        self.emit(DaemonEvent::BotsUpdated);
        Ok((
            trimmed_server.to_string(),
            trimmed_tool.to_string(),
            normalized_hash,
        ))
    }

    /// Configures the root directory used when scaffolding and hot-loading new bots via `POST /api/bots`,
    /// and attaches persistent schedule storage at `<bots_dir>/schedules.json` (loading any existing schedules).
    pub fn set_bots_dir(&self, dir: PathBuf) {
        let schedules_path = dir.join("schedules.json");
        let team_path = crate::team_room::team_session_path(&dir);
        let team_mem_path = crate::team_memory::team_memory_path(&dir);
        if let Ok(mut guard) = self.bots_dir.write() {
            *guard = Some(dir);
        }
        if let Err(err) = self.scheduler.set_persist_path(schedules_path) {
            tracing::warn!(error = %err, "failed to initialize persistent schedule store");
        }
        if let Err(err) = self.team_room.set_persist_path(team_path) {
            tracing::warn!(error = %err, "failed to initialize persistent team room store");
        }
        if let Err(err) = self.team_memory.set_persist_path(team_mem_path) {
            tracing::warn!(error = %err, "failed to initialize persistent team memory store");
        }
    }

    /// Returns the configured bots directory, if set.
    #[must_use]
    pub fn bots_dir(&self) -> Option<PathBuf> {
        self.bots_dir.read().ok().and_then(|g| g.clone())
    }

    /// Attaches an [`EgressClient`] and optional loopback proxy port to the daemon state.
    #[must_use]
    pub fn with_egress(mut self, egress: Arc<EgressClient>, proxy_port: Option<u16>) -> Self {
        self.egress = Some(egress);
        self.egress_proxy_port = proxy_port;
        self
    }

    /// Registers a secret string that will be redacted from all audit tape payloads.
    pub fn register_redaction_secret(&self, secret: impl Into<String>) -> Result<(), DaemonError> {
        let secret = secret.into();
        if secret.is_empty() {
            return Ok(());
        }
        let mut guard = self
            .redaction_secrets
            .write()
            .map_err(|_| DaemonError::Internal("redaction_secrets lock poisoned".to_string()))?;
        guard.push(secret);
        Ok(())
    }

    /// Returns a snapshot of configured redaction secrets.
    pub fn redaction_secrets_snapshot(&self) -> Vec<String> {
        self.redaction_secrets
            .read()
            .map(|g| g.clone())
            .unwrap_or_default()
    }

    /// Subscribes a new receiver to the [`DaemonEvent`] broadcast channel.
    #[must_use]
    pub fn subscribe_events(&self) -> broadcast::Receiver<DaemonEvent> {
        self.event_tx.subscribe()
    }

    /// Broadcasts a [`DaemonEvent`] to all connected WebSocket subscribers (ignoring if none).
    pub fn emit(&self, event: DaemonEvent) {
        let _ = self.event_tx.send(event);
    }

    /// Registers an initialized [`BotRuntime`] in the daemon.
    pub fn register_bot(&self, runtime: BotRuntime) -> Result<String, DaemonError> {
        let bot_id = runtime.folder.config.bot.id.clone();
        let mut guard = self
            .bots
            .write()
            .map_err(|_| DaemonError::Internal("bots lock poisoned".to_string()))?;
        if self.is_global_killed() {
            runtime.kill_handle.kill();
        }
        guard.insert(bot_id.clone(), Arc::new(Mutex::new(runtime)));
        Ok(bot_id)
    }

    /// Loads a [`BotFolder`] from disk and registers its [`BotRuntime`].
    pub fn load_bot_folder(
        &self,
        bot_root: &Path,
        workspace_root: PathBuf,
    ) -> Result<String, DaemonError> {
        let folder = BotFolder::load(bot_root)?;
        let runtime = BotRuntime::from_folder(folder, workspace_root)?;
        self.register_bot(runtime)
    }

    /// Looks up the shared handle to a bot's [`BotRuntime`].
    pub fn get_bot(&self, bot_id: &str) -> Result<Arc<Mutex<BotRuntime>>, DaemonError> {
        let guard = self
            .bots
            .read()
            .map_err(|_| DaemonError::Internal("bots lock poisoned".to_string()))?;
        guard
            .get(bot_id)
            .cloned()
            .ok_or_else(|| DaemonError::BotNotFound(bot_id.to_string()))
    }

    /// Builds a [`ToolContext`] for the given bot, optionally scoped by handoff overrides.
    pub(crate) fn build_tool_context(
        &self,
        bot: &BotRuntime,
        allowed_paths_override: Option<&[PathBuf]>,
        tool_scope_override: Option<&[String]>,
    ) -> ToolContext {
        let mut bot_config = bot.folder.config.clone();

        // Fail-closed scoping: overrides can ONLY narrow permissions, never expand them.
        if let Some(scope_tools) = tool_scope_override {
            if !scope_tools.is_empty() {
                bot_config.tools.enabled.retain(|enabled| {
                    scope_tools
                        .iter()
                        .any(|s| s.trim().eq_ignore_ascii_case(enabled.trim()))
                });
            }
        }
        if let Some(scope_paths) = allowed_paths_override {
            if !scope_paths.is_empty() {
                bot_config.permissions.allowed_paths = scope_paths.to_vec();
            }
        }

        // Anchor any relative allowed_paths against the bot's own folder root so
        // `allowed_paths = ["workspace"]` works regardless of the daemon's process CWD.
        bot_config.permissions.allowed_paths = bot_config
            .permissions
            .allowed_paths
            .into_iter()
            .map(|p| {
                if p.is_relative() {
                    bot.folder.root.join(p)
                } else {
                    p
                }
            })
            .collect();

        let mut ctx = ToolContext::new(
            bot_config,
            bot.folder.root.clone(),
            bot.workspace_root.clone(),
            Arc::clone(&self.policy_engine),
            Arc::clone(&self.sandbox),
            bot.kill_handle.subscribe(),
        )
        .with_session_tainted(bot.taint_state.is_tainted())
        .with_enabled_skills(bot.enabled_skill_names());
        if let Some(ref egress) = self.egress {
            ctx = ctx.with_egress(Arc::clone(egress));
        } else if let Some(ref egress) = bot.egress_client {
            ctx = ctx.with_egress(Arc::clone(egress));
        }
        if let Some(port) = self.egress_proxy_port.or(bot.egress_proxy_port) {
            ctx = ctx.with_egress_proxy_port(port);
        }
        ctx
    }

    /// Lazily spawns a per-bot loopback [`EgressProxy`] on `127.0.0.1:0` enforcing the bot's
    /// exact allowlist and anti-SSRF perimeter, caches its port on [`BotRuntime`], and keeps
    /// the proxy handle alive so `browser_control` can pass `--proxy-server=http://127.0.0.1:<port>`.
    ///
    /// Returns `Some(port)` if a daemon-level or per-bot proxy is available, or `None` if the
    /// bot has no egress permissions (fail-closed) or proxy startup fails.
    pub async fn ensure_bot_egress_proxy(&self, bot_id: &str) -> Option<u16> {
        if let Some(port) = self.egress_proxy_port {
            return Some(port);
        }

        let bot_arc = self.get_bot(bot_id).ok()?;
        let allowlist = {
            let bot = bot_arc.lock().ok()?;
            if let Some(port) = bot.egress_proxy_port {
                return Some(port);
            }
            self.egress
                .as_ref()
                .or(bot.egress_client.as_ref())
                .map(|client| Arc::clone(client.allowlist()))?
        };

        let mut proxy = match EgressProxy::start_shared(allowlist, Arc::new(SecretVault::new())).await
        {
            Ok(proxy) => proxy,
            Err(err) => {
                tracing::warn!(
                    bot_id = %bot_id,
                    error = %err,
                    "failed to start per-bot loopback egress proxy"
                );
                return None;
            }
        };

        let port = proxy.local_addr().port();
        let cached_port = if let Ok(mut bot) = bot_arc.lock() {
            if let Some(existing_port) = bot.egress_proxy_port {
                proxy.shutdown();
                Some(existing_port)
            } else {
                bot.egress_proxy_port = Some(port);
                bot.egress_proxy = Some(proxy);
                Some(port)
            }
        } else {
            proxy.shutdown();
            None
        };
        cached_port
    }

    /// Triggers the kill switch for a single bot, logs `KillSwitchTriggered` to its tape,
    /// sets its status to [`BotStatus::Killed`], and broadcasts events.
    pub fn trigger_bot_kill(&self, bot_id: &str, reason: &str) -> Result<(), DaemonError> {
        let bot_arc = self.get_bot(bot_id)?;
        let secrets = self.redaction_secrets_snapshot();
        let secret_refs: Vec<&str> = secrets.iter().map(String::as_str).collect();

        {
            let mut bot = bot_arc
                .lock()
                .map_err(|_| DaemonError::Internal("bot lock poisoned".to_string()))?;
            bot.kill_handle.kill();
            bot.status = BotStatus::Killed;
            bot.log_tape(
                TapeEventType::KillSwitchTriggered,
                json!({
                    "scope": "bot",
                    "bot_id": bot_id,
                    "reason": reason,
                }),
                &secret_refs,
            )?;
        }

        // Remove any pending approvals belonging to the killed bot.
        if let Ok(mut pending) = self.pending_approvals.write() {
            pending.retain(|_, rec| rec.approval.bot_id != bot_id);
        }
        if let Ok(mut handoffs) = self.pending_handoffs.write() {
            handoffs.retain(|_, rec| rec.request.from_bot != bot_id && rec.request.to_bot != bot_id);
        }

        self.emit(DaemonEvent::BotStatusChanged {
            bot_id: bot_id.to_string(),
            status: BotStatus::Killed,
        });
        self.emit(DaemonEvent::KillSwitchTriggered {
            bot_id: Some(bot_id.to_string()),
            reason: reason.to_string(),
        });

        Ok(())
    }

    /// Returns `true` if the global kill switch is currently active and has not been reset.
    #[must_use]
    pub fn is_global_killed(&self) -> bool {
        self.global_kill.is_killed() && !self.global_kill_revived.load(Ordering::SeqCst)
    }

    /// Triggers the global kill switch AND every loaded bot's [`KillHandle`], transitions
    /// every bot to [`BotStatus::Killed`], logs `KillSwitchTriggered` to every bot's tape,
    /// and broadcasts [`DaemonEvent::KillSwitchTriggered`].
    pub fn trigger_global_kill(&self, reason: &str) -> Result<Vec<String>, DaemonError> {
        self.global_kill_revived.store(false, Ordering::SeqCst);
        self.global_kill.kill();

        let bot_entries: Vec<(String, Arc<Mutex<BotRuntime>>)> = {
            let guard = self
                .bots
                .read()
                .map_err(|_| DaemonError::Internal("bots lock poisoned".to_string()))?;
            guard
                .iter()
                .map(|(id, arc)| (id.clone(), Arc::clone(arc)))
                .collect()
        };

        let secrets = self.redaction_secrets_snapshot();
        let secret_refs: Vec<&str> = secrets.iter().map(String::as_str).collect();
        let mut killed_bots = Vec::with_capacity(bot_entries.len());

        for (bot_id, bot_arc) in bot_entries {
            let mut bot = bot_arc
                .lock()
                .map_err(|_| DaemonError::Internal("bot lock poisoned".to_string()))?;
            bot.kill_handle.kill();
            bot.status = BotStatus::Killed;
            bot.log_tape(
                TapeEventType::KillSwitchTriggered,
                json!({
                    "scope": "global",
                    "bot_id": bot_id,
                    "reason": reason,
                }),
                &secret_refs,
            )?;
            killed_bots.push(bot_id.clone());
            drop(bot);

            self.emit(DaemonEvent::BotStatusChanged {
                bot_id,
                status: BotStatus::Killed,
            });
        }

        if let Ok(mut pending) = self.pending_approvals.write() {
            pending.clear();
        }
        if let Ok(mut handoffs) = self.pending_handoffs.write() {
            handoffs.clear();
        }

        killed_bots.sort();
        self.emit(DaemonEvent::KillSwitchTriggered {
            bot_id: None,
            reason: reason.to_string(),
        });

        Ok(killed_bots)
    }

    /// Resets a bot's live session state and revives a per-bot killed bot back to [`BotStatus::Idle`].
    ///
    /// Clears conversation messages, tool cards, workbench state, context budget, loop breaker,
    /// and any pending approvals belonging to `bot_id`. Replaces the bot's [`KillHandle`] with a
    /// fresh untriggered handle, logs `TapeEventType::SessionStarted` (`{"reason": "session_reset"}`)
    /// to its hash-chained audit tape, and broadcasts `BotStatusChanged` + `WorkbenchUpdated`.
    pub fn reset_bot(&self, bot_id: &str) -> Result<(), DaemonError> {
        let bot_arc = self.get_bot(bot_id)?;
        let secrets = self.redaction_secrets_snapshot();
        let secret_refs: Vec<&str> = secrets.iter().map(String::as_str).collect();

        let workbench_snapshot = {
            let mut bot = bot_arc
                .lock()
                .map_err(|_| DaemonError::Internal("bot lock poisoned".to_string()))?;
            let max_ctx = bot.folder.config.model.max_context_tokens;

            bot.messages.clear();
            bot.tool_cards.clear();
            bot.loaded_skills.clear();
            bot.workbench = WorkbenchState::new(max_ctx);
            bot.workbench.prompt_layers =
                crate::agent_loop::compute_prompt_layer_stats(&bot, &[]);
            bot.context_budget = ContextBudget::new(max_ctx);
            bot.loop_breaker = LoopBreaker::from_budgets(&bot.folder.config.budgets);
            bot.kill_handle = KillHandle::new();
            bot._kill_rx = bot.kill_handle.subscribe();
            bot.taint_state = TaintState::Clean;
            bot.approval_mode = ApprovalMode::Ask;
            bot.allow_rules.clear();
            bot.block_rules.clear();
            bot.revoked_allow_rules = bot.folder.config.permissions.allow_rules.clone();
            bot.revoked_block_rules = bot.folder.config.permissions.block_rules.clone();
            bot.status = BotStatus::Idle;
            crate::session_store::delete_session(&bot.folder.memory_dir)?;
            if !bot.revoked_allow_rules.is_empty() || !bot.revoked_block_rules.is_empty() {
                bot.persist_session(&secret_refs)?;
            }

            bot.log_tape(
                TapeEventType::SessionStarted,
                json!({
                    "reason": "session_reset",
                    "bot_id": bot_id,
                }),
                &secret_refs,
            )?;

            bot.workbench.clone()
        };

        // Remove any pending approvals belonging to this bot.
        if let Ok(mut pending) = self.pending_approvals.write() {
            pending.retain(|_, rec| rec.approval.bot_id != bot_id);
        }
        if let Ok(mut handoffs) = self.pending_handoffs.write() {
            handoffs.retain(|_, rec| rec.request.from_bot != bot_id && rec.request.to_bot != bot_id);
        }

        self.emit(DaemonEvent::BotStatusChanged {
            bot_id: bot_id.to_string(),
            status: BotStatus::Idle,
        });
        self.emit(DaemonEvent::WorkbenchUpdated {
            bot_id: bot_id.to_string(),
            workbench: workbench_snapshot,
        });
        self.emit(DaemonEvent::TaintStateChanged {
            bot_id: bot_id.to_string(),
            taint_state: TaintState::Clean,
        });
        self.emit(DaemonEvent::ApprovalModeChanged {
            bot_id: bot_id.to_string(),
            approval_mode: ApprovalMode::Ask,
        });

        Ok(())
    }

    /// Explicitly clears a bot's session taint back to [`TaintState::Clean`],
    /// logs [`TapeEventType::SessionTaintCleared`] to its audit tape, and broadcasts
    /// [`DaemonEvent::TaintStateChanged`].
    pub fn clear_bot_taint(&self, bot_id: &str) -> Result<TaintState, DaemonError> {
        let bot_arc = self.get_bot(bot_id)?;
        let secrets = self.redaction_secrets_snapshot();
        let secret_refs: Vec<&str> = secrets.iter().map(String::as_str).collect();

        {
            let mut bot = bot_arc
                .lock()
                .map_err(|_| DaemonError::Internal("bot lock poisoned".to_string()))?;
            let was_tainted = bot.taint_state.is_tainted();
            let previous_sources_count = bot.taint_state.sources().len();
            bot.taint_state = TaintState::Clean;
            let _ = bot.persist_session(&secret_refs);
            bot.log_tape(
                TapeEventType::SessionTaintCleared,
                json!({
                    "bot_id": bot_id,
                    "was_tainted": was_tainted,
                    "previous_sources_count": previous_sources_count,
                }),
                &secret_refs,
            )?;
        }

        self.emit(DaemonEvent::TaintStateChanged {
            bot_id: bot_id.to_string(),
            taint_state: TaintState::Clean,
        });
        self.emit(DaemonEvent::ApprovalModeChanged {
            bot_id: bot_id.to_string(),
            approval_mode: ApprovalMode::Ask,
        });

        Ok(TaintState::Clean)
    }

    /// Clears the global kill switch state (if active) and resets every loaded bot back to
    /// [`BotStatus::Idle`], returning the sorted list of reset bot IDs.
    pub fn reset_all(&self) -> Result<Vec<String>, DaemonError> {
        self.global_kill_revived.store(true, Ordering::SeqCst);

        let mut bot_ids: Vec<String> = {
            let guard = self
                .bots
                .read()
                .map_err(|_| DaemonError::Internal("bots lock poisoned".to_string()))?;
            guard.keys().cloned().collect()
        };
        bot_ids.sort();

        for bot_id in &bot_ids {
            self.reset_bot(bot_id)?;
        }

        Ok(bot_ids)
    }

    /// Toggles (or explicitly sets) a skill on a bot and returns the new enabled state.
    pub fn toggle_skill(
        &self,
        bot_id: &str,
        skill: &str,
        explicit_enabled: Option<bool>,
    ) -> Result<bool, DaemonError> {
        let bot_arc = self.get_bot(bot_id)?;
        let mut bot = bot_arc
            .lock()
            .map_err(|_| DaemonError::Internal("bot lock poisoned".to_string()))?;

        let Some(current) = bot.skill_toggles.get_mut(skill) else {
            return Err(DaemonError::SkillNotFound {
                bot_id: bot_id.to_string(),
                skill: skill.to_string(),
            });
        };

        let next = explicit_enabled.unwrap_or(!*current);
        *current = next;
        if let Some(sf) = bot.folder.skills.iter_mut().find(|s| s.name == skill) {
            sf.enabled = next;
        }
        if !next {
            bot.loaded_skills.remove(skill);
        }
        bot.workbench.prompt_layers = crate::agent_loop::compute_prompt_layer_stats(&bot, &[]);
        let secrets = self.redaction_secrets_snapshot();
        let secret_refs: Vec<&str> = secrets.iter().map(String::as_str).collect();
        let _ = bot.persist_session(&secret_refs);
        Ok(next)
    }

    /// Atomically persists a bot's active session state to disk (`memory/session.json`).
    pub fn persist_bot_session(&self, bot_id: &str) {
        let Ok(bot_arc) = self.get_bot(bot_id) else {
            return;
        };
        let secrets = self.redaction_secrets_snapshot();
        let secret_refs: Vec<&str> = secrets.iter().map(String::as_str).collect();
        if let Ok(bot) = bot_arc.lock() {
            if let Err(err) = bot.persist_session(&secret_refs) {
                tracing::warn!(
                    bot_id = %bot_id,
                    error = %err,
                    "failed to persist bot session to disk"
                );
            }
        };
    }

    /// Returns a snapshot of all pending approvals (optionally filtered to a single bot).
    #[must_use]
    pub fn list_pending_approvals(&self, bot_id: Option<&str>) -> Vec<PendingApproval> {
        let Ok(guard) = self.pending_approvals.read() else {
            return Vec::new();
        };
        let mut results: Vec<PendingApproval> = guard
            .values()
            .filter(|rec| bot_id.is_none_or(|id| rec.approval.bot_id == id))
            .map(|rec| rec.approval.clone())
            .collect();

        // When listing for a delegating bot (e.g. Coordinator), also surface any pending
        // worker approvals belonging to its in-flight handoffs so the operator can approve
        // or deny them directly from the delegating bot's view.
        if let Some(id) = bot_id {
            if let Ok(handoffs) = self.pending_handoffs.read() {
                let mut seen: std::collections::HashSet<String> =
                    results.iter().map(|a| a.token_id.clone()).collect();
                for handoff_rec in handoffs.values() {
                    if handoff_rec.request.from_bot == id && !seen.contains(&handoff_rec.approval_token) {
                        if let Some(rec) = guard.get(&handoff_rec.approval_token) {
                            let mut approval = rec.approval.clone();
                            if handoff_rec.from_card_id.is_some() {
                                approval.card_id = handoff_rec.from_card_id.clone();
                            }
                            seen.insert(approval.token_id.clone());
                            results.push(approval);
                        }
                    }
                }
            }
        }

        results
    }

    /// Creates a content-addressed snapshot of the bot's workspace and logs
    /// [`TapeEventType::WorkspaceSnapshotCreated`] to its hash-chained audit tape.
    pub fn create_bot_snapshot(
        &self,
        bot_id: &str,
        trigger: &str,
    ) -> Result<WorkspaceSnapshotSummary, DaemonError> {
        let bot_arc = self.get_bot(bot_id)?;
        let (bot_dir, workspace_root) = {
            let bot = bot_arc
                .lock()
                .map_err(|_| DaemonError::Internal("bot lock poisoned".to_string()))?;
            (bot.folder.root.clone(), bot.workspace_root.clone())
        };

        let store = WorkspaceSnapshotStore::new(&bot_dir);
        let summary = store.create_snapshot(&workspace_root, trigger)?;

        let secrets = self.redaction_secrets_snapshot();
        let secret_refs: Vec<&str> = secrets.iter().map(String::as_str).collect();
        {
            let mut bot = bot_arc
                .lock()
                .map_err(|_| DaemonError::Internal("bot lock poisoned".to_string()))?;
            bot.log_tape(
                TapeEventType::WorkspaceSnapshotCreated,
                json!({
                    "snapshot_id": summary.id,
                    "trigger": summary.trigger,
                    "file_count": summary.file_count,
                    "total_bytes": summary.total_bytes,
                }),
                &secret_refs,
            )?;
        }

        Ok(summary)
    }

    /// Lists retained workspace snapshots for `bot_id`, ordered newest-first.
    pub fn list_bot_snapshots(
        &self,
        bot_id: &str,
    ) -> Result<Vec<WorkspaceSnapshotSummary>, DaemonError> {
        let bot_arc = self.get_bot(bot_id)?;
        let bot_dir = {
            let bot = bot_arc
                .lock()
                .map_err(|_| DaemonError::Internal("bot lock poisoned".to_string()))?;
            bot.folder.root.clone()
        };
        WorkspaceSnapshotStore::new(&bot_dir).list_snapshots()
    }

    /// Rolls back `bot_id`'s workspace to `snapshot_id` (fail-closed) and logs
    /// [`TapeEventType::WorkspaceRolledBack`] to its hash-chained audit tape.
    pub fn rollback_bot_snapshot(
        &self,
        bot_id: &str,
        snapshot_id: &str,
    ) -> Result<RollbackResult, DaemonError> {
        let bot_arc = self.get_bot(bot_id)?;
        let (bot_dir, workspace_root) = {
            let bot = bot_arc
                .lock()
                .map_err(|_| DaemonError::Internal("bot lock poisoned".to_string()))?;
            (bot.folder.root.clone(), bot.workspace_root.clone())
        };

        let store = WorkspaceSnapshotStore::new(&bot_dir);
        let result = store.rollback(&workspace_root, snapshot_id)?;

        let secrets = self.redaction_secrets_snapshot();
        let secret_refs: Vec<&str> = secrets.iter().map(String::as_str).collect();
        {
            let mut bot = bot_arc
                .lock()
                .map_err(|_| DaemonError::Internal("bot lock poisoned".to_string()))?;
            bot.log_tape(
                TapeEventType::WorkspaceRolledBack,
                json!({
                    "snapshot_id": result.snapshot_id,
                    "restored_files": result.restored_files,
                    "removed_files": result.removed_files,
                }),
                &secret_refs,
            )?;
        }

        Ok(result)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use nirmata_model::MockModelClient;
    use nirmata_sandbox::FailingTestBackend;
    use std::fs;
    use tempfile::TempDir;

    fn create_sample_bot(dir: &Path, id: &str, workspace: &Path) -> PathBuf {
        let bot_dir = dir.join(id);
        fs::create_dir_all(bot_dir.join("skills")).unwrap();
        let ws_escaped = workspace.to_string_lossy().replace('\\', "\\\\");
        let toml = format!(
            r#"
[bot]
id = "{id}"
name = "Bot {id}"
role = "worker"

[model]
provider = "ollama"
endpoint = "http://127.0.0.1:11434"
model = "qwen2.5:14b"

[tools]
enabled = ["file_read", "file_edit"]

[permissions]
profile = "workspace_writer"
allowed_paths = ["{ws_escaped}"]
"#
        );
        fs::write(bot_dir.join("bot.toml"), toml).unwrap();
        fs::write(bot_dir.join("SOUL.md"), "# Soul\nBe precise.").unwrap();
        fs::write(bot_dir.join("skills").join("rust.md"), "# Rust Skill").unwrap();
        bot_dir
    }

    #[test]
    fn rule_precedence_block_overrides_allow_and_extracts_hosts() {
        assert_eq!(
            rule_target_for_proposal("web_fetch", &serde_json::json!({ "url": "https://docs.rs/serde" })),
            "host:docs.rs"
        );
        assert_eq!(
            rule_target_for_proposal("python", &serde_json::json!({ "code": "print(1)" })),
            "python"
        );
        let py1_scoped = scoped_allow_rule_for_proposal("python", &serde_json::json!({ "code": "print(1)" }));
        let py2_scoped = scoped_allow_rule_for_proposal("python", &serde_json::json!({ "code": "print(2)" }));
        assert_ne!(py1_scoped, py2_scoped);

        // Block overrides Allow for exact tool or scoped target.
        assert_eq!(
            evaluate_rule_override(
                "python",
                &serde_json::json!({ "code": "print(1)" }),
                std::slice::from_ref(&py1_scoped),
                &["python".to_string()],
            ),
            Some(false)
        );
        // Scoped allow rule matches identical command, NOT a different command.
        assert_eq!(
            evaluate_rule_override(
                "python",
                &serde_json::json!({ "code": "print(1)" }),
                std::slice::from_ref(&py1_scoped),
                &[],
            ),
            Some(true)
        );
        assert_eq!(
            evaluate_rule_override(
                "python",
                &serde_json::json!({ "code": "print(2)" }),
                std::slice::from_ref(&py1_scoped),
                &[],
            ),
            None
        );
        assert_eq!(
            evaluate_rule_override(
                "web_fetch",
                &serde_json::json!({ "url": "https://docs.rs/tokio" }),
                &["web_fetch:host:docs.rs:get".to_string()],
                &[],
            ),
            Some(true)
        );
        assert_eq!(
            evaluate_rule_override("python", &serde_json::json!({}), &[], &[]),
            None
        );
    }

    #[test]
    fn bot_status_serializes_snake_case() {
        assert_eq!(serde_json::to_string(&BotStatus::Idle).unwrap(), "\"idle\"");
        assert_eq!(
            serde_json::to_string(&BotStatus::WaitingApproval).unwrap(),
            "\"waiting_approval\""
        );
        assert_eq!(
            serde_json::to_string(&BotStatus::Overnight).unwrap(),
            "\"overnight\""
        );
        assert_eq!(
            serde_json::to_string(&BotStatus::Killed).unwrap(),
            "\"killed\""
        );
    }

    #[test]
    fn global_kill_triggers_every_bot_kill_handle_and_logs_tape() {
        let tmp = TempDir::new().unwrap();
        let workspace = tmp.path().join("workspace");
        fs::create_dir_all(&workspace).unwrap();

        let b1 = create_sample_bot(tmp.path(), "bot-1", &workspace);
        let b2 = create_sample_bot(tmp.path(), "bot-2", &workspace);

        let state = DaemonState::new(
            Arc::new(PolicyEngine::new()),
            Arc::new(ToolRegistry::with_default_tools()),
            Arc::new(FailingTestBackend::default()),
            Arc::new(MockModelClient::default()),
        );

        state.load_bot_folder(&b1, workspace.clone()).unwrap();
        state.load_bot_folder(&b2, workspace).unwrap();

        let killed = state.trigger_global_kill("emergency test").unwrap();
        assert_eq!(killed, vec!["bot-1".to_string(), "bot-2".to_string()]);
        assert!(state.global_kill.is_killed());

        for id in ["bot-1", "bot-2"] {
            let bot_arc = state.get_bot(id).unwrap();
            let bot = bot_arc.lock().unwrap();
            assert!(bot.kill_handle.is_killed());
            assert_eq!(bot.status, BotStatus::Killed);
            assert!(bot
                .tape
                .events()
                .iter()
                .any(|e| e.event_type == TapeEventType::KillSwitchTriggered));
            assert!(TapeLog::verify_events(bot.tape.events()).is_ok());
        }
    }

    #[test]
    fn skill_toggle_flips_and_rejects_unknown_skill() {
        let tmp = TempDir::new().unwrap();
        let workspace = tmp.path().join("workspace");
        fs::create_dir_all(&workspace).unwrap();
        let b1 = create_sample_bot(tmp.path(), "bot-1", &workspace);

        let state = DaemonState::new(
            Arc::new(PolicyEngine::new()),
            Arc::new(ToolRegistry::with_default_tools()),
            Arc::new(FailingTestBackend::default()),
            Arc::new(MockModelClient::default()),
        );
        state.load_bot_folder(&b1, workspace).unwrap();

        assert!(!state.toggle_skill("bot-1", "rust", None).unwrap());
        assert!(state.toggle_skill("bot-1", "rust", None).unwrap());
        assert!(!state.toggle_skill("bot-1", "rust", Some(false)).unwrap());

        let err = state.toggle_skill("bot-1", "missing", None).unwrap_err();
        assert!(matches!(err, DaemonError::SkillNotFound { .. }));
    }

    #[test]
    fn reset_bot_clears_session_revives_kill_handle_and_logs_tape() {
        let tmp = TempDir::new().unwrap();
        let workspace = tmp.path().join("workspace");
        fs::create_dir_all(&workspace).unwrap();
        let b1 = create_sample_bot(tmp.path(), "bot-1", &workspace);

        let state = DaemonState::new(
            Arc::new(PolicyEngine::new()),
            Arc::new(ToolRegistry::with_default_tools()),
            Arc::new(FailingTestBackend::default()),
            Arc::new(MockModelClient::default()),
        );
        state.load_bot_folder(&b1, workspace).unwrap();

        // Populate session state, add a pending approval, and trigger per-bot kill.
        {
            let bot_arc = state.get_bot("bot-1").unwrap();
            let mut bot = bot_arc.lock().unwrap();
            bot.messages.push(ChatMessage::user("hello"));
            bot.tool_cards.push(ToolCard {
                id: "card-1".to_string(),
                tool_name: "file_read".to_string(),
                args: json!({"path": "a.txt"}),
                status: "completed".to_string(),
                output: Some("ok".to_string()),
                exit_code: Some(0),
                changed_files: Vec::new(),
                risk_class: RiskClass::ReadOnly,
                run_id: None,
                started_at_ms: None,
                completed_at_ms: None,
                is_repaired: false,
                tool_call_id: None,
                auto_approved: false,
            });
            bot.workbench.upsert_diff(FileDiff {
                path: "a.txt".to_string(),
                sha256: "deadbeef".to_string(),
                preview: "hello".to_string(),
            });
            bot.workbench.terminal_lines.push("line 1".to_string());
            bot.workbench.prompt_tokens = 100;
            bot.context_budget.record_usage(&nirmata_model::TokenUsage {
                prompt_tokens: 100,
                completion_tokens: 50,
                reasoning_tokens: 10,
                total_tokens: 160,
            });
            bot.loop_breaker.record_step();
        }
        state.pending_approvals.write().unwrap().insert(
            "tok-1".to_string(),
            PendingApprovalRecord {
                approval: PendingApproval {
                    token_id: "tok-1".to_string(),
                    bot_id: "bot-1".to_string(),
                    tool_name: "shell".to_string(),
                    argv: Some(vec!["rm".to_string(), "a.txt".to_string()]),
                    resolved_paths: Vec::new(),
                    raw_args: json!({}),
                    reason: "destructive".to_string(),
                    is_repaired: false,
                    proposal: ToolProposal {
                        tool_name: "shell".to_string(),
                        argv: Some(vec!["rm".to_string(), "a.txt".to_string()]),
                        resolved_paths: Vec::new(),
                        raw_args: json!({}),
                        is_repaired: false,
                    },
                    card_id: Some("card-1".to_string()),
                },
                tool_call_id: "tc-1".to_string(),
                card_id: "card-1".to_string(),
                remaining_tool_calls: Vec::new(),
                collected_changed_files: Vec::new(),
                allowed_paths_override: None,
                tool_scope_override: None,
                is_delegated: false,
                run_id: None,
                message_start_idx: None,
                delegated_turbo_from: None,
                force_ask: false,
            },
        );
        state.trigger_bot_kill("bot-1", "test kill").unwrap();

        let mut rx = state.subscribe_events();
        state.reset_bot("bot-1").unwrap();

        let bot_arc = state.get_bot("bot-1").unwrap();
        let bot = bot_arc.lock().unwrap();
        assert_eq!(bot.status, BotStatus::Idle);
        assert!(!bot.kill_handle.is_killed());
        assert!(bot.messages.is_empty());
        assert!(bot.tool_cards.is_empty());
        assert!(bot.workbench.diffs.is_empty());
        assert!(bot.workbench.terminal_lines.is_empty());
        assert_eq!(bot.workbench.prompt_tokens, 0);
        assert_eq!(bot.context_budget.total_used_tokens(), 0);
        assert_eq!(bot.loop_breaker.steps_taken(), 0);
        assert!(state.list_pending_approvals(Some("bot-1")).is_empty());

        // Verify SessionStarted with reason = "session_reset" was appended and chain is valid.
        let last_event = bot.tape.events().last().unwrap();
        assert_eq!(last_event.event_type, TapeEventType::SessionStarted);
        assert_eq!(last_event.payload["reason"], "session_reset");
        assert!(TapeLog::verify_events(bot.tape.events()).is_ok());

        // Verify DaemonEvent::BotStatusChanged and DaemonEvent::WorkbenchUpdated were broadcast.
        let mut saw_status = false;
        let mut saw_workbench = false;
        while let Ok(evt) = rx.try_recv() {
            match evt {
                DaemonEvent::BotStatusChanged { bot_id, status }
                    if bot_id == "bot-1" && status == BotStatus::Idle =>
                {
                    saw_status = true;
                }
                DaemonEvent::WorkbenchUpdated { bot_id, workbench }
                    if bot_id == "bot-1" && workbench.diffs.is_empty() =>
                {
                    saw_workbench = true;
                }
                _ => {}
            }
        }
        assert!(saw_status);
        assert!(saw_workbench);
    }

    #[test]
    fn reset_all_clears_global_kill_and_revives_all_bots() {
        let tmp = TempDir::new().unwrap();
        let workspace = tmp.path().join("workspace");
        fs::create_dir_all(&workspace).unwrap();
        let b1 = create_sample_bot(tmp.path(), "bot-1", &workspace);
        let b2 = create_sample_bot(tmp.path(), "bot-2", &workspace);

        let state = DaemonState::new(
            Arc::new(PolicyEngine::new()),
            Arc::new(ToolRegistry::with_default_tools()),
            Arc::new(FailingTestBackend::default()),
            Arc::new(MockModelClient::default()),
        );
        state.load_bot_folder(&b1, workspace.clone()).unwrap();
        state.load_bot_folder(&b2, workspace).unwrap();

        state.trigger_global_kill("emergency").unwrap();
        assert!(state.is_global_killed());

        let revived = state.reset_all().unwrap();
        assert_eq!(revived, vec!["bot-1".to_string(), "bot-2".to_string()]);
        assert!(!state.is_global_killed());

        for id in ["bot-1", "bot-2"] {
            let bot_arc = state.get_bot(id).unwrap();
            let bot = bot_arc.lock().unwrap();
            assert_eq!(bot.status, BotStatus::Idle);
            assert!(!bot.kill_handle.is_killed());
        }
    }

    fn create_egress_bot(
        dir: &Path,
        id: &str,
        workspace: &Path,
        allow_public_web: bool,
        network_allowlist: &[&str],
    ) -> PathBuf {
        let bot_dir = dir.join(id);
        fs::create_dir_all(bot_dir.join("skills")).unwrap();
        let ws_escaped = workspace.to_string_lossy().replace('\\', "\\\\");
        let hosts_toml: Vec<String> = network_allowlist
            .iter()
            .map(|h| format!("\"{h}\""))
            .collect();
        let toml = format!(
            r#"
[bot]
id = "{id}"
name = "Bot {id}"
role = "worker"

[model]
provider = "ollama"
endpoint = "http://127.0.0.1:11434"
model = "qwen2.5:14b"

[tools]
enabled = ["file_read", "web_fetch", "browser_control"]

[permissions]
profile = "workspace_writer"
allowed_paths = ["{ws_escaped}"]
allow_public_web = {allow_public_web}
network_allowlist = [{}]
"#,
            hosts_toml.join(", ")
        );
        fs::write(bot_dir.join("bot.toml"), toml).unwrap();
        fs::write(bot_dir.join("SOUL.md"), "# Soul\nBe precise.").unwrap();
        bot_dir
    }

    #[tokio::test]
    async fn per_bot_egress_client_and_lazy_proxy_enforce_permissions() {
        let tmp = TempDir::new().unwrap();
        let workspace = tmp.path().join("workspace");
        fs::create_dir_all(&workspace).unwrap();

        let no_net = create_egress_bot(tmp.path(), "no-net", &workspace, false, &[]);
        let allowlisted =
            create_egress_bot(tmp.path(), "allow-net", &workspace, false, &["docs.rs"]);
        let public_web =
            create_egress_bot(tmp.path(), "pub-net", &workspace, true, &["docs.rs"]);

        let state = DaemonState::new(
            Arc::new(PolicyEngine::new()),
            Arc::new(ToolRegistry::with_default_tools()),
            Arc::new(FailingTestBackend::default()),
            Arc::new(MockModelClient::default()),
        );
        state.load_bot_folder(&no_net, workspace.clone()).unwrap();
        state
            .load_bot_folder(&allowlisted, workspace.clone())
            .unwrap();
        state.load_bot_folder(&public_web, workspace).unwrap();

        // Bot with no network permissions gets None for egress_client and proxy.
        {
            let bot_arc = state.get_bot("no-net").unwrap();
            let bot = bot_arc.lock().unwrap();
            assert!(bot.egress_client.is_none());
            let ctx = state.build_tool_context(&bot, None, None);
            assert!(ctx.egress.is_none());
            assert!(ctx.egress_proxy_port.is_none());
        }
        assert!(state.ensure_bot_egress_proxy("no-net").await.is_none());

        // Bot with explicit network_allowlist gets named-host allowlist (not public web).
        {
            let bot_arc = state.get_bot("allow-net").unwrap();
            let bot = bot_arc.lock().unwrap();
            let egress = bot.egress_client.as_ref().expect("egress_client expected");
            assert!(!egress.allowlist().allows_public_web());
            assert!(egress.allowlist().is_allowed("docs.rs", Some(443)));
            assert!(!egress.allowlist().is_allowed("example.com", Some(443)));
            let ctx = state.build_tool_context(&bot, None, None);
            assert!(ctx.egress.is_some());
        }

        // Bot with allow_public_web gets public web allowlist and lazy loopback proxy.
        let port1 = state
            .ensure_bot_egress_proxy("pub-net")
            .await
            .expect("proxy should start for public-web bot");
        let port2 = state
            .ensure_bot_egress_proxy("pub-net")
            .await
            .expect("proxy port should be cached");
        assert_eq!(port1, port2);
        assert!(port1 > 0);

        {
            let bot_arc = state.get_bot("pub-net").unwrap();
            let bot = bot_arc.lock().unwrap();
            let egress = bot.egress_client.as_ref().expect("egress_client expected");
            assert!(egress.allowlist().allows_public_web());
            assert!(egress.allowlist().is_allowed("example.com", Some(443)));
            assert!(!egress.allowlist().is_allowed("127.0.0.1", Some(80)));
            let ctx = state.build_tool_context(&bot, None, None);
            assert!(ctx.egress.is_some());
            assert_eq!(ctx.egress_proxy_port, Some(port1));
        }

        // Explicit daemon-level egress override takes precedence over bot.egress_client.
        let override_allowlist = HostAllowlist::new(&["override.example".to_string()]).unwrap();
        let override_client =
            Arc::new(EgressClient::new(override_allowlist, SecretVault::new()).unwrap());
        let state_with_override = DaemonState::new(
            Arc::new(PolicyEngine::new()),
            Arc::new(ToolRegistry::with_default_tools()),
            Arc::new(FailingTestBackend::default()),
            Arc::new(MockModelClient::default()),
        )
        .with_egress(override_client, Some(19999));
        state_with_override
            .load_bot_folder(&public_web, tmp.path().join("workspace"))
            .unwrap();
        {
            let bot_arc = state_with_override.get_bot("pub-net").unwrap();
            let bot = bot_arc.lock().unwrap();
            let ctx = state_with_override.build_tool_context(&bot, None, None);
            let egress = ctx.egress.as_ref().expect("override egress expected");
            assert!(!egress.allowlist().allows_public_web());
            assert!(egress.allowlist().is_allowed("override.example", Some(443)));
            assert_eq!(ctx.egress_proxy_port, Some(19999));
        }
    }
}
