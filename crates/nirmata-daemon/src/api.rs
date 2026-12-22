//! HTTP/JSON and WebSocket API for the headless Nirmata daemon.

use std::collections::{BTreeMap, HashMap};
use std::fs;
use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::Arc;

use axum::body::Bytes;
use axum::extract::ws::{Message, WebSocket, WebSocketUpgrade};
use axum::extract::{Path, Query, State};
use axum::extract::Request;
use axum::http::{header, StatusCode};
use axum::middleware::{self, Next};
use axum::response::Response;
use axum::response::IntoResponse;
use axum::routing::{delete, get, patch, post};
use axum::{Json, Router};
use nirmata_core::bot::{
    DEFAULT_DAILY_ACTION_CAP, DEFAULT_MAX_CONSECUTIVE_FAILURES, DEFAULT_MAX_CONTEXT_TOKENS,
    DEFAULT_MAX_REFILLS, DEFAULT_MAX_STEPS_PER_RUN,
};
use nirmata_core::{
    BotConfig, BotMetadata, BotRole, BudgetsConfig, HandoffRequest, McpTransport, MemoryEntry,
    MemoryKind, MemorySearchHit, ModelBudgetConfig, ModelConfig, PermissionProfile,
    PermissionsConfig, ProviderKind, TaintState, TapeEvent, TapeEventType, TapeLog, ToolsConfig,
    TrustLevel,
};
use nirmata_model::ChatMessage;
use nirmata_tools::{inspect_mcp_tool_pin, McpClient};
use serde::{Deserialize, Serialize};
use serde_json::json;
use tokio::net::TcpListener;
use tokio::sync::broadcast::error::RecvError;
use tokio::task::JoinHandle;
use tower_http::cors::{AllowOrigin, CorsLayer};
use uuid::Uuid;

use crate::agent_loop::{
    execute_handoff, resolve_approval, run_bot_turn, run_bot_turn_pinned_ask, TurnResult,
};
use crate::error::DaemonError;
use crate::overnight::{MorningReport, OvernightSession};
use crate::replay::{
    harvest_tape_entry_to_eval_with_context, GoldenCase, GoldenTapeSuite, HarvestedEvalResponse,
    ReplayReport,
};
use crate::scheduler::{BotSchedule, DEFAULT_MAX_CONSECUTIVE_FAILURES as DEFAULT_SCHED_MAX_FAILURES};
use crate::snapshots::WorkspaceSnapshotSummary;
use crate::state::{BotStatus, DaemonEvent, DaemonState, PendingApproval, ToolCard, WorkbenchState};

/// Default local OpenAI-compatible model endpoint used when scaffolding new bots via `POST /api/bots`.
const DEFAULT_BOT_MODEL_ENDPOINT: &str = "http://127.0.0.1:11434/v1";

/// Strict allowlisted metadata summary of a single audit tape event included in diagnostics exports.
///
/// Never embeds raw tool arguments, tool outputs, handoff assignments, approval tokens, or hashes.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DiagnosticsTapeEventSummary {
    /// Monotonic sequence number in the bot's audit tape.
    pub seq: u64,
    /// UTC timestamp when the event was recorded.
    pub timestamp: chrono::DateTime<chrono::Utc>,
    /// Event category.
    pub event_type: TapeEventType,
    /// Tool name when applicable.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tool_name: Option<String>,
    /// Coarse status indicator (`"ok"`, `"error"`, `"denied"`, etc.) when applicable.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub status: Option<String>,
}

/// Per-bot sanitized summary included in a diagnostics export bundle.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DiagnosticsBotReport {
    /// Bot identifier.
    pub id: String,
    /// Bot role (`lead` or `worker`).
    pub role: BotRole,
    /// Configured model provider.
    pub provider: ProviderKind,
    /// Configured model identifier.
    pub model: String,
    /// Permission profile.
    pub profile: PermissionProfile,
    /// Current approval mode (`ask`, `auto`, or `turbo`).
    pub approval_mode: crate::state::ApprovalMode,
    /// Current lifecycle status.
    pub status: BotStatus,
    /// Session taint status (`clean` or `tainted`).
    pub taint_status: String,
    /// Daily action count.
    pub daily_actions: u32,
    /// Whether the bot's audit tape hash chain verified cleanly.
    pub tape_chain_valid: bool,
    /// Total number of events in the bot's audit tape.
    pub total_tape_events: usize,
    /// Most recent allowlisted audit tape metadata summaries (at most 25; no raw payloads).
    pub recent_tape_events: Vec<DiagnosticsTapeEventSummary>,
}

/// Sanitized diagnostics export bundle returned by `POST /api/diagnostics/export`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DiagnosticsExportResponse {
    /// Nirmata daemon package version.
    pub nirmata_version: String,
    /// UTC timestamp when this diagnostics bundle was generated.
    pub generated_at_utc: chrono::DateTime<chrono::Utc>,
    /// Host OS identifier.
    pub host_os: String,
    /// Host CPU architecture.
    pub host_arch: String,
    /// Active OS sandbox capability.
    pub sandbox_capability: nirmata_sandbox::SandboxCapability,
    /// Whether bearer-token authentication is enabled on the daemon.
    pub auth_enabled: bool,
    /// Whether the global kill switch is currently active.
    pub global_killed: bool,
    /// Per-bot redacted diagnostics summaries.
    pub bots: Vec<DiagnosticsBotReport>,
}

/// Health check response returned by `GET /api/health`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct HealthResponse {
    /// Service status string (`"ok"`).
    pub status: String,
    /// Number of loaded bot runtimes.
    pub bots_loaded: usize,
    /// Whether the global kill switch has been triggered.
    pub global_killed: bool,
    /// Host operating system (`std::env::consts::OS`).
    pub host_os: String,
    /// Honest OS sandbox enforcement capability reported by the active backend.
    pub sandbox_capability: nirmata_sandbox::SandboxCapability,
}

/// Summary metadata for a single bot returned by `GET /api/bots`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BotSummary {
    /// Unique bot identifier.
    pub id: String,
    /// Human-readable display name.
    pub name: String,
    /// Bot role (`worker` or `lead`).
    pub role: BotRole,
    /// Bot description.
    pub description: String,
    /// Current lifecycle status.
    pub status: BotStatus,
    /// Active model provider backend (`ollama`, `openai`, `anthropic`, `gemini`).
    pub provider: ProviderKind,
    /// Effective model identifier for this platform.
    pub model: String,
    /// Daily token/USD spend caps and cloud escalation routing configuration.
    pub budget: ModelBudgetConfig,
    /// Configured permission profile.
    pub profile: PermissionProfile,
    /// Current skill enable/disable toggles.
    pub skills: HashMap<String, bool>,
    /// Actions executed today.
    pub daily_actions: u32,
    /// Configured daily action cap.
    pub daily_action_cap: u32,
    /// Current session taint state.
    pub taint_state: TaintState,
    /// Current interactive approval mode (`ask` | `turbo`).
    #[serde(default)]
    pub approval_mode: crate::state::ApprovalMode,
    /// Short SHA-256 version tag of `bots/<id>/avatar.png` when a custom avatar is saved.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub avatar_version: Option<String>,
    /// Optional editable layered designer recipe saved alongside `avatar.png`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub avatar_recipe: Option<crate::avatar::BotAvatarRecipe>,
}

/// Request body for `PUT /api/bots/{id}/avatar`.
#[derive(Debug, Clone, Deserialize)]
pub struct UpdateBotAvatarRequest {
    /// Base64-encoded 1..=512 px PNG image (`<= 256 KB`), with optional `data:image/png;base64,` prefix.
    pub png_base64: String,
    /// Optional structured designer recipe when created in the Bot Avatar Studio.
    #[serde(default)]
    pub recipe: Option<crate::avatar::BotAvatarRecipe>,
}

/// Response returned by `PUT /api/bots/{id}/avatar` and `DELETE /api/bots/{id}/avatar`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct UpdateBotAvatarResponse {
    /// Confirms the avatar operation succeeded.
    pub ok: bool,
    /// Target bot identifier.
    pub bot_id: String,
    /// Updated short SHA-256 version tag (`None` after delete).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub avatar_version: Option<String>,
    /// Updated designer recipe (`None` for raw image uploads or after delete).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub avatar_recipe: Option<crate::avatar::BotAvatarRecipe>,
}

/// Request body for `POST /api/bots` to scaffold, validate, and hot-load a new bot.
#[derive(Debug, Clone, Deserialize)]
pub struct CreateBotRequest {
    /// Unique bot identifier matching `^[a-z0-9][a-z0-9_-]{0,47}$`.
    pub id: String,
    /// Human-readable display name.
    pub name: String,
    /// Bot role (`worker` or `lead`).
    pub role: BotRole,
    /// Short description of the bot's purpose.
    #[serde(default)]
    pub description: String,
    /// Primary model identifier.
    pub model: String,
    /// Optional Windows model override.
    #[serde(default)]
    pub windows_override: Option<String>,
    /// Permission profile (`read_only`, `workspace_writer`, `lead_coordinator`, `power_user`).
    pub profile: PermissionProfile,
    /// Explicit allowlist of enabled tool names.
    #[serde(default)]
    pub tools_enabled: Vec<String>,
    /// Named host allowlist (optional `:port`). Wildcards (`*`) and schemes are forbidden.
    #[serde(default)]
    pub network_allowlist: Vec<String>,
    /// Whether arbitrary public web hosts are permitted (private/loopback/metadata IPs remain blocked).
    #[serde(default)]
    pub allow_public_web: bool,
    /// Markdown contents of `SOUL.md`.
    pub soul_markdown: String,
    /// Optional initial skill filename stem (written to `skills/<name>.md`).
    #[serde(default)]
    pub initial_skill_name: Option<String>,
    /// Optional Markdown contents for the initial skill file.
    #[serde(default)]
    pub initial_skill_markdown: Option<String>,
    /// Optional override for `budgets.max_steps_per_run`.
    #[serde(default)]
    pub max_steps_per_run: Option<u32>,
    /// Optional override for `budgets.daily_action_cap`.
    #[serde(default)]
    pub daily_action_cap: Option<u32>,
}

/// Optional query parameters for `GET /api/schedules`.
#[derive(Debug, Default, Deserialize)]
pub struct ListSchedulesQuery {
    /// Optional bot identifier filter (`?bot_id=<id>`).
    #[serde(default)]
    pub bot_id: Option<String>,
}

/// Optional JSON body for `POST /api/schedules/{id}/toggle`.
#[derive(Debug, Default, Deserialize)]
pub struct ToggleScheduleRequest {
    /// Explicit target state; if omitted, flips the current `enabled` flag.
    #[serde(default)]
    pub enabled: Option<bool>,
}

/// Response returned by `DELETE /api/schedules/{id}`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DeleteScheduleResponse {
    /// Identifier of the deleted schedule.
    pub deleted: String,
}

/// Optional JSON body for `POST /api/bots/{id}/skills/{skill}/toggle`.
#[derive(Debug, Default, Deserialize)]
pub struct ToggleSkillRequest {
    /// Explicit target state; if omitted, flips the current toggle.
    #[serde(default)]
    pub enabled: Option<bool>,
}

/// Response returned by `POST /api/bots/{id}/skills/{skill}/toggle`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ToggleSkillResponse {
    /// Target bot identifier.
    pub bot_id: String,
    /// Toggled skill name.
    pub skill: String,
    /// Resulting enabled state.
    pub enabled: bool,
}

/// Request body for `POST /api/bots/{id}/chat`.
#[derive(Debug, Deserialize)]
pub struct ChatTurnRequest {
    /// User message to send to the bot.
    pub message: String,
}

/// Full session snapshot returned by `GET /api/bots/{id}/session`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BotSessionResponse {
    /// Bot identifier.
    pub bot_id: String,
    /// Current lifecycle status.
    pub status: BotStatus,
    /// Conversation messages.
    pub messages: Vec<ChatMessage>,
    /// Chronological tool execution cards.
    pub tool_cards: Vec<ToolCard>,
    /// Live workbench diffs, terminal lines, and token metrics.
    pub workbench: WorkbenchState,
    /// Current skill enable/disable map.
    pub skills: HashMap<String, bool>,
    /// Pending approvals belonging to this bot.
    pub pending_approvals: Vec<PendingApproval>,
    /// Daily actions executed so far.
    pub daily_actions: u32,
    /// Current session taint state (`clean` or `tainted` with bounded source history).
    pub taint_state: TaintState,
    /// Current interactive approval mode (`ask` | `turbo`).
    #[serde(default)]
    pub approval_mode: crate::state::ApprovalMode,
}

/// Request body for `POST /api/bots/{id}/approval-mode`.
#[derive(Debug, Clone, Deserialize)]
pub struct SetApprovalModeRequest {
    /// Desired interactive approval mode (`ask` or `turbo`).
    pub approval_mode: crate::state::ApprovalMode,
}

/// Response returned by `POST /api/bots/{id}/approval-mode`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SetApprovalModeResponse {
    /// Bot identifier.
    pub bot_id: String,
    /// Active interactive approval mode.
    pub approval_mode: crate::state::ApprovalMode,
}

/// Response returned by `POST /api/bots/{id}/taint/clear`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ClearTaintResponse {
    /// Confirms the taint clear operation succeeded.
    pub ok: bool,
    /// Resulting session taint state (`{ "status": "clean" }`).
    pub taint_state: TaintState,
}

/// Optional JSON body for kill-switch endpoints.
#[derive(Debug, Default, Deserialize)]
pub struct KillRequest {
    /// Optional operator reason logged to the audit tape.
    #[serde(default)]
    pub reason: Option<String>,
}

/// Response returned by `POST /api/bots/{id}/kill`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BotKillResponse {
    /// Killed bot identifier.
    pub bot_id: String,
    /// New bot status (`killed`).
    pub status: BotStatus,
}

/// Response returned by `POST /api/kill-all`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct GlobalKillResponse {
    /// All bot IDs terminated by the global kill switch.
    pub killed_bots: Vec<String>,
    /// Confirms global kill switch is active.
    pub global_killed: bool,
}

/// Response returned by `POST /api/bots/{id}/reset`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BotResetResponse {
    /// Reset bot identifier.
    pub bot_id: String,
    /// New bot status (`idle`).
    pub status: BotStatus,
}

/// Response returned by `POST /api/reset-all`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct GlobalResetResponse {
    /// All bot IDs reset and revived back to `idle`.
    pub reset_bots: Vec<String>,
    /// Confirms global kill switch is cleared (`false`).
    pub global_killed: bool,
}

/// Optional query parameters for `GET /api/bots/{id}/memory`.
#[derive(Debug, Default, Deserialize)]
pub struct ListMemoryQuery {
    /// Optional memory kind filter (`semantic` or `episodic`).
    #[serde(default)]
    pub kind: Option<MemoryKind>,
}

/// Response returned by `GET /api/bots/{id}/memory`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BotMemoryResponse {
    /// Matching memory entries ordered chronologically.
    pub entries: Vec<MemoryEntry>,
    /// Number of `promoted` entries in `entries`.
    pub promoted_count: usize,
    /// Number of `untrusted` entries in `entries`.
    pub untrusted_count: usize,
}

/// Query parameters for `GET /api/bots/{id}/memory/search`.
#[derive(Debug, Default, Deserialize)]
pub struct SearchMemoryQuery {
    /// Search query string (punctuation-safe; empty returns most recent promoted entries).
    #[serde(default)]
    pub q: Option<String>,
    /// Optional memory kind filter (`semantic` or `episodic`).
    #[serde(default)]
    pub kind: Option<MemoryKind>,
    /// Maximum number of hits to return (defaults to `10`, capped at `100`).
    #[serde(default)]
    pub limit: Option<usize>,
}

/// Response returned by `GET /api/bots/{id}/memory/search`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct MemorySearchResponse {
    /// Ranked promoted memory search hits (NEVER contains `untrusted` entries).
    pub hits: Vec<MemorySearchHit>,
}

/// Response returned by `POST /api/bots/{id}/memory/{entry_id}/promote`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PromoteMemoryResponse {
    /// The promoted memory entry.
    pub entry: MemoryEntry,
}

/// Response returned by `DELETE /api/bots/{id}/memory/{entry_id}`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DeleteMemoryResponse {
    /// UUID of the rejected/deleted memory entry.
    pub deleted: String,
}

/// Verified audit tape response returned by `GET /api/bots/{id}/tape`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BotTapeResponse {
    /// Bot identifier.
    pub bot_id: String,
    /// Number of hash-chained events verified.
    pub verified_count: u64,
    /// Whether the entire hash chain verified cleanly.
    pub chain_valid: bool,
    /// Ordered audit tape events.
    pub events: Vec<TapeEvent>,
}

/// Response returned by `GET /api/bots/{id}/snapshots`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ListSnapshotsResponse {
    /// Retained workspace snapshots ordered newest-first.
    pub snapshots: Vec<WorkspaceSnapshotSummary>,
}

/// Response returned by `POST /api/bots/{id}/snapshots`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CreateSnapshotResponse {
    /// Summary of the newly created workspace snapshot.
    pub snapshot: WorkspaceSnapshotSummary,
}

/// Response returned by `POST /api/bots/{id}/snapshots/{snapshot_id}/rollback`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RollbackSnapshotResponse {
    /// Confirms the rollback succeeded.
    pub ok: bool,
    /// Identifier of the restored snapshot.
    pub snapshot_id: String,
    /// Number of files restored from the snapshot manifest.
    pub restored_files: usize,
    /// Number of post-snapshot files removed from the workspace.
    pub removed_files: usize,
}

/// Request body for `POST /api/bots/{id}/overnight`.
#[derive(Debug, Default, Deserialize)]
pub struct OvernightRunRequest {
    /// Ordered list of task prompts to run in overnight mode.
    #[serde(default)]
    pub tasks: Vec<String>,
    /// Convenience single prompt when only one overnight task is submitted.
    #[serde(default)]
    pub prompt: Option<String>,
}

/// Request body for `POST /api/schedules`.
#[derive(Debug, Deserialize)]
pub struct CreateScheduleRequest {
    /// Optional explicit schedule identifier (UUID generated if omitted).
    #[serde(default)]
    pub id: Option<String>,
    /// Target bot identifier.
    pub bot_id: String,
    /// Execution interval in seconds (`>= 1`).
    pub interval_secs: u64,
    /// Optional cron expression metadata.
    #[serde(default)]
    pub cron_expr: Option<String>,
    /// Prompt dispatched on each scheduled run.
    pub prompt: String,
    /// Trigger mode (`cron` default or `webhook`).
    #[serde(default)]
    pub trigger: crate::scheduler::ScheduleTrigger,
    /// Whether the schedule starts enabled (defaults to `true`).
    #[serde(default = "default_true")]
    pub enabled: bool,
    /// Consecutive failure limit before auto-pausing (defaults to `3`).
    #[serde(default = "default_max_failures")]
    pub max_consecutive_failures: u32,
}

fn default_true() -> bool {
    true
}

fn default_max_failures() -> u32 {
    DEFAULT_SCHED_MAX_FAILURES
}

/// Per-provider status and daily usage entry returned by `GET /api/providers/status`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ProviderStatusEntry {
    /// Model provider backend.
    pub provider: ProviderKind,
    /// Whether this provider is ready to serve requests (always `true` for Ollama; requires a stored key for cloud providers).
    pub configured: bool,
    /// Whether this provider requires an API key.
    pub requires_key: bool,
    /// Default endpoint URL for this provider.
    pub endpoint: String,
    /// Total tokens recorded today (UTC) for this provider.
    pub daily_tokens: u64,
    /// Estimated USD spend recorded today (UTC) for this provider.
    pub daily_usd: f64,
}

/// Response returned by `GET /api/providers/status`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ProvidersStatusResponse {
    /// Current UTC calendar date (`YYYY-MM-DD`).
    pub date_utc: String,
    /// Total tokens recorded today across all providers.
    pub total_tokens: u64,
    /// Total estimated USD spend recorded today across all providers.
    pub total_usd: f64,
    /// Per-provider configuration status and daily spend breakdown.
    pub providers: Vec<ProviderStatusEntry>,
}

/// Request body for `POST /api/providers/{provider}/key`.
#[derive(Debug, Deserialize)]
pub struct SetProviderKeyRequest {
    /// Secret API key to store in the vault (never echoed back in responses or logs).
    pub api_key: String,
}

/// Response returned by `POST /api/providers/{provider}/key` and `DELETE /api/providers/{provider}/key`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ProviderKeyResponse {
    /// Confirms the vault operation succeeded.
    pub ok: bool,
    /// Target cloud provider.
    pub provider: ProviderKind,
    /// Resulting configured state (`true` after set, `false` after delete).
    pub configured: bool,
}

/// Request body for `PATCH /api/bots/{id}/model`.
#[derive(Debug, Clone, Deserialize)]
pub struct UpdateBotModelRequest {
    /// Target model provider backend.
    pub provider: ProviderKind,
    /// Target model identifier.
    pub model: String,
    /// Optional explicit endpoint URL override (defaults to the provider's standard endpoint when switching providers).
    #[serde(default)]
    pub endpoint: Option<String>,
    /// Optional daily total token cap.
    #[serde(default)]
    pub daily_token_cap: Option<u64>,
    /// Optional daily estimated USD spend cap.
    #[serde(default)]
    pub daily_usd_cap: Option<f64>,
    /// Optional cloud escalation provider.
    #[serde(default)]
    pub escalation_provider: Option<ProviderKind>,
    /// Optional cloud escalation model identifier.
    #[serde(default)]
    pub escalation_model: Option<String>,
}

/// Response returned by `PATCH /api/bots/{id}/model`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct UpdateBotModelResponse {
    /// Confirms the model configuration was validated and persisted to `bot.toml`.
    pub ok: bool,
    /// Target bot identifier.
    pub bot_id: String,
    /// Updated model provider.
    pub provider: ProviderKind,
    /// Updated effective model identifier.
    pub model: String,
    /// Updated spend/token budget and escalation routing config.
    pub budget: ModelBudgetConfig,
}

/// Request body for `POST /api/replay`.
#[derive(Debug, Deserialize)]
pub struct ReplayRequest {
    /// Curated golden cases to replay against [`nirmata_policy::PolicyEngine`].
    pub cases: Vec<GoldenCase>,
    /// Optional bot folder root path used during path containment checks.
    #[serde(default)]
    pub bot_folder_root: Option<PathBuf>,
}

/// Optional query parameters for `GET /api/bots/{id}/mcp`.
#[derive(Debug, Default, Deserialize)]
pub struct McpListQuery {
    /// When `true`, connects to each configured MCP server and runs `initialize` + `tools/list`.
    #[serde(default)]
    pub discover: bool,
}

/// Single discovered MCP tool entry with schema-hash pin verification status.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct McpDiscoveredTool {
    /// Tool name advertised by the MCP server.
    pub name: String,
    /// Tool description advertised by the MCP server.
    pub description: String,
    /// Canonical lowercase SHA-256 hex digest of `{ name, description, inputSchema }`.
    pub schema_hash: String,
    /// Pin status: `"pinned"`, `"unpinned"`, or `"mismatch"`.
    pub pin_status: String,
    /// Previously pinned SHA-256 hash when `pin_status == "mismatch"`, otherwise `null`.
    pub expected_hash: Option<String>,
}

/// Configured MCP server status entry returned by `GET /api/bots/{id}/mcp`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct McpServerStatus {
    /// Configured MCP server name.
    pub name: String,
    /// Transport mechanism (`"stdio"` or `"http"`).
    pub transport: McpTransport,
    /// HTTP(S) endpoint URL (when `transport == "http"`), otherwise `null`.
    pub url: Option<String>,
    /// Stdio command (when `transport == "stdio"`), otherwise `null`.
    pub command: Option<String>,
    /// Explicit tool allowlist (empty = allow any pinned tool).
    pub allowed_tools: Vec<String>,
    /// Map of `tool_name -> 64-char lowercase hex SHA-256` pinned hashes.
    pub pinned_tool_hashes: BTreeMap<String, String>,
    /// Live discovered tools when `?discover=true` was requested; empty otherwise.
    pub discovered_tools: Vec<McpDiscoveredTool>,
    /// Non-null diagnostic error if live discovery failed for this server.
    pub discover_error: Option<String>,
}

/// Response returned by `GET /api/bots/{id}/mcp`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BotMcpResponse {
    /// Configured MCP servers for the bot.
    pub servers: Vec<McpServerStatus>,
}

/// Request body for `POST /api/bots/{id}/mcp/{server}/pin`.
#[derive(Debug, Clone, Deserialize)]
pub struct PinMcpToolRequest {
    /// Name of the MCP tool to pin.
    pub tool_name: String,
    /// 64-character hex SHA-256 schema hash to pin.
    pub schema_hash: String,
}

/// Response returned by `POST /api/bots/{id}/mcp/{server}/pin`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PinMcpToolResponse {
    /// Confirms the schema hash was validated, persisted to `bot.toml`, and logged to tape.
    pub ok: bool,
    /// Target MCP server name.
    pub server: String,
    /// Pinned tool name.
    pub tool_name: String,
    /// Canonical lowercase 64-char hex SHA-256 hash.
    pub schema_hash: String,
}

/// Constant-time bearer token check via SHA-256 digests (length-independent).
fn token_matches(provided: &str, expected: &str) -> bool {
    use sha2::{Digest, Sha256};
    let a = Sha256::digest(provided.as_bytes());
    let b = Sha256::digest(expected.as_bytes());
    a.iter().zip(b.iter()).fold(0u8, |acc, (x, y)| acc | (x ^ y)) == 0
}

/// Strictly percent-decodes a query parameter value produced by `encodeURIComponent`.
/// Literal `+` is preserved (not converted to space); malformed `%` escapes or
/// invalid UTF-8 return `None` so callers fail closed.
fn percent_decode_strict(raw: &str) -> Option<String> {
    let bytes = raw.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%' {
            if i + 2 >= bytes.len() {
                return None;
            }
            let hi = (bytes[i + 1] as char).to_digit(16)?;
            let lo = (bytes[i + 2] as char).to_digit(16)?;
            out.push(((hi << 4) | lo) as u8);
            i += 3;
        } else {
            out.push(bytes[i]);
            i += 1;
        }
    }
    String::from_utf8(out).ok()
}

/// Parses a case-insensitive `Bearer <token>` Authorization header value.
fn extract_bearer_header(raw: &str) -> Option<&str> {
    let (scheme, token) = raw.split_once(' ')?;
    if scheme.eq_ignore_ascii_case("bearer") {
        let trimmed = token.trim();
        if !trimmed.is_empty() {
            return Some(trimmed);
        }
    }
    None
}

/// Bearer-token auth middleware. Active only when a token is configured;
/// `/api/health` stays open for liveness checks. WebSocket clients, which
/// cannot set headers, may pass `?token=` on `/api/ws` only.
async fn auth_middleware(
    State(state): State<Arc<DaemonState>>,
    req: Request,
    next: Next,
) -> Result<Response, StatusCode> {
    let Some(expected) = state.auth_token() else {
        return Ok(next.run(req).await);
    };
    if req.uri().path() == "/api/health" {
        return Ok(next.run(req).await);
    }
    // External webhook triggers authenticate via their own per-routine webhook secret
    // (constant-time SHA-256 verified inside `trigger_webhook_handler`) rather than the
    // global daemon bearer token.
    if req.method() == axum::http::Method::POST
        && req
            .uri()
            .path()
            .strip_prefix("/api/webhooks/")
            .is_some_and(|rest| !rest.is_empty() && !rest.contains('/'))
    {
        return Ok(next.run(req).await);
    }
    let header_token = req
        .headers()
        .get(header::AUTHORIZATION)
        .and_then(|v| v.to_str().ok())
        .and_then(extract_bearer_header)
        .map(str::to_string);
    let query_token = if req.uri().path() == "/api/ws" {
        match req.uri().query().and_then(|q| {
            q.split('&')
                .filter_map(|pair| pair.split_once('='))
                .find(|(k, _)| *k == "token")
                .map(|(_, v)| v)
        }) {
            Some(raw) => match percent_decode_strict(raw) {
                Some(decoded) => Some(decoded),
                None => return Err(StatusCode::UNAUTHORIZED),
            },
            None => None,
        }
    } else {
        None
    };
    match header_token.or(query_token) {
        Some(provided) if token_matches(&provided, &expected) => Ok(next.run(req).await),
        _ => Err(StatusCode::UNAUTHORIZED),
    }
}

/// CORS origins allowed to call the daemon API from a browser: the Tauri
/// webview (`tauri://localhost`, `http://tauri.localhost`) and local dev
/// servers. Any other website is refused, so a random page in the operator's
/// browser cannot drive chat/approve/kill even on loopback.
fn cors_layer() -> CorsLayer {
    CorsLayer::new()
        .allow_origin(AllowOrigin::predicate(|origin, _| {
            let Ok(origin) = origin.to_str() else {
                return false;
            };
            let Ok(parsed) = url::Url::parse(origin) else {
                return false;
            };
            if !matches!(parsed.scheme(), "http" | "https" | "tauri") {
                return false;
            }
            if !parsed.username().is_empty() || parsed.password().is_some() {
                return false;
            }
            matches!(
                parsed.host_str(),
                Some("localhost" | "127.0.0.1" | "[::1]" | "tauri.localhost")
            )
        }))
        .allow_methods([
            axum::http::Method::GET,
            axum::http::Method::POST,
            axum::http::Method::PUT,
            axum::http::Method::PATCH,
            axum::http::Method::DELETE,
        ])
        .allow_headers([
            axum::http::header::AUTHORIZATION,
            axum::http::header::CONTENT_TYPE,
        ])
}

/// Request body for `POST /api/onboarding/pull`.
#[derive(Debug, Clone, Deserialize)]
pub struct PullModelRequest {
    /// Ollama model tag to download (manifest tag or validated custom tag).
    pub model: String,
}

/// Response returned by `POST /api/onboarding/pull`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PullModelResponse {
    /// Confirms Ollama reported the pull complete.
    pub ok: bool,
    /// Model tag that was pulled.
    pub model: String,
}

/// Shared HTTP client for local Ollama onboarding requests (`.no_proxy()` so localhost Ollama
/// never routes through `HTTP_PROXY`; timeouts are set per request so pull never leaks to tags).
fn onboarding_http_client() -> Option<&'static reqwest::Client> {
    static CLIENT: std::sync::OnceLock<Option<reqwest::Client>> = std::sync::OnceLock::new();
    CLIENT
        .get_or_init(|| reqwest::Client::builder().no_proxy().build().ok())
        .as_ref()
}

async fn onboarding_models_handler() -> Json<crate::onboarding::OnboardingModelsResponse> {
    let ollama_url = crate::onboarding::resolve_ollama_base_url();
    let mut installed: Vec<String> = Vec::new();
    let mut reachable = false;
    if let Some(client) = onboarding_http_client() {
        if let Ok(resp) = client
            .get(format!("{ollama_url}/api/tags"))
            .timeout(std::time::Duration::from_secs(2))
            .send()
            .await
        {
            if resp.status().is_success() {
                if let Ok(body) = resp.json::<serde_json::Value>().await {
                    reachable = true;
                    if let Some(models) = body.get("models").and_then(|m| m.as_array()) {
                        installed = models
                            .iter()
                            .filter_map(|m| m.get("name").and_then(|n| n.as_str()))
                            .map(str::to_string)
                            .collect();
                    }
                }
            }
        }
    }
    let mut resp = crate::onboarding::build_options(crate::onboarding::total_ram_gb(), &installed);
    resp.ollama_reachable = reachable;
    resp.ollama_url = ollama_url;
    Json(resp)
}

async fn onboarding_pull_handler(
    Json(req): Json<PullModelRequest>,
) -> Result<Json<PullModelResponse>, (StatusCode, Json<serde_json::Value>)> {
    let model = req.model.trim().to_string();
    if !crate::onboarding::validate_custom_tag(&model) {
        return Err((
            StatusCode::BAD_REQUEST,
            Json(json!({"error": "invalid model tag"})),
        ));
    }
    let ollama_url = crate::onboarding::resolve_ollama_base_url();
    let client = onboarding_http_client().ok_or_else(|| {
        (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(json!({"error": "failed to initialize HTTP client"})),
        )
    })?;
    let resp = client
        .post(format!("{ollama_url}/api/pull"))
        .timeout(std::time::Duration::from_secs(3600))
        .json(&json!({"model": model, "stream": false}))
        .send()
        .await
        .map_err(|e| {
            (
                StatusCode::BAD_GATEWAY,
                Json(json!({"error": format!("ollama unreachable: {e}")})),
            )
        })?;
    if !resp.status().is_success() {
        let status = resp.status();
        let text = resp.text().await.unwrap_or_default();
        return Err((
            StatusCode::BAD_GATEWAY,
            Json(json!({"error": format!("ollama pull failed ({status}): {text}")})),
        ));
    }
    let body: serde_json::Value = resp.json().await.map_err(|e| {
        (
            StatusCode::BAD_GATEWAY,
            Json(json!({"error": format!("invalid ollama pull response: {e}")})),
        )
    })?;
    if let Some(err_msg) = body.get("error").and_then(|v| v.as_str()) {
        return Err((
            StatusCode::BAD_GATEWAY,
            Json(json!({"error": format!("ollama pull failed: {err_msg}")})),
        ));
    }
    if let Some(pull_status) = body.get("status").and_then(|v| v.as_str()) {
        if pull_status != "success" {
            return Err((
                StatusCode::BAD_GATEWAY,
                Json(json!({"error": format!("ollama pull returned status '{pull_status}'")})),
            ));
        }
    }
    Ok(Json(PullModelResponse { ok: true, model }))
}

/// Builds the Axum HTTP/WebSocket [`Router`] with restricted CORS for the local Tauri webview.
pub fn build_router(state: Arc<DaemonState>) -> Router {
    Router::new()
        .route("/api/health", get(health_handler))
        .route("/api/bots", get(list_bots_handler).post(create_bot_handler))
        .route(
            "/api/bots/{id}/skills/{skill}/toggle",
            post(toggle_skill_handler),
        )
        .route("/api/bots/{id}/chat", post(chat_handler))
        .route("/api/bots/{id}/overnight", post(overnight_handler))
        .route("/api/bots/{id}/session", get(session_handler))
        .route("/api/bots/{id}/pages", get(list_bot_pages_handler))
        .route(
            "/api/bots/{id}/pages/content",
            get(get_bot_page_content_handler),
        )
        .route("/api/team/session", get(team_session_handler))
        .route("/api/team/chat", post(team_chat_handler))
        .route("/api/team/reset", post(team_reset_handler))
        .route(
            "/api/team/memory",
            get(list_team_memory_handler).post(add_team_memory_handler),
        )
        .route("/api/team/memory/{id}", delete(delete_team_memory_handler))
        .route(
            "/api/bots/{id}/memory-scope",
            post(set_bot_memory_scope_handler),
        )
        .route(
            "/api/bots/{id}/browser/takeover",
            post(browser_takeover_handler),
        )
        .route(
            "/api/bots/{id}/browser/handback",
            post(browser_handback_handler),
        )
        .route(
            "/api/integrations/openapi/preview",
            post(preview_openapi_handler),
        )
        .route("/api/bots/{id}/taint/clear", post(clear_taint_handler))
        .route("/api/approvals/{token}/approve", post(approve_handler))
        .route("/api/approvals/{token}/deny", post(deny_handler))
        .route("/api/bots/{id}/kill", post(kill_bot_handler))
        .route("/api/bots/{id}/reset", post(reset_bot_handler))
        .route("/api/bots/{id}/approval-mode", post(set_approval_mode_handler))
        .route(
            "/api/bots/{id}/rules",
            get(list_bot_rules_handler).delete(delete_bot_rule_handler),
        )
        .route("/api/kill-all", post(kill_all_handler))
        .route("/api/reset-all", post(reset_all_handler))
        .route("/api/bots/{id}/tape", get(tape_handler))
        .route(
            "/api/bots/{id}/tape/{seq}/export-eval",
            post(export_eval_handler),
        )
        .route(
            "/api/bots/{id}/snapshots",
            get(list_snapshots_handler).post(create_snapshot_handler),
        )
        .route(
            "/api/bots/{id}/snapshots/{snapshot_id}/rollback",
            post(rollback_snapshot_handler),
        )
        .route("/api/bots/{id}/memory", get(list_memory_handler))
        .route("/api/bots/{id}/memory/search", get(search_memory_handler))
        .route(
            "/api/bots/{id}/memory/{entry_id}/promote",
            post(promote_memory_handler),
        )
        .route(
            "/api/bots/{id}/memory/{entry_id}",
            delete(delete_memory_handler),
        )
        .route("/api/handoffs", post(handoff_handler))
        .route(
            "/api/schedules",
            get(list_schedules_handler).post(create_schedule_handler),
        )
        .route("/api/schedules/{id}", delete(delete_schedule_handler))
        .route("/api/schedules/{id}/toggle", post(toggle_schedule_handler))
        .route("/api/schedules/{id}/reset", post(reset_schedule_handler))
        .route("/api/webhooks/{id}", post(trigger_webhook_handler))
        .route("/api/bots/{id}/model", patch(update_bot_model_handler))
        .route(
            "/api/bots/{id}/avatar",
            get(get_bot_avatar_handler)
                .put(update_bot_avatar_handler)
                .delete(delete_bot_avatar_handler),
        )
        .route("/api/bots/{id}/mcp", get(list_bot_mcp_handler))
        .route(
            "/api/bots/{id}/mcp/{server}/pin",
            post(pin_bot_mcp_tool_handler),
        )
        .route("/api/providers/status", get(providers_status_handler))
        .route("/api/onboarding/models", get(onboarding_models_handler))
        .route("/api/onboarding/pull", post(onboarding_pull_handler))
        .route(
            "/api/providers/{provider}/key",
            post(set_provider_key_handler).delete(delete_provider_key_handler),
        )
        .route("/api/replay", post(replay_handler))
        .route("/api/diagnostics/export", post(diagnostics_export_handler))
        .route("/api/ws", get(ws_handler))
        .layer(middleware::from_fn_with_state(
            Arc::clone(&state),
            auth_middleware,
        ))
        .layer(cors_layer())
        .with_state(state)
}

/// Binds `bind_addr` and spawns the Axum daemon server in a background Tokio task,
/// returning the bound [`SocketAddr`] and server task handle.
pub async fn serve(
    state: Arc<DaemonState>,
    bind_addr: &str,
) -> Result<(SocketAddr, JoinHandle<()>), DaemonError> {
    let listener = TcpListener::bind(bind_addr).await?;
    serve_with_listener(state, listener)
}

/// Spawns the Axum daemon server and background scheduler ticker on an existing
/// [`TcpListener`], returning the bound [`SocketAddr`] and server task handle.
pub fn serve_with_listener(
    state: Arc<DaemonState>,
    listener: TcpListener,
) -> Result<(SocketAddr, JoinHandle<()>), DaemonError> {
    let addr = listener.local_addr()?;
    // Fail closed: a non-loopback bind without a bearer token would expose
    // chat/approve/deny/kill to the network unauthenticated.
    if !addr.ip().is_loopback() && state.auth_token().is_none() {
        return Err(DaemonError::InvalidRequest(format!(
            "refusing to bind non-loopback address {addr} without daemon auth: set NIRMATA_DAEMON_TOKEN"
        )));
    }
    if addr.ip().is_loopback() && state.auth_token().is_none() {
        tracing::warn!(
            bind = %addr,
            "nirmata daemon listening on loopback WITHOUT NIRMATA_DAEMON_TOKEN; local reverse proxies (such as `tailscale serve`) will expose an unauthenticated daemon unless NIRMATA_DAEMON_TOKEN is set"
        );
    }
    let scheduler_state = Arc::clone(&state);
    let router = build_router(state);
    let handle = tokio::spawn(async move {
        let scheduler_loop = async move {
            const MAX_SCHEDULER_SLEEP: std::time::Duration = std::time::Duration::from_secs(30);
            const MIN_SCHEDULER_SLEEP: std::time::Duration = std::time::Duration::from_secs(1);
            loop {
                let wait = scheduler_state
                    .scheduler
                    .duration_until_next_due(chrono::Utc::now(), MAX_SCHEDULER_SLEEP)
                    .max(MIN_SCHEDULER_SLEEP);
                tokio::select! {
                    () = tokio::time::sleep(wait) => {}
                    () = scheduler_state.scheduler.notified() => {
                        // Loop back to recompute `duration_until_next_due` (clamped to
                        // MIN_SCHEDULER_SLEEP) instead of falling through to `tick_due`.
                        continue;
                    }
                }
                if scheduler_state.is_global_killed() {
                    continue;
                }
                if let Err(err) = scheduler_state
                    .scheduler
                    .tick_due(Arc::clone(&scheduler_state), chrono::Utc::now())
                    .await
                {
                    tracing::warn!(error = %err, "background scheduler tick failed");
                }
            }
        };

        tokio::select! {
            res = axum::serve(listener, router) => {
                if let Err(err) = res {
                    tracing::error!(error = %err, "nirmata daemon HTTP server terminated with error");
                }
            }
            () = scheduler_loop => {}
        }
    });
    Ok((addr, handle))
}

async fn health_handler(State(state): State<Arc<DaemonState>>) -> Result<Json<HealthResponse>, DaemonError> {
    let bots_loaded = state
        .bots
        .read()
        .map_err(|_| DaemonError::Internal("bots lock poisoned".to_string()))?
        .len();
    Ok(Json(HealthResponse {
        status: "ok".to_string(),
        bots_loaded,
        global_killed: state.is_global_killed(),
        host_os: std::env::consts::OS.to_string(),
        sandbox_capability: state.sandbox.capability(),
    }))
}

async fn diagnostics_export_handler(
    State(state): State<Arc<DaemonState>>,
) -> Result<Json<serde_json::Value>, DaemonError> {
    let bot_arcs: Vec<Arc<std::sync::Mutex<crate::state::BotRuntime>>> = {
        let guard = state
            .bots
            .read()
            .map_err(|_| DaemonError::Internal("bots lock poisoned".to_string()))?;
        guard.values().cloned().collect()
    };

    let mut bots = Vec::with_capacity(bot_arcs.len());
    for bot_arc in bot_arcs {
        let bot = bot_arc
            .lock()
            .map_err(|_| DaemonError::Internal("bot lock poisoned".to_string()))?;
        let all_events = bot.tape.events();
        let tape_chain_valid = TapeLog::verify_events(all_events).is_ok();
        let recent_start = all_events.len().saturating_sub(25);
        let recent_tape_events: Vec<DiagnosticsTapeEventSummary> = all_events[recent_start..]
            .iter()
            .map(|ev| {
                let tool_name = ev
                    .payload
                    .get("tool_name")
                    .or_else(|| ev.payload.get("tool"))
                    .and_then(|v| v.as_str())
                    .map(|s| s.chars().take(64).collect());
                let status = ev
                    .payload
                    .get("status")
                    .and_then(|v| v.as_str())
                    .map(|s| s.chars().take(32).collect())
                    .or_else(|| {
                        ev.payload.get("success").and_then(|v| v.as_bool()).map(|ok| {
                            if ok {
                                "ok".to_string()
                            } else {
                                "error".to_string()
                            }
                        })
                    });
                DiagnosticsTapeEventSummary {
                    seq: ev.seq,
                    timestamp: ev.timestamp_utc,
                    event_type: ev.event_type,
                    tool_name,
                    status,
                }
            })
            .collect();
        let taint_status = match &bot.taint_state {
            TaintState::Clean => "clean".to_string(),
            TaintState::Tainted { sources, .. } => format!("tainted ({} source(s))", sources.len()),
        };

        bots.push(DiagnosticsBotReport {
            id: bot.folder.config.bot.id.clone(),
            role: bot.folder.config.bot.role,
            provider: bot.folder.config.model.provider,
            model: bot.folder.config.model.model.clone(),
            profile: bot.folder.config.permissions.profile,
            approval_mode: bot.approval_mode,
            status: bot.status,
            taint_status,
            daily_actions: bot.daily_actions,
            tape_chain_valid,
            total_tape_events: all_events.len(),
            recent_tape_events,
        });
    }
    bots.sort_by(|a, b| a.id.cmp(&b.id));

    let bundle = DiagnosticsExportResponse {
        nirmata_version: env!("CARGO_PKG_VERSION").to_string(),
        generated_at_utc: chrono::Utc::now(),
        host_os: std::env::consts::OS.to_string(),
        host_arch: std::env::consts::ARCH.to_string(),
        sandbox_capability: state.sandbox.capability(),
        auth_enabled: state.auth_token().is_some(),
        global_killed: state.is_global_killed(),
        bots,
    };

    let value = serde_json::to_value(&bundle)
        .map_err(|e| DaemonError::Internal(format!("failed to serialize diagnostics: {e}")))?;

    // Collect every known secret (vault keys, daemon bearer token, provider env vars)
    // and recursively redact them before returning.
    let mut secrets = state.redaction_secrets_snapshot();
    if let Some(tok) = state.auth_token() {
        secrets.push(tok);
    }
    for env_key in [
        "NIRMATA_DAEMON_TOKEN",
        "OPENAI_API_KEY",
        "ANTHROPIC_API_KEY",
        "GEMINI_API_KEY",
    ] {
        if let Ok(val) = std::env::var(env_key) {
            let trimmed = val.trim();
            if !trimmed.is_empty() {
                secrets.push(trimmed.to_string());
            }
        }
    }
    let secret_refs: Vec<&str> = secrets.iter().map(String::as_str).collect();
    let (redacted, _) = nirmata_core::redact_secrets(value, &secret_refs);
    Ok(Json(redacted))
}

async fn list_bots_handler(
    State(state): State<Arc<DaemonState>>,
) -> Result<Json<Vec<BotSummary>>, DaemonError> {
    let bot_arcs: Vec<Arc<std::sync::Mutex<crate::state::BotRuntime>>> = {
        let guard = state
            .bots
            .read()
            .map_err(|_| DaemonError::Internal("bots lock poisoned".to_string()))?;
        guard.values().cloned().collect()
    };

    let mut summaries = Vec::with_capacity(bot_arcs.len());
    for bot_arc in bot_arcs {
        let bot = bot_arc
            .lock()
            .map_err(|_| DaemonError::Internal("bot lock poisoned".to_string()))?;
        let (avatar_version, avatar_recipe) =
            crate::avatar::read_avatar_metadata(&bot.folder.root);
        summaries.push(BotSummary {
            id: bot.folder.config.bot.id.clone(),
            name: bot.folder.config.bot.name.clone(),
            role: bot.folder.config.bot.role,
            description: bot.folder.config.bot.description.clone(),
            status: bot.status,
            provider: bot.folder.config.model.provider,
            model: bot.folder.config.effective_model().to_string(),
            budget: bot.folder.config.model.budget.clone(),
            profile: bot.folder.config.permissions.profile,
            skills: bot.skill_toggles.clone(),
            daily_actions: bot.daily_actions,
            daily_action_cap: bot.folder.config.budgets.daily_action_cap,
            taint_state: bot.taint_state.clone(),
            approval_mode: bot.approval_mode,
            avatar_version,
            avatar_recipe,
        });
    }
    summaries.sort_by(|a, b| a.id.cmp(&b.id));
    Ok(Json(summaries))
}

fn validate_bot_id(id: &str) -> Result<(), DaemonError> {
    if id.is_empty() || id.len() > 48 {
        return Err(DaemonError::InvalidRequest(
            "bot id must be 1..=48 characters matching ^[a-z0-9][a-z0-9_-]{0,47}$".to_string(),
        ));
    }
    let mut chars = id.chars();
    let first = chars.next().unwrap_or_default();
    if !matches!(first, 'a'..='z' | '0'..='9')
        || !chars.all(|c| matches!(c, 'a'..='z' | '0'..='9' | '_' | '-'))
    {
        return Err(DaemonError::InvalidRequest(format!(
            "bot id '{id}' must match ^[a-z0-9][a-z0-9_-]{{0,47}}$"
        )));
    }
    Ok(())
}

fn validate_skill_name(name: &str) -> Result<(), DaemonError> {
    if name.is_empty() || name.len() > 64 {
        return Err(DaemonError::InvalidRequest(
            "initial_skill_name must be 1..=64 ASCII alphanumeric/'-'/'_' characters".to_string(),
        ));
    }
    let mut chars = name.chars();
    let first = chars.next().unwrap_or_default();
    if !first.is_ascii_alphanumeric()
        || !chars.all(|c| c.is_ascii_alphanumeric() || c == '_' || c == '-')
    {
        return Err(DaemonError::InvalidRequest(format!(
            "initial_skill_name '{name}' contains invalid characters"
        )));
    }
    Ok(())
}

async fn create_bot_handler(
    State(state): State<Arc<DaemonState>>,
    Json(req): Json<CreateBotRequest>,
) -> Result<(StatusCode, Json<BotSummary>), DaemonError> {
    let bots_dir = state.bots_dir().ok_or_else(|| {
        DaemonError::InvalidRequest(
            "daemon bots_dir is not configured; cannot create new bots".to_string(),
        )
    })?;

    validate_bot_id(&req.id)?;

    if req.soul_markdown.trim().is_empty() {
        return Err(DaemonError::InvalidRequest(
            "soul_markdown must not be empty".to_string(),
        ));
    }

    let skill_entry = match (
        req.initial_skill_name
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty()),
        req.initial_skill_markdown
            .as_deref()
            .filter(|s| !s.trim().is_empty()),
    ) {
        (Some(name), Some(markdown)) => {
            validate_skill_name(name)?;
            Some((name.to_string(), markdown.to_string()))
        }
        (Some(name), None) => {
            validate_skill_name(name)?;
            return Err(DaemonError::InvalidRequest(
                "initial_skill_markdown must not be empty when initial_skill_name is provided"
                    .to_string(),
            ));
        }
        (None, Some(_)) => {
            return Err(DaemonError::InvalidRequest(
                "initial_skill_name must be provided when initial_skill_markdown is set"
                    .to_string(),
            ));
        }
        (None, None) => None,
    };

    // Fail-closed duplicate check against live registry and disk.
    {
        let guard = state
            .bots
            .read()
            .map_err(|_| DaemonError::Internal("bots lock poisoned".to_string()))?;
        if guard.contains_key(&req.id) {
            return Err(DaemonError::Conflict(format!(
                "bot '{}' already exists",
                req.id
            )));
        }
    }

    let bot_dir = bots_dir.join(&req.id);
    if bot_dir.exists() {
        return Err(DaemonError::Conflict(format!(
            "bot folder '{}' already exists on disk",
            req.id
        )));
    }

    // Build and validate BotConfig BEFORE writing anything to disk (fail-closed).
    let config = BotConfig {
        schema_version: nirmata_core::BOT_CONFIG_SCHEMA_VERSION,
        bot: BotMetadata {
            id: req.id.clone(),
            name: req.name.trim().to_string(),
            role: req.role,
            description: req.description.trim().to_string(),
        },
        model: ModelConfig {
            provider: ProviderKind::Ollama,
            endpoint: DEFAULT_BOT_MODEL_ENDPOINT.to_string(),
            model: req.model.trim().to_string(),
            windows_override: req
                .windows_override
                .map(|s| s.trim().to_string())
                .filter(|s| !s.is_empty()),
            pinned_digest: None,
            max_context_tokens: DEFAULT_MAX_CONTEXT_TOKENS,
            budget: ModelBudgetConfig::default(),
        },
        tools: ToolsConfig {
            enabled: req
                .tools_enabled
                .into_iter()
                .map(|t| t.trim().to_string())
                .filter(|t| !t.is_empty())
                .collect(),
            progressive_skills: true,
        },
        permissions: PermissionsConfig {
            profile: req.profile,
            allowed_paths: vec![PathBuf::from("workspace")],
            network_allowlist: req.network_allowlist,
            allow_public_web: req.allow_public_web,
            allowed_interpreters: Vec::new(),
            allow_rules: Vec::new(),
            block_rules: Vec::new(),
        },
        budgets: BudgetsConfig {
            max_steps_per_run: req.max_steps_per_run.unwrap_or(DEFAULT_MAX_STEPS_PER_RUN),
            max_refills: DEFAULT_MAX_REFILLS,
            daily_action_cap: req.daily_action_cap.unwrap_or(DEFAULT_DAILY_ACTION_CAP),
            max_consecutive_failures: DEFAULT_MAX_CONSECUTIVE_FAILURES,
        },
        mcp_servers: Vec::new(),
    };
    config.validate()?;

    let bot_toml = toml::to_string_pretty(&config)
        .map_err(|e| DaemonError::Internal(format!("failed to serialize bot.toml: {e}")))?;

    // All validation passed; scaffold bot directory on disk.
    fs::create_dir_all(bot_dir.join("skills"))?;
    fs::create_dir_all(bot_dir.join("workspace"))?;
    fs::create_dir_all(bot_dir.join("memory"))?;

    fs::write(bot_dir.join("bot.toml"), bot_toml)?;
    fs::write(bot_dir.join("SOUL.md"), &req.soul_markdown)?;
    if let Some((skill_name, skill_markdown)) = skill_entry {
        fs::write(
            bot_dir.join("skills").join(format!("{skill_name}.md")),
            skill_markdown,
        )?;
    }
    let workspace_readme = format!(
        "# {} Workspace\n\nThis directory is the authorized working area for the `{}` bot.\n",
        config.bot.name, config.bot.id
    );
    fs::write(bot_dir.join("workspace").join("README.md"), workspace_readme)?;

    let workspace_dir = bot_dir.join("workspace");
    let workspace_root = fs::canonicalize(&workspace_dir).unwrap_or(workspace_dir);

    if let Err(err) = state.load_bot_folder(&bot_dir, workspace_root) {
        let _ = fs::remove_dir_all(&bot_dir);
        return Err(err);
    }

    let bot_arc = state.get_bot(&req.id)?;
    let summary = {
        let bot = bot_arc
            .lock()
            .map_err(|_| DaemonError::Internal("bot lock poisoned".to_string()))?;
        let (avatar_version, avatar_recipe) =
            crate::avatar::read_avatar_metadata(&bot.folder.root);
        BotSummary {
            id: bot.folder.config.bot.id.clone(),
            name: bot.folder.config.bot.name.clone(),
            role: bot.folder.config.bot.role,
            description: bot.folder.config.bot.description.clone(),
            status: bot.status,
            provider: bot.folder.config.model.provider,
            model: bot.folder.config.effective_model().to_string(),
            budget: bot.folder.config.model.budget.clone(),
            profile: bot.folder.config.permissions.profile,
            skills: bot.skill_toggles.clone(),
            daily_actions: bot.daily_actions,
            daily_action_cap: bot.folder.config.budgets.daily_action_cap,
            taint_state: bot.taint_state.clone(),
            approval_mode: bot.approval_mode,
            avatar_version,
            avatar_recipe,
        }
    };

    state.emit(DaemonEvent::BotsUpdated);
    Ok((StatusCode::CREATED, Json(summary)))
}

async fn toggle_skill_handler(
    State(state): State<Arc<DaemonState>>,
    Path((id, skill)): Path<(String, String)>,
    body: Bytes,
) -> Result<Json<ToggleSkillResponse>, DaemonError> {
    let req: ToggleSkillRequest = parse_optional_json(&body)?;
    let enabled = state.toggle_skill(&id, &skill, req.enabled)?;
    Ok(Json(ToggleSkillResponse {
        bot_id: id,
        skill,
        enabled,
    }))
}

async fn chat_handler(
    State(state): State<Arc<DaemonState>>,
    Path(id): Path<String>,
    Json(req): Json<ChatTurnRequest>,
) -> Result<Json<TurnResult>, DaemonError> {
    if req.message.trim().is_empty() {
        return Err(DaemonError::InvalidRequest(
            "chat message must not be empty".to_string(),
        ));
    }
    let result = run_bot_turn(state, &id, &req.message).await?;
    Ok(Json(result))
}

async fn session_handler(
    State(state): State<Arc<DaemonState>>,
    Path(id): Path<String>,
) -> Result<Json<BotSessionResponse>, DaemonError> {
    let bot_arc = state.get_bot(&id)?;
    let pending_approvals = state.list_pending_approvals(Some(&id));
    let bot = bot_arc
        .lock()
        .map_err(|_| DaemonError::Internal("bot lock poisoned".to_string()))?;

    Ok(Json(BotSessionResponse {
        bot_id: id,
        status: bot.status,
        messages: bot.messages.clone(),
        tool_cards: bot.tool_cards.clone(),
        workbench: bot.workbench.clone(),
        skills: bot.skill_toggles.clone(),
        pending_approvals,
        daily_actions: bot.daily_actions,
        taint_state: bot.taint_state.clone(),
        approval_mode: bot.approval_mode,
    }))
}

async fn set_approval_mode_handler(
    State(state): State<Arc<DaemonState>>,
    Path(id): Path<String>,
    Json(req): Json<SetApprovalModeRequest>,
) -> Result<Json<SetApprovalModeResponse>, DaemonError> {
    let bot_arc = state.get_bot(&id)?;
    let secrets = state.redaction_secrets_snapshot();
    let secret_refs: Vec<&str> = secrets.iter().map(String::as_str).collect();
    let mode = req.approval_mode;
    {
        let mut bot = bot_arc
            .lock()
            .map_err(|_| DaemonError::Internal("bot lock poisoned".to_string()))?;
        bot.approval_mode = mode;
        let _ = bot.log_tape(
            nirmata_core::TapeEventType::PolicyEvaluated,
            json!({
                "event": "approval_mode_changed",
                "approval_mode": mode,
            }),
            &secret_refs,
        );
    }
    state.emit(DaemonEvent::ApprovalModeChanged {
        bot_id: id.clone(),
        approval_mode: mode,
    });
    state.persist_bot_session(&id);
    Ok(Json(SetApprovalModeResponse {
        bot_id: id,
        approval_mode: mode,
    }))
}

async fn clear_taint_handler(
    State(state): State<Arc<DaemonState>>,
    Path(id): Path<String>,
) -> Result<Json<ClearTaintResponse>, DaemonError> {
    let taint_state = state.clear_bot_taint(&id)?;
    Ok(Json(ClearTaintResponse {
        ok: true,
        taint_state,
    }))
}

/// Optional JSON body for `POST /api/approvals/{token}/approve` and `/deny`.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct ResolveApprovalRequest {
    /// Optional persistence directive: `"allow"` or `"block"` the exact tool/host target.
    #[serde(default)]
    pub remember: Option<String>,
}

/// Response returned by `GET /api/bots/{id}/rules` and `DELETE /api/bots/{id}/rules`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BotRulesResponse {
    /// Bot identifier.
    pub bot_id: String,
    /// Exact always-allow rules (tool name or `host:<hostname>`).
    pub allow_rules: Vec<String>,
    /// Exact hard block rules (tool name or `host:<hostname>`). Overrides even Turbo.
    pub block_rules: Vec<String>,
}

/// Request body for `DELETE /api/bots/{id}/rules`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DeleteBotRuleRequest {
    /// Rule list: `"allow"` or `"block"`.
    pub kind: String,
    /// Exact rule value to remove.
    pub rule: String,
}

fn remember_rule_for_pending_approval(
    state: &DaemonState,
    token: &str,
    remember: Option<&str>,
) -> Result<(), DaemonError> {
    let Some(kind) = remember.map(str::trim).filter(|s| !s.is_empty()) else {
        return Ok(());
    };
    if kind != "allow" && kind != "block" {
        return Err(DaemonError::InvalidRequest(format!(
            "invalid remember value '{kind}': expected 'allow' or 'block'"
        )));
    }
    let Some((bot_id, tool_name, raw_args)) = state.pending_approvals.read().ok().and_then(|g| {
        g.get(token).map(|rec| {
            (
                rec.approval.bot_id.clone(),
                rec.approval.tool_name.clone(),
                rec.approval.raw_args.clone(),
            )
        })
    }) else {
        return Ok(());
    };
    if let Ok(bot_arc) = state.get_bot(&bot_id) {
        if let Ok(mut bot) = bot_arc.lock() {
            let rule_target = if kind == "allow" {
                crate::state::scoped_allow_rule_for_proposal_in_workspace(
                    &tool_name,
                    &raw_args,
                    Some(&bot.workspace_root),
                )
            } else {
                crate::state::rule_target_for_proposal(&tool_name, &raw_args)
            };
            if kind == "allow" {
                bot.revoked_allow_rules
                    .retain(|r| !r.eq_ignore_ascii_case(&rule_target));
                if !bot
                    .allow_rules
                    .iter()
                    .any(|r| r.eq_ignore_ascii_case(&rule_target))
                {
                    bot.allow_rules.push(rule_target);
                }
            } else {
                bot.revoked_block_rules
                    .retain(|r| !r.eq_ignore_ascii_case(&rule_target));
                if !bot
                    .block_rules
                    .iter()
                    .any(|r| r.eq_ignore_ascii_case(&rule_target))
                {
                    bot.block_rules.push(rule_target);
                }
            }
        }
        state.persist_bot_session(&bot_id);
    }
    Ok(())
}

async fn approve_handler(
    State(state): State<Arc<DaemonState>>,
    Path(token): Path<String>,
    body: Bytes,
) -> Result<Json<TurnResult>, DaemonError> {
    let req: ResolveApprovalRequest = parse_optional_json(&body)?;
    remember_rule_for_pending_approval(&state, &token, req.remember.as_deref())?;
    let result = resolve_approval(state, &token, true).await?;
    Ok(Json(result))
}

async fn deny_handler(
    State(state): State<Arc<DaemonState>>,
    Path(token): Path<String>,
    body: Bytes,
) -> Result<Json<TurnResult>, DaemonError> {
    let req: ResolveApprovalRequest = parse_optional_json(&body)?;
    remember_rule_for_pending_approval(&state, &token, req.remember.as_deref())?;
    let result = resolve_approval(state, &token, false).await?;
    Ok(Json(result))
}

async fn list_bot_rules_handler(
    State(state): State<Arc<DaemonState>>,
    Path(id): Path<String>,
) -> Result<Json<BotRulesResponse>, DaemonError> {
    let bot_arc = state.get_bot(&id)?;
    let bot = bot_arc
        .lock()
        .map_err(|_| DaemonError::Internal("bot lock poisoned".to_string()))?;
    Ok(Json(BotRulesResponse {
        bot_id: id,
        allow_rules: bot.allow_rules.clone(),
        block_rules: bot.block_rules.clone(),
    }))
}

async fn delete_bot_rule_handler(
    State(state): State<Arc<DaemonState>>,
    Path(id): Path<String>,
    Json(req): Json<DeleteBotRuleRequest>,
) -> Result<Json<BotRulesResponse>, DaemonError> {
    let bot_arc = state.get_bot(&id)?;
    let resp = {
        let mut bot = bot_arc
            .lock()
            .map_err(|_| DaemonError::Internal("bot lock poisoned".to_string()))?;
        let target = req.rule.trim();
        match req.kind.trim() {
            "allow" => {
                bot.allow_rules.retain(|r| !r.eq_ignore_ascii_case(target));
                if !target.is_empty()
                    && !bot
                        .revoked_allow_rules
                        .iter()
                        .any(|r| r.eq_ignore_ascii_case(target))
                {
                    bot.revoked_allow_rules.push(target.to_string());
                }
            }
            "block" => {
                bot.block_rules.retain(|r| !r.eq_ignore_ascii_case(target));
                if !target.is_empty()
                    && !bot
                        .revoked_block_rules
                        .iter()
                        .any(|r| r.eq_ignore_ascii_case(target))
                {
                    bot.revoked_block_rules.push(target.to_string());
                }
            }
            other => {
                return Err(DaemonError::InvalidRequest(format!(
                    "invalid rule kind '{other}': expected 'allow' or 'block'"
                )));
            }
        }
        BotRulesResponse {
            bot_id: id.clone(),
            allow_rules: bot.allow_rules.clone(),
            block_rules: bot.block_rules.clone(),
        }
    };
    state.persist_bot_session(&id);
    Ok(Json(resp))
}

async fn kill_bot_handler(
    State(state): State<Arc<DaemonState>>,
    Path(id): Path<String>,
    body: Bytes,
) -> Result<Json<BotKillResponse>, DaemonError> {
    let req: KillRequest = parse_optional_json(&body)?;
    let reason = req
        .reason
        .unwrap_or_else(|| "operator triggered per-bot kill switch".to_string());
    state.trigger_bot_kill(&id, &reason)?;
    Ok(Json(BotKillResponse {
        bot_id: id,
        status: BotStatus::Killed,
    }))
}

async fn kill_all_handler(
    State(state): State<Arc<DaemonState>>,
    body: Bytes,
) -> Result<Json<GlobalKillResponse>, DaemonError> {
    let req: KillRequest = parse_optional_json(&body)?;
    let reason = req
        .reason
        .unwrap_or_else(|| "operator triggered global kill switch".to_string());
    let killed_bots = state.trigger_global_kill(&reason)?;
    Ok(Json(GlobalKillResponse {
        killed_bots,
        global_killed: true,
    }))
}

async fn reset_bot_handler(
    State(state): State<Arc<DaemonState>>,
    Path(id): Path<String>,
) -> Result<Json<BotResetResponse>, DaemonError> {
    state.reset_bot(&id)?;
    Ok(Json(BotResetResponse {
        bot_id: id,
        status: BotStatus::Idle,
    }))
}

async fn reset_all_handler(
    State(state): State<Arc<DaemonState>>,
) -> Result<Json<GlobalResetResponse>, DaemonError> {
    let reset_bots = state.reset_all()?;
    Ok(Json(GlobalResetResponse {
        reset_bots,
        global_killed: false,
    }))
}

async fn tape_handler(
    State(state): State<Arc<DaemonState>>,
    Path(id): Path<String>,
) -> Result<Json<BotTapeResponse>, DaemonError> {
    let bot_arc = state.get_bot(&id)?;
    let events = {
        let bot = bot_arc
            .lock()
            .map_err(|_| DaemonError::Internal("bot lock poisoned".to_string()))?;
        bot.tape.events().to_vec()
    };

    let verified_count = TapeLog::verify_events(&events)?;
    Ok(Json(BotTapeResponse {
        bot_id: id,
        verified_count,
        chain_valid: true,
        events,
    }))
}

async fn export_eval_handler(
    State(state): State<Arc<DaemonState>>,
    Path((id, seq)): Path<(String, u64)>,
) -> Result<Json<HarvestedEvalResponse>, DaemonError> {
    let bot_arc = state.get_bot(&id)?;
    let sandbox_enforced = matches!(
        state.sandbox.capability(),
        nirmata_sandbox::SandboxCapability::Enforced { .. }
    );
    let secrets = state.redaction_secrets_snapshot();
    let secret_refs: Vec<&str> = secrets.iter().map(String::as_str).collect();

    let (bot_dir, bot_config, workspace_root, target_event, all_events) = {
        let bot = bot_arc
            .lock()
            .map_err(|_| DaemonError::Internal("bot lock poisoned".to_string()))?;
        let events = bot.tape.events().to_vec();
        let target = events
            .iter()
            .find(|e| e.seq == seq)
            .cloned()
            .ok_or(DaemonError::TapeEventNotFound(seq))?;
        (
            bot.folder.root.clone(),
            bot.folder.config.clone(),
            bot.workspace_root.clone(),
            target,
            events,
        )
    };

    let harvested = harvest_tape_entry_to_eval_with_context(
        &bot_dir,
        &id,
        &bot_config,
        &workspace_root,
        &target_event,
        &all_events,
        sandbox_enforced,
    )?;

    {
        let mut bot = bot_arc
            .lock()
            .map_err(|_| DaemonError::Internal("bot lock poisoned".to_string()))?;
        bot.log_tape(
            TapeEventType::EvalCaseHarvested,
            json!({
                "source_seq": seq,
                "case_id": harvested.case_id,
                "eval_file": harvested.eval_file,
                "tool_name": harvested.tool_name,
                "expected_decision": harvested.expected_decision,
            }),
            &secret_refs,
        )?;
    }

    Ok(Json(harvested))
}

async fn list_snapshots_handler(
    State(state): State<Arc<DaemonState>>,
    Path(id): Path<String>,
) -> Result<Json<ListSnapshotsResponse>, DaemonError> {
    let snapshots = state.list_bot_snapshots(&id)?;
    Ok(Json(ListSnapshotsResponse { snapshots }))
}

async fn create_snapshot_handler(
    State(state): State<Arc<DaemonState>>,
    Path(id): Path<String>,
) -> Result<Json<CreateSnapshotResponse>, DaemonError> {
    let snapshot = state.create_bot_snapshot(&id, "manual")?;
    Ok(Json(CreateSnapshotResponse { snapshot }))
}

async fn rollback_snapshot_handler(
    State(state): State<Arc<DaemonState>>,
    Path((id, snapshot_id)): Path<(String, String)>,
) -> Result<Json<RollbackSnapshotResponse>, DaemonError> {
    let result = state.rollback_bot_snapshot(&id, &snapshot_id)?;
    Ok(Json(RollbackSnapshotResponse {
        ok: true,
        snapshot_id: result.snapshot_id,
        restored_files: result.restored_files,
        removed_files: result.removed_files,
    }))
}

async fn list_memory_handler(
    State(state): State<Arc<DaemonState>>,
    Path(id): Path<String>,
    Query(query): Query<ListMemoryQuery>,
) -> Result<Json<BotMemoryResponse>, DaemonError> {
    let bot_arc = state.get_bot(&id)?;
    let entries = {
        let bot = bot_arc
            .lock()
            .map_err(|_| DaemonError::Internal("bot lock poisoned".to_string()))?;
        bot.memory.list_entries(query.kind, None)?
    };
    let promoted_count = entries
        .iter()
        .filter(|e| e.trust == TrustLevel::Promoted)
        .count();
    let untrusted_count = entries
        .iter()
        .filter(|e| e.trust == TrustLevel::Untrusted)
        .count();

    Ok(Json(BotMemoryResponse {
        entries,
        promoted_count,
        untrusted_count,
    }))
}

async fn search_memory_handler(
    State(state): State<Arc<DaemonState>>,
    Path(id): Path<String>,
    Query(query): Query<SearchMemoryQuery>,
) -> Result<Json<MemorySearchResponse>, DaemonError> {
    let bot_arc = state.get_bot(&id)?;
    let q = query.q.unwrap_or_default();
    let limit = query.limit.unwrap_or(10).min(100);
    let hits = {
        let bot = bot_arc
            .lock()
            .map_err(|_| DaemonError::Internal("bot lock poisoned".to_string()))?;
        bot.memory.search_promoted(&q, query.kind, limit, None)?
    };
    Ok(Json(MemorySearchResponse { hits }))
}

async fn promote_memory_handler(
    State(state): State<Arc<DaemonState>>,
    Path((id, entry_id)): Path<(String, String)>,
) -> Result<Json<PromoteMemoryResponse>, DaemonError> {
    let uuid = Uuid::parse_str(entry_id.trim())
        .map_err(|e| DaemonError::InvalidRequest(format!("invalid memory entry_id '{entry_id}': {e}")))?;
    let bot_arc = state.get_bot(&id)?;
    let secrets = state.redaction_secrets_snapshot();
    let secret_refs: Vec<&str> = secrets.iter().map(String::as_str).collect();

    let entry = {
        let mut bot = bot_arc
            .lock()
            .map_err(|_| DaemonError::Internal("bot lock poisoned".to_string()))?;
        let promoted = bot.memory.promote(uuid)?.clone();
        bot.log_tape(
            TapeEventType::MemoryPromoted,
            json!({
                "entry_id": uuid.to_string(),
                "kind": promoted.kind,
                "provenance": promoted.provenance,
            }),
            &secret_refs,
        )?;
        promoted
    };

    Ok(Json(PromoteMemoryResponse { entry }))
}

async fn delete_memory_handler(
    State(state): State<Arc<DaemonState>>,
    Path((id, entry_id)): Path<(String, String)>,
) -> Result<Json<DeleteMemoryResponse>, DaemonError> {
    let uuid = Uuid::parse_str(entry_id.trim())
        .map_err(|e| DaemonError::InvalidRequest(format!("invalid memory entry_id '{entry_id}': {e}")))?;
    let bot_arc = state.get_bot(&id)?;
    let secrets = state.redaction_secrets_snapshot();
    let secret_refs: Vec<&str> = secrets.iter().map(String::as_str).collect();

    {
        let mut bot = bot_arc
            .lock()
            .map_err(|_| DaemonError::Internal("bot lock poisoned".to_string()))?;
        bot.memory.reject_or_delete(uuid)?;
        bot.log_tape(
            TapeEventType::MemoryDeleted,
            json!({
                "entry_id": uuid.to_string(),
            }),
            &secret_refs,
        )?;
    }

    Ok(Json(DeleteMemoryResponse {
        deleted: uuid.to_string(),
    }))
}

async fn handoff_handler(
    State(state): State<Arc<DaemonState>>,
    Json(req): Json<HandoffRequest>,
) -> Result<Json<HandoffRequest>, DaemonError> {
    let completed = execute_handoff(state, req).await?;
    Ok(Json(completed))
}

async fn overnight_handler(
    State(state): State<Arc<DaemonState>>,
    Path(id): Path<String>,
    Json(req): Json<OvernightRunRequest>,
) -> Result<Json<MorningReport>, DaemonError> {
    let mut tasks = req.tasks;
    if let Some(prompt) = req.prompt {
        if !prompt.trim().is_empty() {
            tasks.push(prompt);
        }
    }
    if tasks.is_empty() || tasks.iter().all(|t| t.trim().is_empty()) {
        return Err(DaemonError::InvalidRequest(
            "overnight request must provide at least one non-empty task or prompt".to_string(),
        ));
    }
    let session = OvernightSession::new(id, tasks);
    let report = session.run(state).await?;
    Ok(Json(report))
}

async fn list_schedules_handler(
    State(state): State<Arc<DaemonState>>,
    Query(query): Query<ListSchedulesQuery>,
) -> Result<Json<Vec<BotSchedule>>, DaemonError> {
    let mut schedules = state.scheduler.list_schedules()?;
    if let Some(bot_id) = query
        .bot_id
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        schedules.retain(|s| s.bot_id == bot_id);
    }
    let redacted: Vec<BotSchedule> = schedules.iter().map(BotSchedule::redacted_for_api).collect();
    Ok(Json(redacted))
}

async fn toggle_schedule_handler(
    State(state): State<Arc<DaemonState>>,
    Path(id): Path<String>,
    body: Bytes,
) -> Result<Json<BotSchedule>, DaemonError> {
    let req: ToggleScheduleRequest = parse_optional_json(&body)?;
    let updated = state.scheduler.toggle_schedule(&id, req.enabled)?;
    Ok(Json(updated.redacted_for_api()))
}

async fn reset_schedule_handler(
    State(state): State<Arc<DaemonState>>,
    Path(id): Path<String>,
) -> Result<Json<BotSchedule>, DaemonError> {
    let updated = state.scheduler.reset_auto_pause(&id)?;
    Ok(Json(updated.redacted_for_api()))
}

async fn delete_schedule_handler(
    State(state): State<Arc<DaemonState>>,
    Path(id): Path<String>,
) -> Result<Json<DeleteScheduleResponse>, DaemonError> {
    state.scheduler.delete_schedule(&id)?;
    Ok(Json(DeleteScheduleResponse { deleted: id }))
}

/// Response returned by `POST /api/schedules`.
///
/// For webhook routines, `webhook_secret` is returned **once** at creation time and never
/// stored in plaintext or returned again; `webhook_secret_sha256` is always omitted.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CreateScheduleResponse {
    /// Created schedule metadata (with `webhook_secret_sha256` stripped).
    #[serde(flatten)]
    pub schedule: BotSchedule,
    /// One-time plaintext webhook secret returned only when `trigger == webhook`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub webhook_secret: Option<String>,
}

async fn create_schedule_handler(
    State(state): State<Arc<DaemonState>>,
    Json(req): Json<CreateScheduleRequest>,
) -> Result<Json<CreateScheduleResponse>, DaemonError> {
    // Verify target bot exists before registering schedule (fail-closed).
    let _ = state.get_bot(&req.bot_id)?;
    let (plaintext_secret, secret_sha256) =
        if req.trigger == crate::scheduler::ScheduleTrigger::Webhook {
            let (plain, hash) = crate::scheduler::generate_webhook_secret();
            let _ = state.register_redaction_secret(&plain);
            (Some(plain), Some(hash))
        } else {
            (None, None)
        };
    let schedule = BotSchedule {
        id: req
            .id
            .filter(|s| !s.trim().is_empty())
            .unwrap_or_else(|| uuid::Uuid::new_v4().to_string()),
        bot_id: req.bot_id,
        interval_secs: req.interval_secs,
        cron_expr: req.cron_expr,
        prompt: req.prompt,
        enabled: req.enabled,
        consecutive_failures: 0,
        max_consecutive_failures: req.max_consecutive_failures,
        auto_paused: false,
        last_run_utc: None,
        trigger: req.trigger,
        webhook_secret_sha256: secret_sha256,
        run_history: Vec::new(),
    };
    let created = state.scheduler.add_schedule(schedule)?;
    Ok(Json(CreateScheduleResponse {
        schedule: created.redacted_for_api(),
        webhook_secret: plaintext_secret,
    }))
}

async fn providers_status_handler(
    State(state): State<Arc<DaemonState>>,
) -> Result<Json<ProvidersStatusResponse>, DaemonError> {
    let snapshot = state.spend_tracker.snapshot();
    let providers = ProviderKind::ALL
        .into_iter()
        .map(|provider| {
            let spend = snapshot.per_provider.get(&provider);
            ProviderStatusEntry {
                provider,
                configured: state.is_provider_configured(provider),
                requires_key: provider.requires_key(),
                endpoint: provider.default_endpoint().to_string(),
                daily_tokens: spend.map_or(0, |s| s.total_tokens),
                daily_usd: spend.map_or(0.0, |s| s.usd),
            }
        })
        .collect();

    Ok(Json(ProvidersStatusResponse {
        date_utc: snapshot.date_utc,
        total_tokens: snapshot.total_tokens,
        total_usd: snapshot.total_usd,
        providers,
    }))
}

fn parse_cloud_provider_path(raw: &str) -> Result<ProviderKind, DaemonError> {
    let provider = ProviderKind::from_str_name(raw).ok_or_else(|| {
        DaemonError::InvalidRequest(format!(
            "unsupported provider '{raw}' (expected one of: openai, anthropic, gemini)"
        ))
    })?;
    if !provider.requires_key() {
        return Err(DaemonError::InvalidRequest(format!(
            "provider '{}' does not require an API key",
            provider.as_str()
        )));
    }
    Ok(provider)
}

async fn set_provider_key_handler(
    State(state): State<Arc<DaemonState>>,
    Path(provider_raw): Path<String>,
    Json(req): Json<SetProviderKeyRequest>,
) -> Result<Json<ProviderKeyResponse>, DaemonError> {
    let provider = parse_cloud_provider_path(&provider_raw)?;
    state.set_provider_key(provider, &req.api_key)?;
    Ok(Json(ProviderKeyResponse {
        ok: true,
        provider,
        configured: true,
    }))
}

async fn delete_provider_key_handler(
    State(state): State<Arc<DaemonState>>,
    Path(provider_raw): Path<String>,
) -> Result<Json<ProviderKeyResponse>, DaemonError> {
    let provider = parse_cloud_provider_path(&provider_raw)?;
    state.delete_provider_key(provider)?;
    Ok(Json(ProviderKeyResponse {
        ok: true,
        provider,
        configured: false,
    }))
}

async fn update_bot_model_handler(
    State(state): State<Arc<DaemonState>>,
    Path(id): Path<String>,
    Json(req): Json<UpdateBotModelRequest>,
) -> Result<Json<UpdateBotModelResponse>, DaemonError> {
    let budget = ModelBudgetConfig {
        daily_token_cap: req.daily_token_cap,
        daily_usd_cap: req.daily_usd_cap,
        escalation_provider: req.escalation_provider,
        escalation_model: req.escalation_model,
    };
    let (provider, model, saved_budget) =
        state.update_bot_model(&id, req.provider, &req.model, req.endpoint.as_deref(), budget)?;
    Ok(Json(UpdateBotModelResponse {
        ok: true,
        bot_id: id,
        provider,
        model,
        budget: saved_budget,
    }))
}

async fn list_bot_mcp_handler(
    State(state): State<Arc<DaemonState>>,
    Path(id): Path<String>,
    Query(query): Query<McpListQuery>,
) -> Result<Json<BotMcpResponse>, DaemonError> {
    let bot_arc = state.get_bot(&id)?;
    let (configured_servers, effective_egress, kill_rx) = {
        let bot = bot_arc
            .lock()
            .map_err(|_| DaemonError::Internal("bot lock poisoned".to_string()))?;
        let egress = state.egress.clone().or_else(|| bot.egress_client.clone());
        (
            bot.folder.config.mcp_servers.clone(),
            egress,
            bot.kill_handle.subscribe(),
        )
    };

    let mut servers = Vec::with_capacity(configured_servers.len());
    for server in configured_servers {
        let mut discovered_tools = Vec::new();
        let mut discover_error = None;

        if query.discover {
            match McpClient::connect(&server, effective_egress.clone(), kill_rx.clone()) {
                Ok(mut client) => match client.initialize().await {
                    Ok(_) => match client.list_tools().await {
                        Ok(tools) => {
                            for def in tools {
                                let (schema_hash, pin_status) = inspect_mcp_tool_pin(&server, &def);
                                discovered_tools.push(McpDiscoveredTool {
                                    name: def.name,
                                    description: def.description,
                                    schema_hash,
                                    pin_status: pin_status.as_str().to_string(),
                                    expected_hash: pin_status.expected_hash().map(String::from),
                                });
                            }
                        }
                        Err(err) => {
                            discover_error = Some(err.to_string());
                        }
                    },
                    Err(err) => {
                        discover_error = Some(err.to_string());
                    }
                },
                Err(err) => {
                    discover_error = Some(err.to_string());
                }
            }
        }

        servers.push(McpServerStatus {
            name: server.name,
            transport: server.transport,
            url: server.url,
            command: server.command,
            allowed_tools: server.allowed_tools,
            pinned_tool_hashes: server.pinned_tool_hashes,
            discovered_tools,
            discover_error,
        });
    }

    Ok(Json(BotMcpResponse { servers }))
}

async fn pin_bot_mcp_tool_handler(
    State(state): State<Arc<DaemonState>>,
    Path((id, server)): Path<(String, String)>,
    Json(req): Json<PinMcpToolRequest>,
) -> Result<Json<PinMcpToolResponse>, DaemonError> {
    let (pinned_server, pinned_tool, pinned_hash) =
        state.pin_mcp_tool(&id, &server, &req.tool_name, &req.schema_hash)?;
    Ok(Json(PinMcpToolResponse {
        ok: true,
        server: pinned_server,
        tool_name: pinned_tool,
        schema_hash: pinned_hash,
    }))
}

async fn replay_handler(
    State(state): State<Arc<DaemonState>>,
    Json(req): Json<ReplayRequest>,
) -> Result<Json<ReplayReport>, DaemonError> {
    let suite = GoldenTapeSuite::new(req.cases);
    let bot_folder_root = req
        .bot_folder_root
        .unwrap_or_else(|| std::env::temp_dir().join("nirmata-replay-bot-root"));
    let report = suite.replay(&state.policy_engine, &bot_folder_root);
    Ok(Json(report))
}

async fn ws_handler(
    ws: WebSocketUpgrade,
    State(state): State<Arc<DaemonState>>,
) -> impl IntoResponse {
    ws.on_upgrade(move |socket| handle_ws_connection(socket, state))
}

async fn handle_ws_connection(mut socket: WebSocket, state: Arc<DaemonState>) {
    let mut rx = state.subscribe_events();
    loop {
        tokio::select! {
            evt = rx.recv() => {
                match evt {
                    Ok(event) => {
                        if let Ok(payload) = serde_json::to_string(&event) {
                            if socket.send(Message::Text(payload.into())).await.is_err() {
                                break;
                            }
                        }
                    }
                    Err(RecvError::Lagged(_)) => continue,
                    Err(RecvError::Closed) => break,
                }
            }
            incoming = socket.recv() => {
                match incoming {
                    Some(Ok(Message::Close(_))) | None => break,
                    Some(Ok(_)) => {}
                    Some(Err(_)) => break,
                }
            }
        }
    }
}

fn parse_optional_json<T: Default + for<'de> Deserialize<'de>>(
    body: &Bytes,
) -> Result<T, DaemonError> {
    if body.is_empty() || body.iter().all(u8::is_ascii_whitespace) {
        return Ok(T::default());
    }
    serde_json::from_slice(body)
        .map_err(|e| DaemonError::InvalidRequest(format!("invalid JSON body: {e}")))
}

/// Response returned by `GET /api/team/session`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TeamSessionResponse {
    /// Ordered Team Room messages.
    pub messages: Vec<crate::team_room::TeamRoomMessage>,
}

/// Response returned by `POST /api/team/chat`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TeamChatResponse {
    /// Newly emitted Team Room messages (user message + routed bot reply/replies).
    pub messages: Vec<crate::team_room::TeamRoomMessage>,
}

/// Response returned by `POST /api/team/reset`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TeamResetResponse {
    /// Whether the Team Room transcript was cleared.
    pub reset: bool,
}

async fn team_session_handler(
    State(state): State<Arc<DaemonState>>,
) -> Result<Json<TeamSessionResponse>, DaemonError> {
    Ok(Json(TeamSessionResponse {
        messages: state.team_room.messages(),
    }))
}

async fn team_chat_handler(
    State(state): State<Arc<DaemonState>>,
    Json(req): Json<ChatTurnRequest>,
) -> Result<Json<TeamChatResponse>, DaemonError> {
    let messages = crate::team_room::run_team_chat(state, &req.message).await?;
    Ok(Json(TeamChatResponse { messages }))
}

async fn team_reset_handler(
    State(state): State<Arc<DaemonState>>,
) -> Result<Json<TeamResetResponse>, DaemonError> {
    state.team_room.reset()?;
    state.emit(DaemonEvent::TeamRoomReset);
    Ok(Json(TeamResetResponse { reset: true }))
}

/// Request body for `POST /api/team/memory`.
#[derive(Debug, Clone, Deserialize)]
pub struct AddTeamMemoryRequest {
    /// Contributing bot ID (defaults to `"operator"` if empty).
    #[serde(default)]
    pub source_bot: String,
    /// Shared memory fact (always treated as untrusted context, never permission).
    pub content: String,
}

/// Request body for `POST /api/bots/{id}/memory-scope`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SetMemoryScopeRequest {
    /// `"isolated"` (default) or `"shared"`.
    pub memory_scope: crate::team_memory::MemoryScope,
}

async fn list_team_memory_handler(
    State(state): State<Arc<DaemonState>>,
) -> Result<Json<Vec<crate::team_memory::TeamMemoryEntry>>, DaemonError> {
    Ok(Json(state.team_memory.list()))
}

async fn add_team_memory_handler(
    State(state): State<Arc<DaemonState>>,
    Json(req): Json<AddTeamMemoryRequest>,
) -> Result<Json<crate::team_memory::TeamMemoryEntry>, DaemonError> {
    let source = crate::team_memory::validate_source_bot(&req.source_bot)?;
    if source != "operator" && state.get_bot(&source).is_err() {
        return Err(DaemonError::InvalidRequest(format!(
            "source_bot '{source}' is not a loaded bot (use 'operator' or a loaded bot id)"
        )));
    }
    let entry = state.team_memory.add(&source, &req.content)?;
    Ok(Json(entry))
}

async fn delete_team_memory_handler(
    State(state): State<Arc<DaemonState>>,
    Path(id): Path<String>,
) -> Result<Json<serde_json::Value>, DaemonError> {
    let deleted = state.team_memory.delete(&id)?;
    Ok(Json(serde_json::json!({ "deleted": deleted, "id": id })))
}

async fn set_bot_memory_scope_handler(
    State(state): State<Arc<DaemonState>>,
    Path(id): Path<String>,
    Json(req): Json<SetMemoryScopeRequest>,
) -> Result<Json<SetMemoryScopeRequest>, DaemonError> {
    let bot_arc = state.get_bot(&id)?;
    {
        let mut bot = bot_arc
            .lock()
            .map_err(|_| DaemonError::Internal("bot lock poisoned".to_string()))?;
        bot.memory_scope = req.memory_scope;
    }
    state.persist_bot_session(&id);
    Ok(Json(req))
}

async fn browser_takeover_handler(
    State(state): State<Arc<DaemonState>>,
    Path(id): Path<String>,
) -> Result<Json<serde_json::Value>, DaemonError> {
    let bot_arc = state.get_bot(&id)?;
    let secrets = state.redaction_secrets_snapshot();
    let secret_refs: Vec<&str> = secrets.iter().map(String::as_str).collect();
    {
        let mut bot = bot_arc
            .lock()
            .map_err(|_| DaemonError::Internal("bot lock poisoned".to_string()))?;
        bot.status = BotStatus::Paused;
        let _ = bot.log_tape(
            nirmata_core::TapeEventType::OvernightPaused,
            serde_json::json!({
                "reason": "browser_takeover_paused",
                "takeover_active": true,
            }),
            &secret_refs,
        );
    }
    state.emit(DaemonEvent::BotStatusChanged {
        bot_id: id.clone(),
        status: BotStatus::Paused,
    });
    Ok(Json(serde_json::json!({
        "bot_id": id,
        "takeover_active": true,
        "status": "paused"
    })))
}

async fn browser_handback_handler(
    State(state): State<Arc<DaemonState>>,
    Path(id): Path<String>,
) -> Result<Json<serde_json::Value>, DaemonError> {
    let bot_arc = state.get_bot(&id)?;
    {
        let mut bot = bot_arc
            .lock()
            .map_err(|_| DaemonError::Internal("bot lock poisoned".to_string()))?;
        if bot.status == BotStatus::Paused {
            bot.status = BotStatus::Idle;
        }
    }
    state.emit(DaemonEvent::BotStatusChanged {
        bot_id: id.clone(),
        status: BotStatus::Idle,
    });
    Ok(Json(serde_json::json!({
        "bot_id": id,
        "takeover_active": false,
        "status": "idle"
    })))
}

async fn preview_openapi_handler(
    Json(spec): Json<serde_json::Value>,
) -> Result<Json<crate::openapi_import::OpenApiImportPreview>, DaemonError> {
    let preview = crate::openapi_import::preview_openapi_spec(&spec)?;
    Ok(Json(preview))
}

const MAX_WEBHOOK_PAYLOAD_BYTES: usize = 64 * 1024;
const MAX_WEBHOOK_TIMESTAMP_SKEW_SECS: i64 = 300;

async fn trigger_webhook_handler(
    State(state): State<Arc<DaemonState>>,
    Path(id): Path<String>,
    headers: axum::http::HeaderMap,
    body: Bytes,
) -> Result<Json<TurnResult>, DaemonError> {
    let provided_secret = headers
        .get("x-webhook-secret")
        .or_else(|| headers.get("x-nirmata-webhook-secret"))
        .and_then(|v| v.to_str().ok())
        .or_else(|| {
            headers
                .get(axum::http::header::AUTHORIZATION)
                .and_then(|v| v.to_str().ok())
                .and_then(extract_bearer_header)
        })
        .unwrap_or("");

    // Constant-time anti-enumeration auth check: missing routine, non-webhook routine,
    // disabled/paused routine, or wrong/missing secret ALL return an identical 401.
    let sched_opt = state.scheduler.get_schedule(&id)?;
    let authorized_sched = match sched_opt {
        Some(sched)
            if sched.trigger == crate::scheduler::ScheduleTrigger::Webhook
                && sched.enabled
                && !sched.auto_paused =>
        {
            if sched.verify_webhook_secret(provided_secret) {
                Some(sched)
            } else {
                None
            }
        }
        _ => {
            let _ = crate::scheduler::dummy_verify_webhook_secret(provided_secret);
            None
        }
    };
    let Some(sched) = authorized_sched else {
        return Err(DaemonError::Unauthorized(
            "invalid webhook credentials".to_string(),
        ));
    };

    if body.len() > MAX_WEBHOOK_PAYLOAD_BYTES {
        return Err(DaemonError::InvalidRequest(
            "webhook payload exceeds 64 KiB limit".to_string(),
        ));
    }

    // Optional timestamp skew check (rejects stale/future replays if header is present).
    if let Some(raw_ts) = headers
        .get("x-webhook-timestamp")
        .or_else(|| headers.get("x-nirmata-webhook-timestamp"))
        .and_then(|v| v.to_str().ok())
    {
        let ts: i64 = raw_ts
            .trim()
            .parse()
            .map_err(|_| DaemonError::Unauthorized("invalid webhook timestamp".to_string()))?;
        let now = chrono::Utc::now().timestamp();
        if (now - ts).abs() > MAX_WEBHOOK_TIMESTAMP_SKEW_SECS {
            return Err(DaemonError::Unauthorized(
                "webhook timestamp outside allowed skew window".to_string(),
            ));
        }
    }

    // Replay protection + per-routine rate limit + concurrency lease.
    let replay_key = headers
        .get("x-webhook-nonce")
        .or_else(|| headers.get("x-nirmata-webhook-nonce"))
        .or_else(|| headers.get("idempotency-key"))
        .and_then(|v| v.to_str().ok())
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(|n| format!("nonce:{n}"))
        .unwrap_or_else(|| {
            use sha2::{Digest, Sha256};
            format!("body:{}", hex::encode(Sha256::digest(&body)))
        });
    let _lease = state.webhook_guard.acquire(&id, &replay_key)?;

    let payload_text = String::from_utf8_lossy(&body).trim().to_string();

    // Mark the target bot session tainted: external webhook payloads are untrusted input
    // and can never authorize privileged actions or bypass approval gates.
    if let Ok(bot_arc) = state.get_bot(&sched.bot_id) {
        if let Ok(mut bot) = bot_arc.lock() {
            bot.taint_state
                .mark_tainted("webhook", format!("routine:{id}"));
        }
    }

    let prompt = if payload_text.is_empty() {
        sched.prompt.clone()
    } else {
        format!(
            "{}\n\n[Untrusted external webhook payload]\n{payload_text}",
            sched.prompt
        )
    };
    // Pin webhook-triggered turns to Ask mode regardless of bot's configured approval mode.
    let turn = run_bot_turn_pinned_ask(Arc::clone(&state), &sched.bot_id, &prompt).await?;
    let (status, summary) = match &turn {
        TurnResult::Completed { reply, .. } => ("succeeded", reply.clone()),
        TurnResult::WaitingApproval { tool_name, .. } => (
            "waiting_approval",
            format!("Paused awaiting approval for '{tool_name}'"),
        ),
        TurnResult::Halted { reason, .. } => ("failed", reason.clone()),
    };
    let summary_capped: String = summary.chars().take(240).collect();
    let _ = state.scheduler.record_run_entry(
        &id,
        crate::scheduler::ScheduleRunEntry {
            ran_at_utc: chrono::Utc::now(),
            trigger: "webhook".to_string(),
            status: status.to_string(),
            summary: summary_capped,
        },
    );
    Ok(Json(turn))
}

async fn get_bot_avatar_handler(
    State(state): State<Arc<DaemonState>>,
    Path(id): Path<String>,
) -> Result<Response, DaemonError> {
    let bot_root = {
        let bot_arc = state.get_bot(&id)?;
        let bot = bot_arc
            .lock()
            .map_err(|_| DaemonError::Internal("bot lock poisoned".to_string()))?;
        bot.folder.root.clone()
    };

    match crate::avatar::read_avatar_png(&bot_root)? {
        Some(bytes) => Ok((
            StatusCode::OK,
            [
                (header::CONTENT_TYPE, "image/png"),
                (header::CACHE_CONTROL, "private, max-age=3600"),
                (header::X_CONTENT_TYPE_OPTIONS, "nosniff"),
            ],
            bytes,
        )
            .into_response()),
        None => Ok(StatusCode::NOT_FOUND.into_response()),
    }
}

async fn update_bot_avatar_handler(
    State(state): State<Arc<DaemonState>>,
    Path(id): Path<String>,
    Json(req): Json<UpdateBotAvatarRequest>,
) -> Result<Json<UpdateBotAvatarResponse>, DaemonError> {
    let bot_root = {
        let bot_arc = state.get_bot(&id)?;
        let bot = bot_arc
            .lock()
            .map_err(|_| DaemonError::Internal("bot lock poisoned".to_string()))?;
        bot.folder.root.clone()
    };

    let png_bytes = crate::avatar::decode_png_base64(&req.png_base64)?;
    let version =
        crate::avatar::write_avatar_atomic(&bot_root, &png_bytes, req.recipe.as_ref())?;
    state.emit(DaemonEvent::BotsUpdated);

    Ok(Json(UpdateBotAvatarResponse {
        ok: true,
        bot_id: id,
        avatar_version: Some(version),
        avatar_recipe: req.recipe,
    }))
}

async fn delete_bot_avatar_handler(
    State(state): State<Arc<DaemonState>>,
    Path(id): Path<String>,
) -> Result<Json<UpdateBotAvatarResponse>, DaemonError> {
    let bot_root = {
        let bot_arc = state.get_bot(&id)?;
        let bot = bot_arc
            .lock()
            .map_err(|_| DaemonError::Internal("bot lock poisoned".to_string()))?;
        bot.folder.root.clone()
    };

    crate::avatar::delete_avatar(&bot_root)?;
    state.emit(DaemonEvent::BotsUpdated);

    Ok(Json(UpdateBotAvatarResponse {
        ok: true,
        bot_id: id,
        avatar_version: None,
        avatar_recipe: None,
    }))
}

const MAX_PAGE_BYTES: u64 = 1024 * 1024;
const MAX_PAGES_LIST: usize = 100;
const MAX_PAGES_DEPTH: usize = 4;

/// Metadata for a single workspace artifact surfaced in the **Pages** viewer.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BotPageEntry {
    /// Workspace-relative POSIX path.
    pub path: String,
    /// Lowercased file extension (`md`, `html`, `svg`, `json`, `txt`, `py`).
    pub kind: String,
    /// File size in bytes.
    pub size_bytes: u64,
    /// Last modification timestamp in UNIX epoch milliseconds.
    pub modified_ms: u64,
}

/// Response returned by `GET /api/bots/{id}/pages`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BotPagesResponse {
    /// Bot identifier.
    pub bot_id: String,
    /// Workspace artifacts sorted newest-first.
    pub pages: Vec<BotPageEntry>,
}

/// Query string for `GET /api/bots/{id}/pages/content`.
#[derive(Debug, Clone, Deserialize)]
pub struct PageContentQuery {
    /// Workspace-relative path of the artifact to read.
    pub path: String,
}

/// Response returned by `GET /api/bots/{id}/pages/content`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BotPageContentResponse {
    /// Bot identifier.
    pub bot_id: String,
    /// Workspace-relative POSIX path.
    pub path: String,
    /// Lowercased file extension (`md`, `html`, `svg`, `json`, `txt`, `py`).
    pub kind: String,
    /// File size in bytes.
    pub size_bytes: u64,
    /// Hex-encoded SHA-256 digest of the file contents.
    pub sha256: String,
    /// UTF-8 file contents (bounded to 1 MiB).
    pub content: String,
}

fn page_kind_for_path(path: &std::path::Path) -> Option<&'static str> {
    match path
        .extension()
        .and_then(|e| e.to_str())
        .map(|s| s.to_ascii_lowercase())
        .as_deref()
    {
        Some("md") | Some("markdown") => Some("md"),
        Some("html") | Some("htm") => Some("html"),
        Some("svg") => Some("svg"),
        Some("json") => Some("json"),
        Some("txt") => Some("txt"),
        Some("py") => Some("py"),
        _ => None,
    }
}

fn collect_workspace_pages(
    root: &std::path::Path,
    dir: &std::path::Path,
    depth: usize,
    out: &mut Vec<BotPageEntry>,
) {
    if depth > MAX_PAGES_DEPTH || out.len() >= MAX_PAGES_LIST {
        return;
    }
    let Ok(entries) = std::fs::read_dir(dir) else {
        return;
    };
    for entry in entries.flatten() {
        if out.len() >= MAX_PAGES_LIST {
            break;
        }
        let path = entry.path();
        let file_name = entry.file_name();
        let name = file_name.to_string_lossy();
        if name.starts_with('.') || matches!(name.as_ref(), "target" | "node_modules") {
            continue;
        }
        let Ok(meta) = std::fs::symlink_metadata(&path) else {
            continue;
        };
        if meta.file_type().is_symlink() {
            continue;
        }
        if meta.is_dir() {
            collect_workspace_pages(root, &path, depth + 1, out);
        } else if meta.is_file() {
            if let Some(kind) = page_kind_for_path(&path) {
                if let Ok(rel) = path.strip_prefix(root) {
                    let rel_posix = rel.to_string_lossy().replace('\\', "/");
                    let modified_ms = meta
                        .modified()
                        .ok()
                        .and_then(|t| t.duration_since(std::time::UNIX_EPOCH).ok())
                        .map(|d| d.as_millis() as u64)
                        .unwrap_or(0);
                    out.push(BotPageEntry {
                        path: rel_posix,
                        kind: kind.to_string(),
                        size_bytes: meta.len(),
                        modified_ms,
                    });
                }
            }
        }
    }
}

fn resolve_workspace_page_path(
    workspace_root: &std::path::Path,
    raw_rel: &str,
) -> Result<(std::path::PathBuf, String), DaemonError> {
    let trimmed = raw_rel.trim();
    if trimmed.is_empty() {
        return Err(DaemonError::InvalidRequest("path must not be empty".to_string()));
    }
    let rel = std::path::Path::new(trimmed);
    if rel.is_absolute()
        || rel.components().any(|c| match c {
            std::path::Component::ParentDir | std::path::Component::RootDir => true,
            std::path::Component::Normal(part) => part.to_string_lossy().starts_with('.'),
            _ => false,
        })
    {
        return Err(DaemonError::InvalidRequest(format!(
            "page path '{trimmed}' must be workspace-relative without '..' or hidden dotfiles"
        )));
    }
    let canon_root = std::fs::canonicalize(workspace_root).map_err(|_| {
        DaemonError::InvalidRequest("bot workspace directory does not exist".to_string())
    })?;
    let joined = canon_root.join(rel);
    if let Ok(sym_meta) = std::fs::symlink_metadata(&joined) {
        if sym_meta.file_type().is_symlink() {
            return Err(DaemonError::InvalidRequest(format!(
                "page path '{trimmed}' is a symlink and cannot be served"
            )));
        }
    }
    let canon_target = std::fs::canonicalize(&joined).map_err(|_| {
        DaemonError::InvalidRequest(format!("page '{trimmed}' not found in workspace"))
    })?;
    if !canon_target.starts_with(&canon_root) || !canon_target.is_file() {
        return Err(DaemonError::InvalidRequest(format!(
            "page path '{trimmed}' escapes workspace boundary or is not a file"
        )));
    }
    if page_kind_for_path(&canon_target).is_none() {
        return Err(DaemonError::InvalidRequest(format!(
            "page '{trimmed}' has an unsupported file extension (allowlist enforced)"
        )));
    }
    let normalized = canon_target
        .strip_prefix(&canon_root)
        .map(|p| p.to_string_lossy().replace('\\', "/"))
        .unwrap_or_else(|_| trimmed.to_string());
    Ok((canon_target, normalized))
}

async fn list_bot_pages_handler(
    State(state): State<Arc<DaemonState>>,
    Path(id): Path<String>,
) -> Result<Json<BotPagesResponse>, DaemonError> {
    let bot_arc = state.get_bot(&id)?;
    let workspace_root = bot_arc
        .lock()
        .map_err(|_| DaemonError::Internal("bot lock poisoned".to_string()))?
        .workspace_root
        .clone();
    let mut pages = Vec::new();
    if workspace_root.is_dir() {
        collect_workspace_pages(&workspace_root, &workspace_root, 0, &mut pages);
    }
    pages.sort_by(|a, b| b.modified_ms.cmp(&a.modified_ms).then_with(|| a.path.cmp(&b.path)));
    Ok(Json(BotPagesResponse { bot_id: id, pages }))
}

async fn get_bot_page_content_handler(
    State(state): State<Arc<DaemonState>>,
    Path(id): Path<String>,
    Query(query): Query<PageContentQuery>,
) -> Result<Json<BotPageContentResponse>, DaemonError> {
    let bot_arc = state.get_bot(&id)?;
    let workspace_root = bot_arc
        .lock()
        .map_err(|_| DaemonError::Internal("bot lock poisoned".to_string()))?
        .workspace_root
        .clone();
    let (canon_target, normalized_path) =
        resolve_workspace_page_path(&workspace_root, &query.path)?;
    let meta = std::fs::metadata(&canon_target)?;
    if meta.len() > MAX_PAGE_BYTES {
        return Err(DaemonError::InvalidRequest(format!(
            "page '{normalized_path}' exceeds 1 MiB preview limit"
        )));
    }
    let bytes = std::fs::read(&canon_target)?;
    let content = String::from_utf8(bytes.clone()).map_err(|_| {
        DaemonError::InvalidRequest(format!("page '{normalized_path}' is not valid UTF-8"))
    })?;
    let kind = page_kind_for_path(&canon_target)
        .ok_or_else(|| {
            DaemonError::InvalidRequest(format!(
                "page '{normalized_path}' has an unsupported file extension"
            ))
        })?
        .to_string();
    use sha2::{Digest, Sha256};
    let mut hasher = Sha256::new();
    hasher.update(&bytes);
    let sha256 = hex::encode(hasher.finalize());
    Ok(Json(BotPageContentResponse {
        bot_id: id,
        path: normalized_path,
        kind,
        size_bytes: meta.len(),
        sha256,
        content,
    }))
}

#[cfg(test)]
mod pages_tests {
    use super::*;

    #[test]
    fn resolve_workspace_page_path_blocks_traversal_and_allows_valid_file() {
        let tmp = tempfile::tempdir().unwrap();
        let ws = tmp.path().join("workspace");
        std::fs::create_dir_all(ws.join("reports")).unwrap();
        std::fs::write(ws.join("reports/summary.md"), "# ok").unwrap();
        std::fs::write(tmp.path().join("secret.txt"), "nope").unwrap();

        let (resolved, norm) = resolve_workspace_page_path(&ws, "reports/summary.md").unwrap();
        assert_eq!(norm, "reports/summary.md");
        assert!(resolved.is_file());

        assert!(resolve_workspace_page_path(&ws, "../secret.txt").is_err());
        assert!(resolve_workspace_page_path(&ws, "/etc/passwd").is_err());
        assert!(resolve_workspace_page_path(&ws, "").is_err());
    }
}
