// TypeScript interfaces matching crates/nirmata-daemon/src/api.rs,
// crates/nirmata-daemon/src/state.rs, crates/nirmata-core, crates/nirmata-model,
// crates/nirmata-policy, and crates/nirmata-sandbox.

export type BotRole = "worker" | "lead";

export type BotStatus =
  | "idle"
  | "working"
  | "waiting_approval"
  | "overnight"
  | "paused"
  | "killed";

export type ApprovalMode = "ask" | "auto" | "turbo";

export interface BotRulesResponse {
  bot_id: string;
  allow_rules: string[];
  block_rules: string[];
}

export interface SetApprovalModeResponse {
  bot_id: string;
  approval_mode: ApprovalMode;
}

export type PermissionProfile =
  | "read_only"
  | "workspace_writer"
  | "power_user"
  | "lead_coordinator";

export type RiskClass = "read_only" | "write" | "destructive" | "external";

export interface TaintSource {
  tool: string;
  summary: string;
  tainted_at: string;
}

export type TaintState =
  | { status: "clean" }
  | { status: "tainted"; sources: TaintSource[]; tainted_at: string };

export interface ClearTaintResponse {
  ok: boolean;
  taint_state: TaintState;
}

export type MessageRole = "system" | "user" | "assistant" | "tool";

export type SandboxCapability =
  | { Enforced: { backend: string } }
  | { Unavailable: { reason: string } };

export interface HealthResponse {
  status: string;
  bots_loaded: number;
  global_killed: boolean;
  host_os?: string;
  sandbox_capability?: SandboxCapability | null;
}

export type ProviderKind = "ollama" | "openai" | "anthropic" | "gemini";

export interface ModelBudgetConfig {
  daily_token_cap?: number | null;
  daily_usd_cap?: number | null;
  escalation_provider?: ProviderKind | null;
  escalation_model?: string | null;
}

export interface ProviderStatusItem {
  provider: ProviderKind;
  configured: boolean;
  requires_key: boolean;
  endpoint: string;
  daily_tokens: number;
  daily_usd: number;
}

export interface ProvidersStatusResponse {
  date_utc: string;
  total_tokens: number;
  total_usd: number;
  providers: ProviderStatusItem[];
}

export interface ProviderKeyResponse {
  ok: boolean;
  provider: string;
  configured: boolean;
}

export interface UpdateBotModelRequest {
  provider: ProviderKind;
  model: string;
  daily_token_cap?: number | null;
  daily_usd_cap?: number | null;
  escalation_provider?: ProviderKind | null;
  escalation_model?: string | null;
}

export interface UpdateBotModelResponse {
  ok: boolean;
  bot_id: string;
  provider: ProviderKind;
  model: string;
  budget: ModelBudgetConfig;
}

export interface BotAvatarRecipe {
  shape: string;
  eyes: string;
  mouth: string;
  accessory: string;
  color: string;
  backdrop: string;
}

export interface UpdateBotAvatarRequest {
  png_base64: string;
  recipe?: BotAvatarRecipe | null;
}

export interface UpdateBotAvatarResponse {
  ok: boolean;
  bot_id: string;
  avatar_version?: string | null;
  avatar_recipe?: BotAvatarRecipe | null;
}

export interface BotSummary {
  id: string;
  name: string;
  role: BotRole;
  description: string;
  status: BotStatus;
  provider: ProviderKind;
  model: string;
  budget: ModelBudgetConfig;
  profile: PermissionProfile;
  skills: Record<string, boolean>;
  daily_actions: number;
  daily_action_cap: number;
  taint_state: TaintState;
  approval_mode?: ApprovalMode;
  avatar_version?: string | null;
  avatar_recipe?: BotAvatarRecipe | null;
}

export interface CreateBotRequest {
  id: string;
  name: string;
  role: BotRole;
  description?: string;
  model: string;
  windows_override?: string | null;
  profile: PermissionProfile;
  tools_enabled?: string[];
  network_allowlist?: string[];
  allow_public_web?: boolean;
  soul_markdown: string;
  initial_skill_name?: string | null;
  initial_skill_markdown?: string | null;
  max_steps_per_run?: number | null;
  daily_action_cap?: number | null;
}

export interface BotSchedule {
  id: string;
  bot_id: string;
  interval_secs: number;
  cron_expr?: string | null;
  prompt: string;
  enabled: boolean;
  consecutive_failures: number;
  max_consecutive_failures: number;
  auto_paused: boolean;
  last_run_utc?: string | null;
}

export interface CreateScheduleRequest {
  id?: string | null;
  bot_id: string;
  interval_secs: number;
  cron_expr?: string | null;
  prompt: string;
  enabled?: boolean;
  max_consecutive_failures?: number;
}

export interface DeleteScheduleResponse {
  deleted: string;
}

export interface ToggleSkillResponse {
  bot_id: string;
  skill: string;
  enabled: boolean;
}

export interface FunctionCall {
  name: string;
  arguments: string;
}

export interface ToolCall {
  id: string;
  type: string;
  function: FunctionCall;
}

export interface ChatMessage {
  role: MessageRole;
  content?: string | null;
  name?: string | null;
  tool_calls?: ToolCall[] | null;
  tool_call_id?: string | null;
}

export interface ChangedFile {
  path: string;
  sha256: string;
}

export interface ToolProposal {
  tool_name: string;
  argv: string[] | null;
  resolved_paths: string[];
  raw_args: unknown;
  is_repaired: boolean;
}

export interface PendingApproval {
  token_id: string;
  bot_id: string;
  tool_name: string;
  argv: string[] | null;
  resolved_paths: string[];
  raw_args: unknown;
  reason: string;
  is_repaired: boolean;
  proposal: ToolProposal;
  card_id?: string | null;
}

export interface ToolCard {
  id: string;
  tool_name: string;
  args: unknown;
  status: "running" | "completed" | "denied" | "needs_approval" | "error" | string;
  output: string | null;
  exit_code: number | null;
  changed_files: ChangedFile[];
  risk_class: RiskClass;
  run_id?: string | null;
  started_at_ms?: number | null;
  completed_at_ms?: number | null;
  is_repaired?: boolean;
  tool_call_id?: string | null;
  auto_approved?: boolean;
}

export interface FileDiff {
  path: string;
  sha256: string;
  preview: string;
}

export interface WorkbenchState {
  diffs: FileDiff[];
  terminal_lines: string[];
  browser_screenshot_b64: string | null;
  prompt_tokens: number;
  completion_tokens: number;
  reasoning_tokens: number;
  max_context_tokens: number;
  tokens_per_sec: number;
  prefix_tokens?: number;
  dynamic_tokens?: number;
  skills_available?: number;
  skills_loaded?: string[];
  progressive_skills?: boolean;
}

export interface BotSessionResponse {
  bot_id: string;
  status: BotStatus;
  messages: ChatMessage[];
  tool_cards: ToolCard[];
  workbench: WorkbenchState;
  skills: Record<string, boolean>;
  pending_approvals: PendingApproval[];
  daily_actions: number;
  taint_state: TaintState;
  approval_mode?: ApprovalMode;
}

export interface BotKillResponse {
  bot_id: string;
  status: BotStatus;
}

export interface GlobalKillResponse {
  killed_bots: string[];
  global_killed: boolean;
}

export interface BotResetResponse {
  bot_id: string;
  status: BotStatus;
}

export interface GlobalResetResponse {
  reset_bots: string[];
  global_killed: boolean;
}

export type TapeEventType =
  | "session_started"
  | "tool_proposed"
  | "policy_evaluated"
  | "tool_approved"
  | "tool_denied"
  | "tool_executed"
  | "tool_repaired"
  | "handoff_dispatched"
  | "handoff_completed"
  | "kill_switch_triggered"
  | "overnight_paused"
  | "premise_check_triggered"
  | "memory_promoted"
  | "memory_deleted"
  | "workspace_snapshot_created"
  | "workspace_rolled_back"
  | "eval_case_harvested"
  | "mcp_schema_pinned"
  | "mcp_schema_mismatch"
  | string;

export interface TapeEvent {
  seq: number;
  prev_hash: string;
  event_hash: string;
  timestamp_utc: string;
  bot_id: string;
  model_digest?: string | null;
  runtime_version: string;
  host_os: string;
  event_type: TapeEventType;
  payload: unknown;
  redacted_fields: string[];
  passport_sig?: string | null;
}

export interface BotTapeResponse {
  bot_id: string;
  verified_count: number;
  chain_valid: boolean;
  events: TapeEvent[];
}

export interface TapeRange {
  start_seq: number;
  end_seq: number;
}

export interface CompletedOvernightTask {
  prompt: string;
  reply: string;
  steps: number;
}

export interface MorningReport {
  bot_id: string;
  started_at: string;
  ended_at: string;
  completed_tasks: CompletedOvernightTask[];
  held_actions: PendingApproval[];
  changed_files: ChangedFile[];
  failures: string[];
  tape_range: TapeRange;
  final_status: BotStatus;
}

export type TurnResult =
  | {
      status: "completed";
      reply: string;
      steps: number;
      changed_files: ChangedFile[];
    }
  | {
      status: "waiting_approval";
      token_id: string;
      tool_name: string;
      reason: string;
    }
  | {
      status: "halted";
      reason: string;
      steps: number;
    };

export type HandoffStatus =
  | "pending"
  | "running"
  | "completed"
  | "verified"
  | "failed"
  | "denied";

export interface HandoffResult {
  status: HandoffStatus;
  summary: string;
  changed_paths: ChangedFile[];
  evidence_tape_ref?: string | null;
}

export interface HandoffRequest {
  handoff_id: string;
  parent_session_id: string;
  from_bot: string;
  to_bot: string;
  assignment: string;
  allowed_paths: string[];
  tool_scope: string[];
  deadline_utc?: string | null;
  claims_to_verify: string[];
  result?: HandoffResult | null;
}

export type DaemonEvent =
  | {
      type: "bot_status_changed";
      bot_id: string;
      status: BotStatus;
    }
  | {
      type: "approval_mode_changed";
      bot_id: string;
      approval_mode: ApprovalMode;
    }
  | {
      type: "chat_message_added";
      bot_id: string;
      message: ChatMessage;
    }
  | {
      type: "token_delta";
      bot_id: string;
      delta: string;
      done: boolean;
    }
  | {
      type: "tool_card_updated";
      bot_id: string;
      card: ToolCard;
    }
  | {
      type: "approval_requested";
      approval: PendingApproval;
    }
  | {
      type: "approval_resolved";
      token_id: string;
      bot_id: string;
      approved: boolean;
    }
  | {
      type: "workbench_updated";
      bot_id: string;
      workbench: WorkbenchState;
    }
  | {
      type: "kill_switch_triggered";
      bot_id: string | null;
      reason: string;
    }
  | {
      type: "handoff_completed";
      handoff: HandoffRequest;
    }
  | {
      type: "bots_updated";
    }
  | {
      type: "taint_state_changed";
      bot_id: string;
      taint_state: TaintState;
    }
  | {
      type: "team_message_added";
      message: TeamRoomMessage;
    }
  | {
      type: "team_room_reset";
    };

export interface TeamRoomMessage {
  id: string;
  sender: string;
  sender_name: string;
  role: "user" | "assistant" | "error" | string;
  content: string;
  targets?: string[];
  timestamp_ms: number;
  approval_token?: string | null;
  evidence_bot_id?: string | null;
}

export interface TeamSessionResponse {
  messages: TeamRoomMessage[];
}

export interface TeamChatResponse {
  messages: TeamRoomMessage[];
}

export interface TeamResetResponse {
  reset: boolean;
}

export type ConnectionState = "connected" | "connecting" | "disconnected";

export type MemoryKind = "semantic" | "episodic";

export type MemoryTrust = "untrusted" | "promoted";

export interface MemoryProvenance {
  kind: string;
  tool?: string;
  tape_seq?: number;
  handoff_id?: string;
}

export interface MemoryEntry {
  id: string;
  created_at: string;
  promoted_at?: string | null;
  content: string;
  kind: MemoryKind;
  trust: MemoryTrust;
  provenance: MemoryProvenance;
  tags: string[];
}

export interface BotMemoryResponse {
  entries: MemoryEntry[];
  promoted_count: number;
  untrusted_count: number;
}

export interface MemorySearchHit {
  entry: MemoryEntry;
  score: number;
}

export interface MemorySearchResponse {
  hits: MemorySearchHit[];
}

export interface PromoteMemoryResponse {
  entry: MemoryEntry;
}

export interface DeleteMemoryResponse {
  deleted: string;
}

export interface WorkspaceSnapshotSummary {
  id: string;
  created_at: string;
  trigger: string;
  file_count: number;
  total_bytes: number;
}

export interface BotSnapshotsResponse {
  snapshots: WorkspaceSnapshotSummary[];
}

export interface CreateSnapshotResponse {
  snapshot: WorkspaceSnapshotSummary;
}

export interface RollbackSnapshotResponse {
  ok: boolean;
  snapshot_id: string;
  restored_files: number;
  removed_files: number;
}

export interface HarvestedEvalResponse {
  case_id: string;
  eval_file: string;
  tool_name: string;
  expected_decision: string;
}

export type McpTransport = "stdio" | "http";

export type McpPinStatus = "pinned" | "unpinned" | "mismatch";

export interface McpDiscoveredTool {
  name: string;
  description: string;
  schema_hash: string;
  pin_status: McpPinStatus;
  expected_hash: string | null;
}

export interface McpServerStatus {
  name: string;
  transport: McpTransport;
  url: string | null;
  command: string | null;
  allowed_tools: string[];
  pinned_tool_hashes: Record<string, string>;
  discovered_tools: McpDiscoveredTool[];
  discover_error: string | null;
}

export interface BotMcpResponse {
  servers: McpServerStatus[];
}

export interface PinMcpToolResponse {
  ok: boolean;
  server: string;
  tool_name: string;
  schema_hash: string;
}

export type ModelFit = "fits" | "tight" | "too_big" | "unknown";

export interface OnboardingModelOption {
  tag: string;
  display_name: string;
  download_gb: number;
  memory_gb: number;
  context_tokens: number;
  note: string;
  fit: ModelFit;
  installed: boolean;
  recommended: boolean;
}

export interface OnboardingModelsResponse {
  total_ram_gb: number;
  ollama_reachable: boolean;
  ollama_url?: string;
  models: OnboardingModelOption[];
  recommended_tag: string | null;
}

export interface PullModelResponse {
  ok: boolean;
  model: string;
}

export interface BotPageEntry {
  path: string;
  kind: string;
  size_bytes: number;
  modified_ms: number;
}

export interface BotPagesResponse {
  bot_id: string;
  pages: BotPageEntry[];
}

export interface BotPageContentResponse {
  bot_id: string;
  path: string;
  kind: string;
  size_bytes: number;
  sha256: string;
  content: string;
}
