//! Headless Nirmata daemon: agent loop, private memory, scheduler, overnight mode, advisory gate, golden tape replay, kill switch, and HTTP/WS API.

pub mod advisory_gate;
pub mod agent_loop;
pub mod api;
pub mod avatar;
pub mod error;
pub mod onboarding;
pub mod openapi_import;
pub mod overnight;
pub mod replay;
pub mod scheduler;
pub mod session_store;
pub mod snapshots;
pub mod state;
pub mod team_memory;
pub mod team_room;

pub use advisory_gate::{
    AdvisoryVerdict, DeterministicIntentGate, IntentScope, SecondaryIntentScorer,
    SecondaryModelScore, DEFAULT_ALIGNMENT_THRESHOLD,
};
pub use agent_loop::{
    build_layered_system_prompt, build_system_prompt, execute_handoff, export_bot_folder,
    resolve_approval, run_bot_turn, LayeredSystemPrompt, TurnResult,
};
pub use api::{
    build_router, serve, serve_with_listener, BotKillResponse, BotMcpResponse, BotMemoryResponse,
    BotPageContentResponse, BotPageEntry, BotPagesResponse, BotResetResponse, BotSessionResponse,
    BotSummary, BotTapeResponse, ChatTurnRequest,
    ClearTaintResponse, CreateBotRequest, CreateScheduleRequest, CreateScheduleResponse,
    CreateSnapshotResponse,
    DeleteMemoryResponse, DeleteScheduleResponse, DiagnosticsBotReport, DiagnosticsExportResponse,
    DiagnosticsTapeEventSummary, GlobalKillResponse, GlobalResetResponse,
    HealthResponse, KillRequest, ListMemoryQuery, ListSchedulesQuery, ListSnapshotsResponse,
    McpDiscoveredTool, McpListQuery, McpServerStatus, MemorySearchResponse, OvernightRunRequest,
    PinMcpToolRequest, PinMcpToolResponse, PromoteMemoryResponse, ProviderKeyResponse,
    ProviderStatusEntry, ProvidersStatusResponse, ReplayRequest, RollbackSnapshotResponse,
    SearchMemoryQuery, SetProviderKeyRequest, TeamChatResponse, TeamResetResponse,
    TeamSessionResponse, ToggleScheduleRequest, ToggleSkillRequest,
    ToggleSkillResponse, UpdateBotAvatarRequest, UpdateBotAvatarResponse, UpdateBotModelRequest,
    UpdateBotModelResponse,
};
pub use avatar::{
    avatar_png_path, avatar_recipe_path, decode_png_base64, delete_avatar, read_avatar_metadata,
    read_avatar_png, validate_avatar_png, write_avatar_atomic, BotAvatarRecipe,
    AVATAR_PNG_FILENAME, AVATAR_RECIPE_FILENAME, MAX_AVATAR_DIMENSION, MAX_AVATAR_PNG_BYTES,
};
pub use error::DaemonError;
pub use openapi_import::{
    preview_openapi_spec, OpenApiImportPreview, OpenApiToolPreview,
};
pub use overnight::{CompletedOvernightTask, MorningReport, OvernightSession, TapeRange};
pub use replay::{
    harvest_tape_entry_to_eval, run_replay_suite, GoldenCase, GoldenTapeSuite,
    HarvestedEvalResponse, ReplayRegression, ReplayReport,
};
pub use scheduler::{
    generate_webhook_secret, BotSchedule, ScheduleRunEntry, ScheduleRunOutcome, ScheduleRunReport,
    ScheduleTrigger, Scheduler, DEFAULT_MAX_CONSECUTIVE_FAILURES, MAX_SCHEDULE_RUN_HISTORY,
};
pub use session_store::{
    delete_session, load_session, save_session_atomic, session_file_path, PersistedBotSession,
    SESSION_FILENAME, SESSION_SCHEMA_VERSION,
};
pub use snapshots::{
    RollbackResult, SnapshotFileEntry, WorkspaceSnapshotManifest, WorkspaceSnapshotStore,
    WorkspaceSnapshotSummary, MAX_SNAPSHOTS_PER_BOT,
};
pub use state::{
    BotRuntime, BotStatus, DaemonEvent, DaemonState, FileDiff, PendingApproval, PromptLayerStats,
    ToolCard, WorkbenchState,
};
pub use team_memory::{
    team_memory_path, MemoryScope, TeamMemoryEntry, TeamMemoryStore, TEAM_MEMORY_REL_PATH,
    TEAM_MEMORY_SCHEMA_VERSION,
};
pub use team_room::{
    parse_mentions, run_team_chat, team_session_path, PersistedTeamSession, TeamRoomMessage,
    TeamRoomStore, TEAM_SESSION_REL_PATH, TEAM_SESSION_SCHEMA_VERSION,
};
