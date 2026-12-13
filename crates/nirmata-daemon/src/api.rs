//! HTTP/JSON and WebSocket API for the headless Nirmata daemon.

use std::collections::HashMap;
use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::Arc;

use axum::body::Bytes;
use axum::extract::ws::{Message, WebSocket, WebSocketUpgrade};
use axum::extract::{Path, State};
use axum::response::IntoResponse;
use axum::routing::{get, post};
use axum::{Json, Router};
use nirmata_core::{BotRole, HandoffRequest, PermissionProfile, TapeEvent, TapeLog};
use nirmata_model::ChatMessage;
use serde::{Deserialize, Serialize};
use tokio::net::TcpListener;
use tokio::sync::broadcast::error::RecvError;
use tokio::task::JoinHandle;
use tower_http::cors::CorsLayer;

use crate::agent_loop::{execute_handoff, resolve_approval, run_bot_turn, TurnResult};
use crate::error::DaemonError;
use crate::overnight::{MorningReport, OvernightSession};
use crate::replay::{GoldenCase, GoldenTapeSuite, ReplayReport};
use crate::scheduler::{BotSchedule, DEFAULT_MAX_CONSECUTIVE_FAILURES};
use crate::state::{BotStatus, DaemonState, PendingApproval, ToolCard, WorkbenchState};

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
    /// Effective model identifier for this platform.
    pub model: String,
    /// Configured permission profile.
    pub profile: PermissionProfile,
    /// Current skill enable/disable toggles.
    pub skills: HashMap<String, bool>,
    /// Actions executed today.
    pub daily_actions: u32,
    /// Configured daily action cap.
    pub daily_action_cap: u32,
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
    DEFAULT_MAX_CONSECUTIVE_FAILURES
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

/// Builds the Axum HTTP/WebSocket [`Router`] with permissive CORS for the local Tauri webview.
pub fn build_router(state: Arc<DaemonState>) -> Router {
    Router::new()
        .route("/api/health", get(health_handler))
        .route("/api/bots", get(list_bots_handler))
        .route(
            "/api/bots/{id}/skills/{skill}/toggle",
            post(toggle_skill_handler),
        )
        .route("/api/bots/{id}/chat", post(chat_handler))
        .route("/api/bots/{id}/overnight", post(overnight_handler))
        .route("/api/bots/{id}/session", get(session_handler))
        .route("/api/approvals/{token}/approve", post(approve_handler))
        .route("/api/approvals/{token}/deny", post(deny_handler))
        .route("/api/bots/{id}/kill", post(kill_bot_handler))
        .route("/api/bots/{id}/reset", post(reset_bot_handler))
        .route("/api/kill-all", post(kill_all_handler))
        .route("/api/reset-all", post(reset_all_handler))
        .route("/api/bots/{id}/tape", get(tape_handler))
        .route("/api/handoffs", post(handoff_handler))
        .route(
            "/api/schedules",
            get(list_schedules_handler).post(create_schedule_handler),
        )
        .route("/api/replay", post(replay_handler))
        .route("/api/ws", get(ws_handler))
        .layer(CorsLayer::permissive())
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

/// Spawns the Axum daemon server on an existing [`TcpListener`], returning the bound
/// [`SocketAddr`] and server task handle.
pub fn serve_with_listener(
    state: Arc<DaemonState>,
    listener: TcpListener,
) -> Result<(SocketAddr, JoinHandle<()>), DaemonError> {
    let addr = listener.local_addr()?;
    let router = build_router(state);
    let handle = tokio::spawn(async move {
        if let Err(err) = axum::serve(listener, router).await {
            tracing::error!(error = %err, "nirmata daemon HTTP server terminated with error");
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
        summaries.push(BotSummary {
            id: bot.folder.config.bot.id.clone(),
            name: bot.folder.config.bot.name.clone(),
            role: bot.folder.config.bot.role,
            description: bot.folder.config.bot.description.clone(),
            status: bot.status,
            model: bot.folder.config.effective_model().to_string(),
            profile: bot.folder.config.permissions.profile,
            skills: bot.skill_toggles.clone(),
            daily_actions: bot.daily_actions,
            daily_action_cap: bot.folder.config.budgets.daily_action_cap,
        });
    }
    summaries.sort_by(|a, b| a.id.cmp(&b.id));
    Ok(Json(summaries))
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
    }))
}

async fn approve_handler(
    State(state): State<Arc<DaemonState>>,
    Path(token): Path<String>,
) -> Result<Json<TurnResult>, DaemonError> {
    let result = resolve_approval(state, &token, true).await?;
    Ok(Json(result))
}

async fn deny_handler(
    State(state): State<Arc<DaemonState>>,
    Path(token): Path<String>,
) -> Result<Json<TurnResult>, DaemonError> {
    let result = resolve_approval(state, &token, false).await?;
    Ok(Json(result))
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
) -> Result<Json<Vec<BotSchedule>>, DaemonError> {
    let schedules = state.scheduler.list_schedules()?;
    Ok(Json(schedules))
}

async fn create_schedule_handler(
    State(state): State<Arc<DaemonState>>,
    Json(req): Json<CreateScheduleRequest>,
) -> Result<Json<BotSchedule>, DaemonError> {
    // Verify target bot exists before registering schedule (fail-closed).
    let _ = state.get_bot(&req.bot_id)?;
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
    };
    let created = state.scheduler.add_schedule(schedule)?;
    Ok(Json(created))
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
