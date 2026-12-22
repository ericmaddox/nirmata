//! Interval/cron metadata scheduler with automatic consecutive-failure circuit breaker.

use std::collections::HashMap;
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::{Arc, RwLock};

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use uuid::Uuid;

use crate::agent_loop::{run_bot_turn, TurnResult};
use crate::error::DaemonError;
use crate::state::DaemonState;

/// Default maximum consecutive failures before a schedule is automatically paused.
pub const DEFAULT_MAX_CONSECUTIVE_FAILURES: u32 = 3;

/// Current on-disk schema version for `schedules.json`.
pub const SCHEDULES_SCHEMA_VERSION: u32 = 1;

/// On-disk persistence wrapper for registered schedules.
#[derive(Debug, Clone, Serialize, Deserialize)]
struct PersistedSchedules {
    schema_version: u32,
    saved_at: DateTime<Utc>,
    schedules: Vec<BotSchedule>,
}

/// Maximum number of run history entries retained per routine.
pub const MAX_SCHEDULE_RUN_HISTORY: usize = 50;

/// Trigger source for a routine (`cron` interval default, or authenticated `webhook`).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ScheduleTrigger {
    /// Fires periodically on `interval_secs` (`cron_expr` is not yet supported by `is_due`).
    #[default]
    Cron,
    /// Fires only when `POST /api/webhooks/{id}` is called with the routine's bearer secret.
    Webhook,
}

/// Compact persisted history record for a single routine execution.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ScheduleRunEntry {
    /// UTC timestamp when the run finished.
    pub ran_at_utc: DateTime<Utc>,
    /// Trigger source (`"cron"` | `"webhook"`).
    pub trigger: String,
    /// Outcome status (`"succeeded"` | `"failed"` | `"waiting_approval"`).
    pub status: String,
    /// Concise plain-language summary (truncated to 240 chars).
    pub summary: String,
}

/// Generates a CSPRNG webhook bearer secret and its hex-encoded SHA-256 hash.
/// Store **only** the SHA-256 hash on disk; return the plaintext secret once at creation.
#[must_use]
pub fn generate_webhook_secret() -> (String, String) {
    use sha2::{Digest, Sha256};
    let secret = format!(
        "{}{}",
        uuid::Uuid::new_v4().simple(),
        uuid::Uuid::new_v4().simple()
    );
    let mut hasher = Sha256::new();
    hasher.update(secret.as_bytes());
    let digest_hex = hex::encode(hasher.finalize());
    (secret, digest_hex)
}

fn constant_time_eq_bytes(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0u8;
    for (x, y) in a.iter().zip(b.iter()) {
        diff |= x ^ y;
    }
    diff == 0
}

/// Per-bot recurring schedule definition and failure-tracking state.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BotSchedule {
    /// Unique identifier for this schedule.
    pub id: String,
    /// Target bot identifier.
    pub bot_id: String,
    /// Execution interval in seconds (must be `>= 1`).
    pub interval_secs: u64,
    /// Legacy cron expression field. Not yet evaluated by [`Self::is_due`] (only `interval_secs` is
    /// used); non-empty values are rejected at creation/update and warned on legacy disk loads.
    #[serde(default)]
    pub cron_expr: Option<String>,
    /// Prompt dispatched to the bot on each scheduled run.
    pub prompt: String,
    /// Whether this schedule is enabled by the operator.
    pub enabled: bool,
    /// Number of consecutive failed/halted runs observed since the last success or reset.
    #[serde(default)]
    pub consecutive_failures: u32,
    /// Circuit-breaker threshold; reaching this automatically sets `auto_paused = true`.
    pub max_consecutive_failures: u32,
    /// Automatically set to `true` when `consecutive_failures >= max_consecutive_failures`.
    /// Refuses further scheduled runs until explicitly reset by a human.
    #[serde(default)]
    pub auto_paused: bool,
    /// UTC timestamp of the most recent execution attempt.
    #[serde(default)]
    pub last_run_utc: Option<DateTime<Utc>>,
    /// Routine trigger mode (`cron` default or `webhook`).
    #[serde(default)]
    pub trigger: ScheduleTrigger,
    /// Hex SHA-256 hash of the webhook bearer secret (never stored in plaintext).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub webhook_secret_sha256: Option<String>,
    /// Bounded ring of recent execution entries (newest last, capped at 50).
    #[serde(default)]
    pub run_history: Vec<ScheduleRunEntry>,
}

/// Constant-time dummy SHA-256 verification used when a routine ID does not exist or is not
/// a webhook trigger, preventing timing-based routine-ID enumeration.
#[must_use]
pub fn dummy_verify_webhook_secret(provided: &str) -> bool {
    use sha2::{Digest, Sha256};
    const DUMMY_HEX: &str = "0000000000000000000000000000000000000000000000000000000000000000";
    let mut hasher = Sha256::new();
    hasher.update(provided.as_bytes());
    let provided_hex = hex::encode(hasher.finalize());
    let _ = constant_time_eq_bytes(provided_hex.as_bytes(), DUMMY_HEX.as_bytes());
    false
}

impl BotSchedule {
    /// Returns a clone with `webhook_secret_sha256` stripped for safe API responses.
    #[must_use]
    pub fn redacted_for_api(&self) -> Self {
        let mut copy = self.clone();
        copy.webhook_secret_sha256 = None;
        copy
    }
    /// Validates required schedule invariants (fail-closed), including rejecting unsupported `cron_expr`.
    pub fn validate(&self) -> Result<(), DaemonError> {
        self.validate_core()?;
        if self
            .cron_expr
            .as_deref()
            .is_some_and(|expr| !expr.trim().is_empty())
        {
            return Err(DaemonError::InvalidRequest(
                "cron_expr is not yet supported; omit cron_expr and configure interval_secs instead"
                    .to_string(),
            ));
        }
        Ok(())
    }

    /// Core validation shared between creation (`validate`) and legacy disk loads (which warn on
    /// pre-existing `cron_expr` values instead of refusing startup).
    fn validate_core(&self) -> Result<(), DaemonError> {
        if self.id.trim().is_empty() {
            return Err(DaemonError::InvalidRequest(
                "schedule id must not be empty".to_string(),
            ));
        }
        if self.bot_id.trim().is_empty() {
            return Err(DaemonError::InvalidRequest(
                "schedule bot_id must not be empty".to_string(),
            ));
        }
        if self.prompt.trim().is_empty() {
            return Err(DaemonError::InvalidRequest(
                "schedule prompt must not be empty".to_string(),
            ));
        }
        if self.interval_secs == 0 {
            return Err(DaemonError::InvalidRequest(
                "schedule interval_secs must be >= 1".to_string(),
            ));
        }
        if self.interval_secs > i64::MAX as u64 {
            return Err(DaemonError::InvalidRequest(format!(
                "schedule interval_secs must be <= {}",
                i64::MAX
            )));
        }
        if self.max_consecutive_failures == 0 {
            return Err(DaemonError::InvalidRequest(
                "schedule max_consecutive_failures must be >= 1".to_string(),
            ));
        }
        Ok(())
    }

    /// Verifies a plaintext webhook secret against `webhook_secret_sha256` in constant time.
    #[must_use]
    pub fn verify_webhook_secret(&self, provided: &str) -> bool {
        let Some(ref expected_hex) = self.webhook_secret_sha256 else {
            return false;
        };
        use sha2::{Digest, Sha256};
        let mut hasher = Sha256::new();
        hasher.update(provided.trim().as_bytes());
        let actual_hex = hex::encode(hasher.finalize());
        constant_time_eq_bytes(actual_hex.as_bytes(), expected_hex.to_ascii_lowercase().as_bytes())
    }

    /// Returns `true` if this schedule is eligible and due to run at `now`.
    #[must_use]
    pub fn is_due(&self, now: DateTime<Utc>) -> bool {
        if !self.enabled || self.auto_paused || self.trigger == ScheduleTrigger::Webhook {
            return false;
        }
        match self.last_run_utc {
            None => true,
            Some(last) => {
                let elapsed = now.signed_duration_since(last).num_seconds();
                elapsed >= (self.interval_secs as i64)
            }
        }
    }
}

/// Outcome of executing a single scheduled run.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "outcome", rename_all = "snake_case")]
pub enum ScheduleRunOutcome {
    /// Scheduled turn completed (or paused cleanly waiting for human approval).
    Succeeded {
        /// Underlying [`TurnResult`].
        turn: TurnResult,
    },
    /// Scheduled turn failed or halted; records updated failure count and auto-pause state.
    Failed {
        /// Error or halt reason.
        reason: String,
        /// Updated consecutive failure count.
        consecutive_failures: u32,
        /// Whether this failure tripped the auto-pause circuit breaker.
        auto_paused: bool,
    },
}

/// Report entry returned for each schedule executed by [`Scheduler::tick_due`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ScheduleRunReport {
    /// Schedule identifier.
    pub schedule_id: String,
    /// Bot identifier.
    pub bot_id: String,
    /// UTC timestamp when the run completed.
    pub ran_at_utc: DateTime<Utc>,
    /// Execution outcome.
    pub outcome: ScheduleRunOutcome,
}

/// Thread-safe manager for per-bot recurring schedules with optional atomic disk persistence.
#[derive(Debug, Default)]
pub struct Scheduler {
    schedules: RwLock<HashMap<String, BotSchedule>>,
    persist_path: RwLock<Option<PathBuf>>,
    wake: tokio::sync::Notify,
}

impl Scheduler {
    /// Creates an empty [`Scheduler`] (in-memory until [`Self::set_persist_path`] is called).
    #[must_use]
    pub fn new() -> Self {
        Self {
            schedules: RwLock::new(HashMap::new()),
            persist_path: RwLock::new(None),
            wake: tokio::sync::Notify::new(),
        }
    }

    /// Resolves when a schedule is added, enabled, or reset so the background loop wakes promptly.
    pub async fn notified(&self) {
        self.wake.notified().await;
    }

    /// Configures atomic on-disk persistence at `path` and loads any existing valid schedules
    /// from `path` (if present). Corrupt/unreadable files log a warning and recover cleanly
    /// without panicking.
    pub fn set_persist_path(&self, path: PathBuf) -> Result<usize, DaemonError> {
        {
            let mut pguard = self
                .persist_path
                .write()
                .map_err(|_| DaemonError::Internal("scheduler persist_path lock poisoned".to_string()))?;
            *pguard = Some(path.clone());
        }

        if !path.is_file() {
            return Ok(0);
        }

        let raw = match fs::read_to_string(&path) {
            Ok(s) => s,
            Err(err) => {
                tracing::warn!(path = %path.display(), error = %err, "failed to read persisted schedules; starting empty");
                return Ok(0);
            }
        };

        let persisted: PersistedSchedules = match serde_json::from_str(&raw) {
            Ok(p) => p,
            Err(err) => {
                tracing::warn!(path = %path.display(), error = %err, "failed to parse persisted schedules; starting empty");
                return Ok(0);
            }
        };

        if persisted.schema_version > SCHEDULES_SCHEMA_VERSION {
            return Err(DaemonError::InvalidRequest(format!(
                "unsupported schedules.json schema_version {} (supported: <= {SCHEDULES_SCHEMA_VERSION}); refusing to overwrite newer schedules",
                persisted.schema_version
            )));
        }
        if persisted.schema_version == 0 {
            let _ = nirmata_core::backup_file_before_migrate(&path);
        }

        let mut guard = self
            .schedules
            .write()
            .map_err(|_| DaemonError::Internal("scheduler lock poisoned".to_string()))?;
        let mut loaded = 0usize;
        for sched in persisted.schedules {
            if let Err(err) = sched.validate_core() {
                tracing::warn!(
                    schedule_id = %sched.id,
                    error = %err,
                    "skipping invalid persisted schedule"
                );
                continue;
            }
            if sched
                .cron_expr
                .as_deref()
                .is_some_and(|expr| !expr.trim().is_empty())
            {
                tracing::warn!(
                    schedule_id = %sched.id,
                    cron_expr = ?sched.cron_expr,
                    interval_secs = sched.interval_secs,
                    "legacy persisted schedule contains unsupported cron_expr; ignoring it and using interval_secs"
                );
            }
            guard.insert(sched.id.clone(), sched);
            loaded += 1;
        }
        if loaded > 0 {
            self.wake.notify_one();
        }
        Ok(loaded)
    }

    /// Atomically persists the current schedule map to disk if a persistence path is configured.
    fn persist_snapshot(&self, schedules: &HashMap<String, BotSchedule>) -> Result<(), DaemonError> {
        let path_opt = self
            .persist_path
            .read()
            .map_err(|_| DaemonError::Internal("scheduler persist_path lock poisoned".to_string()))?
            .clone();
        let Some(path) = path_opt else {
            return Ok(());
        };
        write_schedules_atomic(&path, schedules)
    }

    /// Validates and registers (or updates) a [`BotSchedule`], persisting to disk if configured.
    pub fn add_schedule(&self, schedule: BotSchedule) -> Result<BotSchedule, DaemonError> {
        schedule.validate()?;
        let mut guard = self
            .schedules
            .write()
            .map_err(|_| DaemonError::Internal("scheduler lock poisoned".to_string()))?;
        guard.insert(schedule.id.clone(), schedule.clone());
        self.persist_snapshot(&guard)?;
        self.wake.notify_one();
        Ok(schedule)
    }

    /// Returns a sorted snapshot of all registered [`BotSchedule`]s.
    pub fn list_schedules(&self) -> Result<Vec<BotSchedule>, DaemonError> {
        let guard = self
            .schedules
            .read()
            .map_err(|_| DaemonError::Internal("scheduler lock poisoned".to_string()))?;
        let mut items: Vec<BotSchedule> = guard.values().cloned().collect();
        items.sort_by(|a, b| a.id.cmp(&b.id));
        Ok(items)
    }

    /// Looks up a single [`BotSchedule`] by ID.
    pub fn get_schedule(&self, schedule_id: &str) -> Result<Option<BotSchedule>, DaemonError> {
        let guard = self
            .schedules
            .read()
            .map_err(|_| DaemonError::Internal("scheduler lock poisoned".to_string()))?;
        Ok(guard.get(schedule_id).cloned())
    }

    /// Removes a schedule by ID, returning `true` if it existed.
    pub fn remove_schedule(&self, schedule_id: &str) -> Result<bool, DaemonError> {
        let mut guard = self
            .schedules
            .write()
            .map_err(|_| DaemonError::Internal("scheduler lock poisoned".to_string()))?;
        let existed = guard.remove(schedule_id).is_some();
        if existed {
            self.persist_snapshot(&guard)?;
        }
        Ok(existed)
    }

    /// Toggles (or explicitly sets) the `enabled` flag on a schedule, returning the updated [`BotSchedule`].
    pub fn toggle_schedule(
        &self,
        id: &str,
        enabled: Option<bool>,
    ) -> Result<BotSchedule, DaemonError> {
        let mut guard = self
            .schedules
            .write()
            .map_err(|_| DaemonError::Internal("scheduler lock poisoned".to_string()))?;
        let updated = {
            let sched = guard
                .get_mut(id)
                .ok_or_else(|| DaemonError::ScheduleNotFound(id.to_string()))?;
            sched.enabled = enabled.unwrap_or(!sched.enabled);
            sched.clone()
        };
        self.persist_snapshot(&guard)?;
        self.wake.notify_one();
        Ok(updated)
    }

    /// Deletes a schedule by ID, returning [`DaemonError::ScheduleNotFound`] if it does not exist.
    pub fn delete_schedule(&self, id: &str) -> Result<(), DaemonError> {
        let mut guard = self
            .schedules
            .write()
            .map_err(|_| DaemonError::Internal("scheduler lock poisoned".to_string()))?;
        if guard.remove(id).is_none() {
            return Err(DaemonError::ScheduleNotFound(id.to_string()));
        }
        self.persist_snapshot(&guard)?;
        Ok(())
    }

    /// Human operator reset: clears `auto_paused` and resets `consecutive_failures` to `0`.
    pub fn reset_auto_pause(&self, schedule_id: &str) -> Result<BotSchedule, DaemonError> {
        let mut guard = self
            .schedules
            .write()
            .map_err(|_| DaemonError::Internal("scheduler lock poisoned".to_string()))?;
        let updated = {
            let sched = guard
                .get_mut(schedule_id)
                .ok_or_else(|| DaemonError::ScheduleNotFound(schedule_id.to_string()))?;
            sched.auto_paused = false;
            sched.consecutive_failures = 0;
            sched.clone()
        };
        self.persist_snapshot(&guard)?;
        self.wake.notify_one();
        Ok(updated)
    }

    /// Appends a bounded run history entry (capped at `MAX_SCHEDULE_RUN_HISTORY`) and persists.
    pub fn record_run_entry(
        &self,
        schedule_id: &str,
        entry: ScheduleRunEntry,
    ) -> Result<(), DaemonError> {
        let mut guard = self
            .schedules
            .write()
            .map_err(|_| DaemonError::Internal("scheduler lock poisoned".to_string()))?;
        if let Some(sched) = guard.get_mut(schedule_id) {
            sched.last_run_utc = Some(entry.ran_at_utc);
            sched.run_history.push(entry);
            if sched.run_history.len() > MAX_SCHEDULE_RUN_HISTORY {
                let overflow = sched.run_history.len() - MAX_SCHEDULE_RUN_HISTORY;
                sched.run_history.drain(0..overflow);
            }
        }
        self.persist_snapshot(&guard)?;
        Ok(())
    }

    /// Executes a single schedule immediately via [`run_bot_turn`], enforcing `enabled` and
    /// `auto_paused` circuit-breaker guards.
    ///
    /// Refuses execution if `auto_paused == true` or `enabled == false`.
    pub async fn run_schedule(
        &self,
        state: Arc<DaemonState>,
        schedule_id: &str,
    ) -> Result<ScheduleRunReport, DaemonError> {
        let schedule = {
            let guard = self
                .schedules
                .read()
                .map_err(|_| DaemonError::Internal("scheduler lock poisoned".to_string()))?;
            guard.get(schedule_id).cloned().ok_or_else(|| {
                DaemonError::InvalidRequest(format!("schedule '{schedule_id}' not found"))
            })?
        };

        if !schedule.enabled {
            return Err(DaemonError::InvalidRequest(format!(
                "schedule '{}' is disabled",
                schedule.id
            )));
        }
        if schedule.auto_paused {
            return Err(DaemonError::InvalidRequest(format!(
                "schedule '{}' is auto-paused after {} consecutive failures; human reset required",
                schedule.id, schedule.consecutive_failures
            )));
        }

        let turn_res = run_bot_turn(state, &schedule.bot_id, &schedule.prompt).await;
        let now = Utc::now();

        let outcome = {
            let mut guard = self
                .schedules
                .write()
                .map_err(|_| DaemonError::Internal("scheduler lock poisoned".to_string()))?;
            let outcome = {
                let entry = guard.get_mut(schedule_id).ok_or_else(|| {
                    DaemonError::InvalidRequest(format!("schedule '{schedule_id}' not found"))
                })?;
                entry.last_run_utc = Some(now);

                match turn_res {
                    Ok(
                        turn @ (TurnResult::Completed { .. }
                        | TurnResult::WaitingApproval { .. }),
                    ) => {
                        entry.consecutive_failures = 0;
                        ScheduleRunOutcome::Succeeded { turn }
                    }
                    Ok(TurnResult::Halted { reason, .. }) => {
                        entry.consecutive_failures = entry.consecutive_failures.saturating_add(1);
                        if entry.consecutive_failures >= entry.max_consecutive_failures {
                            entry.auto_paused = true;
                        }
                        ScheduleRunOutcome::Failed {
                            reason,
                            consecutive_failures: entry.consecutive_failures,
                            auto_paused: entry.auto_paused,
                        }
                    }
                    Err(err) => {
                        entry.consecutive_failures = entry.consecutive_failures.saturating_add(1);
                        if entry.consecutive_failures >= entry.max_consecutive_failures {
                            entry.auto_paused = true;
                        }
                        ScheduleRunOutcome::Failed {
                            reason: err.to_string(),
                            consecutive_failures: entry.consecutive_failures,
                            auto_paused: entry.auto_paused,
                        }
                    }
                }
            };
            if let Err(err) = self.persist_snapshot(&guard) {
                tracing::warn!(
                    schedule_id = %schedule_id,
                    error = %err,
                    "failed to persist updated schedule state after run"
                );
            }
            outcome
        };

        Ok(ScheduleRunReport {
            schedule_id: schedule.id,
            bot_id: schedule.bot_id,
            ran_at_utc: now,
            outcome,
        })
    }

    /// Returns the shortest duration until the next eligible schedule is due at `now`,
    /// clamped to `max_sleep` (so newly added schedules are picked up promptly without polling
    /// every second while idle).
    #[must_use]
    pub fn duration_until_next_due(
        &self,
        now: DateTime<Utc>,
        max_sleep: std::time::Duration,
    ) -> std::time::Duration {
        let Ok(guard) = self.schedules.read() else {
            return max_sleep;
        };
        let mut min_wait = max_sleep;
        for sched in guard.values() {
            if !sched.enabled || sched.auto_paused || sched.trigger == ScheduleTrigger::Webhook {
                continue;
            }
            let wait = match sched.last_run_utc {
                None => std::time::Duration::ZERO,
                Some(last) => {
                    let elapsed = now.signed_duration_since(last).num_seconds().max(0) as u64;
                    let remaining = sched.interval_secs.saturating_sub(elapsed);
                    std::time::Duration::from_secs(remaining)
                }
            };
            if wait < min_wait {
                min_wait = wait;
            }
            if min_wait.is_zero() {
                break;
            }
        }
        min_wait
    }

    /// Finds all schedules due at `now` and executes each via [`Self::run_schedule`].
    pub async fn tick_due(
        &self,
        state: Arc<DaemonState>,
        now: DateTime<Utc>,
    ) -> Result<Vec<ScheduleRunReport>, DaemonError> {
        let due_ids: Vec<String> = {
            let guard = self
                .schedules
                .read()
                .map_err(|_| DaemonError::Internal("scheduler lock poisoned".to_string()))?;
            let mut ids: Vec<String> = guard
                .values()
                .filter(|s| s.is_due(now))
                .map(|s| s.id.clone())
                .collect();
            ids.sort();
            ids
        };

        let mut reports = Vec::with_capacity(due_ids.len());
        for id in due_ids {
            let report = self.run_schedule(Arc::clone(&state), &id).await?;
            reports.push(report);
        }
        Ok(reports)
    }
}

/// Atomically writes `schedules` to `path` via a sibling temp file + rename.
fn write_schedules_atomic(
    path: &Path,
    schedules: &HashMap<String, BotSchedule>,
) -> Result<(), DaemonError> {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent)?;
    }

    let mut sorted: Vec<BotSchedule> = schedules.values().cloned().collect();
    sorted.sort_by(|a, b| a.id.cmp(&b.id));

    let payload = PersistedSchedules {
        schema_version: SCHEDULES_SCHEMA_VERSION,
        saved_at: Utc::now(),
        schedules: sorted,
    };
    let bytes = serde_json::to_vec_pretty(&payload)?;

    let tmp_name = format!(
        ".{}.tmp.{}",
        path.file_name()
            .and_then(|n| n.to_str())
            .unwrap_or("schedules.json"),
        Uuid::new_v4()
    );
    let tmp_path = path
        .parent()
        .map_or_else(|| PathBuf::from(&tmp_name), |p| p.join(&tmp_name));

    fs::write(&tmp_path, bytes)?;
    if let Err(err) = fs::rename(&tmp_path, path) {
        #[cfg(windows)]
        {
            if path.exists() {
                let _ = fs::remove_file(path);
                if fs::rename(&tmp_path, path).is_ok() {
                    return Ok(());
                }
            }
        }
        let _ = fs::remove_file(&tmp_path);
        return Err(DaemonError::Io(err));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use async_trait::async_trait;
    use chrono::Duration;
    use nirmata_model::{ChatRequest, ChatResponse, ModelClient, ModelError};
    use nirmata_policy::PolicyEngine;
    use nirmata_sandbox::FailingTestBackend;
    use nirmata_tools::ToolRegistry;
    use std::fs;
    use std::path::{Path, PathBuf};
    use tempfile::TempDir;

    /// Always-failing model client to test consecutive failure auto-pause.
    #[derive(Debug, Default)]
    struct AlwaysFailModelClient;

    #[async_trait]
    impl ModelClient for AlwaysFailModelClient {
        async fn chat(&self, _request: &ChatRequest) -> Result<ChatResponse, ModelError> {
            Err(ModelError::ApiError {
                status: 503,
                body: "simulated inference outage".to_string(),
            })
        }

        async fn resolve_digest(&self, _model: &str) -> Result<Option<String>, ModelError> {
            Ok(None)
        }

        async fn verify_pinned_digest(
            &self,
            _model: &str,
            _expected_digest: &str,
        ) -> Result<(), ModelError> {
            Ok(())
        }
    }

    fn create_bot(dir: &Path, id: &str, workspace: &Path) -> PathBuf {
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
enabled = ["file_read"]

[permissions]
profile = "workspace_writer"
allowed_paths = ["{ws_escaped}"]
"#
        );
        fs::write(bot_dir.join("bot.toml"), toml).unwrap();
        fs::write(bot_dir.join("SOUL.md"), "# Soul\nBe concise.").unwrap();
        bot_dir
    }

    #[tokio::test]
    async fn scheduler_auto_pauses_after_max_consecutive_failures_and_refuses_further_runs() {
        let tmp = TempDir::new().unwrap();
        let ws = tmp.path().join("workspace");
        fs::create_dir_all(&ws).unwrap();
        let bot_dir = create_bot(tmp.path(), "sched-bot", &ws);

        let state = Arc::new(DaemonState::new(
            Arc::new(PolicyEngine::new()),
            Arc::new(ToolRegistry::with_default_tools()),
            Arc::new(FailingTestBackend::default()),
            Arc::new(AlwaysFailModelClient),
        ));
        state.load_bot_folder(&bot_dir, ws).unwrap();

        let scheduler = Scheduler::new();
        scheduler
            .add_schedule(BotSchedule {
                id: "nightly-check".to_string(),
                bot_id: "sched-bot".to_string(),
                interval_secs: 60,
                cron_expr: None,
                prompt: "Run nightly health check".to_string(),
                enabled: true,
                consecutive_failures: 0,
                max_consecutive_failures: 2,
                auto_paused: false,
                last_run_utc: None,
                trigger: ScheduleTrigger::Cron,
                webhook_secret_sha256: None,
                run_history: Vec::new(),
            })
            .unwrap();

        // Failure #1
        let r1 = scheduler
            .run_schedule(Arc::clone(&state), "nightly-check")
            .await
            .unwrap();
        assert!(matches!(
            r1.outcome,
            ScheduleRunOutcome::Failed {
                consecutive_failures: 1,
                auto_paused: false,
                ..
            }
        ));

        // Failure #2 trips auto_paused = true
        let r2 = scheduler
            .run_schedule(Arc::clone(&state), "nightly-check")
            .await
            .unwrap();
        assert!(matches!(
            r2.outcome,
            ScheduleRunOutcome::Failed {
                consecutive_failures: 2,
                auto_paused: true,
                ..
            }
        ));

        let sched = scheduler.get_schedule("nightly-check").unwrap().unwrap();
        assert!(sched.auto_paused);
        assert_eq!(sched.consecutive_failures, 2);

        // Further runs are refused until human reset.
        let err = scheduler
            .run_schedule(Arc::clone(&state), "nightly-check")
            .await
            .unwrap_err();
        assert!(err.to_string().contains("auto-paused"));

        // tick_due must also skip auto-paused schedules even far in the future.
        let future = Utc::now() + Duration::hours(2);
        let due_reports = scheduler.tick_due(Arc::clone(&state), future).await.unwrap();
        assert!(due_reports.is_empty());

        // Human reset re-enables execution.
        let reset = scheduler.reset_auto_pause("nightly-check").unwrap();
        assert!(!reset.auto_paused);
        assert_eq!(reset.consecutive_failures, 0);
    }

    #[test]
    fn webhook_secret_verifies_constant_time_and_caps_run_history() {
        let (secret, digest) = generate_webhook_secret();
        assert_ne!(secret, digest);
        let sched = BotSchedule {
            id: "hook-1".to_string(),
            bot_id: "scout".to_string(),
            interval_secs: 60,
            cron_expr: None,
            prompt: "Handle event".to_string(),
            enabled: true,
            consecutive_failures: 0,
            max_consecutive_failures: 3,
            auto_paused: false,
            last_run_utc: None,
            trigger: ScheduleTrigger::Webhook,
            webhook_secret_sha256: Some(digest),
            run_history: Vec::new(),
        };
        assert!(!sched.is_due(Utc::now()), "webhook routines must not fire on cron tick");
        assert!(sched.verify_webhook_secret(&secret));
        assert!(!sched.verify_webhook_secret("wrong-secret"));

        let scheduler = Scheduler::new();
        scheduler.add_schedule(sched).unwrap();
        for i in 0..(MAX_SCHEDULE_RUN_HISTORY + 5) {
            scheduler
                .record_run_entry(
                    "hook-1",
                    ScheduleRunEntry {
                        ran_at_utc: Utc::now(),
                        trigger: "webhook".to_string(),
                        status: "succeeded".to_string(),
                        summary: format!("run {i}"),
                    },
                )
                .unwrap();
        }
        let saved = scheduler.get_schedule("hook-1").unwrap().unwrap();
        assert_eq!(saved.run_history.len(), MAX_SCHEDULE_RUN_HISTORY);
        assert_eq!(saved.run_history.first().unwrap().summary, "run 5");
    }

    #[test]
    fn add_schedule_rejects_non_empty_cron_expr() {
        let scheduler = Scheduler::new();
        let sched = BotSchedule {
            id: "bad-cron".to_string(),
            bot_id: "bot-1".to_string(),
            interval_secs: 60,
            cron_expr: Some("0 * * * *".to_string()),
            prompt: "ping".to_string(),
            enabled: true,
            consecutive_failures: 0,
            max_consecutive_failures: 3,
            auto_paused: false,
            last_run_utc: None,
            trigger: ScheduleTrigger::Cron,
            webhook_secret_sha256: None,
            run_history: Vec::new(),
        };
        let err = scheduler.add_schedule(sched).unwrap_err();
        assert!(
            err.to_string().contains("cron_expr is not yet supported"),
            "unexpected error: {err}"
        );
    }

    #[test]
    fn legacy_persisted_cron_expr_loads_without_failing() {
        let tmp = tempfile::tempdir().unwrap();
        let path = tmp.path().join("schedules.json");
        let legacy = PersistedSchedules {
            schema_version: SCHEDULES_SCHEMA_VERSION,
            saved_at: Utc::now(),
            schedules: vec![BotSchedule {
                id: "legacy-cron".to_string(),
                bot_id: "bot-1".to_string(),
                interval_secs: 120,
                cron_expr: Some("*/2 * * * *".to_string()),
                prompt: "legacy".to_string(),
                enabled: true,
                consecutive_failures: 0,
                max_consecutive_failures: 3,
                auto_paused: false,
                last_run_utc: None,
                trigger: ScheduleTrigger::Cron,
                webhook_secret_sha256: None,
                run_history: Vec::new(),
            }],
        };
        fs::write(&path, serde_json::to_vec_pretty(&legacy).unwrap()).unwrap();

        let scheduler = Scheduler::new();
        let loaded = scheduler.set_persist_path(path).unwrap();
        assert_eq!(loaded, 1);
        assert!(scheduler.get_schedule("legacy-cron").unwrap().is_some());
    }

    #[test]
    fn duration_until_next_due_respects_cap_and_remaining_time() {
        let scheduler = Scheduler::new();
        let now = Utc::now();
        let cap = std::time::Duration::from_secs(30);

        // No schedules -> returns cap.
        assert_eq!(scheduler.duration_until_next_due(now, cap), cap);

        // Schedule due in 12s -> returns 12s (< cap).
        let sched = BotSchedule {
            id: "soon".to_string(),
            bot_id: "bot-1".to_string(),
            interval_secs: 60,
            cron_expr: None,
            prompt: "ping".to_string(),
            enabled: true,
            consecutive_failures: 0,
            max_consecutive_failures: 3,
            auto_paused: false,
            last_run_utc: Some(now - chrono::Duration::seconds(48)),
            trigger: ScheduleTrigger::Cron,
            webhook_secret_sha256: None,
            run_history: Vec::new(),
        };
        scheduler.add_schedule(sched).unwrap();
        assert_eq!(
            scheduler.duration_until_next_due(now, cap),
            std::time::Duration::from_secs(12)
        );
    }

    #[test]
    fn add_schedule_rejects_oversized_interval_secs() {
        let scheduler = Scheduler::new();
        let sched = BotSchedule {
            id: "huge-interval".to_string(),
            bot_id: "bot-1".to_string(),
            interval_secs: (i64::MAX as u64) + 1,
            cron_expr: None,
            prompt: "ping".to_string(),
            enabled: true,
            consecutive_failures: 0,
            max_consecutive_failures: 3,
            auto_paused: false,
            last_run_utc: None,
            trigger: ScheduleTrigger::Cron,
            webhook_secret_sha256: None,
            run_history: Vec::new(),
        };
        let err = scheduler.add_schedule(sched).unwrap_err();
        assert!(
            err.to_string().contains("interval_secs must be <="),
            "unexpected error: {err}"
        );
    }

    #[test]
    fn already_due_schedule_reports_zero_wait_until_due() {
        let scheduler = Scheduler::new();
        let now = Utc::now();
        let cap = std::time::Duration::from_secs(30);
        let sched = BotSchedule {
            id: "due-now".to_string(),
            bot_id: "bot-1".to_string(),
            interval_secs: 3600,
            cron_expr: None,
            prompt: "run immediately".to_string(),
            enabled: true,
            consecutive_failures: 0,
            max_consecutive_failures: 3,
            auto_paused: false,
            last_run_utc: None,
            trigger: ScheduleTrigger::Cron,
            webhook_secret_sha256: None,
            run_history: Vec::new(),
        };
        assert!(sched.is_due(now));
        scheduler.add_schedule(sched).unwrap();
        assert_eq!(
            scheduler.duration_until_next_due(now, cap),
            std::time::Duration::ZERO
        );
    }
}
