//! Atomic per-bot chat session persistence (`<bot_dir>/memory/session.json`).
//!
//! Saves active conversation messages, inline tool cards, workbench state,
//! loaded progressive skills, and fail-closed [`TaintState`] across daemon and
//! desktop app restarts while keeping `Reset` as an explicit, clean wipe.

use std::collections::BTreeSet;
use std::fs;
use std::path::{Path, PathBuf};

use chrono::{DateTime, Utc};
use nirmata_core::tape::redact_secrets;
use nirmata_core::TaintState;
use nirmata_model::ChatMessage;
use serde::{Deserialize, Serialize};
use tracing::warn;

use crate::error::DaemonError;
use crate::state::{ApprovalMode, ToolCard, WorkbenchState};

/// Current on-disk schema version for `memory/session.json`.
pub const SESSION_SCHEMA_VERSION: u32 = 1;

/// Maximum base64 screenshot payload size persisted in `session.json` (2 MiB).
const MAX_PERSISTED_SCREENSHOT_BYTES: usize = 2 * 1024 * 1024;

/// Filename inside `<bot_dir>/memory/`.
pub const SESSION_FILENAME: &str = "session.json";

/// Serializable snapshot of a bot's active session state.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PersistedBotSession {
    /// On-disk schema version.
    pub schema_version: u32,
    /// UTC timestamp when this session snapshot was saved.
    pub saved_at: DateTime<Utc>,
    /// Whether the bot was waiting for a human tool approval when saved.
    #[serde(default)]
    pub was_waiting_approval: bool,
    /// Conversation transcript.
    #[serde(default)]
    pub messages: Vec<ChatMessage>,
    /// Inline tool cards rendered in the chat transcript.
    #[serde(default)]
    pub tool_cards: Vec<ToolCard>,
    /// Workbench state (diffs, terminal lines, token counters, prompt layers).
    pub workbench: WorkbenchState,
    /// Progressive skills loaded via `load_skill` in this session.
    #[serde(default)]
    pub loaded_skills: BTreeSet<String>,
    /// Fail-closed external data taint state (preserved across restarts).
    #[serde(default)]
    pub taint_state: TaintState,
    /// Number of daily actions counted in this session.
    #[serde(default)]
    pub daily_actions: u32,
    /// Interactive approval mode (`ask` default, `auto`, or `turbo`).
    #[serde(default)]
    pub approval_mode: ApprovalMode,
    /// Exact per-bot always-allow rules (exact tool name or `host:<hostname>`).
    #[serde(default)]
    pub allow_rules: Vec<String>,
    /// Exact per-bot hard block rules (exact tool name or `host:<hostname>`). Overrides even Turbo.
    #[serde(default)]
    pub block_rules: Vec<String>,
    /// Allow rules explicitly deleted via API (suppresses resurrection from `bot.toml` on restart).
    #[serde(default)]
    pub revoked_allow_rules: Vec<String>,
    /// Block rules explicitly deleted via API (suppresses resurrection from `bot.toml` on restart).
    #[serde(default)]
    pub revoked_block_rules: Vec<String>,
    /// Memory isolation scope (`isolated` default or opt-in `shared`).
    #[serde(default)]
    pub memory_scope: crate::team_memory::MemoryScope,
}

/// Returns the canonical path to `<memory_dir>/session.json`.
#[must_use]
pub fn session_file_path(memory_dir: &Path) -> PathBuf {
    memory_dir.join(SESSION_FILENAME)
}

/// Atomically writes `session` to `<memory_dir>/session.json` after scrubbing
/// any registered `secrets` and capping oversized screenshot blobs.
pub fn save_session_atomic(
    memory_dir: &Path,
    session: &PersistedBotSession,
    secrets: &[&str],
) -> Result<(), DaemonError> {
    fs::create_dir_all(memory_dir)?;

    let mut sanitized = session.clone();
    if sanitized
        .workbench
        .browser_screenshot_b64
        .as_ref()
        .is_some_and(|s| s.len() > MAX_PERSISTED_SCREENSHOT_BYTES)
    {
        sanitized.workbench.browser_screenshot_b64 = None;
    }

    let value = serde_json::to_value(&sanitized).map_err(|e| {
        DaemonError::Internal(format!("failed to serialize session snapshot: {e}"))
    })?;
    let value = if secrets.is_empty() {
        value
    } else {
        redact_secrets(value, secrets).0
    };

    let bytes = serde_json::to_vec_pretty(&value).map_err(|e| {
        DaemonError::Internal(format!("failed to encode session snapshot JSON: {e}"))
    })?;

    let target = session_file_path(memory_dir);
    let tmp = memory_dir.join(format!("{SESSION_FILENAME}.tmp"));

    fs::write(&tmp, &bytes)?;
    fs::rename(&tmp, &target)?;
    Ok(())
}

/// Loads `<memory_dir>/session.json` if it exists.
///
/// Missing files return `Ok(None)`. Corrupt or unreadable JSON logs a warning
/// and returns `Ok(None)` so a damaged session file never blocks daemon startup.
pub fn load_session(memory_dir: &Path) -> Result<Option<PersistedBotSession>, DaemonError> {
    let path = session_file_path(memory_dir);
    if !path.exists() {
        return Ok(None);
    }

    let raw = match fs::read_to_string(&path) {
        Ok(s) => s,
        Err(err) => {
            warn!(
                path = %path.display(),
                error = %err,
                "failed to read persisted session file; starting fresh session"
            );
            return Ok(None);
        }
    };

    match serde_json::from_str::<PersistedBotSession>(&raw) {
        Ok(mut session) => {
            if session.schema_version > SESSION_SCHEMA_VERSION {
                return Err(DaemonError::InvalidRequest(format!(
                    "unsupported session.json schema_version {} (supported: <= {SESSION_SCHEMA_VERSION}); refusing to overwrite newer session",
                    session.schema_version
                )));
            }
            if session.schema_version == 0 {
                let _ = nirmata_core::backup_file_before_migrate(&path);
                session.schema_version = SESSION_SCHEMA_VERSION;
            }
            if session.was_waiting_approval {
                session.messages.push(ChatMessage::system(
                    "Daemon restarted while a tool approval was pending; please re-issue or continue if you still want to run it.",
                ));
                session.was_waiting_approval = false;
            }
            Ok(Some(session))
        }
        Err(err) => {
            warn!(
                path = %path.display(),
                error = %err,
                "corrupt persisted session file; starting fresh session"
            );
            Ok(None)
        }
    }
}

/// Removes `<memory_dir>/session.json` (and any leftover `.tmp` file) if present.
pub fn delete_session(memory_dir: &Path) -> Result<(), DaemonError> {
    let target = session_file_path(memory_dir);
    if target.exists() {
        fs::remove_file(&target)?;
    }
    let tmp = memory_dir.join(format!("{SESSION_FILENAME}.tmp"));
    if tmp.exists() {
        let _ = fs::remove_file(&tmp);
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use nirmata_core::RiskClass;
    use serde_json::json;
    use tempfile::TempDir;

    fn sample_session() -> PersistedBotSession {
        let mut taint = TaintState::Clean;
        taint.mark_tainted("web_fetch", "https://docs.rs/serde");
        let mut loaded = BTreeSet::new();
        loaded.insert("rust-engineering".to_string());

        PersistedBotSession {
            schema_version: SESSION_SCHEMA_VERSION,
            saved_at: Utc::now(),
            was_waiting_approval: false,
            messages: vec![
                ChatMessage::user("hello forge"),
                ChatMessage::assistant("hi operator"),
            ],
            tool_cards: vec![ToolCard {
                id: "card-1".to_string(),
                tool_name: "file_read".to_string(),
                args: json!({"path": "README.md"}),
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
            }],
            workbench: WorkbenchState::new(131_072),
            loaded_skills: loaded,
            taint_state: taint,
            daily_actions: 4,
            approval_mode: ApprovalMode::Ask,
            allow_rules: Vec::new(),
            block_rules: Vec::new(),
            revoked_allow_rules: Vec::new(),
            revoked_block_rules: Vec::new(),
            memory_scope: crate::team_memory::MemoryScope::Isolated,
        }
    }

    #[test]
    fn round_trip_preserves_messages_tool_cards_skills_and_taint() {
        let dir = TempDir::new().unwrap();
        let session = sample_session();

        save_session_atomic(dir.path(), &session, &[]).unwrap();
        assert!(!dir.path().join("session.json.tmp").exists());

        let loaded = load_session(dir.path()).unwrap().expect("session present");
        assert_eq!(loaded.schema_version, SESSION_SCHEMA_VERSION);
        assert_eq!(loaded.messages.len(), 2);
        assert_eq!(loaded.messages[0].content.as_deref(), Some("hello forge"));
        assert_eq!(loaded.tool_cards.len(), 1);
        assert!(loaded.loaded_skills.contains("rust-engineering"));
        assert!(loaded.taint_state.is_tainted());
        assert_eq!(loaded.daily_actions, 4);

        delete_session(dir.path()).unwrap();
        assert!(load_session(dir.path()).unwrap().is_none());
    }

    #[test]
    fn save_redacts_secrets_and_waiting_approval_appends_restart_notice() {
        let dir = TempDir::new().unwrap();
        let mut session = sample_session();
        session.was_waiting_approval = true;
        session
            .messages
            .push(ChatMessage::user("token is sk-super-secret-value-123"));

        save_session_atomic(dir.path(), &session, &["sk-super-secret-value-123"]).unwrap();

        let raw = fs::read_to_string(session_file_path(dir.path())).unwrap();
        assert!(!raw.contains("sk-super-secret-value-123"));
        assert!(raw.contains("[REDACTED]"));

        let loaded = load_session(dir.path()).unwrap().expect("session present");
        assert!(!loaded.was_waiting_approval);
        let last_msg = loaded.messages.last().unwrap();
        assert!(last_msg
            .content
            .as_deref()
            .unwrap_or_default()
            .contains("Daemon restarted while a tool approval was pending"));
    }

    #[test]
    fn corrupt_session_file_recovers_safely_without_error() {
        let dir = TempDir::new().unwrap();
        fs::write(session_file_path(dir.path()), "{not valid json").unwrap();
        let loaded = load_session(dir.path()).unwrap();
        assert!(loaded.is_none());
    }
}
