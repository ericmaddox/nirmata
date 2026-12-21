//! Shared Team Room transcript, atomic persistence, and deterministic `@mention` routing.
//!
//! Explicit `@bot_id` mentions bypass the Lead LLM completely and dispatch straight to the
//! named worker(s), eliminating small-model tool-selection shortcuts while keeping full
//! per-bot sandboxing, approval gates, and audit tape logging intact.

use std::collections::HashSet;
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::{Arc, RwLock};
use std::time::{SystemTime, UNIX_EPOCH};

use nirmata_core::BotRole;
use serde::{Deserialize, Serialize};
use uuid::Uuid;

use crate::agent_loop::{run_bot_turn, TurnResult};
use crate::error::DaemonError;
use crate::state::{DaemonEvent, DaemonState};

/// Schema version for `<bots_dir>/.nirmata/team_session.json`.
pub const TEAM_SESSION_SCHEMA_VERSION: u32 = 1;

/// Relative path under `bots_dir` where the Team Room transcript is stored.
pub const TEAM_SESSION_REL_PATH: &str = ".nirmata/team_session.json";

/// Maximum retained Team Room messages (oldest trimmed on write).
pub const MAX_TEAM_MESSAGES: usize = 500;

/// Maximum simultaneous in-flight Team Room turns (excess requests fail closed with 429).
pub const MAX_CONCURRENT_TEAM_TURNS: usize = 2;

/// A single message rendered inside the shared Team Room transcript.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct TeamRoomMessage {
    /// Unique identifier for this message.
    pub id: String,
    /// Sender ID (`"user"` or a `bot_id`).
    pub sender: String,
    /// Human-readable sender name (`"You"` or bot display name).
    pub sender_name: String,
    /// Role: `"user"` | `"assistant"` | `"error"`.
    pub role: String,
    /// Plain-text or markdown message content.
    pub content: String,
    /// Bot IDs targeted by this user message (empty on bot/system replies).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub targets: Vec<String>,
    /// UNIX epoch timestamp in milliseconds.
    pub timestamp_ms: u64,
    /// Pending approval token ID if a routed bot paused awaiting human approval.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub approval_token: Option<String>,
    /// Optional bot ID whose session holds the underlying evidence/tool cards.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub evidence_bot_id: Option<String>,
}

/// On-disk Team Room session envelope.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PersistedTeamSession {
    /// Envelope schema version (fails closed if newer than supported).
    #[serde(default = "default_team_schema_version")]
    pub schema_version: u32,
    /// Ordered Team Room messages.
    #[serde(default)]
    pub messages: Vec<TeamRoomMessage>,
}

fn default_team_schema_version() -> u32 {
    TEAM_SESSION_SCHEMA_VERSION
}

impl Default for PersistedTeamSession {
    fn default() -> Self {
        Self {
            schema_version: TEAM_SESSION_SCHEMA_VERSION,
            messages: Vec::new(),
        }
    }
}

/// Thread-safe Team Room message store with optional atomic JSON persistence.
#[derive(Debug)]
pub struct TeamRoomStore {
    messages: RwLock<Vec<TeamRoomMessage>>,
    persist_path: RwLock<Option<PathBuf>>,
    turn_semaphore: Arc<tokio::sync::Semaphore>,
}

impl Default for TeamRoomStore {
    fn default() -> Self {
        Self::new()
    }
}

impl TeamRoomStore {
    /// Creates an empty in-memory [`TeamRoomStore`].
    #[must_use]
    pub fn new() -> Self {
        Self {
            messages: RwLock::new(Vec::new()),
            persist_path: RwLock::new(None),
            turn_semaphore: Arc::new(tokio::sync::Semaphore::new(MAX_CONCURRENT_TEAM_TURNS)),
        }
    }

    /// Attempts to acquire a concurrency permit for an in-flight Team Room turn.
    /// Fails closed with [`DaemonError::TooManyRequests`] when the cap is reached.
    pub fn try_acquire_turn_permit(&self) -> Result<tokio::sync::OwnedSemaphorePermit, DaemonError> {
        Arc::clone(&self.turn_semaphore)
            .try_acquire_owned()
            .map_err(|_| {
                DaemonError::TooManyRequests(format!(
                    "Team Room concurrency cap ({MAX_CONCURRENT_TEAM_TURNS} simultaneous turns) reached; wait for an active turn to finish"
                ))
            })
    }

    /// Attaches an on-disk persistence path and loads any existing valid session.
    pub fn set_persist_path(&self, path: PathBuf) -> Result<usize, DaemonError> {
        let loaded = load_team_session(&path)?;
        let count = loaded.len();
        if let Ok(mut msgs) = self.messages.write() {
            *msgs = loaded;
        }
        if let Ok(mut p) = self.persist_path.write() {
            *p = Some(path);
        }
        Ok(count)
    }

    /// Returns a cloned snapshot of all Team Room messages.
    #[must_use]
    pub fn messages(&self) -> Vec<TeamRoomMessage> {
        self.messages
            .read()
            .map(|g| g.clone())
            .unwrap_or_default()
    }

    /// Appends a message to the Team Room and persists atomically if configured.
    pub fn append(&self, msg: TeamRoomMessage) -> Result<TeamRoomMessage, DaemonError> {
        let snapshot = {
            let mut guard = self
                .messages
                .write()
                .map_err(|_| DaemonError::Internal("team room lock poisoned".to_string()))?;
            guard.push(msg.clone());
            if guard.len() > MAX_TEAM_MESSAGES {
                let overflow = guard.len() - MAX_TEAM_MESSAGES;
                guard.drain(0..overflow);
            }
            guard.clone()
        };
        self.persist_snapshot(&snapshot)?;
        Ok(msg)
    }

    /// Clears all Team Room messages and persists the empty state if configured.
    pub fn reset(&self) -> Result<(), DaemonError> {
        if let Ok(mut guard) = self.messages.write() {
            guard.clear();
        }
        self.persist_snapshot(&[])
    }

    fn persist_snapshot(&self, messages: &[TeamRoomMessage]) -> Result<(), DaemonError> {
        let Some(path) = self.persist_path.read().ok().and_then(|g| g.clone()) else {
            return Ok(());
        };
        save_team_session_atomic(&path, messages)
    }
}

/// Resolves the canonical Team Room session file path for `bots_dir`.
#[must_use]
pub fn team_session_path(bots_dir: &Path) -> PathBuf {
    bots_dir.join(TEAM_SESSION_REL_PATH)
}

fn load_team_session(path: &Path) -> Result<Vec<TeamRoomMessage>, DaemonError> {
    if !path.exists() {
        return Ok(Vec::new());
    }
    let raw = fs::read_to_string(path)?;
    let parsed: PersistedTeamSession = match serde_json::from_str(&raw) {
        Ok(p) => p,
        Err(err) => {
            tracing::warn!(
                path = %path.display(),
                error = %err,
                "corrupt team_session.json recovered with empty history"
            );
            return Ok(Vec::new());
        }
    };
    if parsed.schema_version > TEAM_SESSION_SCHEMA_VERSION {
        return Err(DaemonError::InvalidRequest(format!(
            "unsupported team_session.json schema_version {} (max supported: {})",
            parsed.schema_version, TEAM_SESSION_SCHEMA_VERSION
        )));
    }
    Ok(parsed.messages)
}

fn save_team_session_atomic(path: &Path, messages: &[TeamRoomMessage]) -> Result<(), DaemonError> {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent)?;
    }
    // Never persist plaintext approval tokens to team_session.json; live approvals
    // remain resolvable via DaemonState's in-memory pending approval store.
    let sanitized: Vec<TeamRoomMessage> = messages
        .iter()
        .cloned()
        .map(|mut m| {
            m.approval_token = None;
            m
        })
        .collect();
    let envelope = PersistedTeamSession {
        schema_version: TEAM_SESSION_SCHEMA_VERSION,
        messages: sanitized,
    };
    let json = serde_json::to_string_pretty(&envelope)
        .map_err(|e| DaemonError::Internal(format!("failed to serialize team session: {e}")))?;
    let tmp_path = path.with_extension(format!("json.tmp.{}", Uuid::new_v4().simple()));
    fs::write(&tmp_path, json)?;
    fs::rename(&tmp_path, path)?;
    Ok(())
}

/// Extracts unique, lowercased `@bot_id` mentions from `input` and returns
/// `(mentions, cleaned_prompt)`.
///
/// Email-like addresses (where `@` is immediately preceded by an ASCII alphanumeric
/// character, e.g. `user@example.com`) are ignored.
#[must_use]
pub fn parse_mentions(input: &str) -> (Vec<String>, String) {
    let mut mentions = Vec::new();
    let mut seen = HashSet::new();
    let chars: Vec<(usize, char)> = input.char_indices().collect();

    let mut i = 0;
    while i < chars.len() {
        let (_, ch) = chars[i];
        if ch == '@' {
            let preceded_by_ident = i > 0 && chars[i - 1].1.is_ascii_alphanumeric();
            if !preceded_by_ident && i + 1 < chars.len() && chars[i + 1].1.is_ascii_alphanumeric() {
                let mut j = i + 1;
                while j < chars.len()
                    && (chars[j].1.is_ascii_alphanumeric()
                        || chars[j].1 == '_'
                        || chars[j].1 == '-')
                {
                    j += 1;
                }
                let start = chars[i + 1].0;
                let end = if j < chars.len() {
                    chars[j].0
                } else {
                    input.len()
                };
                let id = input[start..end].to_ascii_lowercase();
                if seen.insert(id.clone()) {
                    mentions.push(id);
                }
                i = j;
                continue;
            }
        }
        i += 1;
    }

    if mentions.is_empty() {
        return (mentions, input.trim().to_string());
    }

    // Strip leading @mentions (and trailing punctuation like ":" or ",") so the worker
    // receives a clean assignment, e.g. "@forge: list files" -> "list files".
    let mut rest = input.trim();
    loop {
        if let Some(after_at) = rest.strip_prefix('@') {
            let token_len = after_at
                .chars()
                .take_while(|c| c.is_ascii_alphanumeric() || *c == '_' || *c == '-')
                .map(char::len_utf8)
                .sum::<usize>();
            if token_len == 0 {
                break;
            }
            let after_token = after_at[token_len..].trim_start();
            let after_punct = after_token
                .strip_prefix(':')
                .or_else(|| after_token.strip_prefix(','))
                .unwrap_or(after_token)
                .trim_start();
            rest = after_punct;
            continue;
        }
        break;
    }

    let cleaned = if rest.is_empty() {
        input.trim().to_string()
    } else {
        rest.to_string()
    };

    (mentions, cleaned)
}

fn now_epoch_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0)
}

/// Dispatches a message posted in the shared Team Room.
///
/// - Explicit `@bot_id` mentions validate against loaded bots and dispatch **directly**
///   to those bot(s) sequentially (skipping the Lead LLM).
/// - Unknown `@bot_id` mentions return an explicit error listing available bots.
/// - Messages without `@mentions` route to the Lead bot (or first loaded bot).
pub async fn run_team_chat(
    state: Arc<DaemonState>,
    raw_message: &str,
) -> Result<Vec<TeamRoomMessage>, DaemonError> {
    let trimmed = raw_message.trim();
    if trimmed.is_empty() {
        return Err(DaemonError::InvalidRequest(
            "message must not be empty".to_string(),
        ));
    }

    let _turn_permit = state.team_room.try_acquire_turn_permit()?;

    let (available_ids, bot_names, default_bot) = {
        let guard = state
            .bots
            .read()
            .map_err(|_| DaemonError::Internal("bots lock poisoned".to_string()))?;
        let mut ids: Vec<String> = guard.keys().cloned().collect();
        ids.sort();
        let mut names = std::collections::HashMap::with_capacity(guard.len());
        let mut lead_ids: Vec<String> = Vec::new();
        for id in &ids {
            if let Some(arc) = guard.get(id) {
                if let Ok(bot) = arc.lock() {
                    names.insert(id.clone(), bot.folder.config.bot.name.clone());
                    if bot.folder.config.bot.role == BotRole::Lead {
                        lead_ids.push(id.clone());
                    }
                }
            }
        }
        // Deterministic Lead selection: prefer "coordinator" if it is a Lead, otherwise
        // the lexicographically first Lead bot ID, otherwise the lexicographically first bot ID.
        let default = if lead_ids.iter().any(|id| id == "coordinator") {
            Some("coordinator".to_string())
        } else {
            lead_ids.first().cloned().or_else(|| ids.first().cloned())
        };
        (ids, names, default)
    };

    let (mentions, cleaned_prompt) = parse_mentions(trimmed);
    let user_msg = state.team_room.append(TeamRoomMessage {
        id: Uuid::new_v4().to_string(),
        sender: "user".to_string(),
        sender_name: "You".to_string(),
        role: "user".to_string(),
        content: trimmed.to_string(),
        targets: mentions.clone(),
        timestamp_ms: now_epoch_ms(),
        approval_token: None,
        evidence_bot_id: None,
    })?;
    state.emit(DaemonEvent::TeamMessageAdded {
        message: user_msg.clone(),
    });

    let mut emitted = vec![user_msg];

    let targets: Vec<String> = if !mentions.is_empty() {
        let unknown: Vec<String> = mentions
            .iter()
            .filter(|m| !available_ids.iter().any(|id| id == *m))
            .map(|m| format!("@{m}"))
            .collect();
        if !unknown.is_empty() {
            let err_text = if available_ids.is_empty() {
                format!(
                    "Unknown bot(s): {}. No bots are currently loaded.",
                    unknown.join(", ")
                )
            } else {
                format!(
                    "Unknown bot(s): {}. Available bots: {}.",
                    unknown.join(", "),
                    available_ids.join(", ")
                )
            };
            let err_msg = state.team_room.append(TeamRoomMessage {
                id: Uuid::new_v4().to_string(),
                sender: "system".to_string(),
                sender_name: "System".to_string(),
                role: "error".to_string(),
                content: err_text,
                targets: Vec::new(),
                timestamp_ms: now_epoch_ms(),
                approval_token: None,
                evidence_bot_id: None,
            })?;
            state.emit(DaemonEvent::TeamMessageAdded {
                message: err_msg.clone(),
            });
            emitted.push(err_msg);
            return Ok(emitted);
        }
        mentions
    } else if let Some(lead) = default_bot {
        vec![lead]
    } else {
        let err_msg = state.team_room.append(TeamRoomMessage {
            id: Uuid::new_v4().to_string(),
            sender: "system".to_string(),
            sender_name: "System".to_string(),
            role: "error".to_string(),
            content: "No bots are currently loaded.".to_string(),
            targets: Vec::new(),
            timestamp_ms: now_epoch_ms(),
            approval_token: None,
            evidence_bot_id: None,
        })?;
        state.emit(DaemonEvent::TeamMessageAdded {
            message: err_msg.clone(),
        });
        emitted.push(err_msg);
        return Ok(emitted);
    };

    for target_id in targets {
        let display_name = bot_names
            .get(&target_id)
            .cloned()
            .unwrap_or_else(|| target_id.clone());
        let turn_res = run_bot_turn(Arc::clone(&state), &target_id, &cleaned_prompt).await;
        let reply_msg = match turn_res {
            Ok(TurnResult::Completed { reply, .. }) => TeamRoomMessage {
                id: Uuid::new_v4().to_string(),
                sender: target_id.clone(),
                sender_name: display_name,
                role: "assistant".to_string(),
                content: reply,
                targets: Vec::new(),
                timestamp_ms: now_epoch_ms(),
                approval_token: None,
                evidence_bot_id: Some(target_id),
            },
            Ok(TurnResult::WaitingApproval {
                token_id,
                tool_name,
                reason,
            }) => TeamRoomMessage {
                id: Uuid::new_v4().to_string(),
                sender: target_id.clone(),
                sender_name: display_name,
                role: "assistant".to_string(),
                content: format!(
                    "Paused awaiting approval for '{tool_name}': {reason}"
                ),
                targets: Vec::new(),
                timestamp_ms: now_epoch_ms(),
                approval_token: Some(token_id),
                evidence_bot_id: Some(target_id),
            },
            Ok(TurnResult::Halted { reason, .. }) => TeamRoomMessage {
                id: Uuid::new_v4().to_string(),
                sender: target_id.clone(),
                sender_name: display_name,
                role: "error".to_string(),
                content: reason,
                targets: Vec::new(),
                timestamp_ms: now_epoch_ms(),
                approval_token: None,
                evidence_bot_id: Some(target_id),
            },
            Err(err) => TeamRoomMessage {
                id: Uuid::new_v4().to_string(),
                sender: target_id.clone(),
                sender_name: display_name,
                role: "error".to_string(),
                content: err.to_string(),
                targets: Vec::new(),
                timestamp_ms: now_epoch_ms(),
                approval_token: None,
                evidence_bot_id: Some(target_id),
            },
        };
        let stored = state.team_room.append(reply_msg)?;
        state.emit(DaemonEvent::TeamMessageAdded {
            message: stored.clone(),
        });
        emitted.push(stored);
    }

    Ok(emitted)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_mentions_extracts_unique_ids_and_ignores_emails() {
        assert_eq!(
            parse_mentions("@forge list files in your workspace"),
            (
                vec!["forge".to_string()],
                "list files in your workspace".to_string()
            )
        );
        assert_eq!(
            parse_mentions("@Scout, @forge: check status and @scout"),
            (
                vec!["scout".to_string(), "forge".to_string()],
                "check status and @scout".to_string()
            )
        );
        assert_eq!(
            parse_mentions("email alice@example.com please"),
            (Vec::new(), "email alice@example.com please".to_string())
        );
        assert_eq!(
            parse_mentions("just ask coordinator"),
            (Vec::new(), "just ask coordinator".to_string())
        );
    }

    #[test]
    fn team_room_store_persists_and_resets_atomically() {
        let tmp = tempfile::tempdir().unwrap();
        let path = team_session_path(tmp.path());
        let store = TeamRoomStore::new();
        assert_eq!(store.set_persist_path(path.clone()).unwrap(), 0);

        store
            .append(TeamRoomMessage {
                id: "m1".to_string(),
                sender: "user".to_string(),
                sender_name: "You".to_string(),
                role: "user".to_string(),
                content: "@forge hi".to_string(),
                targets: vec!["forge".to_string()],
                timestamp_ms: 1,
                approval_token: None,
                evidence_bot_id: None,
            })
            .unwrap();

        let reloaded = TeamRoomStore::new();
        assert_eq!(reloaded.set_persist_path(path.clone()).unwrap(), 1);
        assert_eq!(reloaded.messages()[0].content, "@forge hi");

        reloaded.reset().unwrap();
        assert!(reloaded.messages().is_empty());

        let reloaded2 = TeamRoomStore::new();
        assert_eq!(reloaded2.set_persist_path(path).unwrap(), 0);
    }
}
