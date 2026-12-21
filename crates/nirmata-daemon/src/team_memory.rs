//! Opt-in Shared Team Memory store (`<bots_dir>/.nirmata/team_memory.json`).
//!
//! By default every bot runs with [`MemoryScope::Isolated`] and never recalls team memory.
//! Bots explicitly toggled to [`MemoryScope::Shared`] may recall attributed entries tagged
//! as untrusted context — **memory is context, not permission** and never grants tool rights
//! or bypasses approval gates.

use std::fs;
use std::path::{Path, PathBuf};
use std::sync::RwLock;
use std::time::{SystemTime, UNIX_EPOCH};

use serde::{Deserialize, Serialize};
use uuid::Uuid;

use crate::error::DaemonError;

/// Schema version for `<bots_dir>/.nirmata/team_memory.json`.
pub const TEAM_MEMORY_SCHEMA_VERSION: u32 = 1;

/// Relative path under `bots_dir` where shared team memories are stored.
pub const TEAM_MEMORY_REL_PATH: &str = ".nirmata/team_memory.json";

/// Maximum retained shared team memory entries.
pub const MAX_TEAM_MEMORY_ENTRIES: usize = 200;

/// Maximum UTF-8 byte length of a single shared team memory entry (4 KiB).
/// Oversized writes are rejected fail-closed rather than silently truncated.
pub const MAX_TEAM_MEMORY_ENTRY_BYTES: usize = 4096;

/// Validates a `source_bot` attribution identifier (empty defaults to `"operator"`).
pub fn validate_source_bot(raw: &str) -> Result<String, DaemonError> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Ok("operator".to_string());
    }
    if trimmed.len() > 64
        || !trimmed
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_')
    {
        return Err(DaemonError::InvalidRequest(format!(
            "invalid source_bot '{trimmed}': must be 1..=64 ASCII alphanumeric, '-', or '_' characters"
        )));
    }
    Ok(trimmed.to_string())
}

/// Per-bot memory isolation scope.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum MemoryScope {
    /// Strict per-bot memory isolation (default). Never recalls shared team memories.
    #[default]
    Isolated,
    /// Opt-in: recalls attributed shared team memories as untrusted context.
    Shared,
}

/// A single attributed entry inside the opt-in shared team memory pool.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct TeamMemoryEntry {
    /// Unique identifier for this memory entry.
    pub id: String,
    /// Bot or operator that contributed this memory.
    pub source_bot: String,
    /// Memory content (always treated as untrusted context, never permission).
    pub content: String,
    /// UNIX epoch timestamp in milliseconds.
    pub created_at_ms: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct PersistedTeamMemory {
    #[serde(default = "default_team_memory_schema")]
    schema_version: u32,
    #[serde(default)]
    entries: Vec<TeamMemoryEntry>,
}

fn default_team_memory_schema() -> u32 {
    TEAM_MEMORY_SCHEMA_VERSION
}

/// Thread-safe opt-in shared team memory store with atomic JSON persistence.
#[derive(Debug, Default)]
pub struct TeamMemoryStore {
    entries: RwLock<Vec<TeamMemoryEntry>>,
    persist_path: RwLock<Option<PathBuf>>,
}

impl TeamMemoryStore {
    /// Creates an empty in-memory [`TeamMemoryStore`].
    #[must_use]
    pub fn new() -> Self {
        Self {
            entries: RwLock::new(Vec::new()),
            persist_path: RwLock::new(None),
        }
    }

    /// Attaches `<bots_dir>/.nirmata/team_memory.json` and loads existing entries.
    pub fn set_persist_path(&self, path: PathBuf) -> Result<usize, DaemonError> {
        let loaded = load_team_memory(&path)?;
        let count = loaded.len();
        if let Ok(mut guard) = self.entries.write() {
            *guard = loaded;
        }
        if let Ok(mut p) = self.persist_path.write() {
            *p = Some(path);
        }
        Ok(count)
    }

    /// Returns all shared team memory entries (oldest first).
    #[must_use]
    pub fn list(&self) -> Vec<TeamMemoryEntry> {
        self.entries
            .read()
            .map(|g| g.clone())
            .unwrap_or_default()
    }

    /// Returns up to `limit` most recent entries matching `scope == MemoryScope::Shared`.
    /// Always returns empty for [`MemoryScope::Isolated`].
    #[must_use]
    pub fn recall_for_scope(&self, scope: MemoryScope, limit: usize) -> Vec<TeamMemoryEntry> {
        if scope != MemoryScope::Shared || limit == 0 {
            return Vec::new();
        }
        let entries = self.list();
        entries.into_iter().rev().take(limit).collect()
    }

    /// Adds a new attributed entry and persists atomically under the write lock
    /// so concurrent writers cannot race on snapshots.
    pub fn add(
        &self,
        source_bot: &str,
        content: &str,
    ) -> Result<TeamMemoryEntry, DaemonError> {
        let trimmed = content.trim();
        if trimmed.is_empty() {
            return Err(DaemonError::InvalidRequest(
                "team memory content must not be empty".to_string(),
            ));
        }
        if trimmed.len() > MAX_TEAM_MEMORY_ENTRY_BYTES {
            return Err(DaemonError::InvalidRequest(format!(
                "team memory entry exceeds maximum size of {MAX_TEAM_MEMORY_ENTRY_BYTES} bytes"
            )));
        }
        let validated_source = validate_source_bot(source_bot)?;
        let entry = TeamMemoryEntry {
            id: Uuid::new_v4().to_string(),
            source_bot: validated_source,
            content: trimmed.to_string(),
            created_at_ms: SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .map(|d| d.as_millis() as u64)
                .unwrap_or(0),
        };
        let mut guard = self
            .entries
            .write()
            .map_err(|_| DaemonError::Internal("team memory lock poisoned".to_string()))?;
        let mut next = guard.clone();
        next.push(entry.clone());
        if next.len() > MAX_TEAM_MEMORY_ENTRIES {
            let overflow = next.len() - MAX_TEAM_MEMORY_ENTRIES;
            next.drain(0..overflow);
        }
        self.persist_snapshot(&next)?;
        *guard = next;
        Ok(entry)
    }

    /// Deletes an entry by ID, returning `true` if removed.
    pub fn delete(&self, entry_id: &str) -> Result<bool, DaemonError> {
        let mut guard = self
            .entries
            .write()
            .map_err(|_| DaemonError::Internal("team memory lock poisoned".to_string()))?;
        let mut next = guard.clone();
        let before = next.len();
        next.retain(|e| e.id != entry_id);
        let removed = next.len() < before;
        if removed {
            self.persist_snapshot(&next)?;
            *guard = next;
        }
        Ok(removed)
    }

    fn persist_snapshot(&self, entries: &[TeamMemoryEntry]) -> Result<(), DaemonError> {
        let Some(path) = self.persist_path.read().ok().and_then(|g| g.clone()) else {
            return Ok(());
        };
        if let Some(parent) = path.parent() {
            fs::create_dir_all(parent)?;
        }
        let envelope = PersistedTeamMemory {
            schema_version: TEAM_MEMORY_SCHEMA_VERSION,
            entries: entries.to_vec(),
        };
        let json = serde_json::to_string_pretty(&envelope)
            .map_err(|e| DaemonError::Internal(format!("failed to serialize team memory: {e}")))?;
        let tmp_path = path.with_extension(format!("json.tmp.{}", Uuid::new_v4().simple()));
        fs::write(&tmp_path, json)?;
        fs::rename(&tmp_path, &path)?;
        Ok(())
    }
}

/// Resolves the canonical shared team memory file path for `bots_dir`.
#[must_use]
pub fn team_memory_path(bots_dir: &Path) -> PathBuf {
    bots_dir.join(TEAM_MEMORY_REL_PATH)
}

fn load_team_memory(path: &Path) -> Result<Vec<TeamMemoryEntry>, DaemonError> {
    if !path.exists() {
        return Ok(Vec::new());
    }
    let raw = match fs::read_to_string(path) {
        Ok(s) => s,
        Err(err) => {
            tracing::warn!(
                path = %path.display(),
                error = %err,
                "unreadable team_memory.json failed closed with empty entries"
            );
            return Ok(Vec::new());
        }
    };
    let parsed: PersistedTeamMemory = match serde_json::from_str(&raw) {
        Ok(p) => p,
        Err(err) => {
            tracing::warn!(
                path = %path.display(),
                error = %err,
                "corrupt team_memory.json recovered with empty entries"
            );
            return Ok(Vec::new());
        }
    };
    if parsed.schema_version > TEAM_MEMORY_SCHEMA_VERSION {
        return Err(DaemonError::InvalidRequest(format!(
            "unsupported team_memory.json schema_version {} (max supported: {})",
            parsed.schema_version, TEAM_MEMORY_SCHEMA_VERSION
        )));
    }
    Ok(parsed.entries)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn isolated_scope_never_recalls_and_shared_persists_attributed_entries() {
        let tmp = tempfile::tempdir().unwrap();
        let path = team_memory_path(tmp.path());
        let store = TeamMemoryStore::new();
        assert_eq!(store.set_persist_path(path.clone()).unwrap(), 0);

        let e1 = store.add("scout", "Project uses Rust 2021 edition.").unwrap();
        let _e2 = store.add("forge", "Target SSD is 245 GB.").unwrap();

        assert!(store.recall_for_scope(MemoryScope::Isolated, 3).is_empty());
        let recalled = store.recall_for_scope(MemoryScope::Shared, 3);
        assert_eq!(recalled.len(), 2);
        assert_eq!(recalled[0].source_bot, "forge");
        assert_eq!(recalled[1].source_bot, "scout");

        let reloaded = TeamMemoryStore::new();
        assert_eq!(reloaded.set_persist_path(path).unwrap(), 2);
        assert!(reloaded.delete(&e1.id).unwrap());
        assert_eq!(reloaded.list().len(), 1);
    }
}
