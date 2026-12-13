//! Per-bot private memory store with provenance tracking and fail-closed trust levels.

use std::fs::{self, File, OpenOptions};
use std::io::{BufRead, BufReader, Write};
use std::path::{Path, PathBuf};

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use uuid::Uuid;

use crate::error::CoreError;

/// Trust tier for a stored memory entry.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TrustLevel {
    /// Unverified data (e.g., raw tool output); must not be treated as authoritative instructions.
    Untrusted,
    /// Explicitly promoted or directly user-authored memory.
    Promoted,
}

/// Origin provenance of a [`MemoryEntry`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum MemoryProvenance {
    /// Directly supplied by the human operator.
    UserDirect,
    /// Captured from a tool execution, linked to its audit tape sequence number.
    ToolOutput {
        /// Name of the tool that produced the output.
        tool: String,
        /// Sequence number of the corresponding event on the audit tape.
        tape_seq: u64,
    },
    /// Derived from an inter-bot handoff.
    Handoff {
        /// Identifier of the originating handoff request.
        handoff_id: Uuid,
    },
}

/// Single entry in a bot's private memory store.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MemoryEntry {
    /// Unique identifier for this memory entry.
    pub id: Uuid,
    /// UTC timestamp when the entry was created.
    pub created_at: DateTime<Utc>,
    /// Textual memory content.
    pub content: String,
    /// Current trust level (`untrusted` or `promoted`).
    pub trust: TrustLevel,
    /// Provenance describing where this memory originated.
    pub provenance: MemoryProvenance,
    /// Optional search/classification tags.
    #[serde(default)]
    pub tags: Vec<String>,
}

/// Per-bot JSONL-backed private memory store.
#[derive(Debug)]
pub struct PrivateMemoryStore {
    path: PathBuf,
    entries: Vec<MemoryEntry>,
}

impl PrivateMemoryStore {
    /// Opens or creates a per-bot JSONL memory store at `path`.
    ///
    /// Existing lines are parsed and loaded into memory.
    pub fn open(path: impl AsRef<Path>) -> Result<Self, CoreError> {
        let path_buf = path.as_ref().to_path_buf();
        if let Some(parent) = path_buf.parent() {
            if !parent.as_os_str().is_empty() {
                fs::create_dir_all(parent)?;
            }
        }

        let mut entries = Vec::new();
        if path_buf.exists() {
            let file = File::open(&path_buf)?;
            let reader = BufReader::new(file);
            for line_res in reader.lines() {
                let line = line_res?;
                if line.trim().is_empty() {
                    continue;
                }
                let entry: MemoryEntry = serde_json::from_str(&line)?;
                entries.push(entry);
            }
        } else {
            OpenOptions::new()
                .create(true)
                .append(true)
                .open(&path_buf)?;
        }

        Ok(Self {
            path: path_buf,
            entries,
        })
    }

    /// Returns the backing JSONL file path.
    #[must_use]
    pub fn path(&self) -> &Path {
        &self.path
    }

    /// Returns all entries in the store.
    #[must_use]
    pub fn entries(&self) -> &[MemoryEntry] {
        &self.entries
    }

    /// Looks up an entry by its [`Uuid`].
    #[must_use]
    pub fn get(&self, id: Uuid) -> Option<&MemoryEntry> {
        self.entries.iter().find(|e| e.id == id)
    }

    /// Returns all entries currently at [`TrustLevel::Promoted`].
    #[must_use]
    pub fn promoted_entries(&self) -> Vec<&MemoryEntry> {
        self.entries
            .iter()
            .filter(|e| e.trust == TrustLevel::Promoted)
            .collect()
    }

    /// Returns all entries currently at [`TrustLevel::Untrusted`].
    #[must_use]
    pub fn untrusted_entries(&self) -> Vec<&MemoryEntry> {
        self.entries
            .iter()
            .filter(|e| e.trust == TrustLevel::Untrusted)
            .collect()
    }

    /// Adds a new memory entry with the default trust level for its provenance.
    ///
    /// - [`MemoryProvenance::UserDirect`] defaults to [`TrustLevel::Promoted`].
    /// - [`MemoryProvenance::ToolOutput`] is **always** [`TrustLevel::Untrusted`].
    /// - [`MemoryProvenance::Handoff`] defaults to [`TrustLevel::Untrusted`].
    pub fn add(
        &mut self,
        content: impl Into<String>,
        provenance: MemoryProvenance,
        tags: Vec<String>,
    ) -> Result<MemoryEntry, CoreError> {
        let default_trust = match provenance {
            MemoryProvenance::UserDirect => TrustLevel::Promoted,
            MemoryProvenance::ToolOutput { .. } | MemoryProvenance::Handoff { .. } => {
                TrustLevel::Untrusted
            }
        };
        self.add_with_trust(content, provenance, tags, default_trust)
    }

    /// Adds a new memory entry with an explicitly requested trust level.
    ///
    /// **Fail-closed invariant:** Any [`MemoryProvenance::ToolOutput`] entry is ALWAYS
    /// stored with [`TrustLevel::Untrusted`], even if `requested_trust` is `Promoted`.
    /// Promotion requires an explicit call to [`Self::promote`].
    pub fn add_with_trust(
        &mut self,
        content: impl Into<String>,
        provenance: MemoryProvenance,
        tags: Vec<String>,
        requested_trust: TrustLevel,
    ) -> Result<MemoryEntry, CoreError> {
        let content = content.into();
        if content.trim().is_empty() {
            return Err(CoreError::Validation(
                "memory entry content must not be empty".to_string(),
            ));
        }

        if let MemoryProvenance::ToolOutput { ref tool, .. } = provenance {
            if tool.trim().is_empty() {
                return Err(CoreError::Validation(
                    "tool_output provenance must have a non-empty tool name".to_string(),
                ));
            }
        }
        if let MemoryProvenance::Handoff { handoff_id } = provenance {
            if handoff_id.is_nil() {
                return Err(CoreError::Validation(
                    "handoff provenance must have a non-nil handoff_id".to_string(),
                ));
            }
        }

        // Enforce invariant: ToolOutput entries MUST always start Untrusted.
        let enforced_trust = match provenance {
            MemoryProvenance::ToolOutput { .. } => TrustLevel::Untrusted,
            MemoryProvenance::UserDirect | MemoryProvenance::Handoff { .. } => requested_trust,
        };

        let entry = MemoryEntry {
            id: Uuid::new_v4(),
            created_at: Utc::now(),
            content,
            trust: enforced_trust,
            provenance,
            tags,
        };

        let mut file = OpenOptions::new()
            .create(true)
            .append(true)
            .open(&self.path)?;
        let line = serde_json::to_string(&entry)?;
        writeln!(file, "{line}")?;
        file.flush()?;

        self.entries.push(entry.clone());
        Ok(entry)
    }

    /// Explicitly promotes an existing memory entry to [`TrustLevel::Promoted`] and persists the store.
    pub fn promote(&mut self, id: Uuid) -> Result<&MemoryEntry, CoreError> {
        let idx = self
            .entries
            .iter()
            .position(|e| e.id == id)
            .ok_or_else(|| CoreError::NotFound(format!("memory entry '{id}' not found")))?;

        self.entries[idx].trust = TrustLevel::Promoted;
        self.rewrite_file()?;
        Ok(&self.entries[idx])
    }

    fn rewrite_file(&self) -> Result<(), CoreError> {
        let mut buf = String::new();
        for entry in &self.entries {
            let line = serde_json::to_string(entry)?;
            buf.push_str(&line);
            buf.push('\n');
        }
        fs::write(&self.path, buf)?;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::TempDir;

    #[test]
    fn tool_output_is_always_created_untrusted_even_if_promoted_requested() {
        let dir = TempDir::new().unwrap();
        let path = dir.path().join("memory.jsonl");

        let mut store = PrivateMemoryStore::open(&path).unwrap();
        let entry = store
            .add_with_trust(
                "cargo test output: 12 passed",
                MemoryProvenance::ToolOutput {
                    tool: "shell".to_string(),
                    tape_seq: 7,
                },
                vec!["test".to_string()],
                TrustLevel::Promoted,
            )
            .unwrap();

        assert_eq!(entry.trust, TrustLevel::Untrusted);
        assert_eq!(store.untrusted_entries().len(), 1);
        assert!(store.promoted_entries().is_empty());
    }

    #[test]
    fn promote_transitions_to_promoted_and_persists_across_reopen() {
        let dir = TempDir::new().unwrap();
        let path = dir.path().join("memory.jsonl");

        let mut store = PrivateMemoryStore::open(&path).unwrap();
        let tool_entry = store
            .add(
                "API endpoint uses port 8080",
                MemoryProvenance::ToolOutput {
                    tool: "read_file".to_string(),
                    tape_seq: 3,
                },
                vec!["config".to_string()],
            )
            .unwrap();
        let user_entry = store
            .add(
                "Prefer strict clippy lints",
                MemoryProvenance::UserDirect,
                vec!["style".to_string()],
            )
            .unwrap();

        assert_eq!(tool_entry.trust, TrustLevel::Untrusted);
        assert_eq!(user_entry.trust, TrustLevel::Promoted);

        let promoted = store.promote(tool_entry.id).unwrap();
        assert_eq!(promoted.trust, TrustLevel::Promoted);

        // Reopen from disk and verify persistence.
        let reopened = PrivateMemoryStore::open(&path).unwrap();
        assert_eq!(reopened.entries().len(), 2);
        assert_eq!(reopened.promoted_entries().len(), 2);
        assert_eq!(
            reopened.get(tool_entry.id).unwrap().trust,
            TrustLevel::Promoted
        );
    }

    #[test]
    fn promote_unknown_id_returns_not_found() {
        let dir = TempDir::new().unwrap();
        let path = dir.path().join("memory.jsonl");
        let mut store = PrivateMemoryStore::open(&path).unwrap();

        let err = store.promote(Uuid::new_v4()).unwrap_err();
        assert!(matches!(err, CoreError::NotFound(_)));
    }

    #[test]
    fn reject_empty_content_and_invalid_provenance() {
        let dir = TempDir::new().unwrap();
        let path = dir.path().join("memory.jsonl");
        let mut store = PrivateMemoryStore::open(&path).unwrap();

        assert!(matches!(
            store.add("   ", MemoryProvenance::UserDirect, vec![]),
            Err(CoreError::Validation(_))
        ));
        assert!(matches!(
            store.add(
                "data",
                MemoryProvenance::ToolOutput {
                    tool: " ".to_string(),
                    tape_seq: 1
                },
                vec![]
            ),
            Err(CoreError::Validation(_))
        ));
        assert!(matches!(
            store.add(
                "data",
                MemoryProvenance::Handoff {
                    handoff_id: Uuid::nil()
                },
                vec![]
            ),
            Err(CoreError::Validation(_))
        ));
    }
}
