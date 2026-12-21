//! Tamper-evident hash-chained JSONL audit tape and secret redaction primitives.

use std::collections::BTreeSet;
use std::fs::{self, File, OpenOptions};
use std::io::{BufRead, BufReader, Write};
use std::path::{Path, PathBuf};

use chrono::{DateTime, SecondsFormat, Utc};
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};
use sha2::{Digest, Sha256};

use crate::error::CoreError;

/// Genesis `prev_hash` value used for the very first event (`seq == 1`) in a tape.
pub const GENESIS_HASH: &str = "0000000000000000000000000000000000000000000000000000000000000000";

/// Replacement marker inserted when secrets are redacted from event payloads.
pub const REDACTION_MARKER: &str = "[REDACTED]";

/// Event categories recorded on the Nirmata audit tape.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TapeEventType {
    /// A new agent session has started.
    SessionStarted,
    /// The model proposed a tool call.
    ToolProposed,
    /// Policy engine evaluated a proposed tool call.
    PolicyEvaluated,
    /// A proposed tool call was approved (policy or human).
    ToolApproved,
    /// A proposed tool call was denied.
    ToolDenied,
    /// A tool call finished executing.
    ToolExecuted,
    /// A malformed or failed tool call was repaired.
    ToolRepaired,
    /// A handoff request was dispatched to a worker bot.
    HandoffDispatched,
    /// A handoff request completed (verified, failed, or denied).
    HandoffCompleted,
    /// Emergency kill switch was triggered.
    KillSwitchTriggered,
    /// Overnight autonomous run was paused.
    OvernightPaused,
    /// Premise check guardrail was triggered.
    PremiseCheckTriggered,
    /// Session was marked tainted after ingesting untrusted external data.
    SessionTainted,
    /// Session taint was explicitly cleared by the operator.
    SessionTaintCleared,
    /// An untrusted memory entry was promoted by the operator.
    MemoryPromoted,
    /// A memory entry was rejected or deleted by the operator.
    MemoryDeleted,
    /// A content-addressed workspace snapshot was created.
    WorkspaceSnapshotCreated,
    /// A workspace was rolled back to a previously captured snapshot.
    WorkspaceRolledBack,
    /// A tape event was harvested into a golden replay eval case.
    EvalCaseHarvested,
    /// An MCP tool schema hash was explicitly pinned by the operator.
    McpSchemaPinned,
    /// An MCP tool invocation was blocked due to an unpinned or mismatched schema hash.
    McpSchemaMismatch,
}

/// Single immutable, hash-chained record in the JSONL audit tape.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TapeEvent {
    /// Strictly monotonic 1-based sequence number.
    pub seq: u64,
    /// SHA-256 hex digest of the immediately preceding event (`GENESIS_HASH` for `seq == 1`).
    pub prev_hash: String,
    /// Deterministic SHA-256 hex digest over canonical fields of this event and `prev_hash`.
    pub event_hash: String,
    /// UTC timestamp when the event was recorded.
    pub timestamp_utc: DateTime<Utc>,
    /// Identifier of the bot that produced this event.
    pub bot_id: String,
    /// Optional pinned/observed model digest.
    #[serde(default)]
    pub model_digest: Option<String>,
    /// Version of the Nirmata runtime.
    pub runtime_version: String,
    /// Host operating system identifier (e.g., `windows`, `linux`, `macos`).
    pub host_os: String,
    /// Semantic type of the event.
    pub event_type: TapeEventType,
    /// Structured event payload (with secrets redacted prior to hashing).
    pub payload: Value,
    /// Sorted list of field paths in `payload` where secret redaction occurred.
    #[serde(default)]
    pub redacted_fields: Vec<String>,
    /// Optional cryptographic passport signature over the event.
    #[serde(default)]
    pub passport_sig: Option<String>,
}

/// Parameters for appending a new event to a [`TapeLog`].
#[derive(Debug, Clone)]
pub struct NewTapeEvent {
    /// Identifier of the bot producing the event.
    pub bot_id: String,
    /// Optional model digest.
    pub model_digest: Option<String>,
    /// Event type.
    pub event_type: TapeEventType,
    /// Event payload.
    pub payload: Value,
    /// Fields already redacted (if any).
    pub redacted_fields: Vec<String>,
    /// Optional passport signature.
    pub passport_sig: Option<String>,
}

/// Canonical JSON serialization with deterministic lexicographical object key ordering.
fn canonicalize_json(value: &Value) -> Value {
    match value {
        Value::Object(map) => {
            let mut keys: Vec<&String> = map.keys().collect();
            keys.sort();
            let mut ordered = Map::new();
            for k in keys {
                ordered.insert(k.clone(), canonicalize_json(&map[k]));
            }
            Value::Object(ordered)
        }
        Value::Array(items) => Value::Array(items.iter().map(canonicalize_json).collect()),
        other => other.clone(),
    }
}

/// Computes the deterministic SHA-256 hex digest for a [`TapeEvent`].
///
/// Hashes all fields except `event_hash` itself using a canonical JSON envelope
/// and nanosecond-precision UTC RFC-3339 timestamps.
#[must_use]
pub fn compute_event_hash(event: &TapeEvent) -> String {
    #[derive(Serialize)]
    struct HashEnvelope<'a> {
        seq: u64,
        prev_hash: &'a str,
        timestamp_utc: String,
        bot_id: &'a str,
        model_digest: Option<&'a str>,
        runtime_version: &'a str,
        host_os: &'a str,
        event_type: TapeEventType,
        payload: Value,
        redacted_fields: &'a [String],
        passport_sig: Option<&'a str>,
    }

    let envelope = HashEnvelope {
        seq: event.seq,
        prev_hash: &event.prev_hash,
        timestamp_utc: event
            .timestamp_utc
            .to_rfc3339_opts(SecondsFormat::Nanos, true),
        bot_id: &event.bot_id,
        model_digest: event.model_digest.as_deref(),
        runtime_version: &event.runtime_version,
        host_os: &event.host_os,
        event_type: event.event_type,
        payload: canonicalize_json(&event.payload),
        redacted_fields: &event.redacted_fields,
        passport_sig: event.passport_sig.as_deref(),
    };

    // Serializing a well-typed struct containing Value cannot fail.
    let canonical_bytes =
        serde_json::to_vec(&envelope).expect("canonical tape envelope serialization failed");

    let mut hasher = Sha256::new();
    hasher.update(&canonical_bytes);
    hex::encode(hasher.finalize())
}

/// Recursively redacts any occurrence of `secrets` from string values inside `payload`.
///
/// Empty secret strings are ignored. Returns the redacted JSON value along with a
/// sorted, deduplicated list of field paths where redaction took place.
/// Sensitive JSON object keys whose string values are unconditionally redacted.
const SENSITIVE_FIELD_NAMES: &[&str] = &[
    "api_key",
    "apikey",
    "x-api-key",
    "authorization",
    "webhook_secret",
    "webhook_secret_sha256",
    "password",
    "passwd",
    "secret",
    "client_secret",
    "access_token",
    "refresh_token",
    "private_key",
    "bearer_token",
];

fn is_sensitive_field_name(key: &str) -> bool {
    let lower = key.trim().to_ascii_lowercase();
    SENSITIVE_FIELD_NAMES.contains(&lower.as_str())
}

fn is_token_char(b: u8) -> bool {
    b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b'+' | b'/' | b'=')
}

/// Scrubs common provider API key prefixes and `Bearer <token>` patterns inside freeform strings.
fn redact_secret_patterns(input: &str) -> (String, bool) {
    const PREFIXES: &[(&str, usize)] = &[
        ("sk-ant-", 16),
        ("sk-proj-", 16),
        ("sk-", 20),
        ("AIza", 20),
        ("ghp_", 20),
        ("gho_", 20),
        ("AKIA", 16),
        ("Bearer ", 12),
        ("bearer ", 12),
    ];

    let bytes = input.as_bytes();
    let mut out = String::with_capacity(input.len());
    let mut i = 0usize;
    let mut modified = false;

    while i < bytes.len() {
        let mut matched_len = None;
        let mut keep_bearer_prefix = false;
        for &(prefix, min_tail) in PREFIXES {
            if input[i..].starts_with(prefix) {
                let tail_start = i + prefix.len();
                let mut end = tail_start;
                while end < bytes.len() && is_token_char(bytes[end]) {
                    end += 1;
                }
                if end - tail_start >= min_tail {
                    matched_len = Some(end - i);
                    keep_bearer_prefix = prefix.eq_ignore_ascii_case("bearer ");
                    break;
                }
            }
        }
        if let Some(len) = matched_len {
            if keep_bearer_prefix {
                out.push_str("Bearer ");
            }
            out.push_str(REDACTION_MARKER);
            i += len;
            modified = true;
        } else {
            let ch = input[i..].chars().next().unwrap();
            out.push(ch);
            i += ch.len_utf8();
        }
    }

    (out, modified)
}

#[must_use]
pub fn redact_secrets(payload: Value, secrets: &[&str]) -> (Value, Vec<String>) {
    let active_secrets: Vec<&str> = secrets.iter().copied().filter(|s| !s.is_empty()).collect();
    let mut redacted_paths = BTreeSet::new();
    let redacted = redact_value(payload, "", &active_secrets, &mut redacted_paths);
    (redacted, redacted_paths.into_iter().collect())
}

fn redact_value(
    value: Value,
    path: &str,
    secrets: &[&str],
    redacted_paths: &mut BTreeSet<String>,
) -> Value {
    match value {
        Value::String(mut s) => {
            let mut modified = false;
            for secret in secrets {
                if s.contains(secret) {
                    s = s.replace(secret, REDACTION_MARKER);
                    modified = true;
                }
            }
            let (pattern_scrubbed, pattern_hit) = redact_secret_patterns(&s);
            if pattern_hit {
                s = pattern_scrubbed;
                modified = true;
            }
            if modified {
                let field_path = if path.is_empty() { "$" } else { path };
                redacted_paths.insert(field_path.to_string());
            }
            Value::String(s)
        }
        Value::Array(items) => {
            let new_items = items
                .into_iter()
                .enumerate()
                .map(|(idx, item)| {
                    let child_path = if path.is_empty() {
                        format!("[{idx}]")
                    } else {
                        format!("{path}[{idx}]")
                    };
                    redact_value(item, &child_path, secrets, redacted_paths)
                })
                .collect();
            Value::Array(new_items)
        }
        Value::Object(map) => {
            let mut new_map = Map::with_capacity(map.len());
            for (k, v) in map {
                let child_path = if path.is_empty() {
                    k.clone()
                } else {
                    format!("{path}.{k}")
                };
                let redacted_v = if is_sensitive_field_name(&k) {
                    match v {
                        Value::String(ref s) if !s.is_empty() => {
                            redacted_paths.insert(child_path);
                            if s.get(..7)
                                .is_some_and(|prefix| prefix.eq_ignore_ascii_case("bearer "))
                                && s.len() > 7
                            {
                                Value::String(format!("Bearer {REDACTION_MARKER}"))
                            } else {
                                Value::String(REDACTION_MARKER.to_string())
                            }
                        }
                        other => redact_value(other, &child_path, secrets, redacted_paths),
                    }
                } else {
                    redact_value(v, &child_path, secrets, redacted_paths)
                };
                new_map.insert(k, redacted_v);
            }
            Value::Object(new_map)
        }
        other => other,
    }
}

/// Append-only, hash-chained audit tape logger supporting file-backed JSONL and in-memory modes.
#[derive(Debug)]
pub struct TapeLog {
    path: Option<PathBuf>,
    next_seq: u64,
    last_hash: String,
    events: Vec<TapeEvent>,
}

impl TapeLog {
    /// Creates an in-memory [`TapeLog`] with no backing file.
    #[must_use]
    pub fn in_memory() -> Self {
        Self {
            path: None,
            next_seq: 1,
            last_hash: GENESIS_HASH.to_string(),
            events: Vec::new(),
        }
    }

    /// Opens or creates a JSONL-backed [`TapeLog`].
    ///
    /// If the file already exists, its entire hash chain is verified first (fail-closed).
    /// Returns [`CoreError::TapeTampering`] if existing records are corrupted or tampered with.
    pub fn open(path: impl AsRef<Path>) -> Result<Self, CoreError> {
        let path_buf = path.as_ref().to_path_buf();
        if let Some(parent) = path_buf.parent() {
            if !parent.as_os_str().is_empty() {
                fs::create_dir_all(parent)?;
            }
        }

        if path_buf.exists() {
            let existing = load_and_verify_file(&path_buf)?;
            let next_seq = (existing.len() as u64) + 1;
            let last_hash = existing
                .last()
                .map_or_else(|| GENESIS_HASH.to_string(), |e| e.event_hash.clone());
            Ok(Self {
                path: Some(path_buf),
                next_seq,
                last_hash,
                events: existing,
            })
        } else {
            // Touch file to ensure path is writable immediately.
            OpenOptions::new()
                .create(true)
                .append(true)
                .open(&path_buf)?;
            Ok(Self {
                path: Some(path_buf),
                next_seq: 1,
                last_hash: GENESIS_HASH.to_string(),
                events: Vec::new(),
            })
        }
    }

    /// Returns the backing file path, if file-backed.
    #[must_use]
    pub fn path(&self) -> Option<&Path> {
        self.path.as_deref()
    }

    /// Returns all events currently held in memory.
    #[must_use]
    pub fn events(&self) -> &[TapeEvent] {
        &self.events
    }

    /// Appends a new event to the tape, computing its SHA-256 chain hash and persisting it.
    pub fn append(&mut self, input: NewTapeEvent) -> Result<TapeEvent, CoreError> {
        let mut event = TapeEvent {
            seq: self.next_seq,
            prev_hash: self.last_hash.clone(),
            event_hash: String::new(),
            timestamp_utc: Utc::now(),
            bot_id: input.bot_id,
            model_digest: input.model_digest,
            runtime_version: env!("CARGO_PKG_VERSION").to_string(),
            host_os: std::env::consts::OS.to_string(),
            event_type: input.event_type,
            payload: input.payload,
            redacted_fields: input.redacted_fields,
            passport_sig: input.passport_sig,
        };
        event.event_hash = compute_event_hash(&event);

        if let Some(path) = &self.path {
            let mut file = OpenOptions::new().create(true).append(true).open(path)?;
            let line = serde_json::to_string(&event)?;
            writeln!(file, "{line}")?;
            file.flush()?;
        }

        self.next_seq += 1;
        self.last_hash = event.event_hash.clone();
        self.events.push(event.clone());

        Ok(event)
    }

    /// Redacts `secrets` from `input.payload`, merges any newly redacted field paths,
    /// and appends the event to the tape.
    pub fn append_redacted(
        &mut self,
        mut input: NewTapeEvent,
        secrets: &[&str],
    ) -> Result<TapeEvent, CoreError> {
        let (redacted_payload, mut newly_redacted) = redact_secrets(input.payload, secrets);
        input.payload = redacted_payload;
        if !newly_redacted.is_empty() {
            let mut combined: BTreeSet<String> = input.redacted_fields.into_iter().collect();
            combined.extend(newly_redacted.drain(..));
            input.redacted_fields = combined.into_iter().collect();
        }
        self.append(input)
    }

    /// Verifies the hash chain of a JSONL tape file on disk.
    ///
    /// Returns the number of verified events on success, or [`CoreError::TapeTampering`]
    /// if any line is malformed, out of sequence, has a broken `prev_hash`, or fails
    /// SHA-256 recomputation.
    pub fn verify_chain(path: impl AsRef<Path>) -> Result<u64, CoreError> {
        let events = load_and_verify_file(path.as_ref())?;
        Ok(events.len() as u64)
    }

    /// Verifies an in-memory slice of [`TapeEvent`]s.
    pub fn verify_events(events: &[TapeEvent]) -> Result<u64, CoreError> {
        let mut expected_prev_hash = GENESIS_HASH.to_string();

        for (idx, event) in events.iter().enumerate() {
            let expected_seq = (idx as u64) + 1;
            if event.seq != expected_seq {
                return Err(CoreError::TapeTampering {
                    seq: event.seq,
                    reason: format!("expected seq {expected_seq}, found {}", event.seq),
                });
            }
            if event.prev_hash != expected_prev_hash {
                return Err(CoreError::TapeTampering {
                    seq: event.seq,
                    reason: format!(
                        "prev_hash mismatch: expected '{expected_prev_hash}', found '{}'",
                        event.prev_hash
                    ),
                });
            }
            let recomputed = compute_event_hash(event);
            if event.event_hash != recomputed {
                return Err(CoreError::TapeTampering {
                    seq: event.seq,
                    reason: format!(
                        "event_hash mismatch: expected '{recomputed}', found '{}'",
                        event.event_hash
                    ),
                });
            }
            expected_prev_hash = event.event_hash.clone();
        }

        Ok(events.len() as u64)
    }
}

fn load_and_verify_file(path: &Path) -> Result<Vec<TapeEvent>, CoreError> {
    let file = File::open(path)?;
    let reader = BufReader::new(file);
    let mut events = Vec::new();

    for (idx, line_res) in reader.lines().enumerate() {
        let line_num = (idx as u64) + 1;
        let line = line_res?;
        if line.trim().is_empty() {
            return Err(CoreError::TapeTampering {
                seq: line_num,
                reason: format!("unexpected blank line at line {line_num}"),
            });
        }
        let event: TapeEvent =
            serde_json::from_str(&line).map_err(|e| CoreError::TapeTampering {
                seq: line_num,
                reason: format!("corrupted JSON at line {line_num}: {e}"),
            })?;
        events.push(event);
    }

    TapeLog::verify_events(&events)?;
    Ok(events)
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;
    use tempfile::TempDir;

    fn make_event(event_type: TapeEventType, payload: Value) -> NewTapeEvent {
        NewTapeEvent {
            bot_id: "coder-1".to_string(),
            model_digest: Some("sha256:model123".to_string()),
            event_type,
            payload,
            redacted_fields: Vec::new(),
            passport_sig: None,
        }
    }

    #[test]
    fn append_and_verify_chain_on_disk() {
        let dir = TempDir::new().unwrap();
        let tape_path = dir.path().join("session.jsonl");

        let mut log = TapeLog::open(&tape_path).unwrap();
        let e1 = log
            .append(make_event(
                TapeEventType::SessionStarted,
                json!({"workspace": "/tmp/repo"}),
            ))
            .unwrap();
        let e2 = log
            .append(make_event(
                TapeEventType::ToolProposed,
                json!({"tool": "read_file", "path": "Cargo.toml"}),
            ))
            .unwrap();
        let e3 = log
            .append(make_event(
                TapeEventType::ToolExecuted,
                json!({"ok": true}),
            ))
            .unwrap();

        assert_eq!(e1.seq, 1);
        assert_eq!(e1.prev_hash, GENESIS_HASH);
        assert_eq!(e2.seq, 2);
        assert_eq!(e2.prev_hash, e1.event_hash);
        assert_eq!(e3.seq, 3);
        assert_eq!(e3.prev_hash, e2.event_hash);

        let count = TapeLog::verify_chain(&tape_path).unwrap();
        assert_eq!(count, 3);

        // Re-opening continues the chain seamlessly.
        let mut reopened = TapeLog::open(&tape_path).unwrap();
        let e4 = reopened
            .append(make_event(
                TapeEventType::HandoffDispatched,
                json!({"to_bot": "worker-2"}),
            ))
            .unwrap();
        assert_eq!(e4.seq, 4);
        assert_eq!(e4.prev_hash, e3.event_hash);
        assert_eq!(TapeLog::verify_chain(&tape_path).unwrap(), 4);
    }

    #[test]
    fn detect_payload_tampering() {
        let dir = TempDir::new().unwrap();
        let tape_path = dir.path().join("tampered.jsonl");

        let mut log = TapeLog::open(&tape_path).unwrap();
        log.append(make_event(
            TapeEventType::ToolApproved,
            json!({"tool": "read_file"}),
        ))
        .unwrap();
        log.append(make_event(
            TapeEventType::ToolExecuted,
            json!({"exit_code": 0}),
        ))
        .unwrap();

        let original = fs::read_to_string(&tape_path).unwrap();
        let tampered = original.replace("read_file", "shell");
        fs::write(&tape_path, tampered).unwrap();

        let err = TapeLog::verify_chain(&tape_path).unwrap_err();
        assert!(matches!(err, CoreError::TapeTampering { seq: 1, .. }));

        // Opening a tampered tape must also fail closed.
        let open_err = TapeLog::open(&tape_path).unwrap_err();
        assert!(matches!(open_err, CoreError::TapeTampering { seq: 1, .. }));
    }

    #[test]
    fn detect_missing_sequence_number() {
        let dir = TempDir::new().unwrap();
        let tape_path = dir.path().join("missing_seq.jsonl");

        let mut log = TapeLog::open(&tape_path).unwrap();
        log.append(make_event(TapeEventType::SessionStarted, json!({})))
            .unwrap();
        log.append(make_event(TapeEventType::ToolProposed, json!({})))
            .unwrap();
        log.append(make_event(TapeEventType::ToolExecuted, json!({})))
            .unwrap();

        // Remove the middle line (seq 2).
        let lines: Vec<String> = fs::read_to_string(&tape_path)
            .unwrap()
            .lines()
            .map(String::from)
            .collect();
        let truncated = format!("{}\n{}\n", lines[0], lines[2]);
        fs::write(&tape_path, truncated).unwrap();

        let err = TapeLog::verify_chain(&tape_path).unwrap_err();
        assert!(matches!(err, CoreError::TapeTampering { seq: 3, .. }));
    }

    #[test]
    fn redact_secrets_recursively_and_records_paths() {
        let payload = json!({
            "headers": {
                "authorization": "Bearer super-secret-token",
                "x-ok": "public"
            },
            "args": ["echo", "super-secret-token", "other-key-999"],
            "nested": {
                "count": 42
            }
        });

        let (redacted, fields) =
            redact_secrets(payload, &["super-secret-token", "other-key-999", ""]);

        assert_eq!(
            redacted["headers"]["authorization"],
            json!("Bearer [REDACTED]")
        );
        assert_eq!(redacted["headers"]["x-ok"], json!("public"));
        assert_eq!(redacted["args"][1], json!("[REDACTED]"));
        assert_eq!(redacted["args"][2], json!("[REDACTED]"));
        assert_eq!(
            fields,
            vec![
                "args[1]".to_string(),
                "args[2]".to_string(),
                "headers.authorization".to_string()
            ]
        );
    }

    #[test]
    fn in_memory_tape_append_redacted_verifies() {
        let mut log = TapeLog::in_memory();
        let ev = log
            .append_redacted(
                make_event(
                    TapeEventType::PremiseCheckTriggered,
                    json!({"token": "ghp_secret123"}),
                ),
                &["ghp_secret123"],
            )
            .unwrap();

        assert_eq!(ev.payload["token"], json!("[REDACTED]"));
        assert_eq!(ev.redacted_fields, vec!["token".to_string()]);
        assert_eq!(TapeLog::verify_events(log.events()).unwrap(), 1);
    }

    #[test]
    fn session_taint_tape_events_serialize_and_verify_chain() {
        let mut log = TapeLog::in_memory();
        let e1 = log
            .append(make_event(
                TapeEventType::SessionTainted,
                json!({"tool": "web_search", "summary": "rust async"}),
            ))
            .unwrap();
        let e2 = log
            .append(make_event(
                TapeEventType::SessionTaintCleared,
                json!({"bot_id": "coder-1"}),
            ))
            .unwrap();

        assert_eq!(
            serde_json::to_string(&e1.event_type).unwrap(),
            "\"session_tainted\""
        );
        assert_eq!(
            serde_json::to_string(&e2.event_type).unwrap(),
            "\"session_taint_cleared\""
        );
        assert_eq!(TapeLog::verify_events(log.events()).unwrap(), 2);
    }

    #[test]
    fn snapshot_and_eval_harvest_tape_events_serialize_and_verify_chain() {
        let mut log = TapeLog::in_memory();
        let e1 = log
            .append(make_event(
                TapeEventType::WorkspaceSnapshotCreated,
                json!({"snapshot_id": "snap-1", "trigger": "file_write", "file_count": 3}),
            ))
            .unwrap();
        let e2 = log
            .append(make_event(
                TapeEventType::WorkspaceRolledBack,
                json!({"snapshot_id": "snap-1", "restored_files": 3, "removed_files": 1}),
            ))
            .unwrap();
        let e3 = log
            .append(make_event(
                TapeEventType::EvalCaseHarvested,
                json!({"case_id": "coder-1-seq-2", "eval_file": "evals/harvested.jsonl"}),
            ))
            .unwrap();

        assert_eq!(
            serde_json::to_string(&e1.event_type).unwrap(),
            "\"workspace_snapshot_created\""
        );
        assert_eq!(
            serde_json::to_string(&e2.event_type).unwrap(),
            "\"workspace_rolled_back\""
        );
        assert_eq!(
            serde_json::to_string(&e3.event_type).unwrap(),
            "\"eval_case_harvested\""
        );
        assert_eq!(TapeLog::verify_events(log.events()).unwrap(), 3);
    }

    #[test]
    fn mcp_schema_tape_events_serialize_and_verify_chain() {
        let mut log = TapeLog::in_memory();
        let e1 = log
            .append(make_event(
                TapeEventType::McpSchemaPinned,
                json!({"server": "docs", "tool_name": "search", "schema_hash": "a".repeat(64)}),
            ))
            .unwrap();
        let e2 = log
            .append(make_event(
                TapeEventType::McpSchemaMismatch,
                json!({"server": "docs", "tool_name": "search", "expected_hash": "a".repeat(64), "actual_hash": "b".repeat(64)}),
            ))
            .unwrap();

        assert_eq!(
            serde_json::to_string(&e1.event_type).unwrap(),
            "\"mcp_schema_pinned\""
        );
        assert_eq!(
            serde_json::to_string(&e2.event_type).unwrap(),
            "\"mcp_schema_mismatch\""
        );
        assert_eq!(TapeLog::verify_events(log.events()).unwrap(), 2);
    }

    #[test]
    fn redact_secrets_scrubs_sensitive_field_names_and_key_patterns_without_explicit_list() {
        let payload = json!({
            "api_key": "custom-unlisted-value",
            "webhook_secret_sha256": "deadbeef1234",
            "stdout": "leaked sk-proj-abcdefghijklmnop1234 and Bearer tok_1234567890abcdef",
            "safe": "hello world"
        });
        let (redacted, paths) = redact_secrets(payload, &[]);
        assert_eq!(redacted["api_key"], REDACTION_MARKER);
        assert_eq!(redacted["webhook_secret_sha256"], REDACTION_MARKER);
        let stdout = redacted["stdout"].as_str().unwrap();
        assert!(!stdout.contains("sk-proj-"));
        assert!(!stdout.contains("tok_1234567890abcdef"));
        assert!(stdout.contains(REDACTION_MARKER));
        assert_eq!(redacted["safe"], "hello world");
        assert!(paths.contains(&"api_key".to_string()));
        assert!(paths.contains(&"webhook_secret_sha256".to_string()));
        assert!(paths.contains(&"stdout".to_string()));
    }

    #[test]
    fn redact_secrets_handles_multibyte_utf8_crossing_byte_7_without_panic() {
        // 6 ASCII bytes + a 4-byte emoji crosses byte boundary 7; must never panic.
        let payload = json!({
            "authorization": "123456🚀secret",
            "x-api-key": "ééééééé",
            "note": "AKIAIOSFODNN7EXAMPLE123"
        });
        let (redacted, _) = redact_secrets(payload, &[]);
        assert_eq!(redacted["authorization"], REDACTION_MARKER);
        assert_eq!(redacted["x-api-key"], REDACTION_MARKER);
        assert_eq!(redacted["note"], REDACTION_MARKER);
    }
}
