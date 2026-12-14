//! Core error types for Nirmata.

use thiserror::Error;

/// Unified error type for `nirmata-core` domain operations.
#[derive(Debug, Error)]
pub enum CoreError {
    /// Filesystem or other I/O error.
    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),

    /// Failed to parse TOML configuration.
    #[error("TOML parse error: {0}")]
    TomlParse(#[from] toml::de::Error),

    /// Failed to parse or serialize JSON.
    #[error("JSON error: {0}")]
    Json(#[from] serde_json::Error),

    /// Invalid or unsafe configuration (fail-closed).
    #[error("invalid configuration: {0}")]
    InvalidConfig(String),

    /// Tampering or structural corruption detected in the audit tape.
    #[error("tape tampering detected at seq {seq}: {reason}")]
    TapeTampering {
        /// Sequence number where tampering was detected (0 if unreadable/unknown).
        seq: u64,
        /// Human-readable description of the integrity failure.
        reason: String,
    },

    /// Domain validation error (e.g., invalid handoff request or memory entry).
    #[error("validation error: {0}")]
    Validation(String),

    /// Requested resource or record was not found.
    #[error("not found: {0}")]
    NotFound(String),

    /// SQLite database error.
    #[error("SQLite error: {0}")]
    Sqlite(#[from] rusqlite::Error),
}
