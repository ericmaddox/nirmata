//! Policy error types.
//!
//! All errors produced during policy evaluation MUST fail closed to
//! `PolicyDecision::Deny` at the public `PolicyEngine::evaluate` boundary.

use thiserror::Error;

/// Errors that can occur during path validation, command analysis, approval
/// verification, or policy evaluation.
#[derive(Debug, Error)]
pub enum PolicyError {
    /// A path contained an embedded null byte (`\0`).
    #[error("path contains embedded null byte")]
    NullByteInPath,

    /// A path was empty.
    #[error("path must not be empty")]
    EmptyPath,

    /// A path used a forbidden device, UNC, or extended-length prefix.
    #[error("disallowed path prefix in '{path}': {reason}")]
    DisallowedPathPrefix {
        /// The offending raw path.
        path: String,
        /// Explanation of why the prefix is forbidden.
        reason: String,
    },

    /// A path attempted to traverse above root or escape via `..` or symlink loop.
    #[error("path traversal escape detected in '{path}': {reason}")]
    PathTraversalEscape {
        /// The offending path.
        path: String,
        /// Explanation of the traversal violation.
        reason: String,
    },

    /// No allowed workspace roots were configured for the bot.
    #[error("no allowed_paths configured (fail-closed)")]
    NoAllowedRoots,

    /// Resolved path fell outside all configured `allowed_paths`.
    #[error("resolved path '{path}' is outside all allowed roots")]
    PathOutsideAllowedRoots {
        /// The resolved path that failed containment.
        path: String,
    },

    /// Write access was attempted inside the bot's own folder (`SOUL.md`, `bot.toml`, `skills/`, etc.).
    #[error("write access denied inside bot folder root for '{path}'")]
    BotFolderWriteDenied {
        /// The resolved path inside the bot folder.
        path: String,
    },

    /// Filesystem canonicalization or metadata lookup failed.
    #[error("failed to canonicalize path '{path}': {source}")]
    CanonicalizationFailed {
        /// The path being canonicalized.
        path: String,
        /// Underlying I/O error.
        #[source]
        source: std::io::Error,
    },

    /// The tool proposal or bot configuration was malformed.
    #[error("invalid tool proposal: {0}")]
    InvalidToolProposal(String),

    /// The supplied approval token ID does not exist in the store.
    #[error("approval token '{0}' not found")]
    ApprovalNotFound(String),

    /// The supplied approval token has not been approved by a human yet.
    #[error("approval token '{0}' has not been approved")]
    ApprovalNotGranted(String),

    /// The supplied approval token was already consumed (single-use).
    #[error("approval token '{0}' has already been consumed")]
    ApprovalAlreadyConsumed(String),

    /// The proposal arguments, paths, argv, or bot ID did not match the approved hash.
    #[error("approval token argument hash mismatch (expected {expected}, got {actual})")]
    ApprovalMismatch {
        /// Hash recorded when the token was issued.
        expected: String,
        /// Recomputed hash of the current proposal.
        actual: String,
    },

    /// Internal policy engine error (e.g., lock poisoning or injected fault).
    #[error("internal policy engine error: {0}")]
    InternalError(String),
}
