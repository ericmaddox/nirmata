//! Error types for the Nirmata egress proxy and allowlist/vault subsystems.

use thiserror::Error;

/// Errors produced by `nirmata-egress`.
#[derive(Debug, Error)]
pub enum EgressError {
    /// An allowlist entry failed fail-closed validation.
    #[error("invalid allowlist entry: {0}")]
    InvalidAllowlistEntry(String),

    /// A secret rule failed validation.
    #[error("invalid secret rule: {0}")]
    InvalidSecretRule(String),

    /// An outbound request targeted a host or port not permitted by the allowlist.
    #[error("egress denied for host '{host}' (port: {port:?}): {reason}")]
    HostDenied {
        /// Normalized target host.
        host: String,
        /// Target port if known.
        port: Option<u16>,
        /// Reason for denial.
        reason: String,
    },

    /// The `Host` header did not match the target URI authority.
    #[error("host header mismatch: target '{target_host}' != Host header '{header_host}'")]
    HostHeaderMismatch {
        /// Target host parsed from request line / URL.
        target_host: String,
        /// Host parsed from `Host` header.
        header_host: String,
    },

    /// The incoming proxy request or client parameters were malformed.
    #[error("invalid egress request: {0}")]
    InvalidRequest(String),

    /// URL parsing or validation failed.
    #[error("invalid URL: {0}")]
    InvalidUrl(String),

    /// Underlying I/O error.
    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),

    /// Underlying HTTP client error.
    #[error("HTTP client error: {0}")]
    HttpClient(#[from] reqwest::Error),

    /// OS keychain or secret store operation failed.
    #[error("keychain error: {0}")]
    Keychain(String),

    /// Outbound egress request exceeded configured rate limits.
    #[error("egress rate limited: {reason}")]
    RateLimited {
        /// Reason the request was rate limited.
        reason: String,
    },

    /// Outbound egress request was blocked by data loss prevention (DLP) scanning.
    #[error("outbound exfiltration blocked: {reason}")]
    ExfiltrationBlocked {
        /// Reason the request was blocked (never includes secret material).
        reason: String,
    },
}
