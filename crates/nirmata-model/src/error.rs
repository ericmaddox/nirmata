//! Error types for `nirmata-model`.

use thiserror::Error;

/// Errors produced by the local model client, tool-call repair, digest verification,
/// or context budgeting layers.
#[derive(Debug, Error)]
pub enum ModelError {
    /// HTTP transport error talking to the model server.
    #[error("HTTP error communicating with model server: {0}")]
    Http(#[from] reqwest::Error),

    /// JSON serialization or deserialization error.
    #[error("JSON error: {0}")]
    Json(#[from] serde_json::Error),

    /// I/O error (e.g., binding mock server socket).
    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),

    /// Model server endpoint URL is empty or malformed.
    #[error("invalid model endpoint: {0}")]
    InvalidEndpoint(String),

    /// Model server returned a non-success HTTP status code.
    #[error("model API returned HTTP {status}: {body}")]
    ApiError {
        /// HTTP status code.
        status: u16,
        /// Response body text.
        body: String,
    },

    /// Model server returned a response with no choices/message.
    #[error("empty model response: {0}")]
    EmptyResponse(String),

    /// Tool call arguments were malformed JSON and could not be safely repaired.
    #[error("malformed tool call arguments: {0}")]
    MalformedToolCall(String),

    /// Model attempted to invoke a tool that is not registered/enabled.
    #[error("unknown or unregistered tool '{tool}' (registered: {registered:?})")]
    UnknownTool {
        /// Invented or disabled tool name.
        tool: String,
        /// Registered tool names available to the bot.
        registered: Vec<String>,
    },

    /// Pinned model digest did not match the server's reported digest (fail-closed).
    #[error("model digest mismatch for '{model}': expected '{expected}', got {actual:?}")]
    DigestMismatch {
        /// Model identifier.
        model: String,
        /// Expected pinned digest.
        expected: String,
        /// Actual digest reported by the server, if any.
        actual: Option<String>,
    },

    /// Context or execution budget exceeded.
    #[error("budget exceeded: {0}")]
    BudgetExceeded(String),

    /// Mock model server/client had no scripted responses left.
    #[error("mock model queue exhausted: {0}")]
    MockExhausted(String),
}
