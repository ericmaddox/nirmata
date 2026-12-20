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

    /// Streaming response degenerated into a verbatim repetition loop and was aborted.
    #[error("streaming repetition loop detected: {0}")]
    RepetitionLoop(String),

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

    /// Daily token or USD spend budget exceeded (fail-closed).
    #[error(
        "model budget exceeded (spent_tokens={spent_tokens}, cap_tokens={cap_tokens:?}, spent_usd=${spent_usd:.6}, cap_usd={cap_usd:?})"
    )]
    BudgetExceeded {
        /// Cumulative daily tokens spent so far.
        spent_tokens: u64,
        /// Configured daily token cap, if any.
        cap_tokens: Option<u64>,
        /// Cumulative daily estimated USD spent so far.
        spent_usd: f64,
        /// Configured daily USD cap, if any.
        cap_usd: Option<f64>,
    },

    /// Prompt does not fit the model's context window; refused rather than letting the
    /// model server silently truncate it (fail-closed).
    #[error(
        "prompt for '{model}' (~{estimated_prompt_tokens} estimated tokens) does not fit the {context_limit}-token context window ({detail}); refusing rather than letting the model server silently truncate it"
    )]
    ContextOverflow {
        /// Model identifier.
        model: String,
        /// Conservative estimate of the prompt size in tokens.
        estimated_prompt_tokens: usize,
        /// Context window the prompt was checked against.
        context_limit: usize,
        /// Which limit was exceeded (requested `num_ctx` or the context actually loaded).
        detail: String,
    },

    /// Required API key for a cloud model provider is missing from the secret vault.
    #[error("missing API key for provider '{0}'")]
    MissingProviderKey(String),

    /// Streaming model response timed out waiting for the first token or next chunk.
    #[error("model stream timed out: {0}")]
    StreamTimeout(String),

    /// Mock model server/client had no scripted responses left.
    #[error("mock model queue exhausted: {0}")]
    MockExhausted(String),
}
