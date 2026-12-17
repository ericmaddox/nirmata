//! OpenAI-compatible chat completion types and model metadata.

use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::error::ModelError;
use crate::repair::repair_tool_call_json;

/// Role of a participant in a chat conversation.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Role {
    /// System instruction message.
    System,
    /// End-user or operator message.
    User,
    /// Model assistant response.
    Assistant,
    /// Tool execution output message.
    Tool,
}

/// Function name and raw JSON-encoded arguments proposed by the model.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FunctionCall {
    /// Name of the tool/function to invoke.
    pub name: String,
    /// JSON-encoded argument string (may require repair for local models).
    pub arguments: String,
}

impl FunctionCall {
    /// Parses `arguments` as JSON, applying safe local-model JSON repair if needed.
    ///
    /// Returns `(parsed_value, was_repaired)`.
    pub fn parsed_arguments(&self) -> Result<(Value, bool), ModelError> {
        repair_tool_call_json(&self.arguments)
    }
}

fn default_function_type() -> String {
    "function".to_string()
}

/// A single tool invocation requested by an assistant message.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ToolCall {
    /// Unique identifier for correlating tool results.
    pub id: String,
    /// OpenAI tool call type (typically `"function"`).
    #[serde(rename = "type", default = "default_function_type")]
    pub call_type: String,
    /// Function name and arguments.
    pub function: FunctionCall,
}

impl ToolCall {
    /// Constructs a new `"function"` tool call.
    #[must_use]
    pub fn new(
        id: impl Into<String>,
        name: impl Into<String>,
        arguments: impl Into<String>,
    ) -> Self {
        Self {
            id: id.into(),
            call_type: default_function_type(),
            function: FunctionCall {
                name: name.into(),
                arguments: arguments.into(),
            },
        }
    }
}

/// A single message in an OpenAI-compatible chat completion request or response.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ChatMessage {
    /// Message role.
    pub role: Role,
    /// Text content, if present.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub content: Option<String>,
    /// Optional participant or tool name.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub name: Option<String>,
    /// Tool calls proposed by an assistant message.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tool_calls: Option<Vec<ToolCall>>,
    /// Correlation ID for a `Role::Tool` message.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tool_call_id: Option<String>,
}

impl ChatMessage {
    /// Creates a `Role::System` message.
    #[must_use]
    pub fn system(content: impl Into<String>) -> Self {
        Self {
            role: Role::System,
            content: Some(content.into()),
            name: None,
            tool_calls: None,
            tool_call_id: None,
        }
    }

    /// Creates a `Role::User` message.
    #[must_use]
    pub fn user(content: impl Into<String>) -> Self {
        Self {
            role: Role::User,
            content: Some(content.into()),
            name: None,
            tool_calls: None,
            tool_call_id: None,
        }
    }

    /// Creates a plain-text `Role::Assistant` message.
    #[must_use]
    pub fn assistant(content: impl Into<String>) -> Self {
        Self {
            role: Role::Assistant,
            content: Some(content.into()),
            name: None,
            tool_calls: None,
            tool_call_id: None,
        }
    }

    /// Creates a `Role::Assistant` message proposing one or more tool calls.
    #[must_use]
    pub fn assistant_tool_calls(content: Option<String>, tool_calls: Vec<ToolCall>) -> Self {
        Self {
            role: Role::Assistant,
            content,
            name: None,
            tool_calls: Some(tool_calls),
            tool_call_id: None,
        }
    }

    /// Creates a `Role::Tool` result message correlated to a prior tool call.
    #[must_use]
    pub fn tool_result(
        tool_call_id: impl Into<String>,
        tool_name: impl Into<String>,
        content: impl Into<String>,
    ) -> Self {
        Self {
            role: Role::Tool,
            content: Some(content.into()),
            name: Some(tool_name.into()),
            tool_calls: None,
            tool_call_id: Some(tool_call_id.into()),
        }
    }
}

/// Function schema embedded in a [`ToolDefinition`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FunctionDefinition {
    /// Unique tool name.
    pub name: String,
    /// Human-readable description of what the tool does.
    pub description: String,
    /// JSON Schema describing the tool's parameters object.
    pub parameters: Value,
}

/// OpenAI-compatible tool definition sent in a [`ChatRequest`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ToolDefinition {
    /// Tool type (typically `"function"`).
    #[serde(rename = "type", default = "default_function_type")]
    pub tool_type: String,
    /// Function metadata and JSON Schema.
    pub function: FunctionDefinition,
}

impl ToolDefinition {
    /// Creates a new function tool definition.
    #[must_use]
    pub fn function(
        name: impl Into<String>,
        description: impl Into<String>,
        parameters: Value,
    ) -> Self {
        Self {
            tool_type: default_function_type(),
            function: FunctionDefinition {
                name: name.into(),
                description: description.into(),
                parameters,
            },
        }
    }
}

/// OpenAI-compatible `/v1/chat/completions` request payload.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ChatRequest {
    /// Target model identifier.
    pub model: String,
    /// Ordered conversation messages.
    pub messages: Vec<ChatMessage>,
    /// Optional list of registered tool definitions.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tools: Option<Vec<ToolDefinition>>,
    /// Sampling temperature.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub temperature: Option<f32>,
    /// Maximum tokens to generate.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_tokens: Option<usize>,
    /// Whether to request server-sent event streaming.
    #[serde(default)]
    pub stream: bool,
    /// Explicit context window (in tokens) the model server must load for this request.
    ///
    /// When set, [`crate::client::OpenAiLocalClient`] sends the request to Ollama's native
    /// `/api/chat` endpoint with `options.num_ctx`, because the OpenAI-compatible endpoint
    /// ignores it and silently truncates prompts beyond the server default (4096 tokens).
    /// Never serialized into OpenAI-compatible payloads.
    #[serde(skip)]
    pub num_ctx: Option<usize>,
}

impl ChatRequest {
    /// Constructs a non-streaming chat completion request.
    #[must_use]
    pub fn new(model: impl Into<String>, messages: Vec<ChatMessage>) -> Self {
        Self {
            model: model.into(),
            messages,
            tools: None,
            temperature: None,
            max_tokens: None,
            stream: false,
            num_ctx: None,
        }
    }
}

/// Token accounting returned by a model completion, including reasoning tokens.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct TokenUsage {
    /// Number of input/prompt tokens.
    #[serde(default)]
    pub prompt_tokens: usize,
    /// Number of visible completion tokens.
    #[serde(default)]
    pub completion_tokens: usize,
    /// Number of hidden/chain-of-thought reasoning tokens (for reasoning models).
    #[serde(default)]
    pub reasoning_tokens: usize,
    /// Total tokens consumed for the request.
    #[serde(default)]
    pub total_tokens: usize,
}

impl TokenUsage {
    /// Returns total output tokens (`completion_tokens + reasoning_tokens`).
    #[must_use]
    pub fn output_tokens(&self) -> usize {
        self.completion_tokens.saturating_add(self.reasoning_tokens)
    }
}

/// Normalized chat completion response from a [`crate::client::ModelClient`].
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ChatResponse {
    /// Optional provider-assigned completion ID.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub id: Option<String>,
    /// Model identifier reported by the server.
    pub model: String,
    /// Assistant message produced by the model.
    pub message: ChatMessage,
    /// Stop/finish reason (e.g., `"stop"`, `"tool_calls"`, `"length"`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub finish_reason: Option<String>,
    /// Token usage accounting.
    #[serde(default)]
    pub usage: TokenUsage,
    /// Measured output throughput in tokens/sec, if available.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tokens_per_sec: Option<f64>,
    /// Wall-clock request latency in milliseconds.
    #[serde(default)]
    pub elapsed_ms: u64,
}

/// Incremental chunk emitted during streaming chat completions.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct StreamChunk {
    /// Optional completion ID.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub id: Option<String>,
    /// Optional model identifier.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub model: Option<String>,
    /// Incremental assistant text delta.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub delta_content: Option<String>,
    /// Incremental reasoning text delta, if exposed by the local server.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub delta_reasoning: Option<String>,
    /// Incremental tool call deltas.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub delta_tool_calls: Vec<ToolCall>,
    /// Terminal finish reason on the final chunk.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub finish_reason: Option<String>,
    /// Optional final token usage summary.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub usage: Option<TokenUsage>,
}

/// Resolved metadata describing a local model instance.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ModelMetadata {
    /// Effective model identifier.
    pub model: String,
    /// Resolved or pinned manifest digest (e.g., `sha256:...`), if available.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub digest: Option<String>,
    /// Maximum context window size in tokens.
    pub context_limit: usize,
}
