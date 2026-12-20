//! Local OpenAI-compatible model client, digest pinning, JSON tool-call repair,
//! context budgeting, loop-breaker ("Attack the premise"), and offline mock server.

pub mod budget;
pub mod client;
pub mod error;
pub mod loop_breaker;
pub mod mock;
pub mod ollama;
pub mod provider;
pub mod repair;
pub mod repetition;
pub mod types;

pub use budget::{
    compact_messages, estimate_messages_tokens, estimate_tokens, ContextBudget,
    COMPACTION_THRESHOLD_PERCENT,
};
pub use client::{ModelClient, OpenAiLocalClient};
pub use error::ModelError;
pub use loop_breaker::{
    canonical_call_fingerprint, fingerprint_error, FailureSignature, LoopAction, LoopBreaker,
    DEFAULT_PREMISE_CHECK_THRESHOLD,
};
pub use mock::{MockModelClient, MockModelServer, ScriptedResponse};
pub use provider::{
    estimate_cost_usd, MultiProviderClient, ProviderEndpointConfig, ProviderSpend, SpendSnapshot,
    SpendTracker, ANTHROPIC_VERSION,
};
pub use repair::{
    extract_content_tool_call, repair_tool_call_json, validate_tool_exists,
    CONTENT_EXTRACTED_CALL_PREFIX, CONTENT_REPAIRED_CALL_PREFIX,
};
pub use repetition::{is_repetition_dominated, MIN_FRAGMENT_LENGTH};
pub use types::{
    ChatMessage, ChatRequest, ChatResponse, FunctionCall, FunctionDefinition, ModelMetadata, Role,
    StreamChunk, TokenUsage, ToolCall, ToolDefinition,
};
