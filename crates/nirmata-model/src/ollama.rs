//! Native Ollama `/api/chat` transport used when a [`ChatRequest`] carries an explicit
//! `num_ctx` context window.
//!
//! Ollama's OpenAI-compatible `/v1/chat/completions` endpoint ignores `num_ctx` (both as a
//! top-level field and under `options`) and loads the model with the server default context
//! (4096 tokens unless `OLLAMA_CONTEXT_LENGTH` is set). Longer prompts are then silently
//! truncated. The native endpoint honors `options.num_ctx`, so requests with an explicit
//! context window are translated here. As a fail-closed guard, the context Ollama actually
//! loaded is read back from `/api/ps` and prompts that would not fit are refused.

use std::time::{Duration, SystemTime, UNIX_EPOCH};

use serde::Deserialize;
use serde_json::{json, Map, Value};

use crate::budget::{estimate_messages_tokens, estimate_tokens};
use crate::error::ModelError;
use crate::repair::repair_tool_call_json;
use crate::types::{ChatMessage, ChatRequest, ChatResponse, FunctionCall, Role, TokenUsage, ToolCall};

/// Conservatively estimates prompt tokens for `req`, including serialized tool definitions.
pub(crate) fn estimate_request_tokens(req: &ChatRequest) -> usize {
    let mut total = estimate_messages_tokens(&req.messages);
    if let Some(tools) = req.tools.as_ref().filter(|t| !t.is_empty()) {
        if let Ok(serialized) = serde_json::to_string(tools) {
            total = total.saturating_add(estimate_tokens(&serialized));
        }
    }
    total
}

/// Fails closed with [`ModelError::ContextOverflow`] when `estimated` exceeds `limit`.
pub(crate) fn ensure_fits(
    model: &str,
    estimated: usize,
    limit: usize,
    detail: &str,
) -> Result<(), ModelError> {
    if estimated > limit {
        return Err(ModelError::ContextOverflow {
            model: model.to_string(),
            estimated_prompt_tokens: estimated,
            context_limit: limit,
            detail: detail.to_string(),
        });
    }
    Ok(())
}

/// Builds a native Ollama `/api/chat` request body with `options.num_ctx` set explicitly.
pub(crate) fn build_chat_body(req: &ChatRequest, num_ctx: usize, stream: bool) -> Value {
    let messages: Vec<Value> = req.messages.iter().map(native_message).collect();

    let mut options = Map::new();
    options.insert("num_ctx".to_string(), json!(num_ctx));
    if let Some(temperature) = req.temperature {
        options.insert("temperature".to_string(), json!(temperature));
    }
    if let Some(max_tokens) = req.max_tokens {
        options.insert("num_predict".to_string(), json!(max_tokens));
    }

    let mut body = json!({
        "model": req.model,
        "messages": messages,
        "stream": stream,
        "options": options,
    });
    if let Some(tools) = req.tools.as_ref().filter(|t| !t.is_empty()) {
        body["tools"] = json!(tools);
    }
    body
}

fn native_message(msg: &ChatMessage) -> Value {
    let role = match msg.role {
        Role::System => "system",
        Role::User => "user",
        Role::Assistant => "assistant",
        Role::Tool => "tool",
    };
    let mut out = json!({
        "role": role,
        "content": msg.content.clone().unwrap_or_default(),
    });
    if let Some(calls) = msg.tool_calls.as_ref().filter(|c| !c.is_empty()) {
        let calls: Vec<Value> = calls
            .iter()
            .map(|call| {
                json!({
                    "function": {
                        "name": call.function.name,
                        "arguments": native_arguments(&call.function.arguments),
                    }
                })
            })
            .collect();
        out["tool_calls"] = Value::Array(calls);
    }
    if msg.role == Role::Tool {
        if let Some(name) = &msg.name {
            out["tool_name"] = json!(name);
        }
    }
    out
}

/// Ollama's native API expects tool-call arguments as a JSON object rather than a string.
/// Unrepairable arguments are preserved verbatim under `raw_arguments` so history stays
/// well-formed without silently discarding what the model emitted.
fn native_arguments(raw: &str) -> Value {
    if raw.trim().is_empty() {
        return json!({});
    }
    match repair_tool_call_json(raw) {
        Ok((value @ Value::Object(_), _)) => value,
        _ => json!({ "raw_arguments": raw }),
    }
}

/// One native `/api/chat` response object (the whole response, or one NDJSON stream line).
#[derive(Debug, Default, Deserialize)]
pub(crate) struct NativeChunk {
    #[serde(default)]
    model: Option<String>,
    #[serde(default)]
    message: Option<NativeMessage>,
    #[serde(default)]
    done: bool,
    #[serde(default)]
    done_reason: Option<String>,
    #[serde(default)]
    prompt_eval_count: usize,
    #[serde(default)]
    eval_count: usize,
    #[serde(default)]
    error: Option<String>,
}

#[derive(Debug, Default, Deserialize)]
struct NativeMessage {
    #[serde(default)]
    content: Option<String>,
    #[serde(default)]
    tool_calls: Vec<NativeToolCall>,
}

#[derive(Debug, Deserialize)]
struct NativeToolCall {
    #[serde(default)]
    id: Option<String>,
    function: NativeFunction,
}

#[derive(Debug, Deserialize)]
struct NativeFunction {
    name: String,
    #[serde(default)]
    arguments: Value,
}

/// Accumulates native response chunks into a normalized [`ChatResponse`].
#[derive(Debug)]
pub(crate) struct NativeAccumulator {
    model: Option<String>,
    content: String,
    tool_calls: Vec<ToolCall>,
    done_reason: Option<String>,
    usage: TokenUsage,
    id_seed: u128,
}

impl NativeAccumulator {
    pub(crate) fn new() -> Self {
        let id_seed = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_or(0, |d| d.as_nanos());
        Self {
            model: None,
            content: String::new(),
            tool_calls: Vec::new(),
            done_reason: None,
            usage: TokenUsage::default(),
            id_seed,
        }
    }

    /// Folds one chunk into the accumulator, returning any new assistant text delta.
    pub(crate) fn push(&mut self, chunk: NativeChunk) -> Result<Option<String>, ModelError> {
        if let Some(error) = chunk.error {
            // Ollama reports mid-stream failures as `{"error": "..."}` lines after a 200 header.
            return Err(ModelError::ApiError {
                status: 500,
                body: error,
            });
        }
        if chunk.model.is_some() {
            self.model = chunk.model;
        }

        let mut delta = None;
        if let Some(message) = chunk.message {
            if let Some(text) = message.content.filter(|t| !t.is_empty()) {
                self.content.push_str(&text);
                delta = Some(text);
            }
            for call in message.tool_calls {
                let index = self.tool_calls.len();
                let id = call
                    .id
                    .filter(|id| !id.is_empty())
                    .unwrap_or_else(|| format!("call_{:x}_{index}", self.id_seed));
                let arguments = match call.function.arguments {
                    Value::String(s) => s,
                    Value::Null => "{}".to_string(),
                    other => other.to_string(),
                };
                self.tool_calls.push(ToolCall {
                    id,
                    call_type: "function".to_string(),
                    function: FunctionCall {
                        name: call.function.name,
                        arguments,
                    },
                });
            }
        }

        if chunk.done {
            if chunk.done_reason.is_some() {
                self.done_reason = chunk.done_reason;
            }
            self.usage = TokenUsage {
                prompt_tokens: chunk.prompt_eval_count,
                completion_tokens: chunk.eval_count,
                reasoning_tokens: 0,
                total_tokens: chunk.prompt_eval_count.saturating_add(chunk.eval_count),
            };
        }
        Ok(delta)
    }

    /// Produces the final normalized response.
    pub(crate) fn finish(self, fallback_model: &str, elapsed: Duration) -> ChatResponse {
        let elapsed_ms = elapsed.as_millis().min(u128::from(u64::MAX)) as u64;
        let output_tokens = self.usage.output_tokens();
        let elapsed_secs = elapsed.as_secs_f64();
        let tokens_per_sec = if output_tokens > 0 && elapsed_secs > 0.0 {
            Some((output_tokens as f64) / elapsed_secs)
        } else {
            None
        };

        // Mirror Ollama's OpenAI-compatible layer, which reports `tool_calls` as the
        // finish reason whenever the model proposed tool invocations.
        let finish_reason = if self.tool_calls.is_empty() {
            Some(self.done_reason.unwrap_or_else(|| "stop".to_string()))
        } else {
            Some("tool_calls".to_string())
        };

        let message = ChatMessage {
            role: Role::Assistant,
            content: if self.content.is_empty() {
                None
            } else {
                Some(self.content)
            },
            name: None,
            tool_calls: if self.tool_calls.is_empty() {
                None
            } else {
                Some(self.tool_calls)
            },
            tool_call_id: None,
        };

        ChatResponse {
            id: None,
            model: self.model.unwrap_or_else(|| fallback_model.to_string()),
            message,
            finish_reason,
            usage: self.usage,
            tokens_per_sec,
            elapsed_ms,
        }
    }
}

#[derive(Debug, Deserialize)]
struct PsResponse {
    #[serde(default)]
    models: Vec<PsEntry>,
}

#[derive(Debug, Deserialize)]
struct PsEntry {
    #[serde(default)]
    name: String,
    #[serde(default)]
    model: String,
    #[serde(default)]
    context_length: Option<usize>,
}

/// Extracts the loaded context length for `model` from an Ollama `/api/ps` response body.
///
/// Returns `None` when the body is unparseable, the model is not listed, or the server does
/// not report `context_length`.
pub(crate) fn loaded_context_length(ps_body: &str, model: &str) -> Option<usize> {
    let ps: PsResponse = serde_json::from_str(ps_body).ok()?;
    let with_latest = if model.contains(':') {
        None
    } else {
        Some(format!("{model}:latest"))
    };
    let matches = |candidate: &str| {
        !candidate.is_empty()
            && (candidate == model || with_latest.as_deref() == Some(candidate))
    };
    ps.models
        .into_iter()
        .find(|entry| matches(&entry.name) || matches(&entry.model))
        .and_then(|entry| entry.context_length)
        .filter(|ctx| *ctx > 0)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::types::ToolDefinition;

    #[test]
    fn build_chat_body_sets_num_ctx_and_translates_tool_history() {
        let mut req = ChatRequest::new(
            "qwen2.5-coder:3b",
            vec![
                ChatMessage::system("sys"),
                ChatMessage::user("read it"),
                ChatMessage::assistant_tool_calls(
                    None,
                    vec![ToolCall::new("tc-1", "file_read", r#"{"path":"a.txt"}"#)],
                ),
                ChatMessage::tool_result("tc-1", "file_read", "contents"),
            ],
        );
        req.tools = Some(vec![ToolDefinition::function(
            "file_read",
            "Read a file",
            json!({"type": "object"}),
        )]);
        req.max_tokens = Some(256);
        req.temperature = Some(0.2);

        let body = build_chat_body(&req, 16_384, false);
        assert_eq!(body["options"]["num_ctx"], json!(16_384));
        assert_eq!(body["options"]["num_predict"], json!(256));
        assert_eq!(body["stream"], json!(false));
        assert_eq!(body["tools"][0]["function"]["name"], json!("file_read"));
        assert_eq!(
            body["messages"][2]["tool_calls"][0]["function"]["arguments"],
            json!({"path": "a.txt"})
        );
        assert_eq!(body["messages"][2]["content"], json!(""));
        assert_eq!(body["messages"][3]["role"], json!("tool"));
        assert_eq!(body["messages"][3]["tool_name"], json!("file_read"));
    }

    #[test]
    fn unrepairable_tool_arguments_are_preserved_not_dropped() {
        assert_eq!(native_arguments(""), json!({}));
        assert_eq!(
            native_arguments("definitely not json"),
            json!({"raw_arguments": "definitely not json"})
        );
    }

    #[test]
    fn loaded_context_length_matches_name_and_implicit_latest_tag() {
        let body = r#"{"models":[{"name":"qwen2.5-coder:3b","model":"qwen2.5-coder:3b","context_length":16384},{"name":"llama3.2:latest","model":"llama3.2:latest","context_length":4096}]}"#;
        assert_eq!(loaded_context_length(body, "qwen2.5-coder:3b"), Some(16_384));
        assert_eq!(loaded_context_length(body, "llama3.2"), Some(4096));
        assert_eq!(loaded_context_length(body, "missing:1b"), None);
        assert_eq!(loaded_context_length("not json", "qwen2.5-coder:3b"), None);
    }
}
