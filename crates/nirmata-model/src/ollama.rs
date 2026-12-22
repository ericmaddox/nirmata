//! Native Ollama `/api/chat` transport used when a [`ChatRequest`] carries an explicit
//! `num_ctx` context window.
//!
//! Ollama's OpenAI-compatible `/v1/chat/completions` endpoint ignores `num_ctx` (both as a
//! top-level field and under `options`) and loads the model with the server default context
//! (4096 tokens unless `OLLAMA_CONTEXT_LENGTH` is set). Longer prompts are then silently
//! truncated. The native endpoint honors `options.num_ctx`, so requests with an explicit
//! context window are translated here. As a fail-closed guard, the context Ollama actually
//! loaded is read back from `/api/ps` and prompts that would not fit are refused.

use std::collections::HashMap;
use std::sync::{Mutex, OnceLock};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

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
                if self.content.len() >= crate::repetition::MIN_FRAGMENT_LENGTH
                    && self.content.len() % 256 < 64
                    && crate::repetition::is_repetition_dominated(&self.content)
                {
                    return Err(ModelError::RepetitionLoop(
                        "model entered a verbatim repetition loop".to_string(),
                    ));
                }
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

/// Timeout for Ollama `/api/show` metadata probes so turns never stall when the server is slow.
pub const SHOW_PROBE_TIMEOUT: Duration = Duration::from_secs(3);

/// Extracts the model's maximum context window from an Ollama `/api/show` JSON payload.
///
/// Looks for keys ending in `.context_length` inside `model_info` and returns the smallest
/// positive numeric value found (deterministic across map iteration order). Returns `None`
/// when `model_info` is absent or contains no valid `.context_length` entry.
#[must_use]
pub fn parse_show_context_length(body: &Value) -> Option<usize> {
    let model_info = body.get("model_info")?.as_object()?;
    model_info
        .iter()
        .filter(|(key, _)| key.ends_with(".context_length"))
        .filter_map(|(_, value)| json_positive_usize(value))
        .min()
}

fn json_positive_usize(value: &Value) -> Option<usize> {
    let n = if let Some(u) = value.as_u64() {
        usize::try_from(u).ok()?
    } else if let Some(i) = value.as_i64() {
        if i <= 0 {
            return None;
        }
        usize::try_from(i).ok()?
    } else {
        let f = value.as_f64()?;
        if !f.is_finite() || f <= 0.0 || f > (usize::MAX as f64) {
            return None;
        }
        f.trunc() as usize
    };
    (n > 0).then_some(n)
}

/// Clamps `requested` down to `reported` when `reported` is strictly smaller and positive.
///
/// Never clamps *up* past `requested`, and returns `requested` unchanged on `None`.
#[must_use]
pub fn clamp_context_window(requested: usize, reported: Option<usize>) -> usize {
    match reported {
        Some(max_ctx) if max_ctx > 0 && max_ctx < requested => max_ctx,
        _ => requested,
    }
}

/// Calls Ollama `/api/show` for `model` and returns its reported max context window.
///
/// Fails open: returns `None` (and logs at debug level) on transport errors, timeouts,
/// non-2xx responses, invalid JSON, or missing `.context_length` metadata.
pub async fn fetch_model_context_length(
    http: &reqwest::Client,
    base_url: &str,
    api_key: Option<&str>,
    model: &str,
) -> Option<usize> {
    let url = format!("{}/api/show", base_url.trim_end_matches('/'));
    let mut builder = http
        .post(&url)
        .timeout(SHOW_PROBE_TIMEOUT)
        .json(&json!({ "model": model }));
    if let Some(key) = api_key {
        builder = builder.bearer_auth(key);
    }

    let resp = match builder.send().await {
        Ok(resp) => resp,
        Err(err) => {
            tracing::debug!(url = %url, model = %model, error = %err, "Ollama /api/show probe failed; falling back to requested num_ctx");
            return None;
        }
    };
    if !resp.status().is_success() {
        tracing::debug!(url = %url, model = %model, status = %resp.status(), "Ollama /api/show returned non-success; falling back to requested num_ctx");
        return None;
    }

    let body: Value = match resp.json().await {
        Ok(body) => body,
        Err(err) => {
            tracing::debug!(url = %url, model = %model, error = %err, "Ollama /api/show returned invalid JSON; falling back to requested num_ctx");
            return None;
        }
    };

    let ctx = parse_show_context_length(&body);
    if ctx.is_none() {
        tracing::debug!(url = %url, model = %model, "Ollama /api/show omitted .context_length in model_info; falling back to requested num_ctx");
    }
    ctx
}

/// How long negative `/api/show` probe results (`None` on error, timeout, or missing metadata)
/// are cached so unreachable servers or models without `.context_length` do not stall every turn.
pub const NEGATIVE_CACHE_TTL: Duration = Duration::from_secs(30);

#[derive(Debug, Clone, Copy)]
struct CachedContextEntry {
    value: Option<usize>,
    /// `None` means cached indefinitely (positive hits); `Some(deadline)` is used for negative TTL.
    expires_at: Option<Instant>,
}


/// Shared HTTP client for Ollama `/api/show` probes with `.no_proxy()` so local Ollama traffic
/// never routes through ambient `HTTP_PROXY`/`HTTPS_PROXY` settings.
fn show_http_client() -> Option<&'static reqwest::Client> {
    static CLIENT: OnceLock<Option<reqwest::Client>> = OnceLock::new();
    CLIENT
        .get_or_init(|| {
            reqwest::Client::builder()
                .no_proxy()
                .timeout(SHOW_PROBE_TIMEOUT)
                .build()
                .map_err(|err| {
                    tracing::debug!(error = %err, "failed to build shared HTTP client for Ollama /api/show probe");
                })
                .ok()
        })
        .as_ref()
}

fn context_length_cache() -> &'static Mutex<HashMap<(String, String), CachedContextEntry>> {
    static CACHE: OnceLock<Mutex<HashMap<(String, String), CachedContextEntry>>> = OnceLock::new();
    CACHE.get_or_init(|| Mutex::new(HashMap::new()))
}

/// Returns the cached Ollama `/api/show` context length for `(base_url, model)`, probing on miss.
///
/// Positive hits are cached indefinitely; negative results (`None`) are cached for
/// [`NEGATIVE_CACHE_TTL`] so transient failures recover quickly without paying the probe
/// timeout on every turn.
pub async fn cached_model_context_length(
    base_url: &str,
    api_key: Option<&str>,
    model: &str,
) -> Option<usize> {
    cached_model_context_length_with_ttl(base_url, api_key, model, NEGATIVE_CACHE_TTL).await
}

async fn cached_model_context_length_with_ttl(
    base_url: &str,
    api_key: Option<&str>,
    model: &str,
    negative_ttl: Duration,
) -> Option<usize> {
    let normalized_base = base_url.trim_end_matches('/').to_string();
    let cache_key = (normalized_base.clone(), model.to_string());
    if let Ok(guard) = context_length_cache().lock() {
        if let Some(entry) = guard.get(&cache_key) {
            let valid = entry.expires_at.is_none_or(|deadline| Instant::now() < deadline);
            if valid {
                return entry.value;
            }
        }
    }

    let http = show_http_client()?;
    let ctx = fetch_model_context_length(http, &normalized_base, api_key, model).await;
    let entry = match ctx {
        Some(value) => CachedContextEntry {
            value: Some(value),
            expires_at: None,
        },
        None => CachedContextEntry {
            value: None,
            expires_at: Some(Instant::now() + negative_ttl),
        },
    };
    if let Ok(mut guard) = context_length_cache().lock() {
        guard.insert(cache_key, entry);
    }
    ctx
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

    #[test]
    fn parse_show_context_length_extracts_arch_key_and_handles_missing_or_invalid() {
        let llama = json!({
            "model_info": {
                "general.architecture": "llama",
                "llama.context_length": 8192
            }
        });
        assert_eq!(parse_show_context_length(&llama), Some(8192));

        let qwen_float = json!({
            "model_info": {
                "qwen2.context_length": 32768.0
            }
        });
        assert_eq!(parse_show_context_length(&qwen_float), Some(32_768));

        let multi = json!({
            "model_info": {
                "a.context_length": 65536,
                "b.context_length": 16384
            }
        });
        assert_eq!(parse_show_context_length(&multi), Some(16_384));

        assert_eq!(parse_show_context_length(&json!({"model_info": {}})), None);
        assert_eq!(
            parse_show_context_length(&json!({"model_info": {"llama.context_length": 0}})),
            None
        );
        assert_eq!(
            parse_show_context_length(&json!({"model_info": {"llama.context_length": "8192"}})),
            None
        );
        assert_eq!(parse_show_context_length(&json!({})), None);
    }

    #[test]
    fn clamp_context_window_clamps_down_only() {
        // Model window smaller than requested -> clamp down.
        assert_eq!(clamp_context_window(32_768, Some(8_192)), 8_192);
        // Model window larger than requested -> leave requested unchanged.
        assert_eq!(clamp_context_window(32_768, Some(131_072)), 32_768);
        // Equal -> unchanged.
        assert_eq!(clamp_context_window(32_768, Some(32_768)), 32_768);
        // Missing or zero -> fail open to requested.
        assert_eq!(clamp_context_window(32_768, None), 32_768);
        assert_eq!(clamp_context_window(32_768, Some(0)), 32_768);
    }

    async fn spawn_show_server(status: &str, body: &str) -> (String, std::sync::Arc<std::sync::atomic::AtomicUsize>) {
        use std::sync::atomic::{AtomicUsize, Ordering};
        use std::sync::Arc;
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        use tokio::net::TcpListener;

        let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
        let addr = listener.local_addr().expect("local_addr");
        let hits = Arc::new(AtomicUsize::new(0));
        let hits_task = Arc::clone(&hits);
        let status = status.to_string();
        let body = body.to_string();

        tokio::spawn(async move {
            while let Ok((mut socket, _)) = listener.accept().await {
                hits_task.fetch_add(1, Ordering::SeqCst);
                let mut buf = [0u8; 4096];
                let _ = socket.read(&mut buf).await;
                let resp = format!(
                    "HTTP/1.1 {status}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                    body.len()
                );
                let _ = socket.write_all(resp.as_bytes()).await;
            }
        });

        (format!("http://{addr}"), hits)
    }

    #[tokio::test]
    async fn cached_model_context_length_caches_positive_results() {
        use std::sync::atomic::Ordering;

        let (base_url, hits) = spawn_show_server(
            "200 OK",
            r#"{"model_info":{"llama.context_length":8192}}"#,
        )
        .await;

        let first = cached_model_context_length(&base_url, None, "llama3.2:3b").await;
        let second = cached_model_context_length(&base_url, None, "llama3.2:3b").await;
        assert_eq!(first, Some(8_192));
        assert_eq!(second, Some(8_192));
        assert_eq!(hits.load(Ordering::SeqCst), 1);
    }

    #[tokio::test]
    async fn cached_model_context_length_fails_open_on_error_and_missing_key() {
        let (err_url, _) = spawn_show_server("404 Not Found", r#"{"error":"not found"}"#).await;
        assert_eq!(cached_model_context_length(&err_url, None, "missing:1b").await, None);

        let (missing_key_url, _) = spawn_show_server("200 OK", r#"{"model_info":{"general.architecture":"llama"}}"#).await;
        assert_eq!(cached_model_context_length(&missing_key_url, None, "nokey:1b").await, None);
    }

    #[tokio::test]
    async fn cached_model_context_length_negatively_caches_failures_with_ttl() {
        use std::sync::atomic::Ordering;

        let (err_url, hits) = spawn_show_server("404 Not Found", r#"{"error":"not found"}"#).await;
        let ttl = Duration::from_millis(80);

        assert_eq!(
            cached_model_context_length_with_ttl(&err_url, None, "flaky:1b", ttl).await,
            None
        );
        assert_eq!(hits.load(Ordering::SeqCst), 1);

        // Immediate retry within TTL should hit the negative cache without re-probing.
        assert_eq!(
            cached_model_context_length_with_ttl(&err_url, None, "flaky:1b", ttl).await,
            None
        );
        assert_eq!(hits.load(Ordering::SeqCst), 1);

        // After TTL expires, the probe retries.
        tokio::time::sleep(Duration::from_millis(100)).await;
        assert_eq!(
            cached_model_context_length_with_ttl(&err_url, None, "flaky:1b", ttl).await,
            None
        );
        assert_eq!(hits.load(Ordering::SeqCst), 2);
    }
}
