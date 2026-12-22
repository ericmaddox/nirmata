//! Local OpenAI-compatible model client trait and HTTP implementation with
//! Ollama manifest digest pinning and throughput measurement.

use std::collections::BTreeMap;
use std::time::{Duration, Instant};

use async_trait::async_trait;
use futures_util::StreamExt;
use reqwest::Url;
use serde::Deserialize;
use serde_json::json;

use crate::error::ModelError;
use crate::ollama;
use crate::types::{
    ChatMessage, ChatRequest, ChatResponse, FunctionCall, Role, TokenUsage, ToolCall,
};

/// Default HTTP request timeout for local model completions (5 minutes).
const DEFAULT_REQUEST_TIMEOUT: Duration = Duration::from_secs(300);

/// Default timeout waiting for the first streamed chunk (allows local prefill / reasoning
/// while firing cleanly before [`DEFAULT_REQUEST_TIMEOUT`]).
const DEFAULT_FIRST_TOKEN_TIMEOUT: Duration = Duration::from_secs(240);

/// Default inter-chunk idle stall timeout once streaming has produced at least one chunk.
const DEFAULT_INTER_CHUNK_TIMEOUT: Duration = Duration::from_secs(60);

/// Reads the next item from a streamed HTTP response under a two-stage idle watchdog:
/// a generous first-token window before any chunk arrives, and a tighter inter-chunk
/// window once streaming is underway.
pub(crate) async fn next_stream_chunk<S, T, E>(
    stream: &mut S,
    saw_first_chunk: bool,
    first_token_timeout: Duration,
    inter_chunk_timeout: Duration,
) -> Result<Option<T>, ModelError>
where
    S: futures_util::Stream<Item = Result<T, E>> + Unpin,
    ModelError: From<E>,
{
    let window = if saw_first_chunk {
        inter_chunk_timeout
    } else {
        first_token_timeout
    };
    match tokio::time::timeout(window, stream.next()).await {
        Ok(Some(Ok(item))) => Ok(Some(item)),
        Ok(Some(Err(err))) => Err(ModelError::from(err)),
        Ok(None) => Ok(None),
        Err(_) if !saw_first_chunk => Err(ModelError::StreamTimeout(format!(
            "no output received within {:.1}s (first-token timeout)",
            first_token_timeout.as_secs_f64()
        ))),
        Err(_) => Err(ModelError::StreamTimeout(format!(
            "no new chunk received for {:.1}s (inter-chunk idle timeout)",
            inter_chunk_timeout.as_secs_f64()
        ))),
    }
}

/// Asynchronous client interface for local OpenAI-compatible model backends.
#[async_trait]
pub trait ModelClient: Send + Sync {
    /// Executes a chat completion request and returns the normalized response.
    async fn chat(&self, req: &ChatRequest) -> Result<ChatResponse, ModelError>;

    /// Executes a chat completion request while invoking `on_delta` for each streamed text chunk.
    ///
    /// Default implementation falls back to [`Self::chat`] and emits the full assistant content
    /// once so mock/non-streaming clients remain 100% backward compatible.
    async fn chat_stream(
        &self,
        req: &ChatRequest,
        mut on_delta: Box<dyn FnMut(String) + Send>,
    ) -> Result<ChatResponse, ModelError> {
        let resp = self.chat(req).await?;
        if let Some(content) = resp.message.content.as_deref() {
            if !content.is_empty() {
                on_delta(content.to_string());
            }
        }
        Ok(resp)
    }

    /// Resolves the model manifest digest reported by the local server, if available.
    async fn resolve_digest(&self, model: &str) -> Result<Option<String>, ModelError>;

    /// Verifies that the local server's digest for `model` matches `expected` (fail-closed).
    async fn verify_pinned_digest(&self, model: &str, expected: &str) -> Result<(), ModelError>;
}

/// Normalizes a digest string for comparison by trimming whitespace, lowercasing,
/// and stripping an optional `sha256:` prefix.
#[must_use]
pub(crate) fn normalize_digest(digest: &str) -> String {
    let trimmed = digest.trim().to_ascii_lowercase();
    trimmed
        .strip_prefix("sha256:")
        .unwrap_or(&trimmed)
        .to_string()
}

/// Fail-closed digest equality check shared by [`OpenAiLocalClient`] and mock clients.
pub(crate) fn verify_digest_match(
    model: &str,
    expected: &str,
    actual: Option<&str>,
) -> Result<(), ModelError> {
    let norm_expected = normalize_digest(expected);
    if norm_expected.is_empty() {
        return Err(ModelError::DigestMismatch {
            model: model.to_string(),
            expected: expected.to_string(),
            actual: actual.map(ToString::to_string),
        });
    }

    let Some(actual_raw) = actual else {
        return Err(ModelError::DigestMismatch {
            model: model.to_string(),
            expected: expected.to_string(),
            actual: None,
        });
    };

    let norm_actual = normalize_digest(actual_raw);
    if norm_actual.is_empty() || norm_actual != norm_expected {
        return Err(ModelError::DigestMismatch {
            model: model.to_string(),
            expected: expected.to_string(),
            actual: Some(actual_raw.to_string()),
        });
    }

    Ok(())
}

/// OpenAI-compatible HTTP client targeting a local model runtime (Ollama / llama.cpp).
#[derive(Debug, Clone)]
pub struct OpenAiLocalClient {
    base_url: String,
    chat_url: String,
    api_key: Option<String>,
    http: reqwest::Client,
}

impl OpenAiLocalClient {
    /// Constructs a new [`OpenAiLocalClient`] from a base URL (e.g. `http://127.0.0.1:11434`)
    /// or full chat completions URL (`http://127.0.0.1:11434/v1/chat/completions`).
    pub fn new(endpoint: impl AsRef<str>) -> Result<Self, ModelError> {
        let raw = endpoint.as_ref().trim();
        if raw.is_empty() {
            return Err(ModelError::InvalidEndpoint(
                "endpoint URL must not be empty".to_string(),
            ));
        }

        let parsed = Url::parse(raw)
            .map_err(|e| ModelError::InvalidEndpoint(format!("invalid URL '{raw}': {e}")))?;

        match parsed.scheme() {
            "http" | "https" => {}
            other => {
                return Err(ModelError::InvalidEndpoint(format!(
                    "unsupported URL scheme '{other}' (expected http or https)"
                )));
            }
        }
        if parsed.host_str().is_none() {
            return Err(ModelError::InvalidEndpoint(format!(
                "endpoint URL '{raw}' is missing a host"
            )));
        }

        let trimmed = raw.trim_end_matches('/');
        let (base_url, chat_url) = if let Some(prefix) = trimmed.strip_suffix("/v1/chat/completions")
        {
            (prefix.to_string(), trimmed.to_string())
        } else if let Some(prefix) = trimmed.strip_suffix("/v1") {
            (
                prefix.to_string(),
                format!("{trimmed}/chat/completions"),
            )
        } else {
            (
                trimmed.to_string(),
                format!("{trimmed}/v1/chat/completions"),
            )
        };

        let http = reqwest::Client::builder()
            .timeout(DEFAULT_REQUEST_TIMEOUT)
            .build()?;

        Ok(Self {
            base_url,
            chat_url,
            api_key: None,
            http,
        })
    }

    /// Constructs an [`OpenAiLocalClient`] reusing an existing `reqwest::Client` pool
    /// (with no auth headers baked into the client; Bearer auth is applied per request).
    pub(crate) fn from_shared_http(
        endpoint: impl AsRef<str>,
        http: reqwest::Client,
    ) -> Result<Self, ModelError> {
        let mut client = Self::new(endpoint)?;
        client.http = http;
        Ok(client)
    }

    /// Attaches an optional Bearer API key for local servers that require auth headers.
    #[must_use]
    pub fn with_api_key(mut self, api_key: impl Into<String>) -> Self {
        self.api_key = Some(api_key.into());
        self
    }

    /// Returns the normalized base server URL (without `/v1/chat/completions`).
    #[must_use]
    pub fn base_url(&self) -> &str {
        &self.base_url
    }

    /// Returns the resolved `/v1/chat/completions` URL.
    #[must_use]
    pub fn chat_url(&self) -> &str {
        &self.chat_url
    }

    /// Sends `req` to Ollama's native `/api/chat` with `options.num_ctx = num_ctx`.
    ///
    /// Fails closed with [`ModelError::ContextOverflow`] if the prompt cannot fit `num_ctx`
    /// (checked before sending) or the context Ollama actually loaded (read back from
    /// `/api/ps` after the response). Returns `Ok(None)` when the server has no native
    /// endpoint (HTTP 404/405, e.g. llama.cpp) so callers fall back to `/v1`.
    async fn chat_ollama_native(
        &self,
        req: &ChatRequest,
        num_ctx: usize,
        on_delta: Option<&mut (dyn FnMut(String) + Send)>,
    ) -> Result<Option<ChatResponse>, ModelError> {
        let estimated = ollama::estimate_request_tokens(req);
        ollama::ensure_fits(&req.model, estimated, num_ctx, "requested num_ctx")?;

        let started = Instant::now();
        let body = ollama::build_chat_body(req, num_ctx, on_delta.is_some());
        let mut builder = self
            .http
            .post(format!("{}/api/chat", self.base_url))
            .json(&body);
        if let Some(key) = &self.api_key {
            builder = builder.bearer_auth(key);
        }

        let resp = builder.send().await?;
        let status = resp.status();
        if status == reqwest::StatusCode::NOT_FOUND
            || status == reqwest::StatusCode::METHOD_NOT_ALLOWED
        {
            // No native endpoint (non-Ollama server) or unknown model; `/v1` reports the latter.
            return Ok(None);
        }
        if !status.is_success() {
            let body = resp.text().await?;
            return Err(ModelError::ApiError {
                status: status.as_u16(),
                body,
            });
        }

        let mut acc = ollama::NativeAccumulator::new();
        match on_delta {
            None => {
                let text = resp.text().await?;
                acc.push(serde_json::from_str(&text)?)?;
            }
            Some(on_delta) => {
                let mut stream = resp.bytes_stream();
                let mut buffer = String::new();
                let mut saw_first_chunk = false;
                while let Some(chunk) = next_stream_chunk(
                    &mut stream,
                    saw_first_chunk,
                    DEFAULT_FIRST_TOKEN_TIMEOUT,
                    DEFAULT_INTER_CHUNK_TIMEOUT,
                )
                .await?
                {
                    saw_first_chunk = true;
                    buffer.push_str(&String::from_utf8_lossy(&chunk));
                    while let Some(newline_pos) = buffer.find('\n') {
                        let line = buffer[..newline_pos].trim().to_string();
                        buffer.drain(..=newline_pos);
                        push_ndjson_line(&mut acc, &line, on_delta)?;
                    }
                }
                let rest = buffer.trim().to_string();
                push_ndjson_line(&mut acc, &rest, on_delta)?;
            }
        }
        let response = acc.finish(&req.model, started.elapsed());

        self.verify_loaded_context(&req.model, estimated).await?;
        Ok(Some(response))
    }

    /// Guard against Ollama loading a smaller context than requested (e.g. clamped by the
    /// server). Only positive evidence of a too-small context fails; if `/api/ps` is
    /// unavailable the explicitly requested `num_ctx` (already checked) stands.
    async fn verify_loaded_context(&self, model: &str, estimated: usize) -> Result<(), ModelError> {
        let mut builder = self.http.get(format!("{}/api/ps", self.base_url));
        if let Some(key) = &self.api_key {
            builder = builder.bearer_auth(key);
        }
        let Ok(resp) = builder.send().await else {
            return Ok(());
        };
        if !resp.status().is_success() {
            return Ok(());
        }
        let Ok(body) = resp.text().await else {
            return Ok(());
        };
        if let Some(loaded) = ollama::loaded_context_length(&body, model) {
            ollama::ensure_fits(
                model,
                estimated,
                loaded,
                "context Ollama actually loaded, per /api/ps",
            )?;
        }
        Ok(())
    }
}

fn push_ndjson_line(
    acc: &mut ollama::NativeAccumulator,
    line: &str,
    on_delta: &mut (dyn FnMut(String) + Send),
) -> Result<(), ModelError> {
    if line.is_empty() {
        return Ok(());
    }
    let chunk: ollama::NativeChunk = serde_json::from_str(line)?;
    if let Some(delta) = acc.push(chunk)? {
        on_delta(delta);
    }
    Ok(())
}

#[derive(Debug, Deserialize)]
struct WireChatResponse {
    #[serde(default)]
    id: Option<String>,
    #[serde(default)]
    model: Option<String>,
    #[serde(default)]
    choices: Vec<WireChoice>,
    #[serde(default)]
    usage: Option<WireUsage>,
}

#[derive(Debug, Deserialize)]
struct WireChoice {
    message: ChatMessage,
    #[serde(default)]
    finish_reason: Option<String>,
}

#[derive(Debug, Deserialize)]
struct WireStreamChunk {
    #[serde(default)]
    id: Option<String>,
    #[serde(default)]
    model: Option<String>,
    #[serde(default)]
    choices: Vec<WireStreamChoice>,
    #[serde(default)]
    usage: Option<WireUsage>,
}

#[derive(Debug, Deserialize)]
struct WireStreamChoice {
    #[serde(default)]
    delta: WireStreamDelta,
    #[serde(default)]
    finish_reason: Option<String>,
}

#[derive(Debug, Default, Deserialize)]
struct WireStreamDelta {
    #[serde(default)]
    content: Option<String>,
    #[serde(default)]
    tool_calls: Option<Vec<WireStreamToolCall>>,
}

#[derive(Debug, Deserialize)]
struct WireStreamToolCall {
    #[serde(default)]
    index: usize,
    #[serde(default)]
    id: Option<String>,
    #[serde(default, rename = "type")]
    call_type: Option<String>,
    #[serde(default)]
    function: Option<WireStreamFunction>,
}

#[derive(Debug, Default, Deserialize)]
struct WireStreamFunction {
    #[serde(default)]
    name: Option<String>,
    #[serde(default)]
    arguments: Option<String>,
}

#[derive(Debug, Deserialize)]
struct WireUsage {
    #[serde(default)]
    prompt_tokens: usize,
    #[serde(default)]
    completion_tokens: usize,
    #[serde(default)]
    reasoning_tokens: usize,
    #[serde(default)]
    total_tokens: usize,
    #[serde(default)]
    completion_tokens_details: Option<WireCompletionDetails>,
}

#[derive(Debug, Deserialize)]
struct WireCompletionDetails {
    #[serde(default)]
    reasoning_tokens: usize,
}

impl From<WireUsage> for TokenUsage {
    fn from(wire: WireUsage) -> Self {
        let reasoning_tokens = if wire.reasoning_tokens > 0 {
            wire.reasoning_tokens
        } else {
            wire.completion_tokens_details
                .map_or(0, |d| d.reasoning_tokens)
        };
        let total_tokens = if wire.total_tokens > 0 {
            wire.total_tokens
        } else {
            wire.prompt_tokens
                .saturating_add(wire.completion_tokens)
                .saturating_add(reasoning_tokens)
        };
        Self {
            prompt_tokens: wire.prompt_tokens,
            completion_tokens: wire.completion_tokens,
            reasoning_tokens,
            total_tokens,
        }
    }
}

#[derive(Debug, Deserialize)]
struct OllamaTagsResponse {
    #[serde(default)]
    models: Vec<OllamaTagEntry>,
}

#[derive(Debug, Deserialize)]
struct OllamaTagEntry {
    name: String,
    #[serde(default)]
    digest: Option<String>,
}

#[derive(Debug, Deserialize)]
struct OllamaShowResponse {
    #[serde(default)]
    digest: Option<String>,
}

#[async_trait]
impl ModelClient for OpenAiLocalClient {
    async fn chat(&self, req: &ChatRequest) -> Result<ChatResponse, ModelError> {
        if let Some(num_ctx) = req.num_ctx {
            if let Some(resp) = self.chat_ollama_native(req, num_ctx, None).await? {
                return Ok(resp);
            }
        }

        let started = Instant::now();

        let mut builder = self.http.post(&self.chat_url).json(req);
        if let Some(key) = &self.api_key {
            builder = builder.bearer_auth(key);
        }

        let resp = builder.send().await?;
        let status = resp.status();
        let body = resp.text().await?;

        if !status.is_success() {
            return Err(ModelError::ApiError {
                status: status.as_u16(),
                body,
            });
        }

        let elapsed = started.elapsed();
        let elapsed_ms = elapsed.as_millis().min(u128::from(u64::MAX)) as u64;

        let wire: WireChatResponse = serde_json::from_str(&body)?;
        let choice = wire.choices.into_iter().next().ok_or_else(|| {
            ModelError::EmptyResponse("model response contained zero choices".to_string())
        })?;

        let usage: TokenUsage = wire.usage.map(Into::into).unwrap_or_default();
        let output_tokens = usage.output_tokens();
        let elapsed_secs = elapsed.as_secs_f64();
        let tokens_per_sec = if output_tokens > 0 && elapsed_secs > 0.0 {
            Some((output_tokens as f64) / elapsed_secs)
        } else {
            None
        };

        Ok(ChatResponse {
            id: wire.id,
            model: wire.model.unwrap_or_else(|| req.model.clone()),
            message: choice.message,
            finish_reason: choice.finish_reason,
            usage,
            tokens_per_sec,
            elapsed_ms,
        })
    }

    async fn chat_stream(
        &self,
        req: &ChatRequest,
        mut on_delta: Box<dyn FnMut(String) + Send>,
    ) -> Result<ChatResponse, ModelError> {
        if let Some(num_ctx) = req.num_ctx {
            if let Some(resp) = self
                .chat_ollama_native(req, num_ctx, Some(on_delta.as_mut()))
                .await?
            {
                return Ok(resp);
            }
        }

        let started = Instant::now();
        let mut stream_req = req.clone();
        stream_req.stream = true;

        let mut builder = self.http.post(&self.chat_url).json(&stream_req);
        if let Some(key) = &self.api_key {
            builder = builder.bearer_auth(key);
        }

        let resp = builder.send().await?;
        let status = resp.status();
        if !status.is_success() {
            let body = resp.text().await?;
            return Err(ModelError::ApiError {
                status: status.as_u16(),
                body,
            });
        }

        let is_sse = resp
            .headers()
            .get(reqwest::header::CONTENT_TYPE)
            .and_then(|v| v.to_str().ok())
            .is_some_and(|ct| ct.to_ascii_lowercase().contains("text/event-stream"));

        if !is_sse {
            let body = resp.text().await?;
            let elapsed = started.elapsed();
            let elapsed_ms = elapsed.as_millis().min(u128::from(u64::MAX)) as u64;
            let wire: WireChatResponse = serde_json::from_str(&body)?;
            let choice = wire.choices.into_iter().next().ok_or_else(|| {
                ModelError::EmptyResponse("model response contained zero choices".to_string())
            })?;
            if let Some(content) = choice.message.content.as_deref() {
                if !content.is_empty() {
                    on_delta(content.to_string());
                }
            }
            let usage: TokenUsage = wire.usage.map(Into::into).unwrap_or_default();
            let output_tokens = usage.output_tokens();
            let elapsed_secs = elapsed.as_secs_f64();
            let tokens_per_sec = if output_tokens > 0 && elapsed_secs > 0.0 {
                Some((output_tokens as f64) / elapsed_secs)
            } else {
                None
            };
            return Ok(ChatResponse {
                id: wire.id,
                model: wire.model.unwrap_or_else(|| req.model.clone()),
                message: choice.message,
                finish_reason: choice.finish_reason,
                usage,
                tokens_per_sec,
                elapsed_ms,
            });
        }

        let mut stream = resp.bytes_stream();
        let mut buffer = String::new();
        let mut resp_id: Option<String> = None;
        let mut resp_model: Option<String> = None;
        let mut finish_reason: Option<String> = None;
        let mut usage = TokenUsage::default();
        let mut content_buf = String::new();
        let mut tool_acc: BTreeMap<usize, (String, String, String, String)> = BTreeMap::new();

        let mut saw_first_chunk = false;
        while let Some(bytes) = next_stream_chunk(
            &mut stream,
            saw_first_chunk,
            DEFAULT_FIRST_TOKEN_TIMEOUT,
            DEFAULT_INTER_CHUNK_TIMEOUT,
        )
        .await?
        {
            saw_first_chunk = true;
            buffer.push_str(&String::from_utf8_lossy(&bytes));

            while let Some(newline_pos) = buffer.find('\n') {
                let raw_line = buffer[..newline_pos].trim_end_matches('\r').trim().to_string();
                buffer.drain(..=newline_pos);

                let Some(data) = raw_line.strip_prefix("data:") else {
                    continue;
                };
                let data = data.trim();
                if data.is_empty() || data == "[DONE]" {
                    continue;
                }
                let Ok(parsed) = serde_json::from_str::<WireStreamChunk>(data) else {
                    continue;
                };
                if parsed.id.is_some() {
                    resp_id = parsed.id;
                }
                if parsed.model.is_some() {
                    resp_model = parsed.model;
                }
                if let Some(u) = parsed.usage {
                    usage = u.into();
                }
                if let Some(choice) = parsed.choices.into_iter().next() {
                    if choice.finish_reason.is_some() {
                        finish_reason = choice.finish_reason;
                    }
                    if let Some(delta) = choice.delta.content {
                        if !delta.is_empty() {
                            content_buf.push_str(&delta);
                            on_delta(delta);
                            if content_buf.len() >= crate::repetition::MIN_FRAGMENT_LENGTH
                                && content_buf.len() % 256 < 64
                                && crate::repetition::is_repetition_dominated(&content_buf)
                            {
                                return Err(ModelError::RepetitionLoop(
                                    "model entered a verbatim repetition loop".to_string(),
                                ));
                            }
                        }
                    }
                    if let Some(tcs) = choice.delta.tool_calls {
                        for tc in tcs {
                            let entry = tool_acc.entry(tc.index).or_insert_with(|| {
                                (
                                    format!("call_{}", tc.index),
                                    "function".to_string(),
                                    String::new(),
                                    String::new(),
                                )
                            });
                            if let Some(id) = tc.id.filter(|s| !s.is_empty()) {
                                entry.0 = id;
                            }
                            if let Some(ct) = tc.call_type.filter(|s| !s.is_empty()) {
                                entry.1 = ct;
                            }
                            if let Some(func) = tc.function {
                                if let Some(name) = func.name {
                                    entry.2.push_str(&name);
                                }
                                if let Some(args) = func.arguments {
                                    entry.3.push_str(&args);
                                }
                            }
                        }
                    }
                }
            }
        }

        let elapsed = started.elapsed();
        let elapsed_ms = elapsed.as_millis().min(u128::from(u64::MAX)) as u64;
        let tool_calls: Vec<ToolCall> = tool_acc
            .into_values()
            .filter(|(_, _, name, _)| !name.is_empty())
            .map(|(id, call_type, name, arguments)| ToolCall {
                id,
                call_type,
                function: FunctionCall { name, arguments },
            })
            .collect();

        let message = ChatMessage {
            role: Role::Assistant,
            content: if content_buf.is_empty() {
                None
            } else {
                Some(content_buf)
            },
            name: None,
            tool_calls: if tool_calls.is_empty() {
                None
            } else {
                Some(tool_calls)
            },
            tool_call_id: None,
        };

        let output_tokens = usage.output_tokens();
        let elapsed_secs = elapsed.as_secs_f64();
        let tokens_per_sec = if output_tokens > 0 && elapsed_secs > 0.0 {
            Some((output_tokens as f64) / elapsed_secs)
        } else {
            None
        };

        Ok(ChatResponse {
            id: resp_id,
            model: resp_model.unwrap_or_else(|| req.model.clone()),
            message,
            finish_reason,
            usage,
            tokens_per_sec,
            elapsed_ms,
        })
    }

    async fn resolve_digest(&self, model: &str) -> Result<Option<String>, ModelError> {
        let tags_url = format!("{}/api/tags", self.base_url);
        let mut tags_req = self.http.get(&tags_url);
        if let Some(key) = &self.api_key {
            tags_req = tags_req.bearer_auth(key);
        }

        if let Ok(resp) = tags_req.send().await {
            if resp.status().is_success() {
                if let Ok(tags) = resp.json::<OllamaTagsResponse>().await {
                    let candidate_latest = if model.contains(':') {
                        None
                    } else {
                        Some(format!("{model}:latest"))
                    };

                    for entry in tags.models {
                        let matched = entry.name == model
                            || candidate_latest.as_deref() == Some(entry.name.as_str());
                        if matched {
                            if let Some(digest) = entry.digest {
                                if !digest.trim().is_empty() {
                                    return Ok(Some(digest));
                                }
                            }
                        }
                    }
                }
            }
        }

        // Fallback to Ollama `/api/show`.
        let show_url = format!("{}/api/show", self.base_url);
        let mut show_req = self.http.post(&show_url).json(&json!({ "name": model }));
        if let Some(key) = &self.api_key {
            show_req = show_req.bearer_auth(key);
        }

        if let Ok(resp) = show_req.send().await {
            if resp.status().is_success() {
                if let Ok(show) = resp.json::<OllamaShowResponse>().await {
                    if let Some(digest) = show.digest {
                        if !digest.trim().is_empty() {
                            return Ok(Some(digest));
                        }
                    }
                }
            }
        }

        Ok(None)
    }

    async fn verify_pinned_digest(&self, model: &str, expected: &str) -> Result<(), ModelError> {
        let actual = self.resolve_digest(model).await?;
        verify_digest_match(model, expected, actual.as_deref())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn normalizes_base_and_full_endpoints() {
        let c1 = OpenAiLocalClient::new("http://127.0.0.1:11434").unwrap();
        assert_eq!(c1.base_url(), "http://127.0.0.1:11434");
        assert_eq!(c1.chat_url(), "http://127.0.0.1:11434/v1/chat/completions");

        let c2 = OpenAiLocalClient::new("http://127.0.0.1:11434/v1/chat/completions").unwrap();
        assert_eq!(c2.base_url(), "http://127.0.0.1:11434");
        assert_eq!(c2.chat_url(), "http://127.0.0.1:11434/v1/chat/completions");

        let c3 = OpenAiLocalClient::new("http://127.0.0.1:11434/v1/").unwrap();
        assert_eq!(c3.base_url(), "http://127.0.0.1:11434");
        assert_eq!(c3.chat_url(), "http://127.0.0.1:11434/v1/chat/completions");
    }

    #[test]
    fn rejects_invalid_endpoints_fail_closed() {
        assert!(matches!(
            OpenAiLocalClient::new(""),
            Err(ModelError::InvalidEndpoint(_))
        ));
        assert!(matches!(
            OpenAiLocalClient::new("ftp://127.0.0.1:11434"),
            Err(ModelError::InvalidEndpoint(_))
        ));
        assert!(matches!(
            OpenAiLocalClient::new("not-a-url"),
            Err(ModelError::InvalidEndpoint(_))
        ));
    }

    #[test]
    fn verify_digest_match_handles_sha256_prefix_and_rejects_mismatch() {
        assert!(verify_digest_match(
            "qwen2.5:14b",
            "sha256:ABCDEF1234",
            Some("abcdef1234")
        )
        .is_ok());

        assert!(matches!(
            verify_digest_match("qwen2.5:14b", "sha256:expected", Some("sha256:other")),
            Err(ModelError::DigestMismatch { .. })
        ));

        assert!(matches!(
            verify_digest_match("qwen2.5:14b", "sha256:expected", None),
            Err(ModelError::DigestMismatch { actual: None, .. })
        ));
    }

    #[tokio::test]
    async fn openai_local_client_chat_stream_emits_sse_deltas_and_reassembles_response() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        use tokio::net::TcpListener;

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();

        let server = tokio::spawn(async move {
            let (mut sock, _) = listener.accept().await.unwrap();
            let mut buf = vec![0u8; 4096];
            let _ = sock.read(&mut buf).await;
            let sse_body = concat!(
                "data: {\"id\":\"cmpl-1\",\"model\":\"qwen2.5-coder:3b\",\"choices\":[{\"index\":0,\"delta\":{\"role\":\"assistant\",\"content\":\"Hello \"}}]}\n\n",
                "data: {\"id\":\"cmpl-1\",\"model\":\"qwen2.5-coder:3b\",\"choices\":[{\"index\":0,\"delta\":{\"content\":\"streaming \"}}]}\n\n",
                "data: {\"id\":\"cmpl-1\",\"model\":\"qwen2.5-coder:3b\",\"choices\":[{\"index\":0,\"delta\":{\"content\":\"world!\"},\"finish_reason\":\"stop\"}],\"usage\":{\"prompt_tokens\":10,\"completion_tokens\":3,\"total_tokens\":13}}\n\n",
                "data: [DONE]\n\n"
            );
            let resp = format!(
                "HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                sse_body.len(),
                sse_body
            );
            sock.write_all(resp.as_bytes()).await.unwrap();
        });

        let client = OpenAiLocalClient::new(format!("http://{addr}/v1")).unwrap();
        let req = ChatRequest::new("qwen2.5-coder:3b", vec![ChatMessage::user("hi")]);
        let chunks = std::sync::Arc::new(std::sync::Mutex::new(Vec::<String>::new()));
        let chunks_clone = std::sync::Arc::clone(&chunks);

        let resp = client
            .chat_stream(
                &req,
                Box::new(move |delta| {
                    chunks_clone.lock().unwrap().push(delta);
                }),
            )
            .await
            .unwrap();

        let received = chunks.lock().unwrap().clone();
        assert_eq!(received, vec!["Hello ", "streaming ", "world!"]);
        assert_eq!(resp.message.content.as_deref(), Some("Hello streaming world!"));
        assert_eq!(resp.finish_reason.as_deref(), Some("stop"));
        assert_eq!(resp.usage.completion_tokens, 3);

        server.await.unwrap();
    }

    async fn read_http_request(
        sock: &mut tokio::net::TcpStream,
    ) -> (String, String, Vec<u8>) {
        use tokio::io::AsyncReadExt;

        let mut buf = Vec::new();
        let mut tmp = [0u8; 4096];
        let mut header_end = None;
        let mut content_length = 0usize;

        loop {
            let n = sock.read(&mut tmp).await.unwrap();
            if n == 0 {
                break;
            }
            buf.extend_from_slice(&tmp[..n]);
            if header_end.is_none() {
                if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
                    header_end = Some(pos + 4);
                    let headers = String::from_utf8_lossy(&buf[..pos]);
                    for line in headers.lines().skip(1) {
                        if let Some((k, v)) = line.split_once(':') {
                            if k.eq_ignore_ascii_case("content-length") {
                                content_length = v.trim().parse().unwrap_or(0);
                            }
                        }
                    }
                }
            }
            if let Some(end) = header_end {
                if buf.len() >= end + content_length {
                    break;
                }
            }
        }

        let end = header_end.unwrap_or(buf.len());
        let header_str = String::from_utf8_lossy(&buf[..end]);
        let req_line = header_str.lines().next().unwrap_or("");
        let mut parts = req_line.split_whitespace();
        let method = parts.next().unwrap_or("").to_string();
        let path = parts.next().unwrap_or("").to_string();
        let body = buf[end..buf.len().min(end + content_length)].to_vec();
        (method, path, body)
    }

    #[tokio::test]
    async fn ollama_native_chat_stream_passes_num_ctx_and_verifies_ps() {
        use tokio::io::AsyncWriteExt;
        use tokio::net::TcpListener;

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let captured = std::sync::Arc::new(std::sync::Mutex::new(None::<serde_json::Value>));
        let captured_clone = std::sync::Arc::clone(&captured);

        let server = tokio::spawn(async move {
            // Request 1: POST /api/chat (NDJSON stream)
            let (mut sock, _) = listener.accept().await.unwrap();
            let (method, path, body) = read_http_request(&mut sock).await;
            assert_eq!(method, "POST");
            assert_eq!(path, "/api/chat");
            let parsed: serde_json::Value = serde_json::from_slice(&body).unwrap();
            *captured_clone.lock().unwrap() = Some(parsed);

            let ndjson = concat!(
                "{\"model\":\"qwen2.5-coder:3b\",\"message\":{\"role\":\"assistant\",\"content\":\"Hello \"},\"done\":false}\n",
                "{\"model\":\"qwen2.5-coder:3b\",\"message\":{\"role\":\"assistant\",\"content\":\"ctx!\"},\"done\":false}\n",
                "{\"model\":\"qwen2.5-coder:3b\",\"message\":{\"role\":\"assistant\",\"content\":\"\"},\"done\":true,\"done_reason\":\"stop\",\"prompt_eval_count\":12,\"eval_count\":4}\n"
            );
            let resp = format!(
                "HTTP/1.1 200 OK\r\nContent-Type: application/x-ndjson\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                ndjson.len(),
                ndjson
            );
            sock.write_all(resp.as_bytes()).await.unwrap();

            // Request 2: GET /api/ps guard
            let (mut sock, _) = listener.accept().await.unwrap();
            let (method, path, _) = read_http_request(&mut sock).await;
            assert_eq!(method, "GET");
            assert_eq!(path, "/api/ps");
            let ps = r#"{"models":[{"name":"qwen2.5-coder:3b","model":"qwen2.5-coder:3b","context_length":16384}]}"#;
            let resp = format!(
                "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                ps.len(),
                ps
            );
            sock.write_all(resp.as_bytes()).await.unwrap();
        });

        let client = OpenAiLocalClient::new(format!("http://{addr}/v1")).unwrap();
        let mut req = ChatRequest::new("qwen2.5-coder:3b", vec![ChatMessage::user("hi")]);
        req.num_ctx = Some(16_384);

        let chunks = std::sync::Arc::new(std::sync::Mutex::new(Vec::<String>::new()));
        let chunks_clone = std::sync::Arc::clone(&chunks);
        let resp = client
            .chat_stream(
                &req,
                Box::new(move |delta| chunks_clone.lock().unwrap().push(delta)),
            )
            .await
            .unwrap();

        server.await.unwrap();

        let sent = captured.lock().unwrap().clone().expect("captured /api/chat body");
        assert_eq!(sent["options"]["num_ctx"], json!(16_384));
        assert_eq!(sent["stream"], json!(true));
        assert_eq!(*chunks.lock().unwrap(), vec!["Hello ", "ctx!"]);
        assert_eq!(resp.message.content.as_deref(), Some("Hello ctx!"));
        assert_eq!(resp.usage.prompt_tokens, 12);
        assert_eq!(resp.usage.completion_tokens, 4);
    }

    #[tokio::test]
    async fn ollama_native_chat_fails_closed_when_ps_reports_smaller_loaded_context() {
        use tokio::io::AsyncWriteExt;
        use tokio::net::TcpListener;

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();

        let server = tokio::spawn(async move {
            // Request 1: POST /api/chat
            let (mut sock, _) = listener.accept().await.unwrap();
            let (_, path, _) = read_http_request(&mut sock).await;
            assert_eq!(path, "/api/chat");
            let body = r#"{"model":"qwen2.5-coder:3b","message":{"role":"assistant","content":"truncated"},"done":true,"done_reason":"stop","prompt_eval_count":32,"eval_count":1}"#;
            let resp = format!(
                "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                body.len(),
                body
            );
            sock.write_all(resp.as_bytes()).await.unwrap();

            // Request 2: GET /api/ps reports a silently clamped 32-token context
            let (mut sock, _) = listener.accept().await.unwrap();
            let (_, path, _) = read_http_request(&mut sock).await;
            assert_eq!(path, "/api/ps");
            let ps = r#"{"models":[{"name":"qwen2.5-coder:3b","model":"qwen2.5-coder:3b","context_length":32}]}"#;
            let resp = format!(
                "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                ps.len(),
                ps
            );
            sock.write_all(resp.as_bytes()).await.unwrap();
        });

        let client = OpenAiLocalClient::new(format!("http://{addr}/v1")).unwrap();
        // Long enough to exceed 32 estimated tokens, well below requested 16384.
        let mut req = ChatRequest::new(
            "qwen2.5-coder:3b",
            vec![ChatMessage::user("word ".repeat(80))],
        );
        req.num_ctx = Some(16_384);

        let err = client.chat(&req).await.unwrap_err();
        server.await.unwrap();

        assert!(
            matches!(
                err,
                ModelError::ContextOverflow {
                    context_limit: 32,
                    ..
                }
            ),
            "expected ContextOverflow at 32 tokens, got {err:?}"
        );
    }

    #[tokio::test]
    async fn ollama_native_chat_falls_back_to_v1_when_native_endpoint_returns_404() {
        use tokio::io::AsyncWriteExt;
        use tokio::net::TcpListener;

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();

        let server = tokio::spawn(async move {
            // Request 1: POST /api/chat -> 404 (e.g. llama.cpp without Ollama native API)
            let (mut sock, _) = listener.accept().await.unwrap();
            let (_, path, _) = read_http_request(&mut sock).await;
            assert_eq!(path, "/api/chat");
            let not_found = r#"{"error":"not found"}"#;
            let resp = format!(
                "HTTP/1.1 404 Not Found\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                not_found.len(),
                not_found
            );
            sock.write_all(resp.as_bytes()).await.unwrap();

            // Request 2: fallback POST /v1/chat/completions
            let (mut sock, _) = listener.accept().await.unwrap();
            let (_, path, _) = read_http_request(&mut sock).await;
            assert_eq!(path, "/v1/chat/completions");
            let body = r#"{"id":"cmpl-fb","model":"local-llm","choices":[{"index":0,"message":{"role":"assistant","content":"fallback ok"},"finish_reason":"stop"}],"usage":{"prompt_tokens":5,"completion_tokens":2,"total_tokens":7}}"#;
            let resp = format!(
                "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                body.len(),
                body
            );
            sock.write_all(resp.as_bytes()).await.unwrap();
        });

        let client = OpenAiLocalClient::new(format!("http://{addr}/v1")).unwrap();
        let mut req = ChatRequest::new("local-llm", vec![ChatMessage::user("hi")]);
        req.num_ctx = Some(8_192);

        let resp = client.chat(&req).await.unwrap();
        server.await.unwrap();
        assert_eq!(resp.message.content.as_deref(), Some("fallback ok"));
    }

    #[tokio::test]
    async fn stream_watchdog_first_token_timeout() {
        let mut stream = futures_util::stream::pending::<Result<Vec<u8>, std::io::Error>>();
        let err = next_stream_chunk(
            &mut stream,
            false,
            Duration::from_millis(60),
            Duration::from_millis(30),
        )
        .await
        .expect_err("expected first-token timeout");
        let msg = err.to_string();
        assert!(msg.contains("first-token timeout"), "unexpected error: {msg}");
    }

    #[tokio::test]
    async fn stream_watchdog_inter_chunk_idle_timeout() {
        let mut stream = Box::pin(futures_util::stream::unfold(0u8, |state| async move {
            if state == 0 {
                Some((Ok::<Vec<u8>, std::io::Error>(b"chunk1".to_vec()), 1))
            } else {
                std::future::pending().await
            }
        }));
        let first = next_stream_chunk(
            &mut stream,
            false,
            Duration::from_millis(120),
            Duration::from_millis(40),
        )
        .await
        .expect("first chunk should succeed");
        assert_eq!(first, Some(b"chunk1".to_vec()));

        let err = next_stream_chunk(
            &mut stream,
            true,
            Duration::from_millis(120),
            Duration::from_millis(40),
        )
        .await
        .expect_err("expected inter-chunk idle timeout");
        let msg = err.to_string();
        assert!(
            msg.contains("inter-chunk idle timeout"),
            "unexpected error: {msg}"
        );
    }

    #[tokio::test]
    async fn stream_watchdog_completes_within_windows() {
        let mut stream = Box::pin(futures_util::stream::unfold(0u8, |state| async move {
            match state {
                0 => {
                    tokio::time::sleep(Duration::from_millis(15)).await;
                    Some((Ok::<Vec<u8>, std::io::Error>(b"a".to_vec()), 1))
                }
                1 => {
                    tokio::time::sleep(Duration::from_millis(15)).await;
                    Some((Ok::<Vec<u8>, std::io::Error>(b"b".to_vec()), 2))
                }
                _ => None,
            }
        }));
        let mut out = Vec::new();
        let mut saw_first = false;
        while let Some(chunk) = next_stream_chunk(
            &mut stream,
            saw_first,
            Duration::from_millis(120),
            Duration::from_millis(60),
        )
        .await
        .expect("chunks should arrive within timeout windows")
        {
            saw_first = true;
            out.extend_from_slice(&chunk);
        }
        assert_eq!(out, b"ab");
    }
}
