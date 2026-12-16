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
use crate::types::{
    ChatMessage, ChatRequest, ChatResponse, FunctionCall, Role, TokenUsage, ToolCall,
};

/// Default HTTP request timeout for local model completions (5 minutes).
const DEFAULT_REQUEST_TIMEOUT: Duration = Duration::from_secs(300);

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

        while let Some(chunk_res) = stream.next().await {
            let bytes = chunk_res?;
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
}
