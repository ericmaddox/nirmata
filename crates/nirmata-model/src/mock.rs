//! Deterministic offline mock model client and lightweight local HTTP mock server.
//!
//! Supports scripted multi-step tool calls, malformed JSON tool-call payloads,
//! invented tool names, repeated errors, HTTP failures, and Ollama digest responses.

use std::collections::{HashMap, VecDeque};
use std::net::SocketAddr;
use std::sync::Arc;

use async_trait::async_trait;
use serde_json::{json, Value};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::Mutex;
use tokio::task::JoinHandle;

use crate::client::{verify_digest_match, ModelClient};
use crate::error::ModelError;
use crate::types::{ChatMessage, ChatRequest, ChatResponse, TokenUsage, ToolCall};

/// A single scripted response served by [`MockModelClient`] or [`MockModelServer`].
#[derive(Debug, Clone)]
pub enum ScriptedResponse {
    /// Assistant plain-text response.
    Text {
        /// Assistant text content.
        content: String,
        /// Simulated token usage.
        usage: TokenUsage,
    },
    /// Assistant tool-call response (may intentionally contain malformed JSON or invented tools).
    ToolCalls {
        /// Optional assistant text accompanying the tool calls.
        content: Option<String>,
        /// Tool calls proposed by the model.
        tool_calls: Vec<ToolCall>,
        /// Simulated token usage.
        usage: TokenUsage,
    },
    /// Simulated non-2xx HTTP/API error.
    HttpError {
        /// HTTP status code (e.g., 500, 503).
        status: u16,
        /// Error body text.
        body: String,
    },
}

impl ScriptedResponse {
    /// Creates a plain-text assistant response with default simulated usage.
    #[must_use]
    pub fn text(content: impl Into<String>) -> Self {
        Self::Text {
            content: content.into(),
            usage: TokenUsage {
                prompt_tokens: 32,
                completion_tokens: 16,
                reasoning_tokens: 0,
                total_tokens: 48,
            },
        }
    }

    /// Creates a single tool-call response (raw `arguments` may be valid or intentionally malformed).
    #[must_use]
    pub fn tool_call(
        id: impl Into<String>,
        tool_name: impl Into<String>,
        raw_arguments: impl Into<String>,
    ) -> Self {
        Self::ToolCalls {
            content: None,
            tool_calls: vec![ToolCall::new(id, tool_name, raw_arguments)],
            usage: TokenUsage {
                prompt_tokens: 64,
                completion_tokens: 24,
                reasoning_tokens: 0,
                total_tokens: 88,
            },
        }
    }

    /// Creates a multi-tool-call response with explicit token usage.
    #[must_use]
    pub fn tool_calls(
        content: Option<String>,
        tool_calls: Vec<ToolCall>,
        usage: TokenUsage,
    ) -> Self {
        Self::ToolCalls {
            content,
            tool_calls,
            usage,
        }
    }

    /// Creates a scripted HTTP error response.
    #[must_use]
    pub fn http_error(status: u16, body: impl Into<String>) -> Self {
        Self::HttpError {
            status,
            body: body.into(),
        }
    }
}

#[derive(Debug, Default)]
struct MockState {
    queue: VecDeque<ScriptedResponse>,
    recorded_requests: Vec<ChatRequest>,
    digests: HashMap<String, String>,
    counter: u64,
}

/// Deterministic in-process [`ModelClient`] for offline unit and integration tests.
#[derive(Debug, Clone, Default)]
pub struct MockModelClient {
    state: Arc<Mutex<MockState>>,
}

impl MockModelClient {
    /// Creates a [`MockModelClient`] preloaded with scripted responses.
    #[must_use]
    pub fn new(responses: impl IntoIterator<Item = ScriptedResponse>) -> Self {
        let state = MockState {
            queue: responses.into_iter().collect(),
            recorded_requests: Vec::new(),
            digests: HashMap::new(),
            counter: 0,
        };
        Self {
            state: Arc::new(Mutex::new(state)),
        }
    }

    /// Registers a simulated manifest digest for `model`.
    pub async fn set_digest(&self, model: impl Into<String>, digest: impl Into<String>) {
        let mut guard = self.state.lock().await;
        guard.digests.insert(model.into(), digest.into());
    }

    /// Appends another scripted response to the back of the queue.
    pub async fn push_response(&self, response: ScriptedResponse) {
        let mut guard = self.state.lock().await;
        guard.queue.push_back(response);
    }

    /// Returns a snapshot of all [`ChatRequest`]s received so far.
    pub async fn recorded_requests(&self) -> Vec<ChatRequest> {
        let guard = self.state.lock().await;
        guard.recorded_requests.clone()
    }
}

#[async_trait]
impl ModelClient for MockModelClient {
    async fn chat(&self, req: &ChatRequest) -> Result<ChatResponse, ModelError> {
        let mut guard = self.state.lock().await;
        guard.recorded_requests.push(req.clone());
        let next = guard.queue.pop_front().ok_or_else(|| {
            ModelError::MockExhausted("MockModelClient has no scripted responses left".to_string())
        })?;
        guard.counter += 1;
        let id = format!("mock-cmpl-{}", guard.counter);

        match next {
            ScriptedResponse::Text { content, usage } => Ok(ChatResponse {
                id: Some(id),
                model: req.model.clone(),
                message: ChatMessage::assistant(content),
                finish_reason: Some("stop".to_string()),
                usage,
                tokens_per_sec: Some(100.0),
                elapsed_ms: 1,
            }),
            ScriptedResponse::ToolCalls {
                content,
                tool_calls,
                usage,
            } => Ok(ChatResponse {
                id: Some(id),
                model: req.model.clone(),
                message: ChatMessage::assistant_tool_calls(content, tool_calls),
                finish_reason: Some("tool_calls".to_string()),
                usage,
                tokens_per_sec: Some(100.0),
                elapsed_ms: 1,
            }),
            ScriptedResponse::HttpError { status, body } => {
                Err(ModelError::ApiError { status, body })
            }
        }
    }

    async fn resolve_digest(&self, model: &str) -> Result<Option<String>, ModelError> {
        let guard = self.state.lock().await;
        Ok(guard.digests.get(model).cloned())
    }

    async fn verify_pinned_digest(&self, model: &str, expected: &str) -> Result<(), ModelError> {
        let actual = self.resolve_digest(model).await?;
        verify_digest_match(model, expected, actual.as_deref())
    }
}

/// Lightweight local HTTP/1.1 mock server speaking OpenAI `/v1/chat/completions` and
/// Ollama `/api/tags` + `/api/show` on `127.0.0.1:0` for 100% offline end-to-end testing.
#[derive(Debug)]
pub struct MockModelServer {
    addr: SocketAddr,
    state: Arc<Mutex<MockState>>,
    handle: JoinHandle<()>,
}

impl MockModelServer {
    /// Spawns a new [`MockModelServer`] bound to an ephemeral loopback port (`127.0.0.1:0`).
    pub async fn start(
        responses: impl IntoIterator<Item = ScriptedResponse>,
        digests: HashMap<String, String>,
    ) -> Result<Self, ModelError> {
        let listener = TcpListener::bind("127.0.0.1:0").await?;
        let addr = listener.local_addr()?;
        let state = Arc::new(Mutex::new(MockState {
            queue: responses.into_iter().collect(),
            recorded_requests: Vec::new(),
            digests,
            counter: 0,
        }));

        let server_state = Arc::clone(&state);
        let handle = tokio::spawn(async move {
            loop {
                let Ok((stream, _)) = listener.accept().await else {
                    break;
                };
                let conn_state = Arc::clone(&server_state);
                tokio::spawn(async move {
                    let _ = handle_http_connection(stream, conn_state).await;
                });
            }
        });

        Ok(Self {
            addr,
            state,
            handle,
        })
    }

    /// Returns the base HTTP endpoint URL (e.g. `http://127.0.0.1:54321`).
    #[must_use]
    pub fn endpoint(&self) -> String {
        format!("http://{}", self.addr)
    }

    /// Returns all [`ChatRequest`]s received by `/v1/chat/completions`.
    pub async fn recorded_requests(&self) -> Vec<ChatRequest> {
        let guard = self.state.lock().await;
        guard.recorded_requests.clone()
    }
}

impl Drop for MockModelServer {
    fn drop(&mut self) {
        self.handle.abort();
    }
}

async fn handle_http_connection(
    mut stream: TcpStream,
    state: Arc<Mutex<MockState>>,
) -> Result<(), std::io::Error> {
    let mut buffer = Vec::with_capacity(4096);
    let mut temp = [0u8; 2048];
    let mut header_end: Option<usize> = None;
    let mut content_length: usize = 0;

    // Read HTTP request headers and full Content-Length body.
    loop {
        let n = stream.read(&mut temp).await?;
        if n == 0 {
            break;
        }
        buffer.extend_from_slice(&temp[..n]);

        if header_end.is_none() {
            if let Some(pos) = find_subsequence(&buffer, b"\r\n\r\n") {
                header_end = Some(pos + 4);
                let header_str = String::from_utf8_lossy(&buffer[..pos]);
                for line in header_str.lines().skip(1) {
                    if let Some((k, v)) = line.split_once(':') {
                        if k.trim().eq_ignore_ascii_case("content-length") {
                            content_length = v.trim().parse().unwrap_or(0);
                        }
                    }
                }
            }
        }

        if let Some(end) = header_end {
            if buffer.len() >= end + content_length {
                break;
            }
        }
    }

    let Some(end) = header_end else {
        return Ok(());
    };

    let header_text = String::from_utf8_lossy(&buffer[..end - 4]);
    let request_line = header_text.lines().next().unwrap_or("");
    let mut parts = request_line.split_whitespace();
    let method = parts.next().unwrap_or("");
    let path = parts.next().unwrap_or("");
    let body_bytes = &buffer[end..buffer.len().min(end + content_length)];

    let (status_code, status_text, resp_body) = match (method, path) {
        ("POST", "/v1/chat/completions") => handle_chat_route(body_bytes, &state).await,
        ("GET", "/api/tags") => handle_tags_route(&state).await,
        ("POST", "/api/show") => handle_show_route(body_bytes, &state).await,
        _ => (
            404,
            "Not Found",
            json!({"error": format!("unknown route {method} {path}")}).to_string(),
        ),
    };

    let response = format!(
        "HTTP/1.1 {status_code} {status_text}\r\n\
         Content-Type: application/json\r\n\
         Content-Length: {}\r\n\
         Connection: close\r\n\r\n\
         {resp_body}",
        resp_body.len()
    );
    stream.write_all(response.as_bytes()).await?;
    stream.flush().await?;
    Ok(())
}

async fn handle_chat_route(
    body_bytes: &[u8],
    state: &Arc<Mutex<MockState>>,
) -> (u16, &'static str, String) {
    let req: ChatRequest = match serde_json::from_slice(body_bytes) {
        Ok(r) => r,
        Err(e) => {
            return (
                400,
                "Bad Request",
                json!({"error": format!("invalid chat request JSON: {e}")}).to_string(),
            );
        }
    };

    let mut guard = state.lock().await;
    guard.recorded_requests.push(req.clone());

    let Some(next) = guard.queue.pop_front() else {
        return (
            500,
            "Internal Server Error",
            json!({"error": "MockModelServer queue exhausted"}).to_string(),
        );
    };
    guard.counter += 1;
    let id = format!("mock-http-{}", guard.counter);

    match next {
        ScriptedResponse::Text { content, usage } => {
            let payload = json!({
                "id": id,
                "object": "chat.completion",
                "model": req.model,
                "choices": [{
                    "index": 0,
                    "message": ChatMessage::assistant(content),
                    "finish_reason": "stop"
                }],
                "usage": {
                    "prompt_tokens": usage.prompt_tokens,
                    "completion_tokens": usage.completion_tokens,
                    "total_tokens": usage.total_tokens,
                    "completion_tokens_details": {
                        "reasoning_tokens": usage.reasoning_tokens
                    }
                }
            });
            (200, "OK", payload.to_string())
        }
        ScriptedResponse::ToolCalls {
            content,
            tool_calls,
            usage,
        } => {
            let payload = json!({
                "id": id,
                "object": "chat.completion",
                "model": req.model,
                "choices": [{
                    "index": 0,
                    "message": ChatMessage::assistant_tool_calls(content, tool_calls),
                    "finish_reason": "tool_calls"
                }],
                "usage": {
                    "prompt_tokens": usage.prompt_tokens,
                    "completion_tokens": usage.completion_tokens,
                    "total_tokens": usage.total_tokens,
                    "completion_tokens_details": {
                        "reasoning_tokens": usage.reasoning_tokens
                    }
                }
            });
            (200, "OK", payload.to_string())
        }
        ScriptedResponse::HttpError { status, body } => (status, "Error", body),
    }
}

async fn handle_tags_route(state: &Arc<Mutex<MockState>>) -> (u16, &'static str, String) {
    let guard = state.lock().await;
    let models: Vec<Value> = guard
        .digests
        .iter()
        .map(|(name, digest)| json!({ "name": name, "digest": digest }))
        .collect();
    (200, "OK", json!({ "models": models }).to_string())
}

async fn handle_show_route(
    body_bytes: &[u8],
    state: &Arc<Mutex<MockState>>,
) -> (u16, &'static str, String) {
    let body: Value = serde_json::from_slice(body_bytes).unwrap_or(Value::Null);
    let name = body
        .get("name")
        .and_then(Value::as_str)
        .unwrap_or_default();
    let guard = state.lock().await;
    if let Some(digest) = guard.digests.get(name) {
        (200, "OK", json!({ "digest": digest }).to_string())
    } else {
        (404, "Not Found", json!({"error": "model not found"}).to_string())
    }
}

fn find_subsequence(haystack: &[u8], needle: &[u8]) -> Option<usize> {
    haystack
        .windows(needle.len())
        .position(|window| window == needle)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::client::OpenAiLocalClient;
    use crate::repair::{repair_tool_call_json, validate_tool_exists};

    #[tokio::test]
    async fn mock_client_round_trip_and_digest_pinning() {
        let client = MockModelClient::new([
            ScriptedResponse::tool_call("tc-1", "read_file", "```json\n{'path': 'Cargo.toml',}\n```"),
            ScriptedResponse::text("All done."),
        ]);
        client.set_digest("qwen2.5-coder:14b", "deadbeef1234").await;

        // Matching digest passes (with or without sha256: prefix).
        client
            .verify_pinned_digest("qwen2.5-coder:14b", "sha256:deadbeef1234")
            .await
            .expect("matching digest should pass");

        // Mismatched digest fails closed.
        let mismatch = client
            .verify_pinned_digest("qwen2.5-coder:14b", "sha256:wrongdigest")
            .await
            .unwrap_err();
        assert!(matches!(mismatch, ModelError::DigestMismatch { .. }));

        // Step 1: malformed tool call repairs cleanly.
        let req1 = ChatRequest::new("qwen2.5-coder:14b", vec![ChatMessage::user("Read Cargo.toml")]);
        let resp1 = client.chat(&req1).await.unwrap();
        let calls = resp1.message.tool_calls.unwrap();
        assert_eq!(calls.len(), 1);
        validate_tool_exists(&calls[0].function.name, &["read_file".to_string()]).unwrap();
        let (args, repaired) = repair_tool_call_json(&calls[0].function.arguments).unwrap();
        assert!(repaired);
        assert_eq!(args, json!({"path": "Cargo.toml"}));

        // Step 2: final text response.
        let req2 = ChatRequest::new(
            "qwen2.5-coder:14b",
            vec![
                ChatMessage::user("Read Cargo.toml"),
                ChatMessage::tool_result("tc-1", "read_file", "[package]\nname = \"nirmata\""),
            ],
        );
        let resp2 = client.chat(&req2).await.unwrap();
        assert_eq!(resp2.message.content.as_deref(), Some("All done."));
        assert_eq!(client.recorded_requests().await.len(), 2);
    }

    #[tokio::test]
    async fn openai_local_client_round_trip_against_mock_http_server() {
        let mut digests = HashMap::new();
        digests.insert(
            "qwen3:14b".to_string(),
            "sha256:0123456789abcdef".to_string(),
        );

        let server = MockModelServer::start(
            [
                ScriptedResponse::ToolCalls {
                    content: None,
                    tool_calls: vec![ToolCall::new("call-1", "invented_tool", r#"{"x": 1}"#)],
                    usage: TokenUsage {
                        prompt_tokens: 100,
                        completion_tokens: 20,
                        reasoning_tokens: 55,
                        total_tokens: 175,
                    },
                },
                ScriptedResponse::http_error(503, "model loading"),
            ],
            digests,
        )
        .await
        .expect("mock server should bind");

        let client = OpenAiLocalClient::new(server.endpoint()).unwrap();

        // Digest resolution + pinning over real HTTP loopback.
        assert_eq!(
            client.resolve_digest("qwen3:14b").await.unwrap().as_deref(),
            Some("sha256:0123456789abcdef")
        );
        client
            .verify_pinned_digest("qwen3:14b", "0123456789abcdef")
            .await
            .expect("pinned digest should verify");
        assert!(matches!(
            client.verify_pinned_digest("qwen3:14b", "sha256:ffffffff").await,
            Err(ModelError::DigestMismatch { .. })
        ));

        // Chat completion with reasoning tokens + invented tool rejection.
        let req = ChatRequest::new("qwen3:14b", vec![ChatMessage::user("Run task")]);
        let resp = client.chat(&req).await.unwrap();
        assert_eq!(resp.usage.prompt_tokens, 100);
        assert_eq!(resp.usage.completion_tokens, 20);
        assert_eq!(resp.usage.reasoning_tokens, 55);
        assert_eq!(resp.usage.total_tokens, 175);
        assert!(resp.tokens_per_sec.is_some());

        let tool_name = &resp.message.tool_calls.as_ref().unwrap()[0].function.name;
        let err = validate_tool_exists(tool_name, &["read_file".to_string()]).unwrap_err();
        assert!(matches!(err, ModelError::UnknownTool { .. }));

        // Second request receives scripted HTTP 503.
        let err2 = client.chat(&req).await.unwrap_err();
        assert!(matches!(err2, ModelError::ApiError { status: 503, .. }));
        assert_eq!(server.recorded_requests().await.len(), 2);
    }
}
