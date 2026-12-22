//! Hybrid local + cloud model routing, daily UTC spend/token cap tracking, and
//! multi-provider HTTP client (`Ollama`, `OpenAi`, `Anthropic`, `Gemini`).

use std::collections::HashMap;
use std::fmt;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use async_trait::async_trait;
use chrono::Utc;
use nirmata_core::{ModelBudgetConfig, ProviderKind};
use reqwest::Url;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};

use crate::client::{verify_digest_match, ModelClient, OpenAiLocalClient};
use crate::error::ModelError;
use crate::types::{ChatMessage, ChatRequest, ChatResponse, Role, TokenUsage, ToolCall};

/// Default HTTP request timeout for model completions (5 minutes).
const DEFAULT_REQUEST_TIMEOUT: Duration = Duration::from_secs(300);

/// Default `max_tokens` sent to Anthropic Messages API when `ChatRequest::max_tokens` is `None`.
const DEFAULT_ANTHROPIC_MAX_TOKENS: usize = 4096;

/// Anthropic Messages API version header value.
pub const ANTHROPIC_VERSION: &str = "2023-06-01";

/// Returns the conservative estimated USD cost for a completion based on provider and model.
///
/// Local `ProviderKind::Ollama` inference always returns `0.0`.
/// Cloud rates are conservative per-1M-token (input, output) USD estimates so spend caps
/// fail closed before real billing limits are breached.
#[must_use]
pub fn estimate_cost_usd(
    provider: ProviderKind,
    model: &str,
    prompt_tokens: u64,
    completion_tokens: u64,
) -> f64 {
    let m = model.trim().to_ascii_lowercase();
    let (input_per_m, output_per_m) = match provider {
        ProviderKind::Ollama => return 0.0,
        ProviderKind::OpenAi => {
            if m.contains("mini") {
                (0.15, 0.60)
            } else if m.starts_with("o1") || m.starts_with("o3") {
                (15.0, 60.0)
            } else {
                (5.0, 15.0)
            }
        }
        ProviderKind::Anthropic => {
            if m.contains("haiku") {
                (1.0, 5.0)
            } else if m.contains("opus") {
                (15.0, 75.0)
            } else {
                (3.0, 15.0)
            }
        }
        ProviderKind::Gemini => {
            if m.contains("flash") {
                (0.15, 0.60)
            } else {
                (2.50, 10.0)
            }
        }
    };

    let input_cost = (prompt_tokens as f64 / 1_000_000.0) * input_per_m;
    let output_cost = (completion_tokens as f64 / 1_000_000.0) * output_per_m;
    input_cost + output_cost
}

/// Daily token and estimated USD usage accumulated for a single provider.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct ProviderSpend {
    /// Daily prompt/input tokens recorded for this provider.
    pub prompt_tokens: u64,
    /// Daily completion/output tokens recorded for this provider.
    pub completion_tokens: u64,
    /// Daily total tokens (`prompt_tokens + completion_tokens`).
    pub total_tokens: u64,
    /// Daily estimated USD spend for this provider.
    pub usd: f64,
}

/// Immutable point-in-time snapshot of today's UTC spend and token usage.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct SpendSnapshot {
    /// Current UTC calendar date (`YYYY-MM-DD`).
    pub date_utc: String,
    /// Total prompt/input tokens recorded today across all providers.
    pub prompt_tokens: u64,
    /// Total completion/output tokens recorded today across all providers.
    pub completion_tokens: u64,
    /// Total tokens (`prompt_tokens + completion_tokens`) recorded today across all providers.
    pub total_tokens: u64,
    /// Total estimated USD spend recorded today across all providers.
    pub total_usd: f64,
    /// Per-provider breakdown of today's usage.
    pub per_provider: HashMap<ProviderKind, ProviderSpend>,
}

#[derive(Debug)]
struct DailySpendState {
    date_utc: String,
    prompt_tokens: u64,
    completion_tokens: u64,
    total_usd: f64,
    per_provider: HashMap<ProviderKind, ProviderSpend>,
}

impl DailySpendState {
    fn new(date_utc: String) -> Self {
        Self {
            date_utc,
            prompt_tokens: 0,
            completion_tokens: 0,
            total_usd: 0.0,
            per_provider: HashMap::new(),
        }
    }

    fn rollover_if_needed(&mut self, today_utc: &str) {
        if self.date_utc != today_utc {
            self.date_utc = today_utc.to_string();
            self.prompt_tokens = 0;
            self.completion_tokens = 0;
            self.total_usd = 0.0;
            self.per_provider.clear();
        }
    }

    fn total_tokens(&self) -> u64 {
        self.prompt_tokens.saturating_add(self.completion_tokens)
    }
}

/// Thread-safe daily UTC rolling token & estimated USD spend tracker.
///
/// Cloning a [`SpendTracker`] shares the same underlying daily counters.
#[derive(Debug, Clone)]
pub struct SpendTracker {
    inner: Arc<Mutex<DailySpendState>>,
}

impl Default for SpendTracker {
    fn default() -> Self {
        Self::new()
    }
}

impl SpendTracker {
    /// Creates a new [`SpendTracker`] initialized for today's UTC date.
    #[must_use]
    pub fn new() -> Self {
        Self {
            inner: Arc::new(Mutex::new(DailySpendState::new(current_utc_date()))),
        }
    }

    /// Checks whether current daily usage is strictly below any configured token or USD caps.
    ///
    /// Fails closed with [`ModelError::BudgetExceeded`] if either `cap_tokens` or `cap_usd`
    /// has been reached (or if `cap_usd` is negative/non-finite).
    pub fn check_budget(
        &self,
        cap_tokens: Option<u64>,
        cap_usd: Option<f64>,
    ) -> Result<(), ModelError> {
        let today = current_utc_date();
        let mut guard = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        guard.rollover_if_needed(&today);

        let spent_tokens = guard.total_tokens();
        let spent_usd = guard.total_usd;

        if let Some(cap) = cap_tokens {
            if spent_tokens >= cap {
                return Err(ModelError::BudgetExceeded {
                    spent_tokens,
                    cap_tokens,
                    spent_usd,
                    cap_usd,
                });
            }
        }

        if let Some(cap) = cap_usd {
            if !cap.is_finite() || cap < 0.0 || spent_usd >= cap {
                return Err(ModelError::BudgetExceeded {
                    spent_tokens,
                    cap_tokens,
                    spent_usd,
                    cap_usd,
                });
            }
        }

        Ok(())
    }

    /// Records usage for a completed model request and returns the estimated USD cost added.
    pub fn record_usage(
        &self,
        provider: ProviderKind,
        model: &str,
        prompt_tokens: u64,
        completion_tokens: u64,
    ) -> f64 {
        let today = current_utc_date();
        let cost_usd = estimate_cost_usd(provider, model, prompt_tokens, completion_tokens);

        let mut guard = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        guard.rollover_if_needed(&today);

        guard.prompt_tokens = guard.prompt_tokens.saturating_add(prompt_tokens);
        guard.completion_tokens = guard.completion_tokens.saturating_add(completion_tokens);
        guard.total_usd += cost_usd;

        let entry = guard.per_provider.entry(provider).or_default();
        entry.prompt_tokens = entry.prompt_tokens.saturating_add(prompt_tokens);
        entry.completion_tokens = entry.completion_tokens.saturating_add(completion_tokens);
        entry.total_tokens = entry.prompt_tokens.saturating_add(entry.completion_tokens);
        entry.usd += cost_usd;

        cost_usd
    }

    /// Returns a thread-safe snapshot of today's UTC usage totals and per-provider breakdown.
    #[must_use]
    pub fn snapshot(&self) -> SpendSnapshot {
        let today = current_utc_date();
        let mut guard = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        guard.rollover_if_needed(&today);

        SpendSnapshot {
            date_utc: guard.date_utc.clone(),
            prompt_tokens: guard.prompt_tokens,
            completion_tokens: guard.completion_tokens,
            total_tokens: guard.total_tokens(),
            total_usd: guard.total_usd,
            per_provider: guard.per_provider.clone(),
        }
    }
}

fn current_utc_date() -> String {
    Utc::now().format("%Y-%m-%d").to_string()
}

/// Configuration for a [`MultiProviderClient`] endpoint and its spend/token caps.
///
/// The `Debug` implementation strictly redacts `api_key` so secrets are never printed.
#[derive(Clone)]
pub struct ProviderEndpointConfig {
    /// Target model provider backend.
    pub provider: ProviderKind,
    /// Base or full endpoint URL.
    pub endpoint: String,
    /// Optional secret API key (required for cloud providers; never printed in `Debug`).
    api_key: Option<String>,
    /// Optional daily total token cap enforced before cloud requests.
    pub daily_token_cap: Option<u64>,
    /// Optional daily estimated USD spend cap enforced before cloud requests.
    pub daily_usd_cap: Option<f64>,
}

impl fmt::Debug for ProviderEndpointConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ProviderEndpointConfig")
            .field("provider", &self.provider)
            .field("endpoint", &self.endpoint)
            .field(
                "api_key",
                &self.api_key.as_ref().map(|_| "[REDACTED]"),
            )
            .field("daily_token_cap", &self.daily_token_cap)
            .field("daily_usd_cap", &self.daily_usd_cap)
            .finish()
    }
}

impl ProviderEndpointConfig {
    /// Creates a new [`ProviderEndpointConfig`] for `provider` and `endpoint`.
    #[must_use]
    pub fn new(provider: ProviderKind, endpoint: impl Into<String>) -> Self {
        Self {
            provider,
            endpoint: endpoint.into(),
            api_key: None,
            daily_token_cap: None,
            daily_usd_cap: None,
        }
    }

    /// Creates a [`ProviderEndpointConfig`] using the provider's built-in default endpoint.
    #[must_use]
    pub fn default_for(provider: ProviderKind) -> Self {
        Self::new(provider, provider.default_endpoint())
    }

    /// Attaches an API key (redacted from `Debug` output).
    #[must_use]
    pub fn with_api_key(mut self, api_key: impl Into<String>) -> Self {
        self.api_key = Some(api_key.into());
        self
    }

    /// Applies daily token and USD caps from a [`ModelBudgetConfig`].
    #[must_use]
    pub fn with_budget(mut self, budget: &ModelBudgetConfig) -> Self {
        self.daily_token_cap = budget.daily_token_cap;
        self.daily_usd_cap = budget.daily_usd_cap;
        self
    }

    /// Sets explicit daily token and USD caps.
    #[must_use]
    pub fn with_caps(mut self, daily_token_cap: Option<u64>, daily_usd_cap: Option<f64>) -> Self {
        self.daily_token_cap = daily_token_cap;
        self.daily_usd_cap = daily_usd_cap;
        self
    }

    /// Returns `true` if a non-empty API key is configured.
    #[must_use]
    pub fn has_api_key(&self) -> bool {
        self.api_key
            .as_deref()
            .is_some_and(|k| !k.trim().is_empty())
    }
}

/// Unified [`ModelClient`] supporting local Ollama and cloud OpenAI, Anthropic, and Gemini APIs
/// with fail-closed spend/token cap enforcement and redacted `Debug` output.
#[derive(Clone)]
pub struct MultiProviderClient {
    config: ProviderEndpointConfig,
    base_url: String,
    request_url: String,
    /// Shared HTTP pool with zero baked-in auth headers; Bearer/API keys are attached per request.
    http: reqwest::Client,
    /// Cached Ollama local client bound to `base_url` and sharing `http`.
    ollama_client: Option<OpenAiLocalClient>,
    spend_tracker: SpendTracker,
}

impl fmt::Debug for MultiProviderClient {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("MultiProviderClient")
            .field("config", &self.config)
            .field("base_url", &self.base_url)
            .field("request_url", &self.request_url)
            .finish()
    }
}

impl MultiProviderClient {
    /// Constructs a new [`MultiProviderClient`], validating the endpoint URL and ensuring
    /// cloud providers have a non-empty API key (fail-closed).
    pub fn new(
        config: ProviderEndpointConfig,
        spend_tracker: SpendTracker,
    ) -> Result<Self, ModelError> {
        let raw = config.endpoint.trim();
        if raw.is_empty() {
            return Err(ModelError::InvalidEndpoint(
                "provider endpoint URL must not be empty".to_string(),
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

        if config.provider.requires_key() && !config.has_api_key() {
            return Err(ModelError::MissingProviderKey(
                config.provider.as_str().to_string(),
            ));
        }

        let trimmed = raw.trim_end_matches('/');
        let (base_url, request_url) = resolve_provider_urls(config.provider, trimmed);

        let http = reqwest::Client::builder()
            .timeout(DEFAULT_REQUEST_TIMEOUT)
            .build()?;

        let ollama_client = if config.provider == ProviderKind::Ollama {
            let mut local = OpenAiLocalClient::from_shared_http(&base_url, http.clone())?;
            if let Some(ref key) = config.api_key {
                local = local.with_api_key(key.clone());
            }
            Some(local)
        } else {
            None
        };

        Ok(Self {
            config,
            base_url,
            request_url,
            http,
            ollama_client,
            spend_tracker,
        })
    }

    /// Returns the provider kind configured for this client.
    #[must_use]
    pub const fn provider(&self) -> ProviderKind {
        self.config.provider
    }

    /// Returns the resolved completion endpoint URL.
    #[must_use]
    pub fn request_url(&self) -> &str {
        &self.request_url
    }

    /// Returns a reference to the shared [`SpendTracker`].
    #[must_use]
    pub fn spend_tracker(&self) -> &SpendTracker {
        &self.spend_tracker
    }

    async fn chat_openai_compat(
        &self,
        req: &ChatRequest,
        require_auth: bool,
    ) -> Result<ChatResponse, ModelError> {
        let started = Instant::now();
        let mut builder = self.http.post(&self.request_url).json(req);
        if let Some(key) = self.config.api_key.as_deref().map(str::trim).filter(|k| !k.is_empty()) {
            builder = builder.bearer_auth(key);
        } else if require_auth {
            return Err(ModelError::MissingProviderKey(
                self.config.provider.as_str().to_string(),
            ));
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

        let wire: OpenAiWireResponse = serde_json::from_str(&body)?;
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

    async fn chat_anthropic(&self, req: &ChatRequest) -> Result<ChatResponse, ModelError> {
        let api_key = self
            .config
            .api_key
            .as_deref()
            .map(str::trim)
            .filter(|k| !k.is_empty())
            .ok_or_else(|| {
                ModelError::MissingProviderKey(self.config.provider.as_str().to_string())
            })?;

        let payload = build_anthropic_request(req)?;
        let started = Instant::now();

        let resp = self
            .http
            .post(&self.request_url)
            .header("x-api-key", api_key)
            .header("anthropic-version", ANTHROPIC_VERSION)
            .json(&payload)
            .send()
            .await?;

        let status = resp.status();
        let body = resp.text().await?;
        if !status.is_success() {
            return Err(ModelError::ApiError {
                status: status.as_u16(),
                body,
            });
        }

        let elapsed = started.elapsed();
        parse_anthropic_response(&body, &req.model, elapsed)
    }
}

fn resolve_provider_urls(provider: ProviderKind, trimmed: &str) -> (String, String) {
    match provider {
        ProviderKind::Anthropic => {
            if let Some(prefix) = trimmed.strip_suffix("/v1/messages") {
                (prefix.to_string(), trimmed.to_string())
            } else if let Some(prefix) = trimmed.strip_suffix("/v1") {
                (prefix.to_string(), format!("{trimmed}/messages"))
            } else {
                (trimmed.to_string(), format!("{trimmed}/v1/messages"))
            }
        }
        ProviderKind::Ollama | ProviderKind::OpenAi | ProviderKind::Gemini => {
            if let Some(prefix) = trimmed.strip_suffix("/v1/chat/completions") {
                (prefix.to_string(), trimmed.to_string())
            } else if let Some(prefix) = trimmed.strip_suffix("/chat/completions") {
                (prefix.to_string(), trimmed.to_string())
            } else if let Some(prefix) = trimmed.strip_suffix("/v1") {
                (prefix.to_string(), format!("{trimmed}/chat/completions"))
            } else if trimmed.ends_with("/openai") {
                (trimmed.to_string(), format!("{trimmed}/chat/completions"))
            } else {
                (trimmed.to_string(), format!("{trimmed}/v1/chat/completions"))
            }
        }
    }
}

#[async_trait]
impl ModelClient for MultiProviderClient {
    async fn chat(&self, req: &ChatRequest) -> Result<ChatResponse, ModelError> {
        // Fail-closed: check spend/token caps BEFORE issuing any cloud request.
        if self.config.provider != ProviderKind::Ollama {
            self.spend_tracker
                .check_budget(self.config.daily_token_cap, self.config.daily_usd_cap)?;
        }

        let response = match self.config.provider {
            // An explicit context window requires Ollama's native API (see `ChatRequest::num_ctx`).
            ProviderKind::Ollama if req.num_ctx.is_some() => {
                let local = self
                    .ollama_client
                    .as_ref()
                    .ok_or_else(|| ModelError::InvalidEndpoint("Ollama client unavailable".into()))?;
                local.chat(req).await?
            }
            ProviderKind::Ollama => self.chat_openai_compat(req, false).await?,
            ProviderKind::OpenAi | ProviderKind::Gemini => {
                self.chat_openai_compat(req, true).await?
            }
            ProviderKind::Anthropic => self.chat_anthropic(req).await?,
        };

        self.spend_tracker.record_usage(
            self.config.provider,
            &response.model,
            response.usage.prompt_tokens as u64,
            response.usage.output_tokens() as u64,
        );

        Ok(response)
    }

    async fn resolve_digest(&self, model: &str) -> Result<Option<String>, ModelError> {
        if self.config.provider == ProviderKind::Ollama {
            let local = self
                .ollama_client
                .as_ref()
                .ok_or_else(|| ModelError::InvalidEndpoint("Ollama client unavailable".into()))?;
            return local.resolve_digest(model).await;
        }
        Ok(None)
    }

    async fn verify_pinned_digest(&self, model: &str, expected: &str) -> Result<(), ModelError> {
        let actual = self.resolve_digest(model).await?;
        verify_digest_match(model, expected, actual.as_deref())
    }
}

// ---------------------------------------------------------------------------
// OpenAI-compatible wire deserialization
// ---------------------------------------------------------------------------

#[derive(Debug, Deserialize)]
struct OpenAiWireResponse {
    #[serde(default)]
    id: Option<String>,
    #[serde(default)]
    model: Option<String>,
    #[serde(default)]
    choices: Vec<OpenAiWireChoice>,
    #[serde(default)]
    usage: Option<OpenAiWireUsage>,
}

#[derive(Debug, Deserialize)]
struct OpenAiWireChoice {
    message: ChatMessage,
    #[serde(default)]
    finish_reason: Option<String>,
}

#[derive(Debug, Deserialize)]
struct OpenAiWireUsage {
    #[serde(default)]
    prompt_tokens: usize,
    #[serde(default)]
    completion_tokens: usize,
    #[serde(default)]
    reasoning_tokens: usize,
    #[serde(default)]
    total_tokens: usize,
    #[serde(default)]
    completion_tokens_details: Option<OpenAiWireCompletionDetails>,
}

#[derive(Debug, Deserialize)]
struct OpenAiWireCompletionDetails {
    #[serde(default)]
    reasoning_tokens: usize,
}

impl From<OpenAiWireUsage> for TokenUsage {
    fn from(wire: OpenAiWireUsage) -> Self {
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

// ---------------------------------------------------------------------------
// Anthropic Messages API translation
// ---------------------------------------------------------------------------

/// Translates a Nirmata [`ChatRequest`] into an Anthropic `/v1/messages` JSON request body.
pub(crate) fn build_anthropic_request(req: &ChatRequest) -> Result<Value, ModelError> {
    let mut system_parts: Vec<String> = Vec::new();
    let mut messages: Vec<Value> = Vec::new();

    for msg in &req.messages {
        match msg.role {
            Role::System => {
                if let Some(text) = msg.content.as_deref().filter(|s| !s.is_empty()) {
                    system_parts.push(text.to_string());
                }
            }
            Role::User => {
                let text = msg.content.clone().unwrap_or_default();
                let block = json!({ "type": "text", "text": text });
                push_or_merge_anthropic_message(&mut messages, "user", vec![block]);
            }
            Role::Assistant => {
                let mut blocks: Vec<Value> = Vec::new();
                if let Some(text) = msg.content.as_deref().filter(|s| !s.is_empty()) {
                    blocks.push(json!({ "type": "text", "text": text }));
                }
                if let Some(tool_calls) = &msg.tool_calls {
                    for tc in tool_calls {
                        let input: Value = if tc.function.arguments.trim().is_empty() {
                            json!({})
                        } else {
                            serde_json::from_str(&tc.function.arguments).unwrap_or_else(|_| {
                                json!({ "_raw": tc.function.arguments })
                            })
                        };
                        blocks.push(json!({
                            "type": "tool_use",
                            "id": tc.id,
                            "name": tc.function.name,
                            "input": input,
                        }));
                    }
                }
                if blocks.is_empty() {
                    blocks.push(json!({ "type": "text", "text": "" }));
                }
                push_or_merge_anthropic_message(&mut messages, "assistant", blocks);
            }
            Role::Tool => {
                let tool_use_id = msg.tool_call_id.clone().unwrap_or_default();
                let content = msg.content.clone().unwrap_or_default();
                let block = json!({
                    "type": "tool_result",
                    "tool_use_id": tool_use_id,
                    "content": content,
                });
                push_or_merge_anthropic_message(&mut messages, "user", vec![block]);
            }
        }
    }

    let mut payload = json!({
        "model": req.model,
        "max_tokens": req.max_tokens.unwrap_or(DEFAULT_ANTHROPIC_MAX_TOKENS),
        "messages": messages,
    });

    if !system_parts.is_empty() {
        payload["system"] = json!(system_parts.join("\n\n"));
    }
    if let Some(temp) = req.temperature {
        payload["temperature"] = json!(temp);
    }
    if let Some(tools) = &req.tools {
        if !tools.is_empty() {
            let anthropic_tools: Vec<Value> = tools
                .iter()
                .map(|t| {
                    json!({
                        "name": t.function.name,
                        "description": t.function.description,
                        "input_schema": t.function.parameters,
                    })
                })
                .collect();
            payload["tools"] = json!(anthropic_tools);
        }
    }

    Ok(payload)
}

fn push_or_merge_anthropic_message(
    messages: &mut Vec<Value>,
    role: &str,
    mut new_blocks: Vec<Value>,
) {
    if let Some(last) = messages.last_mut() {
        if last.get("role").and_then(Value::as_str) == Some(role) {
            if let Some(arr) = last.get_mut("content").and_then(Value::as_array_mut) {
                arr.append(&mut new_blocks);
                return;
            }
        }
    }
    messages.push(json!({
        "role": role,
        "content": new_blocks,
    }));
}

#[derive(Debug, Deserialize)]
struct AnthropicWireResponse {
    #[serde(default)]
    id: Option<String>,
    #[serde(default)]
    model: Option<String>,
    #[serde(default)]
    content: Vec<AnthropicContentBlock>,
    #[serde(default)]
    stop_reason: Option<String>,
    #[serde(default)]
    usage: Option<AnthropicWireUsage>,
}

#[derive(Debug, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
enum AnthropicContentBlock {
    Text {
        text: String,
    },
    ToolUse {
        id: String,
        name: String,
        #[serde(default)]
        input: Value,
    },
    #[serde(other)]
    Other,
}

#[derive(Debug, Deserialize)]
struct AnthropicWireUsage {
    #[serde(default)]
    input_tokens: usize,
    #[serde(default)]
    output_tokens: usize,
}

pub(crate) fn parse_anthropic_response(
    body: &str,
    fallback_model: &str,
    elapsed: Duration,
) -> Result<ChatResponse, ModelError> {
    let wire: AnthropicWireResponse = serde_json::from_str(body)?;

    if wire.content.is_empty() {
        return Err(ModelError::EmptyResponse(
            "Anthropic response contained zero content blocks".to_string(),
        ));
    }

    let mut text_parts: Vec<String> = Vec::new();
    let mut tool_calls: Vec<ToolCall> = Vec::new();

    for block in wire.content {
        match block {
            AnthropicContentBlock::Text { text } => {
                if !text.is_empty() {
                    text_parts.push(text);
                }
            }
            AnthropicContentBlock::ToolUse { id, name, input } => {
                let args_json = serde_json::to_string(&input)?;
                tool_calls.push(ToolCall::new(id, name, args_json));
            }
            AnthropicContentBlock::Other => {}
        }
    }

    let combined_text = if text_parts.is_empty() {
        None
    } else {
        Some(text_parts.join("\n"))
    };

    let message = if tool_calls.is_empty() {
        ChatMessage::assistant(combined_text.unwrap_or_default())
    } else {
        ChatMessage::assistant_tool_calls(combined_text, tool_calls)
    };

    let finish_reason = wire.stop_reason.map(|reason| match reason.as_str() {
        "tool_use" => "tool_calls".to_string(),
        "end_turn" => "stop".to_string(),
        "max_tokens" => "length".to_string(),
        _ => reason,
    });

    let usage = match wire.usage {
        Some(u) => TokenUsage {
            prompt_tokens: u.input_tokens,
            completion_tokens: u.output_tokens,
            reasoning_tokens: 0,
            total_tokens: u.input_tokens.saturating_add(u.output_tokens),
        },
        None => TokenUsage::default(),
    };

    let elapsed_ms = elapsed.as_millis().min(u128::from(u64::MAX)) as u64;
    let elapsed_secs = elapsed.as_secs_f64();
    let tokens_per_sec = if usage.output_tokens() > 0 && elapsed_secs > 0.0 {
        Some((usage.output_tokens() as f64) / elapsed_secs)
    } else {
        None
    };

    Ok(ChatResponse {
        id: wire.id,
        model: wire.model.unwrap_or_else(|| fallback_model.to_string()),
        message,
        finish_reason,
        usage,
        tokens_per_sec,
        elapsed_ms,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::types::ToolDefinition;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpListener;

    /// Minimal single-shot offline HTTP server that captures the raw request headers & JSON body
    /// and returns a scripted JSON response.
    async fn spawn_capture_server(
        response_status: u16,
        response_body: String,
    ) -> (String, tokio::task::JoinHandle<(String, Value)>) {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let url = format!("http://{addr}");

        let handle = tokio::spawn(async move {
            let (mut socket, _) = listener.accept().await.unwrap();
            let mut buf = Vec::new();
            let mut chunk = [0u8; 4096];
            let mut content_length: Option<usize> = None;
            let mut header_end: Option<usize> = None;

            loop {
                let n = socket.read(&mut chunk).await.unwrap();
                if n == 0 {
                    break;
                }
                buf.extend_from_slice(&chunk[..n]);
                if header_end.is_none() {
                    if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
                        let end = pos + 4;
                        header_end = Some(end);
                        let headers_str = String::from_utf8_lossy(&buf[..pos]);
                        for line in headers_str.lines() {
                            if let Some((k, v)) = line.split_once(':') {
                                if k.trim().eq_ignore_ascii_case("content-length") {
                                    content_length = v.trim().parse().ok();
                                }
                            }
                        }
                    }
                }
                if let Some(end) = header_end {
                    let expected = content_length.unwrap_or(0);
                    if buf.len() >= end + expected {
                        break;
                    }
                }
            }

            let end = header_end.unwrap_or(buf.len());
            let raw_headers = String::from_utf8_lossy(&buf[..end]).to_string();
            let body_json: Value =
                serde_json::from_slice(&buf[end..]).unwrap_or(Value::Null);

            let resp = format!(
                "HTTP/1.1 {response_status} OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                response_body.len(),
                response_body
            );
            socket.write_all(resp.as_bytes()).await.unwrap();
            let _ = socket.shutdown().await;

            (raw_headers, body_json)
        });

        (url, handle)
    }

    #[test]
    fn spend_tracker_enforces_token_and_usd_caps_fail_closed() {
        let tracker = SpendTracker::new();

        // Initially passes both caps
        assert!(tracker.check_budget(Some(1000), Some(1.0)).is_ok());

        // Ollama records tokens with $0.0 cost
        let ollama_cost = tracker.record_usage(ProviderKind::Ollama, "qwen2.5:14b", 400, 100);
        assert_eq!(ollama_cost, 0.0);

        let snap = tracker.snapshot();
        assert_eq!(snap.total_tokens, 500);
        assert_eq!(snap.total_usd, 0.0);
        assert_eq!(
            snap.per_provider.get(&ProviderKind::Ollama).unwrap().total_tokens,
            500
        );

        // Token cap exceeded (500 >= 500)
        let err = tracker.check_budget(Some(500), None).unwrap_err();
        assert!(matches!(
            err,
            ModelError::BudgetExceeded {
                spent_tokens: 500,
                cap_tokens: Some(500),
                ..
            }
        ));

        // OpenAI usage adds USD cost
        let openai_cost = tracker.record_usage(ProviderKind::OpenAi, "gpt-4o", 100_000, 50_000);
        // 0.1M * $5 + 0.05M * $15 = $0.50 + $0.75 = $1.25
        assert!((openai_cost - 1.25).abs() < 1e-6);

        // USD cap exceeded ($1.25 >= $1.00)
        let usd_err = tracker.check_budget(None, Some(1.0)).unwrap_err();
        assert!(matches!(
            usd_err,
            ModelError::BudgetExceeded {
                cap_usd: Some(cap),
                ..
            } if (cap - 1.0).abs() < 1e-9
        ));

        // Negative or NaN USD cap fails closed
        assert!(matches!(
            tracker.check_budget(None, Some(-0.01)),
            Err(ModelError::BudgetExceeded { .. })
        ));
        assert!(matches!(
            tracker.check_budget(None, Some(f64::NAN)),
            Err(ModelError::BudgetExceeded { .. })
        ));
    }

    #[test]
    fn debug_never_leaks_api_keys() {
        let secret = "sk-super-secret-provider-key-99999";
        let cfg = ProviderEndpointConfig::default_for(ProviderKind::OpenAi).with_api_key(secret);
        let cfg_debug = format!("{cfg:?}");
        assert!(!cfg_debug.contains(secret));
        assert!(cfg_debug.contains("[REDACTED]"));

        let client = MultiProviderClient::new(cfg, SpendTracker::new()).unwrap();
        let client_debug = format!("{client:?}");
        assert!(!client_debug.contains(secret));
        assert!(client_debug.contains("[REDACTED]"));
    }

    #[test]
    fn cloud_providers_require_api_key_fail_closed() {
        for provider in [
            ProviderKind::OpenAi,
            ProviderKind::Anthropic,
            ProviderKind::Gemini,
        ] {
            let cfg = ProviderEndpointConfig::default_for(provider);
            let err = MultiProviderClient::new(cfg, SpendTracker::new()).unwrap_err();
            assert!(
                matches!(err, ModelError::MissingProviderKey(ref p) if p == provider.as_str()),
                "expected MissingProviderKey for {provider:?}, got {err:?}"
            );
        }

        // Ollama does NOT require an API key
        let ollama_cfg = ProviderEndpointConfig::default_for(ProviderKind::Ollama);
        assert!(MultiProviderClient::new(ollama_cfg, SpendTracker::new()).is_ok());
    }

    #[tokio::test]
    async fn anthropic_translation_handles_system_tools_and_tool_use() {
        let anthropic_resp = json!({
            "id": "msg_01ABC",
            "type": "message",
            "role": "assistant",
            "model": "claude-3-5-sonnet-20241022",
            "content": [
                { "type": "text", "text": "Let me read that file." },
                {
                    "type": "tool_use",
                    "id": "toolu_01XYZ",
                    "name": "file_read",
                    "input": { "path": "src/main.rs" }
                }
            ],
            "stop_reason": "tool_use",
            "usage": {
                "input_tokens": 120,
                "output_tokens": 45
            }
        })
        .to_string();

        let (base_url, server_handle) = spawn_capture_server(200, anthropic_resp).await;
        let tracker = SpendTracker::new();
        let secret = "sk-ant-test-key-42";
        let cfg = ProviderEndpointConfig::new(ProviderKind::Anthropic, &base_url)
            .with_api_key(secret)
            .with_caps(Some(10_000), Some(5.0));
        let client = MultiProviderClient::new(cfg, tracker.clone()).unwrap();
        assert_eq!(client.request_url(), format!("{base_url}/v1/messages"));

        let mut req = ChatRequest::new(
            "claude-3-5-sonnet-20241022",
            vec![
                ChatMessage::system("You are a Rust engineer."),
                ChatMessage::user("Read src/main.rs"),
                ChatMessage::assistant_tool_calls(
                    Some("Checking".to_string()),
                    vec![ToolCall::new("toolu_prev", "list_dir", r#"{"path":"."}"#)],
                ),
                ChatMessage::tool_result("toolu_prev", "list_dir", "src/\nCargo.toml"),
            ],
        );
        req.tools = Some(vec![ToolDefinition::function(
            "file_read",
            "Read a file",
            json!({
                "type": "object",
                "properties": { "path": { "type": "string" } },
                "required": ["path"]
            }),
        )]);

        let resp = client.chat(&req).await.unwrap();
        let (raw_headers, sent_body) = server_handle.await.unwrap();

        // Verify Anthropic auth & version headers
        let headers_lower = raw_headers.to_ascii_lowercase();
        assert!(headers_lower.contains(&format!("x-api-key: {secret}")));
        assert!(headers_lower.contains(&format!("anthropic-version: {ANTHROPIC_VERSION}")));

        // Verify translated request payload
        assert_eq!(sent_body["system"], "You are a Rust engineer.");
        assert_eq!(sent_body["model"], "claude-3-5-sonnet-20241022");
        assert_eq!(sent_body["tools"][0]["name"], "file_read");
        assert!(sent_body["tools"][0]["input_schema"].is_object());
        let msgs = sent_body["messages"].as_array().unwrap();
        assert_eq!(msgs.len(), 3); // user, assistant (tool_use), user (tool_result)
        assert_eq!(msgs[0]["role"], "user");
        assert_eq!(msgs[1]["role"], "assistant");
        assert_eq!(msgs[1]["content"][1]["type"], "tool_use");
        assert_eq!(msgs[2]["role"], "user");
        assert_eq!(msgs[2]["content"][0]["type"], "tool_result");
        assert_eq!(msgs[2]["content"][0]["tool_use_id"], "toolu_prev");

        // Verify parsed response
        assert_eq!(resp.id.as_deref(), Some("msg_01ABC"));
        assert_eq!(resp.finish_reason.as_deref(), Some("tool_calls"));
        assert_eq!(resp.message.content.as_deref(), Some("Let me read that file."));
        let calls = resp.message.tool_calls.as_ref().unwrap();
        assert_eq!(calls.len(), 1);
        assert_eq!(calls[0].id, "toolu_01XYZ");
        assert_eq!(calls[0].function.name, "file_read");
        let parsed_args: Value = serde_json::from_str(&calls[0].function.arguments).unwrap();
        assert_eq!(parsed_args["path"], "src/main.rs");
        assert_eq!(resp.usage.prompt_tokens, 120);
        assert_eq!(resp.usage.completion_tokens, 45);
        assert_eq!(resp.usage.total_tokens, 165);

        // Verify spend tracker recorded usage
        let snap = tracker.snapshot();
        assert_eq!(snap.total_tokens, 165);
        assert!(snap.total_usd > 0.0);
        assert_eq!(
            snap.per_provider
                .get(&ProviderKind::Anthropic)
                .unwrap()
                .total_tokens,
            165
        );
    }

    #[tokio::test]
    async fn openai_and_gemini_inject_bearer_auth_and_enforce_budget_before_request() {
        for (provider, suffix, model) in [
            (ProviderKind::OpenAi, "/v1", "gpt-4o"),
            (ProviderKind::Gemini, "/v1beta/openai", "gemini-2.0-flash"),
        ] {
            let wire_resp = json!({
                "id": "chatcmpl-123",
                "model": model,
                "choices": [{
                    "index": 0,
                    "message": { "role": "assistant", "content": "Hello from cloud!" },
                    "finish_reason": "stop"
                }],
                "usage": {
                    "prompt_tokens": 60,
                    "completion_tokens": 40,
                    "total_tokens": 100
                }
            })
            .to_string();

            let (base_url, server_handle) = spawn_capture_server(200, wire_resp).await;
            let tracker = SpendTracker::new();
            let secret = "sk-cloud-bearer-secret";
            let endpoint = format!("{base_url}{suffix}");
            let cfg = ProviderEndpointConfig::new(provider, endpoint)
                .with_api_key(secret)
                .with_caps(Some(100), None);
            let client = MultiProviderClient::new(cfg, tracker.clone()).unwrap();

            let req = ChatRequest::new(model, vec![ChatMessage::user("hi")]);
            let resp = client.chat(&req).await.unwrap();
            let (raw_headers, _) = server_handle.await.unwrap();

            assert!(raw_headers
                .to_ascii_lowercase()
                .contains(&format!("authorization: bearer {secret}")));
            assert_eq!(resp.message.content.as_deref(), Some("Hello from cloud!"));
            assert_eq!(tracker.snapshot().total_tokens, 100);

            // Second request must fail closed BEFORE hitting the network (server already closed)
            let err = client.chat(&req).await.unwrap_err();
            assert!(matches!(
                err,
                ModelError::BudgetExceeded {
                    spent_tokens: 100,
                    cap_tokens: Some(100),
                    ..
                }
            ));
        }
    }

    #[test]
    fn multi_provider_client_isolates_base_url_and_cached_ollama_client() {
        let tracker = SpendTracker::new();
        let cfg_a = ProviderEndpointConfig {
            provider: ProviderKind::Ollama,
            endpoint: "http://127.0.0.1:11434".to_string(),
            api_key: None,
            daily_token_cap: None,
            daily_usd_cap: None,
        };
        let cfg_b = ProviderEndpointConfig {
            provider: ProviderKind::Ollama,
            endpoint: "http://127.0.0.1:11435".to_string(),
            api_key: None,
            daily_token_cap: None,
            daily_usd_cap: None,
        };
        let cfg_cloud = ProviderEndpointConfig {
            provider: ProviderKind::OpenAi,
            endpoint: "https://api.openai.com/v1".to_string(),
            api_key: Some("sk-test-key".to_string()),
            daily_token_cap: None,
            daily_usd_cap: None,
        };

        let client_a = MultiProviderClient::new(cfg_a, tracker.clone()).unwrap();
        let client_b = MultiProviderClient::new(cfg_b, tracker.clone()).unwrap();
        let client_cloud = MultiProviderClient::new(cfg_cloud, tracker).unwrap();

        assert_eq!(
            client_a.ollama_client.as_ref().unwrap().base_url(),
            "http://127.0.0.1:11434"
        );
        assert_eq!(
            client_b.ollama_client.as_ref().unwrap().base_url(),
            "http://127.0.0.1:11435"
        );
        assert!(client_cloud.ollama_client.is_none());
    }
}
