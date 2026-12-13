//! Ollama / OpenAI-compatible context-memory & throughput benchmark.
//!
//! Probes a local model endpoint across configured context boundaries (e.g. 32k, 64k,
//! 128k, 256k tokens), measuring wall-clock latency, prompt/completion/reasoning token
//! counts, and throughput (tok/s), while gracefully reporting unreachable endpoints or
//! missing models.

use std::time::{Duration, Instant};

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};

use nirmata_model::{ChatMessage, ChatRequest, ModelClient, OpenAiLocalClient};

/// Default context sizes (in approximate tokens) probed by `nirmata bench-context`.
pub const DEFAULT_CONTEXT_SIZES: &[usize] = &[32_768, 65_536, 131_072, 262_144];

/// Per-context-size measurement result.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ContextProbeResult {
    /// Requested target context size in approximate tokens.
    pub target_tokens: usize,
    /// Approximate prompt character length sent.
    pub prompt_chars: usize,
    /// Whether the probe request succeeded.
    pub succeeded: bool,
    /// End-to-end wall-clock latency in milliseconds.
    pub elapsed_ms: u64,
    /// Prompt tokens reported by the server (if available).
    pub prompt_tokens: Option<usize>,
    /// Completion tokens reported by the server (if available).
    pub completion_tokens: Option<usize>,
    /// Reasoning tokens reported by the server (if available).
    pub reasoning_tokens: Option<usize>,
    /// Measured generation throughput in tokens per second (if available).
    pub tokens_per_sec: Option<f64>,
    /// Error message when `succeeded == false`.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
}

/// Complete structured JSON report produced by [`bench_context`].
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ContextBenchReport {
    /// Runtime version.
    pub runtime_version: String,
    /// Host operating system.
    pub host_os: String,
    /// UTC timestamp when the benchmark finished.
    pub timestamp_utc: DateTime<Utc>,
    /// Target model server endpoint URL.
    pub endpoint: String,
    /// Target model identifier.
    pub model: String,
    /// Resolved model manifest digest, if reported by the server.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub model_digest: Option<String>,
    /// Whether the endpoint responded to an initial reachability check.
    pub endpoint_reachable: bool,
    /// Optional top-level diagnostic error (e.g. endpoint unreachable or invalid URL).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
    /// Ordered per-context-size probe measurements.
    pub probes: Vec<ContextProbeResult>,
}

/// Builds a deterministic synthetic prompt targeting approximately `target_tokens` tokens.
///
/// Uses a conservative ~4 chars/token approximation (`"nirmata context probe block 0000 "` ~ 8 tokens).
fn build_synthetic_prompt(target_tokens: usize) -> String {
    let target_chars = target_tokens.saturating_mul(4);
    let mut prompt = String::with_capacity(target_chars.saturating_add(128));
    let mut idx: usize = 0;
    while prompt.len() < target_chars {
        let chunk = format!("nirmata_ctx_{idx:06} ");
        prompt.push_str(&chunk);
        idx = idx.saturating_add(1);
    }
    prompt.push_str("\nReply with the single word OK.");
    prompt
}

/// Performs a lightweight reachability check against `endpoint` so unreachable servers
/// fail fast instead of waiting through long per-size timeouts.
async fn check_endpoint_reachable(endpoint: &str) -> Result<(), String> {
    let http = reqwest::Client::builder()
        .timeout(Duration::from_secs(3))
        .build()
        .map_err(|e| format!("failed to build HTTP client: {e}"))?;

    let base = endpoint.trim_end_matches('/');
    let probe_url = if base.ends_with("/v1/chat/completions") {
        base.trim_end_matches("/chat/completions").to_string() + "/models"
    } else if base.ends_with("/v1") {
        format!("{base}/models")
    } else {
        format!("{base}/api/tags")
    };

    match http.get(&probe_url).send().await {
        Ok(_) => Ok(()),
        Err(err) => Err(format!("endpoint '{endpoint}' unreachable: {err}")),
    }
}

/// Benchmarks an OpenAI-compatible / Ollama model server across the given context `sizes`.
///
/// Gracefully reports unreachable endpoints or missing models in the returned
/// [`ContextBenchReport`] without panicking.
pub async fn bench_context(endpoint: &str, model: &str, sizes: &[usize]) -> ContextBenchReport {
    let base_report = |reachable: bool,
                       digest: Option<String>,
                       error: Option<String>,
                       probes: Vec<ContextProbeResult>| ContextBenchReport {
        runtime_version: env!("CARGO_PKG_VERSION").to_string(),
        host_os: std::env::consts::OS.to_string(),
        timestamp_utc: Utc::now(),
        endpoint: endpoint.to_string(),
        model: model.to_string(),
        model_digest: digest,
        endpoint_reachable: reachable,
        error,
        probes,
    };

    let client = match OpenAiLocalClient::new(endpoint) {
        Ok(c) => c,
        Err(err) => {
            return base_report(false, None, Some(err.to_string()), Vec::new());
        }
    };

    if let Err(err) = check_endpoint_reachable(endpoint).await {
        return base_report(false, None, Some(err), Vec::new());
    }

    let model_digest = client.resolve_digest(model).await.ok().flatten();

    let mut probes = Vec::with_capacity(sizes.len());
    for &target_tokens in sizes {
        let prompt = build_synthetic_prompt(target_tokens);
        let prompt_chars = prompt.len();
        let mut req = ChatRequest::new(model, vec![ChatMessage::user(prompt)]);
        req.max_tokens = Some(16);
        req.temperature = Some(0.0);

        let start = Instant::now();
        match client.chat(&req).await {
            Ok(resp) => {
                let elapsed_ms = start.elapsed().as_millis() as u64;
                let tps = resp.tokens_per_sec.or_else(|| {
                    if elapsed_ms > 0 && resp.usage.completion_tokens > 0 {
                        Some((resp.usage.completion_tokens as f64) / (elapsed_ms as f64 / 1000.0))
                    } else {
                        None
                    }
                });
                probes.push(ContextProbeResult {
                    target_tokens,
                    prompt_chars,
                    succeeded: true,
                    elapsed_ms,
                    prompt_tokens: Some(resp.usage.prompt_tokens),
                    completion_tokens: Some(resp.usage.completion_tokens),
                    reasoning_tokens: Some(resp.usage.reasoning_tokens),
                    tokens_per_sec: tps,
                    error: None,
                });
            }
            Err(err) => {
                probes.push(ContextProbeResult {
                    target_tokens,
                    prompt_chars,
                    succeeded: false,
                    elapsed_ms: start.elapsed().as_millis() as u64,
                    prompt_tokens: None,
                    completion_tokens: None,
                    reasoning_tokens: None,
                    tokens_per_sec: None,
                    error: Some(err.to_string()),
                });
            }
        }
    }

    base_report(true, model_digest, None, probes)
}

#[cfg(test)]
mod tests {
    use std::collections::HashMap;

    use nirmata_model::{MockModelServer, ScriptedResponse};

    use super::*;

    #[tokio::test]
    async fn bench_context_gracefully_reports_unreachable_endpoint() {
        // Bind and immediately drop a loopback listener to obtain an unused port.
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        drop(listener);

        let report = bench_context(&format!("http://{addr}"), "qwen3-coder:30b", &[1024]).await;
        assert!(!report.endpoint_reachable);
        assert!(report.error.is_some());
        assert!(report.probes.is_empty());
    }

    #[tokio::test]
    async fn bench_context_succeeds_against_offline_mock_server() {
        let mut digests = HashMap::new();
        digests.insert("qwen3-coder:30b".to_string(), "sha256:benchmock".to_string());

        let server = MockModelServer::start(
            vec![
                ScriptedResponse::text("OK"),
                ScriptedResponse::text("OK"),
            ],
            digests,
        )
        .await
        .unwrap();

        let report = bench_context(&server.endpoint(), "qwen3-coder:30b", &[512, 1024]).await;
        assert!(report.endpoint_reachable);
        assert!(report.error.is_none());
        assert_eq!(report.model_digest.as_deref(), Some("sha256:benchmock"));
        assert_eq!(report.probes.len(), 2);
        assert!(report.probes.iter().all(|p| p.succeeded));
    }
}
