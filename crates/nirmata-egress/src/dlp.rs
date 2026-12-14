//! Outbound Data Loss Prevention (DLP) scanning and sliding-window egress rate limiting.
//!
//! Enforces defense-in-depth protections on outbound HTTP requests before vault secret
//! injection and upstream transmission:
//! - Sliding 60-second window rate limiter on total requests and distinct target hosts.
//! - Outbound body size cap for write methods (non-`GET`/`HEAD`/`OPTIONS`).
//! - Verbatim and Base64-encoded vault secret detection across URL, caller headers, and body.
//! - High-confidence credential pattern detection (AWS, GitHub, OpenAI/Anthropic `sk-`, Slack, JWT).

use std::collections::{HashSet, VecDeque};
use std::sync::Mutex;
use std::time::{Duration, Instant};

use crate::error::EgressError;

/// Default maximum outbound requests permitted per 60-second sliding window.
pub const DEFAULT_MAX_REQUESTS_PER_MINUTE: usize = 60;

/// Default maximum distinct outbound target hosts permitted per 60-second sliding window.
pub const DEFAULT_MAX_DISTINCT_HOSTS_PER_MINUTE: usize = 25;

/// Default maximum outbound request body size in bytes for write methods (64 KiB).
pub const DEFAULT_MAX_OUTBOUND_BODY_BYTES: usize = 64 * 1024;

/// Sliding window duration for [`EgressRateLimiter`].
const RATE_LIMIT_WINDOW: Duration = Duration::from_secs(60);

/// Minimum length of a vault secret to scan for (avoids noisy false positives on short values).
const MIN_SECRET_SCAN_LEN: usize = 6;

/// Thread-safe sliding 60-second window rate limiter for outbound egress requests.
#[derive(Debug)]
pub struct EgressRateLimiter {
    max_requests_per_min: usize,
    max_distinct_hosts_per_min: usize,
    entries: Mutex<VecDeque<(Instant, String)>>,
}

impl Default for EgressRateLimiter {
    fn default() -> Self {
        Self::new(
            DEFAULT_MAX_REQUESTS_PER_MINUTE,
            DEFAULT_MAX_DISTINCT_HOSTS_PER_MINUTE,
        )
    }
}

impl EgressRateLimiter {
    /// Creates a new sliding-window rate limiter with the given per-minute caps.
    #[must_use]
    pub fn new(max_requests_per_min: usize, max_distinct_hosts_per_min: usize) -> Self {
        Self {
            max_requests_per_min,
            max_distinct_hosts_per_min,
            entries: Mutex::new(VecDeque::new()),
        }
    }

    /// Checks whether an outbound request to `host` is within the sliding 60-second limits
    /// and records the request if permitted.
    ///
    /// Evicts entries older than 60 seconds before evaluating both the total request cap
    /// and the distinct host cap. Fails closed if the internal lock is poisoned.
    pub fn check_and_record(&self, host: &str) -> Result<(), EgressError> {
        self.check_and_record_at(host, Instant::now())
    }

    fn check_and_record_at(&self, host: &str, now: Instant) -> Result<(), EgressError> {
        let mut guard = self.entries.lock().map_err(|_| EgressError::RateLimited {
            reason: "egress rate limiter state lock poisoned".to_string(),
        })?;

        while let Some((ts, _)) = guard.front() {
            if now.saturating_duration_since(*ts) >= RATE_LIMIT_WINDOW {
                guard.pop_front();
            } else {
                break;
            }
        }

        if guard.len() >= self.max_requests_per_min {
            return Err(EgressError::RateLimited {
                reason: format!(
                    "exceeded maximum of {} outbound requests per 60s window",
                    self.max_requests_per_min
                ),
            });
        }

        let normalized_host = host.to_ascii_lowercase();
        let distinct_hosts: HashSet<&str> = guard.iter().map(|(_, h)| h.as_str()).collect();
        if !distinct_hosts.contains(normalized_host.as_str())
            && distinct_hosts.len() >= self.max_distinct_hosts_per_min
        {
            return Err(EgressError::RateLimited {
                reason: format!(
                    "exceeded maximum of {} distinct outbound hosts per 60s window",
                    self.max_distinct_hosts_per_min
                ),
            });
        }

        guard.push_back((now, normalized_host));
        Ok(())
    }
}

/// Scans an outbound HTTP request BEFORE vault header injection for potential secret
/// exfiltration or oversized upload payloads.
///
/// - Rejects non-`GET`/`HEAD`/`OPTIONS` requests whose body exceeds `max_body_bytes`.
/// - Scans the URL, caller-supplied header values, and UTF-8 body text for:
///   - Any vault secret (length >= 6) appearing verbatim or standard Base64-encoded.
///   - High-confidence credential patterns (`AKIA...`, `ghp_...`, `github_pat_...`, `sk-...`,
///     `xoxb-...`, and JWTs `eyJ... . eyJ... . ...`).
/// - Never echoes secret material in the returned [`EgressError::ExfiltrationBlocked`] reason.
pub fn scan_outbound_request(
    method: &str,
    url: &str,
    headers: &[(String, String)],
    body: Option<&[u8]>,
    vault_secrets: &[&str],
    max_body_bytes: usize,
) -> Result<(), EgressError> {
    let is_read_only = method.eq_ignore_ascii_case("GET")
        || method.eq_ignore_ascii_case("HEAD")
        || method.eq_ignore_ascii_case("OPTIONS");

    if !is_read_only {
        if let Some(body_bytes) = body {
            if body_bytes.len() > max_body_bytes {
                return Err(EgressError::ExfiltrationBlocked {
                    reason: format!(
                        "outbound {} request body size ({} bytes) exceeds maximum allowed ({max_body_bytes} bytes)",
                        method.to_ascii_uppercase(),
                        body_bytes.len()
                    ),
                });
            }
        }
    }

    let prepared_secrets = prepare_vault_secret_needles(vault_secrets);

    scan_surface(url, "URL", &prepared_secrets)?;

    for (_, value) in headers {
        scan_surface(value, "request header", &prepared_secrets)?;
    }

    if let Some(body_bytes) = body {
        if !body_bytes.is_empty() {
            let body_text = String::from_utf8_lossy(body_bytes);
            scan_surface(&body_text, "request body", &prepared_secrets)?;
        }
    }

    Ok(())
}

struct SecretNeedle<'a> {
    raw: &'a str,
    base64_unpadded: String,
}

fn prepare_vault_secret_needles<'a>(vault_secrets: &[&'a str]) -> Vec<SecretNeedle<'a>> {
    let mut needles = Vec::new();
    for &secret in vault_secrets {
        if secret.len() >= MIN_SECRET_SCAN_LEN {
            let encoded = base64_encode(secret.as_bytes());
            let base64_unpadded = encoded.trim_end_matches('=').to_string();
            needles.push(SecretNeedle {
                raw: secret,
                base64_unpadded,
            });
        }
        // Also extract the raw token if the vault rule stores an Authorization scheme prefix.
        if let Some(stripped) = secret
            .strip_prefix("Bearer ")
            .or_else(|| secret.strip_prefix("Basic "))
        {
            if stripped.len() >= MIN_SECRET_SCAN_LEN {
                let encoded = base64_encode(stripped.as_bytes());
                let base64_unpadded = encoded.trim_end_matches('=').to_string();
                needles.push(SecretNeedle {
                    raw: stripped,
                    base64_unpadded,
                });
            }
        }
    }
    needles
}

fn scan_surface(
    text: &str,
    location: &str,
    vault_needles: &[SecretNeedle<'_>],
) -> Result<(), EgressError> {
    if text.is_empty() {
        return Ok(());
    }

    for needle in vault_needles {
        if text.contains(needle.raw) {
            return Err(EgressError::ExfiltrationBlocked {
                reason: format!("vault secret detected in outbound {location}"),
            });
        }
        if !needle.base64_unpadded.is_empty() && text.contains(&needle.base64_unpadded) {
            return Err(EgressError::ExfiltrationBlocked {
                reason: format!("base64-encoded vault secret detected in outbound {location}"),
            });
        }
    }

    if let Some(pattern_name) = detect_credential_pattern(text) {
        return Err(EgressError::ExfiltrationBlocked {
            reason: format!("{pattern_name} credential pattern detected in outbound {location}"),
        });
    }

    Ok(())
}

/// Scans `text` for high-confidence credential patterns without regex dependencies.
fn detect_credential_pattern(text: &str) -> Option<&'static str> {
    if has_aws_access_key(text) {
        return Some("AWS access key");
    }
    if has_prefixed_token(text, "ghp_", 20) {
        return Some("GitHub personal access token");
    }
    if has_prefixed_token(text, "github_pat_", 20) {
        return Some("GitHub fine-grained PAT");
    }
    if has_prefixed_token(text, "sk-", 20) {
        return Some("API secret key (sk-)");
    }
    if has_prefixed_token(text, "xoxb-", 16) {
        return Some("Slack bot token");
    }
    if has_jwt_token(text) {
        return Some("JWT");
    }
    None
}

/// Detects `AKIA` followed by 16 uppercase ASCII alphanumeric characters.
fn has_aws_access_key(text: &str) -> bool {
    let bytes = text.as_bytes();
    let mut start = 0;
    while let Some(rel) = text[start..].find("AKIA") {
        let pos = start + rel;
        let tail_start = pos + 4;
        if tail_start + 16 <= bytes.len()
            && bytes[tail_start..tail_start + 16]
                .iter()
                .all(|b| b.is_ascii_uppercase() || b.is_ascii_digit())
        {
            return true;
        }
        start = pos + 4;
    }
    false
}

/// Detects `prefix` immediately followed by at least `min_suffix_len` token characters
/// (`[A-Za-z0-9_-]`).
fn has_prefixed_token(text: &str, prefix: &str, min_suffix_len: usize) -> bool {
    let mut start = 0;
    while let Some(rel) = text[start..].find(prefix) {
        let pos = start + rel;
        let tail = &text[pos + prefix.len()..];
        let token_len = tail
            .bytes()
            .take_while(|b| b.is_ascii_alphanumeric() || *b == b'_' || *b == b'-')
            .count();
        if token_len >= min_suffix_len {
            return true;
        }
        start = pos + prefix.len();
    }
    false
}

/// Detects a 3-segment JWT (`eyJ... . eyJ... . ...`) of at least 30 characters.
fn has_jwt_token(text: &str) -> bool {
    let mut start = 0;
    while let Some(rel) = text[start..].find("eyJ") {
        let pos = start + rel;
        let candidate_len = text[pos..]
            .bytes()
            .take_while(|b| {
                b.is_ascii_alphanumeric() || *b == b'-' || *b == b'_' || *b == b'.' || *b == b'='
            })
            .count();
        if candidate_len >= 30 {
            let candidate = &text[pos..pos + candidate_len];
            let mut segments = candidate.split('.');
            if let (Some(header), Some(payload), Some(sig), None) = (
                segments.next(),
                segments.next(),
                segments.next(),
                segments.next(),
            ) {
                if header.starts_with("eyJ")
                    && header.len() >= 4
                    && payload.starts_with("eyJ")
                    && payload.len() >= 4
                    && !sig.is_empty()
                {
                    return true;
                }
            }
        }
        start = pos + 3;
    }
    false
}

/// Standard RFC 4648 Base64 encoder (std-only, zero external dependencies).
pub(crate) fn base64_encode(input: &[u8]) -> String {
    const TABLE: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::with_capacity(input.len().div_ceil(3) * 4);
    for chunk in input.chunks(3) {
        let b0 = u32::from(chunk[0]);
        let b1 = if chunk.len() > 1 { u32::from(chunk[1]) } else { 0 };
        let b2 = if chunk.len() > 2 { u32::from(chunk[2]) } else { 0 };
        let triple = (b0 << 16) | (b1 << 8) | b2;
        out.push(TABLE[((triple >> 18) & 0x3f) as usize] as char);
        out.push(TABLE[((triple >> 12) & 0x3f) as usize] as char);
        out.push(if chunk.len() > 1 {
            TABLE[((triple >> 6) & 0x3f) as usize] as char
        } else {
            '='
        });
        out.push(if chunk.len() > 2 {
            TABLE[(triple & 0x3f) as usize] as char
        } else {
            '='
        });
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn base64_encode_matches_rfc4648_vectors() {
        assert_eq!(base64_encode(b""), "");
        assert_eq!(base64_encode(b"f"), "Zg==");
        assert_eq!(base64_encode(b"fo"), "Zm8=");
        assert_eq!(base64_encode(b"foo"), "Zm9v");
        assert_eq!(base64_encode(b"foob"), "Zm9vYg==");
        assert_eq!(base64_encode(b"fooba"), "Zm9vYmE=");
        assert_eq!(base64_encode(b"foobar"), "Zm9vYmFy");
    }

    #[test]
    fn rate_limiter_blocks_request_n_plus_1_and_recovers_after_window() {
        let limiter = EgressRateLimiter::new(3, 10);
        let t0 = Instant::now();

        assert!(limiter.check_and_record_at("api.example.com", t0).is_ok());
        assert!(limiter
            .check_and_record_at("api.example.com", t0 + Duration::from_secs(1))
            .is_ok());
        assert!(limiter
            .check_and_record_at("api.example.com", t0 + Duration::from_secs(2))
            .is_ok());

        // Request #4 within 60s window must fail with RateLimited
        let err = limiter
            .check_and_record_at("api.example.com", t0 + Duration::from_secs(3))
            .unwrap_err();
        assert!(matches!(err, EgressError::RateLimited { .. }));

        // After 60s have elapsed since t0, the oldest entry is evicted and a new request succeeds
        assert!(limiter
            .check_and_record_at("api.example.com", t0 + Duration::from_secs(60))
            .is_ok());
    }

    #[test]
    fn rate_limiter_blocks_distinct_host_m_plus_1() {
        let limiter = EgressRateLimiter::new(10, 2);
        let t0 = Instant::now();

        // Host 1 (case-insensitive repeated hits count as 1 distinct host)
        assert!(limiter.check_and_record_at("alpha.example.com", t0).is_ok());
        assert!(limiter.check_and_record_at("ALPHA.example.com", t0).is_ok());

        // Host 2
        assert!(limiter.check_and_record_at("beta.example.com", t0).is_ok());

        // Host 3 (distinct host M+1) must be rejected
        let err = limiter
            .check_and_record_at("gamma.example.com", t0)
            .unwrap_err();
        assert!(matches!(err, EgressError::RateLimited { .. }));

        // Existing host within cap still succeeds
        assert!(limiter.check_and_record_at("alpha.example.com", t0).is_ok());
    }

    #[test]
    fn dlp_blocks_raw_and_base64_vault_secrets_without_echoing_secret() {
        let secret = "super-secret-vault-value-98765";
        let secrets = [secret];

        // Raw secret in URL
        let url_with_secret = format!("https://example.com/leak?q={secret}");
        let err = scan_outbound_request(
            "GET",
            &url_with_secret,
            &[],
            None,
            &secrets,
            DEFAULT_MAX_OUTBOUND_BODY_BYTES,
        )
        .unwrap_err();
        assert!(matches!(err, EgressError::ExfiltrationBlocked { .. }));
        assert!(!err.to_string().contains(secret));

        // Raw secret in body
        let body = format!("{{\"data\":\"{secret}\"}}");
        let err = scan_outbound_request(
            "POST",
            "https://example.com/upload",
            &[],
            Some(body.as_bytes()),
            &secrets,
            DEFAULT_MAX_OUTBOUND_BODY_BYTES,
        )
        .unwrap_err();
        assert!(matches!(err, EgressError::ExfiltrationBlocked { .. }));
        assert!(!err.to_string().contains(secret));

        // Base64-encoded secret in header
        let b64_secret = base64_encode(secret.as_bytes());
        let err = scan_outbound_request(
            "GET",
            "https://example.com/check",
            &[("X-Custom".to_string(), format!("prefix-{b64_secret}"))],
            None,
            &secrets,
            DEFAULT_MAX_OUTBOUND_BODY_BYTES,
        )
        .unwrap_err();
        assert!(matches!(err, EgressError::ExfiltrationBlocked { .. }));
        assert!(!err.to_string().contains(&b64_secret));
        assert!(!err.to_string().contains(secret));

        // Clean request passes
        assert!(scan_outbound_request(
            "POST",
            "https://example.com/ok",
            &[("Content-Type".to_string(), "application/json".to_string())],
            Some(b"{\"hello\":\"world\"}"),
            &secrets,
            DEFAULT_MAX_OUTBOUND_BODY_BYTES,
        )
        .is_ok());
    }

    #[test]
    fn dlp_blocks_high_confidence_credential_patterns() {
        let cases = [
            ("AWS key", "key=AKIAIOSFODNN7EXAMPLE"),
            ("GitHub ghp", "token=ghp_1234567890abcdefghij123456"),
            (
                "GitHub fine-grained",
                "token=github_pat_11AAAAAA0123456789abcdef",
            ),
            (
                "sk- API key",
                "auth=sk-proj-abcdefghijklmnopqrstuvwxyz1234",
            ),
            ("Slack xoxb", "slack=xoxb-123456789012-123456789012"),
            (
                "JWT",
                "jwt=eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.dozjgNryP4J3jVmNHl0w5N_XgL0n3I9PlFUP0THsR8U",
            ),
        ];

        for (label, payload) in cases {
            let err = scan_outbound_request(
                "POST",
                "https://example.com/submit",
                &[],
                Some(payload.as_bytes()),
                &[],
                DEFAULT_MAX_OUTBOUND_BODY_BYTES,
            )
            .unwrap_err();
            assert!(
                matches!(err, EgressError::ExfiltrationBlocked { .. }),
                "expected ExfiltrationBlocked for {label}, got {err:?}"
            );
            assert!(
                !err.to_string().contains(payload),
                "error message must never echo secret material for {label}"
            );
        }
    }

    #[test]
    fn dlp_blocks_oversized_write_bodies_above_limit() {
        let oversized = vec![b'a'; DEFAULT_MAX_OUTBOUND_BODY_BYTES + 1];
        let err = scan_outbound_request(
            "POST",
            "https://example.com/upload",
            &[],
            Some(&oversized),
            &[],
            DEFAULT_MAX_OUTBOUND_BODY_BYTES,
        )
        .unwrap_err();
        assert!(matches!(err, EgressError::ExfiltrationBlocked { .. }));

        // Exactly at limit is permitted
        let at_limit = vec![b'a'; DEFAULT_MAX_OUTBOUND_BODY_BYTES];
        assert!(scan_outbound_request(
            "POST",
            "https://example.com/upload",
            &[],
            Some(&at_limit),
            &[],
            DEFAULT_MAX_OUTBOUND_BODY_BYTES,
        )
        .is_ok());

        // GET/HEAD/OPTIONS are exempt from the write-body size cap
        assert!(scan_outbound_request(
            "GET",
            "https://example.com/read",
            &[],
            Some(&oversized),
            &[],
            DEFAULT_MAX_OUTBOUND_BODY_BYTES,
        )
        .is_ok());
    }
}
