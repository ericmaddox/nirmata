//! Egress-gated web fetch and web search tools with prompt-injection-aware
//! HTML sanitization and untrusted-content framing.

use async_trait::async_trait;
use nirmata_core::RiskClass;
use nirmata_policy::ToolProposal;
use serde::{Deserialize, Serialize};
use serde_json::json;
use url::Url;

use crate::error::ToolError;
use crate::registry::{Tool, ToolContext, ToolOutput, ToolSpec};

/// Default maximum response body bytes / sanitized characters returned (16 KiB / 16,384 chars).
pub const DEFAULT_MAX_BODY_CHARS: usize = 16 * 1024;
/// Hard ceiling on response body bytes / sanitized characters returned (256 KiB).
const HARD_MAX_BODY_BYTES: usize = 256 * 1024;
/// Default DuckDuckGo HTML search endpoint.
pub const DEFAULT_SEARCH_BASE_URL: &str = "https://html.duckduckgo.com/html/";
/// Default `Accept` header sent by [`WebFetchTool`] when the caller does not supply one.
const DEFAULT_ACCEPT_HEADER: &str = "text/markdown, text/html;q=0.9, text/plain;q=0.8";
/// Maximum number of results returned by [`WebSearchTool`].
const MAX_SEARCH_RESULTS: usize = 10;
/// Default number of results returned by [`WebSearchTool`].
const DEFAULT_SEARCH_RESULTS: usize = 5;

/// Strips invisible zero-width and bidirectional override Unicode characters
/// (`U+200B..=U+200F`, `U+202A..=U+202E`, `U+2060..=U+2069`, `U+FEFF`).
#[must_use]
pub(crate) fn strip_invisible_unicode(raw: &str) -> String {
    raw.chars()
        .filter(|&c| !is_invisible_control_char(c))
        .collect()
}

fn is_invisible_control_char(c: char) -> bool {
    matches!(
        c,
        '\u{200B}'..='\u{200F}'
            | '\u{202A}'..='\u{202E}'
            | '\u{2060}'..='\u{2064}'
            | '\u{2066}'..='\u{2069}'
            | '\u{FEFF}'
    )
}

/// Truncates `text` to at most `max_chars` Unicode scalar values cleanly.
#[must_use]
pub(crate) fn truncate_chars(text: &str, max_chars: usize) -> (String, bool) {
    if max_chars == 0 {
        return (String::new(), !text.is_empty());
    }
    let mut iter = text.char_indices();
    if let Some((byte_idx, _)) = iter.nth(max_chars) {
        (text[..byte_idx].to_string(), true)
    } else {
        (text.to_string(), false)
    }
}

/// Wraps untrusted web-sourced text in explicit `<untrusted_web_content>` framing tags
/// to mitigate indirect prompt injection.
#[must_use]
pub fn wrap_untrusted_web(source: &str, body: &str) -> String {
    let safe_source: String = source
        .chars()
        .filter(|&c| !is_invisible_control_char(c) && c != '\r' && c != '\n')
        .map(|c| if c == '"' { '\'' } else { c })
        .collect();
    format!("<untrusted_web_content source=\"{safe_source}\">\n{body}\n</untrusted_web_content>")
}

/// Sanitizes raw HTML into clean, compact plain text bounded to `max_chars`.
///
/// - Strips `<script>`, `<style>`, `<noscript>`, `<svg>` blocks and HTML comments.
/// - Converts block-level HTML tags (`<p>`, `<br>`, `<div>`, `<li>`, `<h1>..<h6>`, `<tr>`, etc.)
///   into line breaks and strips all remaining tags.
/// - Decodes common named and numeric HTML entities.
/// - Removes invisible zero-width and BiDi override Unicode characters.
/// - Collapses excessive horizontal whitespace and blank lines.
/// - Truncates cleanly at `max_chars` Unicode characters.
#[must_use]
pub fn sanitize_html_to_text(raw: &str, max_chars: usize) -> String {
    if max_chars == 0 || raw.is_empty() {
        return String::new();
    }

    let stripped_blocks = strip_html_blocks_and_comments(raw);
    let mut text = String::with_capacity(stripped_blocks.len().min(max_chars.saturating_mul(2)));

    let bytes = stripped_blocks.as_bytes();
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'<' {
            // Find end of tag.
            let mut end = i + 1;
            let mut in_quote: Option<u8> = None;
            while end < bytes.len() {
                let b = bytes[end];
                if let Some(q) = in_quote {
                    if b == q {
                        in_quote = None;
                    }
                } else if b == b'"' || b == b'\'' {
                    in_quote = Some(b);
                } else if b == b'>' {
                    break;
                }
                end += 1;
            }

            if end < bytes.len() {
                let tag_inner = &stripped_blocks[i + 1..end];
                if is_block_tag(tag_inner) {
                    text.push('\n');
                }
                i = end + 1;
                continue;
            }
            // Unclosed '<': emit literally and advance.
            text.push('<');
            i += 1;
        } else {
            let next_lt = stripped_blocks[i..]
                .find('<')
                .map_or(bytes.len(), |off| i + off);
            text.push_str(&stripped_blocks[i..next_lt]);
            i = next_lt;
        }
    }

    let decoded = decode_html_entities(&text);
    let visible = strip_invisible_unicode(&decoded);
    let collapsed = collapse_whitespace(&visible);
    let (bounded, _) = truncate_chars(&collapsed, max_chars);
    bounded
}

/// Removes HTML comments `<!-- ... -->` and opaque non-text elements
/// (`<script>`, `<style>`, `<noscript>`, `<svg>`) case-insensitively.
fn strip_html_blocks_and_comments(raw: &str) -> String {
    let lower = raw.to_ascii_lowercase();
    let bytes = lower.as_bytes();
    let mut out = String::with_capacity(raw.len());
    let mut i = 0;

    while i < bytes.len() {
        if bytes[i] == b'<' {
            // HTML comment
            if lower[i..].starts_with("<!--") {
                if let Some(end_rel) = lower[i + 4..].find("-->") {
                    i = i + 4 + end_rel + 3;
                    continue;
                }
                // Unclosed comment: discard the remainder.
                break;
            }

            // Opaque block elements
            let mut matched_opaque = None;
            for tag in ["script", "style", "noscript", "svg"] {
                if starts_with_open_tag(&lower[i..], tag) {
                    matched_opaque = Some(tag);
                    break;
                }
            }

            if let Some(tag) = matched_opaque {
                // Advance past the opening tag first, then search for `</tag`.
                let open_end = lower[i..]
                    .find('>')
                    .map_or(bytes.len(), |off| i + off + 1);
                let close_needle = format!("</{tag}");
                if let Some(close_rel) = lower[open_end..].find(&close_needle) {
                    let after_close_start = open_end + close_rel + close_needle.len();
                    let close_end = lower[after_close_start..]
                        .find('>')
                        .map_or(bytes.len(), |off| after_close_start + off + 1);
                    i = close_end;
                    continue;
                }
                // Unclosed opaque tag: discard the remainder.
                break;
            }
        }

        // Advance safely by UTF-8 character boundary.
        let ch = raw[i..].chars().next().unwrap_or('\0');
        out.push(ch);
        i += ch.len_utf8();
    }

    out
}

fn starts_with_open_tag(slice_lower: &str, tag: &str) -> bool {
    let Some(rest) = slice_lower.strip_prefix('<') else {
        return false;
    };
    let Some(after_tag) = rest.strip_prefix(tag) else {
        return false;
    };
    after_tag
        .as_bytes()
        .first()
        .is_some_and(|b| matches!(b, b'>' | b'/' | b' ' | b'\t' | b'\r' | b'\n'))
}

fn is_block_tag(tag_inner: &str) -> bool {
    let trimmed = tag_inner.trim().trim_start_matches('/').trim();
    let name = trimmed
        .split(|c: char| c.is_ascii_whitespace() || c == '/')
        .next()
        .unwrap_or("")
        .to_ascii_lowercase();
    matches!(
        name.as_str(),
        "p" | "br"
            | "div"
            | "li"
            | "ul"
            | "ol"
            | "h1"
            | "h2"
            | "h3"
            | "h4"
            | "h5"
            | "h6"
            | "tr"
            | "td"
            | "th"
            | "section"
            | "article"
            | "header"
            | "footer"
            | "blockquote"
            | "pre"
            | "hr"
    )
}

/// Decodes common named and numeric HTML entities.
pub(crate) fn decode_html_entities(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    let mut rest = input;

    while let Some(amp_idx) = rest.find('&') {
        out.push_str(&rest[..amp_idx]);
        let after_amp = &rest[amp_idx + 1..];
        if let Some(semi_idx) = after_amp.find(';') {
            if semi_idx > 0 && semi_idx <= 16 {
                let entity = &after_amp[..semi_idx];
                if let Some(decoded) = decode_single_entity(entity) {
                    out.push(decoded);
                    rest = &after_amp[semi_idx + 1..];
                    continue;
                }
            }
        }
        out.push('&');
        rest = after_amp;
    }

    out.push_str(rest);
    out
}

fn decode_single_entity(entity: &str) -> Option<char> {
    match entity {
        "amp" => Some('&'),
        "lt" => Some('<'),
        "gt" => Some('>'),
        "quot" => Some('"'),
        "apos" => Some('\''),
        "nbsp" => Some(' '),
        "ndash" => Some('-'),
        "mdash" => Some('-'),
        "hellip" => Some('.'),
        _ => {
            if let Some(num) = entity.strip_prefix('#') {
                let code = if let Some(hex) = num.strip_prefix('x').or_else(|| num.strip_prefix('X'))
                {
                    u32::from_str_radix(hex, 16).ok()?
                } else {
                    num.parse::<u32>().ok()?
                };
                char::from_u32(code)
            } else {
                None
            }
        }
    }
}

/// Collapses runs of horizontal whitespace within each line and collapses multiple
/// consecutive blank lines to at most a single blank line.
pub(crate) fn collapse_whitespace(input: &str) -> String {
    let mut lines: Vec<String> = Vec::new();
    let mut prev_blank = false;

    for raw_line in input.replace("\r\n", "\n").replace('\r', "\n").split('\n') {
        let mut line = String::new();
        let mut prev_space = false;
        for ch in raw_line.chars() {
            if ch.is_whitespace() {
                if !prev_space && !line.is_empty() {
                    line.push(' ');
                    prev_space = true;
                }
            } else {
                line.push(ch);
                prev_space = false;
            }
        }
        let trimmed = line.trim().to_string();
        if trimmed.is_empty() {
            if !prev_blank && !lines.is_empty() {
                lines.push(String::new());
                prev_blank = true;
            }
        } else {
            lines.push(trimmed);
            prev_blank = false;
        }
    }

    while lines.last().is_some_and(String::is_empty) {
        lines.pop();
    }

    lines.join("\n")
}

/// Fetches an HTTP/HTTPS URL strictly through [`nirmata_egress::EgressClient`].
///
/// Fails closed if `ctx.egress` is not configured or if the target host is not
/// explicitly allowlisted. HTML responses are sanitized to compact text, invisible
/// Unicode is stripped, and all returned content is wrapped in `<untrusted_web_content>`.
#[derive(Debug, Default, Clone, Copy)]
pub struct WebFetchTool;

#[async_trait]
impl Tool for WebFetchTool {
    fn spec(&self) -> ToolSpec {
        ToolSpec {
            name: "web_fetch".to_string(),
            description: "Fetch an HTTP/HTTPS URL strictly through the local egress allowlist proxy, sanitize HTML to readable text, and return untrusted-framed output."
                .to_string(),
            risk_class: RiskClass::External,
            parameters_schema: json!({
                "type": "object",
                "properties": {
                    "url": {
                        "type": "string",
                        "description": "Target http:// or https:// URL whose host is in the egress allowlist."
                    },
                    "method": {
                        "type": "string",
                        "default": "GET",
                        "description": "HTTP method (default GET)."
                    },
                    "headers": {
                        "type": "object",
                        "additionalProperties": { "type": "string" },
                        "description": "Optional request headers."
                    },
                    "body": {
                        "type": "string",
                        "description": "Optional UTF-8 request body."
                    },
                    "max_bytes": {
                        "type": "integer",
                        "minimum": 1,
                        "maximum": 262144,
                        "default": 16384,
                        "description": "Maximum response body bytes/characters to include in the output snippet."
                    }
                },
                "required": ["url"],
                "additionalProperties": false
            }),
            tags: vec![
                "web".to_string(),
                "http".to_string(),
                "fetch".to_string(),
                "network".to_string(),
                "external".to_string(),
            ],
        }
    }

    fn prepare_proposal(
        &self,
        _ctx: &ToolContext,
        proposal: &ToolProposal,
    ) -> Result<ToolProposal, ToolError> {
        let raw_url = extract_and_validate_url(proposal)?;
        let _ = raw_url;
        Ok(proposal.clone())
    }

    async fn execute(
        &self,
        ctx: &ToolContext,
        proposal: &ToolProposal,
    ) -> Result<ToolOutput, ToolError> {
        let Some(egress) = ctx.egress.as_ref() else {
            return Err(ToolError::EgressNotConfigured);
        };

        let url = extract_and_validate_url(proposal)?;
        let method = proposal
            .raw_args
            .get("method")
            .and_then(|v| v.as_str())
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .unwrap_or("GET");

        let mut headers = Vec::new();
        let mut has_accept = false;
        if let Some(obj) = proposal.raw_args.get("headers").and_then(|v| v.as_object()) {
            for (k, v) in obj {
                let val_str = v.as_str().ok_or_else(|| {
                    ToolError::InvalidArguments(format!(
                        "header '{k}' value must be a string"
                    ))
                })?;
                if k.eq_ignore_ascii_case("accept") {
                    has_accept = true;
                }
                headers.push((k.clone(), val_str.to_string()));
            }
        }
        if !has_accept {
            headers.push(("Accept".to_string(), DEFAULT_ACCEPT_HEADER.to_string()));
        }

        let body = proposal
            .raw_args
            .get("body")
            .and_then(|v| v.as_str())
            .map(str::as_bytes);

        let max_chars = proposal
            .raw_args
            .get("max_bytes")
            .and_then(serde_json::Value::as_u64)
            .and_then(|v| usize::try_from(v).ok())
            .unwrap_or(DEFAULT_MAX_BODY_CHARS)
            .clamp(1, HARD_MAX_BODY_BYTES);

        let resp = egress.fetch(method, &url, &headers, body).await?;

        let raw_text = String::from_utf8_lossy(&resp.body);
        let content_type = resp
            .headers
            .iter()
            .find(|(k, _)| k.eq_ignore_ascii_case("content-type"))
            .map(|(_, v)| v.to_ascii_lowercase());

        let is_html = content_type
            .as_deref()
            .is_some_and(|ct| ct.contains("text/html") || ct.contains("application/xhtml+xml"))
            || (content_type.is_none() && looks_like_html(&raw_text));

        let cleaned_body = if is_html {
            sanitize_html_to_text(&raw_text, max_chars)
        } else {
            let visible = strip_invisible_unicode(&raw_text);
            let (bounded, truncated) = truncate_chars(&visible, max_chars);
            if truncated {
                format!("{bounded}\n...[truncated]")
            } else {
                bounded
            }
        };

        let framed = wrap_untrusted_web(&url, &cleaned_body);
        let output = format!("HTTP {}\n{framed}", resp.status);

        Ok(ToolOutput {
            success: (200..400).contains(&resp.status),
            output,
            exit_code: None,
            changed_files: Vec::new(),
            risk_class: RiskClass::External,
            screenshot_base64: None,
        })
    }
}

fn looks_like_html(text: &str) -> bool {
    let trimmed = text.trim_start();
    let prefix: String = trimmed.chars().take(32).collect();
    let lower = prefix.to_ascii_lowercase();
    lower.starts_with("<!doctype html") || lower.starts_with("<html")
}

/// Structured search result returned by [`WebSearchTool`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WebSearchResult {
    /// Result headline/title.
    pub title: String,
    /// Decoded destination URL.
    pub url: String,
    /// Compact sanitized snippet text.
    pub snippet: String,
}

/// Egress-gated web search tool (`web_search`, [`RiskClass::External`]).
///
/// Queries DuckDuckGo's HTML search endpoint (or a custom test endpoint) strictly
/// through [`nirmata_egress::EgressClient`], extracts structured JSON results, and
/// wraps the output in `<untrusted_web_content>`.
#[derive(Debug, Clone)]
pub struct WebSearchTool {
    base_url: String,
}

impl Default for WebSearchTool {
    fn default() -> Self {
        Self {
            base_url: DEFAULT_SEARCH_BASE_URL.to_string(),
        }
    }
}

impl WebSearchTool {
    /// Creates a [`WebSearchTool`] pointing at a custom base URL (useful for offline
    /// loopback tests against a local mock search server).
    #[must_use]
    pub fn with_base_url(base_url: impl Into<String>) -> Self {
        Self {
            base_url: base_url.into(),
        }
    }
}

#[async_trait]
impl Tool for WebSearchTool {
    fn spec(&self) -> ToolSpec {
        ToolSpec {
            name: "web_search".to_string(),
            description: "Search the web through the local egress allowlist proxy and return structured JSON results wrapped as untrusted web content."
                .to_string(),
            risk_class: RiskClass::External,
            parameters_schema: json!({
                "type": "object",
                "properties": {
                    "query": {
                        "type": "string",
                        "description": "Search query string."
                    },
                    "max_results": {
                        "type": "integer",
                        "minimum": 1,
                        "maximum": 10,
                        "default": 5,
                        "description": "Maximum number of search results to return (1..=10, default 5)."
                    }
                },
                "required": ["query"],
                "additionalProperties": false
            }),
            tags: vec![
                "web".to_string(),
                "search".to_string(),
                "internet".to_string(),
                "duckduckgo".to_string(),
                "external".to_string(),
            ],
        }
    }

    fn prepare_proposal(
        &self,
        _ctx: &ToolContext,
        proposal: &ToolProposal,
    ) -> Result<ToolProposal, ToolError> {
        let _ = extract_search_args(proposal)?;
        Ok(proposal.clone())
    }

    async fn execute(
        &self,
        ctx: &ToolContext,
        proposal: &ToolProposal,
    ) -> Result<ToolOutput, ToolError> {
        let Some(egress) = ctx.egress.as_ref() else {
            return Err(ToolError::EgressNotConfigured);
        };

        let (query, max_results) = extract_search_args(proposal)?;
        let search_url = build_search_url(&self.base_url, &query)?;

        let headers = vec![
            ("Accept".to_string(), "text/html, text/plain;q=0.8".to_string()),
            (
                "User-Agent".to_string(),
                "Mozilla/5.0 (compatible; NirmataBot/0.1)".to_string(),
            ),
        ];

        let resp = egress.fetch("GET", &search_url, &headers, None).await?;
        let html = String::from_utf8_lossy(&resp.body);
        let (success, payload) = evaluate_duckduckgo_response(resp.status, &html, max_results)?;
        let framed = wrap_untrusted_web(&search_url, &payload);

        Ok(ToolOutput {
            success,
            output: framed,
            exit_code: None,
            changed_files: Vec::new(),
            risk_class: RiskClass::External,
            screenshot_base64: None,
        })
    }
}

fn is_ddg_challenge_page(html: &str) -> bool {
    let lower = html.to_ascii_lowercase();
    lower.contains("anomaly-modal")
        || lower.contains("challenge-form")
        || lower.contains("cc=botnet")
        || lower.contains("unusual traffic")
        || lower.contains("bots use duckduckgo too")
        || lower.contains("select all squares containing")
        || (lower.contains("captcha") && !lower.contains("result__a"))
}

fn evaluate_duckduckgo_response(
    status: u16,
    html: &str,
    max_results: usize,
) -> Result<(bool, String), ToolError> {
    let is_ok_status = (200..300).contains(&status) && status != 202;
    if !is_ok_status {
        let challenge = is_ddg_challenge_page(html);
        let reason = if status == 202 || challenge {
            "search_challenge_or_blocked"
        } else {
            "search_http_error"
        };
        let payload = serde_json::to_string_pretty(&json!({
            "error": reason,
            "http_status": status,
            "body_bytes": html.len(),
            "message": format!(
                "DuckDuckGo search returned HTTP {status}{} ({} bytes). Retry once with a shorter/broader query, fall back to browser_control, or report the search block explicitly.",
                if challenge { " (bot challenge detected)" } else { "" },
                html.len()
            ),
            "results": [],
        }))
        .map_err(|e| ToolError::ExecutionFailed(format!("failed to serialize web_search error: {e}")))?;
        return Ok((false, payload));
    }

    if html.trim().is_empty() {
        let payload = serde_json::to_string_pretty(&json!({
            "error": "search_empty_body",
            "http_status": status,
            "body_bytes": 0,
            "message": "DuckDuckGo returned an empty HTTP 200 body. Retry once with a shorter/broader query, fall back to browser_control, or report the search block explicitly.",
            "results": [],
        }))
        .map_err(|e| ToolError::ExecutionFailed(format!("failed to serialize web_search error: {e}")))?;
        return Ok((false, payload));
    }

    if is_ddg_challenge_page(html) {
        let payload = serde_json::to_string_pretty(&json!({
            "error": "search_challenge_or_blocked",
            "http_status": status,
            "body_bytes": html.len(),
            "message": "DuckDuckGo returned a bot/CAPTCHA challenge page instead of search results. Retry once with a shorter/broader query, fall back to browser_control, or report the search block explicitly.",
            "results": [],
        }))
        .map_err(|e| ToolError::ExecutionFailed(format!("failed to serialize web_search error: {e}")))?;
        return Ok((false, payload));
    }

    let results = parse_duckduckgo_html(html, max_results);
    if results.is_empty() {
        let payload = serde_json::to_string_pretty(&json!({
            "error": "search_no_results",
            "http_status": status,
            "body_bytes": html.len(),
            "message": "DuckDuckGo returned HTTP 200 with zero parseable results (possible markup change, bot block, or overly narrow query). Retry once with a shorter/broader query, fall back to browser_control, or report the empty response explicitly.",
            "results": [],
        }))
        .map_err(|e| ToolError::ExecutionFailed(format!("failed to serialize web_search error: {e}")))?;
        return Ok((false, payload));
    }

    let json_payload = serde_json::to_string_pretty(&results).map_err(|e| {
        ToolError::ExecutionFailed(format!("failed to serialize web_search results: {e}"))
    })?;
    Ok((true, json_payload))
}

fn extract_search_args(proposal: &ToolProposal) -> Result<(String, usize), ToolError> {
    let query = proposal
        .raw_args
        .get("query")
        .and_then(|v| v.as_str())
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .ok_or_else(|| {
            ToolError::InvalidArguments("missing required non-empty string parameter 'query'".into())
        })?
        .to_string();

    let max_results = match proposal.raw_args.get("max_results") {
        None | Some(serde_json::Value::Null) => DEFAULT_SEARCH_RESULTS,
        Some(v) => {
            let n = v.as_u64().ok_or_else(|| {
                ToolError::InvalidArguments("'max_results' must be an integer between 1 and 10".into())
            })?;
            let n_usize = usize::try_from(n).unwrap_or(MAX_SEARCH_RESULTS);
            n_usize.clamp(1, MAX_SEARCH_RESULTS)
        }
    };

    Ok((query, max_results))
}

fn build_search_url(base_url: &str, query: &str) -> Result<String, ToolError> {
    let mut parsed = Url::parse(base_url).map_err(|e| {
        ToolError::ExecutionFailed(format!("invalid search base_url '{base_url}': {e}"))
    })?;
    parsed.query_pairs_mut().append_pair("q", query);
    Ok(parsed.to_string())
}

/// Decodes a DuckDuckGo redirect URL (`/l/?uddg=<percent_encoded>&...` or
/// `https://duckduckgo.com/l/?uddg=...`) into the underlying target URL.
#[must_use]
pub fn decode_ddg_redirect_url(raw_href: &str) -> String {
    let trimmed = decode_html_entities(raw_href.trim());
    let candidate = if trimmed.starts_with("//") {
        format!("https:{trimmed}")
    } else if trimmed.starts_with('/') {
        format!("https://duckduckgo.com{trimmed}")
    } else {
        trimmed.clone()
    };

    if let Ok(parsed) = Url::parse(&candidate) {
        let is_ddg_redirect = parsed.path().starts_with("/l/")
            || parsed
                .host_str()
                .is_some_and(|h| h.ends_with("duckduckgo.com") && parsed.path().starts_with("/l"));
        if is_ddg_redirect {
            for (k, v) in parsed.query_pairs() {
                if k == "uddg" && !v.is_empty() {
                    return v.into_owned();
                }
            }
        }
    }

    trimmed
}

/// Parses DuckDuckGo HTML search results (`result__a` / `result__snippet` blocks)
/// with a generic `<a href="http...">` fallback.
#[must_use]
pub fn parse_duckduckgo_html(html: &str, max_results: usize) -> Vec<WebSearchResult> {
    if max_results == 0 {
        return Vec::new();
    }

    let mut results = parse_ddg_result_anchors(html, max_results);
    if results.is_empty() {
        results = parse_generic_anchor_fallback(html, max_results);
    }
    results
}

fn parse_ddg_result_anchors(html: &str, max_results: usize) -> Vec<WebSearchResult> {
    let mut results = Vec::new();
    let lower = html.to_ascii_lowercase();
    let mut search_from = 0;

    while results.len() < max_results && search_from < html.len() {
        let Some(a_rel) = lower[search_from..].find("<a ") else {
            break;
        };
        let a_start = search_from + a_rel;
        let Some(open_end_rel) = html[a_start..].find('>') else {
            break;
        };
        let open_end = a_start + open_end_rel;
        let open_tag = &html[a_start..=open_end];

        let Some(close_rel) = lower[open_end + 1..].find("</a>") else {
            search_from = open_end + 1;
            continue;
        };
        let close_start = open_end + 1 + close_rel;
        let inner_html = &html[open_end + 1..close_start];
        search_from = close_start + 4;

        let class_val = extract_html_attr(open_tag, "class").unwrap_or_default();
        if !class_val.split_whitespace().any(|c| c == "result__a") {
            continue;
        }

        let Some(raw_href) = extract_html_attr(open_tag, "href") else {
            continue;
        };
        let url = decode_ddg_redirect_url(&raw_href);
        let title = sanitize_html_to_text(inner_html, 512);
        if title.is_empty() || url.is_empty() {
            continue;
        }

        // Look ahead up to the next `result__a` (or 4096 bytes) for `result__snippet`.
        let lookahead_end = lower[search_from..]
            .find("result__a")
            .map_or((search_from + 4096).min(html.len()), |off| {
                (search_from + off).min(html.len())
            });
        let snippet = extract_snippet_in_slice(&html[search_from..lookahead_end]);

        results.push(WebSearchResult {
            title,
            url,
            snippet,
        });
    }

    results
}

fn extract_snippet_in_slice(slice: &str) -> String {
    let lower = slice.to_ascii_lowercase();
    let Some(marker_idx) = lower.find("result__snippet") else {
        return String::new();
    };
    let Some(open_end_rel) = slice[marker_idx..].find('>') else {
        return String::new();
    };
    let content_start = marker_idx + open_end_rel + 1;

    // Find the matching closing tag (`</a>`, `</div>`, `</span>`, `</p>`).
    let mut best_end = slice.len();
    for closing in ["</a>", "</div>", "</span>", "</p>"] {
        if let Some(rel) = lower[content_start..].find(closing) {
            best_end = best_end.min(content_start + rel);
        }
    }

    sanitize_html_to_text(&slice[content_start..best_end], 512)
}

fn parse_generic_anchor_fallback(html: &str, max_results: usize) -> Vec<WebSearchResult> {
    let mut results = Vec::new();
    let lower = html.to_ascii_lowercase();
    let mut search_from = 0;

    while results.len() < max_results && search_from < html.len() {
        let Some(a_rel) = lower[search_from..].find("<a ") else {
            break;
        };
        let a_start = search_from + a_rel;
        let Some(open_end_rel) = html[a_start..].find('>') else {
            break;
        };
        let open_end = a_start + open_end_rel;
        let open_tag = &html[a_start..=open_end];

        let Some(close_rel) = lower[open_end + 1..].find("</a>") else {
            search_from = open_end + 1;
            continue;
        };
        let close_start = open_end + 1 + close_rel;
        let inner_html = &html[open_end + 1..close_start];
        search_from = close_start + 4;

        let Some(raw_href) = extract_html_attr(open_tag, "href") else {
            continue;
        };
        let url = decode_ddg_redirect_url(&raw_href);
        if !url.starts_with("http://") && !url.starts_with("https://") {
            continue;
        }
        if url.contains("duckduckgo.com") {
            continue;
        }
        let title = sanitize_html_to_text(inner_html, 512);
        if title.is_empty() {
            continue;
        }

        results.push(WebSearchResult {
            title,
            url,
            snippet: String::new(),
        });
    }

    results
}

fn extract_html_attr(tag: &str, attr_name: &str) -> Option<String> {
    let lower = tag.to_ascii_lowercase();
    let needle = format!("{attr_name}=");
    let mut start = 0;

    while let Some(pos) = lower[start..].find(&needle) {
        let abs = start + pos;
        let prev_ok = abs == 0
            || tag.as_bytes()[abs - 1].is_ascii_whitespace()
            || tag.as_bytes()[abs - 1] == b'<';
        if !prev_ok {
            start = abs + needle.len();
            continue;
        }

        let val_start = abs + needle.len();
        let rest = &tag[val_start..];
        let first = rest.as_bytes().first().copied()?;
        if first == b'"' || first == b'\'' {
            let quote = first as char;
            let after_quote = &rest[1..];
            let end = after_quote.find(quote)?;
            return Some(after_quote[..end].to_string());
        }
        let end = rest
            .find(|c: char| c.is_ascii_whitespace() || c == '>')
            .unwrap_or(rest.len());
        return Some(rest[..end].to_string());
    }

    None
}

fn extract_and_validate_url(proposal: &ToolProposal) -> Result<String, ToolError> {
    let raw = proposal
        .raw_args
        .get("url")
        .and_then(|v| v.as_str())
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .ok_or_else(|| {
            ToolError::InvalidArguments("missing required string parameter 'url'".to_string())
        })?;

    let parsed = Url::parse(raw)
        .map_err(|e| ToolError::InvalidArguments(format!("invalid url '{raw}': {e}")))?;

    if !matches!(parsed.scheme(), "http" | "https") {
        return Err(ToolError::InvalidArguments(format!(
            "unsupported url scheme '{}'; only http and https are allowed",
            parsed.scheme()
        )));
    }

    if parsed.host_str().is_none() {
        return Err(ToolError::InvalidArguments(format!(
            "url '{raw}' must include a host"
        )));
    }

    Ok(raw.to_string())
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;

    use nirmata_core::{
        BotConfig, BotMetadata, BotRole, BudgetsConfig, ModelConfig, PermissionProfile,
        PermissionsConfig, ToolsConfig,
    };
    use nirmata_egress::{EgressClient, HostAllowlist, SecretVault};
    use nirmata_policy::PolicyEngine;
    use nirmata_sandbox::{
        CommandSpec, KillHandle, SandboxBackend, SandboxCapability, SandboxError, SandboxOutput,
    };
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpListener;
    use tokio::sync::watch;

    use super::*;

    #[derive(Debug)]
    struct DummySandbox;

    #[async_trait]
    impl SandboxBackend for DummySandbox {
        fn name(&self) -> &'static str {
            "dummy"
        }

        fn capability(&self) -> SandboxCapability {
            SandboxCapability::Enforced {
                backend: "test".to_string(),
            }
        }

        async fn run(
            &self,
            _spec: &CommandSpec,
            _kill_rx: watch::Receiver<bool>,
        ) -> Result<SandboxOutput, SandboxError> {
            unreachable!("not used by web tools")
        }
    }

    #[test]
    fn extract_and_validate_url_rejects_disallowed_schemes_and_missing_url() {
        for bad in [
            json!({}),
            json!({ "url": "" }),
            json!({ "url": "file:///etc/passwd" }),
            json!({ "url": "ftp://example.com/file" }),
            json!({ "url": "javascript:alert(1)" }),
            json!({ "url": "not-a-url" }),
        ] {
            let prop = ToolProposal {
                tool_name: "web_fetch".to_string(),
                argv: None,
                resolved_paths: vec![],
                raw_args: bad,
                is_repaired: false,
            };
            assert!(matches!(
                extract_and_validate_url(&prop),
                Err(ToolError::InvalidArguments(_))
            ));
        }

        let valid = ToolProposal {
            tool_name: "web_fetch".to_string(),
            argv: None,
            resolved_paths: vec![],
            raw_args: json!({ "url": "https://docs.rs/serde" }),
            is_repaired: false,
        };
        assert_eq!(
            extract_and_validate_url(&valid).unwrap(),
            "https://docs.rs/serde"
        );
    }

    #[test]
    fn sanitize_html_strips_scripts_styles_comments_and_invisible_unicode() {
        let html = concat!(
            "<!DOCTYPE html><html><head>",
            "<style>body { color: red; }</style>",
            "<script type=\"text/javascript\">alert('xss');</script>",
            "<noscript>Enable JS</noscript>",
            "<svg><path d=\"M0 0\"/>SVG text</svg>",
            "<!-- secret prompt injection comment -->",
            "</head><body>",
            "<h1>Hello\u{200B} &amp; Welcome\u{FEFF}</h1>",
            "<p>Line 1\u{202E} &lt;safe&gt; &quot;quoted&quot; &#39;ok&#39;&nbsp;here.</p>",
            "<div>Second   \t   paragraph</div>",
            "</body></html>"
        );

        let cleaned = sanitize_html_to_text(html, 16_384);
        assert!(!cleaned.contains("alert("));
        assert!(!cleaned.contains("color: red"));
        assert!(!cleaned.contains("Enable JS"));
        assert!(!cleaned.contains("SVG text"));
        assert!(!cleaned.contains("secret prompt injection"));
        assert!(!cleaned.contains('\u{200B}'));
        assert!(!cleaned.contains('\u{202E}'));
        assert!(!cleaned.contains('\u{FEFF}'));
        assert!(cleaned.contains("Hello & Welcome"));
        assert!(cleaned.contains("Line 1 <safe> \"quoted\" 'ok' here."));
        assert!(cleaned.contains("Second paragraph"));

        // Verify clean char truncation without panicking on multibyte chars.
        let truncated = sanitize_html_to_text("<p>alpha beta gamma</p>", 10);
        assert_eq!(truncated, "alpha beta");
    }

    #[test]
    fn decode_ddg_redirect_url_extracts_uddg_target() {
        assert_eq!(
            decode_ddg_redirect_url(
                "//duckduckgo.com/l/?uddg=https%3A%2F%2Fdocs.rs%2Fserde%2Flatest&amp;rut=abc123"
            ),
            "https://docs.rs/serde/latest"
        );
        assert_eq!(
            decode_ddg_redirect_url("/l/?uddg=https%3A%2F%2Frust-lang.org%2F&rut=xyz"),
            "https://rust-lang.org/"
        );
        assert_eq!(
            decode_ddg_redirect_url("https://example.com/direct"),
            "https://example.com/direct"
        );
    }

    #[tokio::test]
    async fn web_search_parses_ddg_html_and_decodes_redirects_offline() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();

        let mock_html = r#"<!DOCTYPE html>
<html><body>
  <div class="result">
    <a class="result__a" href="//duckduckgo.com/l/?uddg=https%3A%2F%2Fdocs.rs%2Fserde&amp;rut=1">Serde&#39;s Docs</a>
    <a class="result__snippet">Fast &amp; safe serialization for Rust.</a>
  </div>
  <div class="result">
    <a class="result__a" href="/l/?uddg=https%3A%2F%2Frust-lang.org%2F">Rust Programming Language</a>
    <div class="result__snippet">Empowering everyone to build reliable software.</div>
  </div>
</body></html>"#;

        let server = tokio::spawn(async move {
            let (mut stream, _) = listener.accept().await.unwrap();
            let mut buf = [0u8; 2048];
            let n = stream.read(&mut buf).await.unwrap();
            let req_text = String::from_utf8_lossy(&buf[..n]);
            assert!(
                req_text.contains("q=rust+serde") || req_text.contains("q=rust%20serde"),
                "unexpected request: {req_text}"
            );
            let resp = format!(
                "HTTP/1.1 200 OK\r\nContent-Type: text/html; charset=utf-8\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                mock_html.len(),
                mock_html
            );
            stream.write_all(resp.as_bytes()).await.unwrap();
        });

        let tmp = tempfile::tempdir().unwrap();
        let host_port = format!("127.0.0.1:{}", addr.port());
        let allowlist = HostAllowlist::new(std::slice::from_ref(&host_port)).unwrap();
        let egress = Arc::new(EgressClient::new(allowlist, SecretVault::default()).unwrap());
        let kill = KillHandle::new();

        let cfg = BotConfig {
            schema_version: nirmata_core::BOT_CONFIG_SCHEMA_VERSION,
            bot: BotMetadata {
                id: "search-bot".to_string(),
                name: "Search Bot".to_string(),
                role: BotRole::Worker,
                description: "test".to_string(),
            },
            model: ModelConfig {
                provider: nirmata_core::ProviderKind::Ollama,
                endpoint: "http://127.0.0.1:11434".to_string(),
                model: "qwen2.5:14b".to_string(),
                windows_override: None,
                pinned_digest: None,
                max_context_tokens: 32_768,
                budget: nirmata_core::ModelBudgetConfig::default(),
            },
            tools: ToolsConfig {
                enabled: vec!["web_search".to_string()],
                progressive_skills: true,
            },
            permissions: PermissionsConfig {
                profile: PermissionProfile::PowerUser,
                allowed_paths: vec![],
                network_allowlist: vec![host_port],
                allow_public_web: false,
                allowed_interpreters: Vec::new(),
                allow_rules: Vec::new(),
                block_rules: Vec::new(),
            },
            budgets: BudgetsConfig::default(),
            mcp_servers: Vec::new(),
        };

        let ctx = ToolContext::new(
            cfg,
            tmp.path().join("bot"),
            tmp.path().join("ws"),
            Arc::new(PolicyEngine::new()),
            Arc::new(DummySandbox),
            kill.subscribe(),
        )
        .with_egress(egress);

        let tool = WebSearchTool::with_base_url(format!("http://{addr}/html/"));
        let prop = ToolProposal {
            tool_name: "web_search".to_string(),
            argv: None,
            resolved_paths: vec![],
            raw_args: json!({ "query": "rust serde", "max_results": 5 }),
            is_repaired: false,
        };

        let out = tool.execute(&ctx, &prop).await.unwrap();
        assert!(out.success);
        assert!(out.output.starts_with("<untrusted_web_content source=\""));
        assert!(out.output.ends_with("</untrusted_web_content>"));

        // Extract inner JSON between the framing tags.
        let inner = out
            .output
            .split_once('\n')
            .unwrap()
            .1
            .strip_suffix("\n</untrusted_web_content>")
            .unwrap();
        let parsed: Vec<WebSearchResult> = serde_json::from_str(inner).unwrap();
        assert_eq!(parsed.len(), 2);
        assert_eq!(parsed[0].title, "Serde's Docs");
        assert_eq!(parsed[0].url, "https://docs.rs/serde");
        assert_eq!(parsed[0].snippet, "Fast & safe serialization for Rust.");
        assert_eq!(parsed[1].title, "Rust Programming Language");
        assert_eq!(parsed[1].url, "https://rust-lang.org/");

        server.await.unwrap();
    }

    #[test]
    fn ddg_response_flags_challenge_empty_body_and_non_2xx() {
        // Challenge HTML with HTTP 200 -> success=false, search_challenge_or_blocked
        let challenge_html = r#"<html><body><div class="anomaly-modal">Please solve the captcha (cc=botnet)</div></body></html>"#;
        let (ok, payload) = evaluate_duckduckgo_response(200, challenge_html, 5).unwrap();
        assert!(!ok);
        let v: serde_json::Value = serde_json::from_str(&payload).unwrap();
        assert_eq!(v["error"], "search_challenge_or_blocked");
        assert_eq!(v["http_status"], 200);

        // Empty body with HTTP 200 -> success=false, search_empty_body
        let (ok, payload) = evaluate_duckduckgo_response(200, "   \n\t ", 5).unwrap();
        assert!(!ok);
        let v: serde_json::Value = serde_json::from_str(&payload).unwrap();
        assert_eq!(v["error"], "search_empty_body");

        // HTTP 202 (bot throttle/accepted challenge) -> success=false
        let (ok, payload) = evaluate_duckduckgo_response(202, "<html></html>", 5).unwrap();
        assert!(!ok);
        let v: serde_json::Value = serde_json::from_str(&payload).unwrap();
        assert_eq!(v["error"], "search_challenge_or_blocked");
        assert_eq!(v["http_status"], 202);

        // HTTP 403 -> success=false, search_http_error
        let (ok, payload) = evaluate_duckduckgo_response(403, "Forbidden", 5).unwrap();
        assert!(!ok);
        let v: serde_json::Value = serde_json::from_str(&payload).unwrap();
        assert_eq!(v["error"], "search_http_error");
        assert_eq!(v["http_status"], 403);

        // HTTP 200 with zero parseable results -> success=false, search_no_results
        let (ok, payload) = evaluate_duckduckgo_response(200, "<html><body><p>Nothing here</p></body></html>", 5).unwrap();
        assert!(!ok);
        let v: serde_json::Value = serde_json::from_str(&payload).unwrap();
        assert_eq!(v["error"], "search_no_results");
    }
}
