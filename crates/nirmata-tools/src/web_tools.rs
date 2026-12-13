//! Egress-gated web fetch tool.

use async_trait::async_trait;
use nirmata_core::RiskClass;
use nirmata_policy::ToolProposal;
use serde_json::json;
use url::Url;

use crate::error::ToolError;
use crate::registry::{Tool, ToolContext, ToolOutput, ToolSpec};

/// Default maximum response body bytes included in the returned snippet (16 KiB).
const DEFAULT_MAX_BODY_BYTES: usize = 16 * 1024;
/// Hard ceiling on response body bytes included in the returned snippet (256 KiB).
const HARD_MAX_BODY_BYTES: usize = 256 * 1024;

/// Fetches an HTTP/HTTPS URL strictly through [`nirmata_egress::EgressClient`].
///
/// Fails closed if `ctx.egress` is not configured or if the target host is not
/// explicitly allowlisted.
#[derive(Debug, Default, Clone, Copy)]
pub struct WebFetchTool;

#[async_trait]
impl Tool for WebFetchTool {
    fn spec(&self) -> ToolSpec {
        ToolSpec {
            name: "web_fetch".to_string(),
            description: "Fetch an HTTP/HTTPS URL strictly through the local egress allowlist proxy and return status plus a bounded body snippet."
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
                        "description": "Maximum response body bytes to include in the output snippet."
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
        if let Some(obj) = proposal.raw_args.get("headers").and_then(|v| v.as_object()) {
            for (k, v) in obj {
                let val_str = v.as_str().ok_or_else(|| {
                    ToolError::InvalidArguments(format!(
                        "header '{k}' value must be a string"
                    ))
                })?;
                headers.push((k.clone(), val_str.to_string()));
            }
        }

        let body = proposal
            .raw_args
            .get("body")
            .and_then(|v| v.as_str())
            .map(str::as_bytes);

        let max_bytes = proposal
            .raw_args
            .get("max_bytes")
            .and_then(serde_json::Value::as_u64)
            .and_then(|v| usize::try_from(v).ok())
            .unwrap_or(DEFAULT_MAX_BODY_BYTES)
            .clamp(1, HARD_MAX_BODY_BYTES);

        let resp = egress.fetch(method, &url, &headers, body).await?;

        let truncated = resp.body.len() > max_bytes;
        let snippet_slice = if truncated {
            &resp.body[..max_bytes]
        } else {
            &resp.body[..]
        };
        let snippet = String::from_utf8_lossy(snippet_slice);

        let output = if truncated {
            format!(
                "HTTP {}\n{}\n...[truncated {} bytes]",
                resp.status,
                snippet,
                resp.body.len() - max_bytes
            )
        } else {
            format!("HTTP {}\n{}", resp.status, snippet)
        };

        Ok(ToolOutput {
            success: (200..400).contains(&resp.status),
            output,
            exit_code: None,
            changed_files: Vec::new(),
            risk_class: RiskClass::External,
        })
    }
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
    use super::*;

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
}
