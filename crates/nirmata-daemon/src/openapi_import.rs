//! OpenAPI 3.x JSON specification preview & policy classification (Phase 7a).
//!
//! Converts an OpenAPI 3.x document into a deterministic list of egress-scoped,
//! risk-classified tool definitions without executing any network requests:
//! - `GET` / `HEAD` operations default to [`RiskClass::External`].
//! - `POST` / `PUT` / `PATCH` / `DELETE` operations default to [`RiskClass::Destructive`]
//!   (requiring explicit human approval).

use nirmata_core::RiskClass;
use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::error::DaemonError;

/// Single tool preview derived from an OpenAPI 3.x path/method operation.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct OpenApiToolPreview {
    /// Deterministic tool name (`<method>_<sanitized_path>` or `operationId`).
    pub tool_name: String,
    /// HTTP method (`GET`, `POST`, `PUT`, `PATCH`, `DELETE`, `HEAD`).
    pub method: String,
    /// OpenAPI path template (e.g. `"/v1/repos/{owner}/{repo}"`).
    pub path: String,
    /// Derived risk class (`External` for reads, `Destructive` for mutations).
    pub risk_class: RiskClass,
    /// Optional operation summary from the spec.
    pub summary: String,
}

/// Preview bundle returned by `POST /api/integrations/openapi/preview`.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct OpenApiImportPreview {
    /// API title from `info.title`.
    pub title: String,
    /// Derived named hosts required in `permissions.network_allowlist`.
    pub required_hosts: Vec<String>,
    /// Policy-classified operations extracted from `paths`.
    pub tools: Vec<OpenApiToolPreview>,
}

fn sanitize_tool_name(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len());
    let mut prev_underscore = false;
    for ch in raw.chars() {
        if ch.is_ascii_alphanumeric() {
            out.push(ch.to_ascii_lowercase());
            prev_underscore = false;
        } else if !prev_underscore && !out.is_empty() {
            out.push('_');
            prev_underscore = true;
        }
    }
    out.trim_matches('_').to_string()
}

/// Parses an OpenAPI 3.x JSON document into policy-classified [`OpenApiToolPreview`]s.
/// Fails closed if `openapi` is missing/not `3.x` or `paths` is missing/invalid.
pub fn preview_openapi_spec(spec: &Value) -> Result<OpenApiImportPreview, DaemonError> {
    let obj = spec
        .as_object()
        .ok_or_else(|| DaemonError::InvalidRequest("OpenAPI spec must be a JSON object".into()))?;
    let version = obj
        .get("openapi")
        .and_then(|v| v.as_str())
        .map(str::trim)
        .unwrap_or("");
    if !version.starts_with("3.") {
        return Err(DaemonError::InvalidRequest(format!(
            "unsupported or missing OpenAPI version '{version}' (expected 3.x)"
        )));
    }
    let title = obj
        .get("info")
        .and_then(|i| i.get("title"))
        .and_then(|t| t.as_str())
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or("Imported API")
        .to_string();

    let mut required_hosts: Vec<String> = Vec::new();
    if let Some(servers) = obj.get("servers").and_then(|s| s.as_array()) {
        for srv in servers {
            if let Some(raw_url) = srv.get("url").and_then(|u| u.as_str()) {
                if let Ok(parsed) = url::Url::parse(raw_url.trim()) {
                    if let Some(host) = parsed.host_str() {
                        let h = host.to_ascii_lowercase();
                        if !required_hosts.contains(&h) {
                            required_hosts.push(h);
                        }
                    }
                }
            }
        }
    }

    let paths = obj
        .get("paths")
        .and_then(|p| p.as_object())
        .ok_or_else(|| DaemonError::InvalidRequest("OpenAPI spec missing 'paths' object".into()))?;

    let mut tools = Vec::new();
    for (path, item) in paths {
        let Some(methods) = item.as_object() else {
            continue;
        };
        for (method, op) in methods {
            let upper = method.to_ascii_uppercase();
            let risk_class = match upper.as_str() {
                "GET" | "HEAD" => RiskClass::External,
                "POST" | "PUT" | "PATCH" | "DELETE" => RiskClass::Destructive,
                _ => continue,
            };
            let op_id = op
                .get("operationId")
                .and_then(|v| v.as_str())
                .map(str::trim)
                .filter(|s| !s.is_empty());
            let raw_name = match op_id {
                Some(id) => id.to_string(),
                None => format!("{upper}_{path}"),
            };
            let tool_name = sanitize_tool_name(&raw_name);
            let summary = op
                .get("summary")
                .and_then(|v| v.as_str())
                .map(str::trim)
                .unwrap_or("")
                .to_string();
            tools.push(OpenApiToolPreview {
                tool_name,
                method: upper,
                path: path.clone(),
                risk_class,
                summary,
            });
        }
    }

    Ok(OpenApiImportPreview {
        title,
        required_hosts,
        tools,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn preview_openapi_classifies_reads_vs_mutations_and_rejects_non_v3() {
        let spec = json!({
            "openapi": "3.1.0",
            "info": { "title": "Acme Issues" },
            "servers": [{ "url": "https://api.acme.example/v1" }],
            "paths": {
                "/issues": {
                    "get": { "operationId": "listIssues", "summary": "List issues" },
                    "post": { "summary": "Create issue" }
                }
            }
        });
        let preview = preview_openapi_spec(&spec).unwrap();
        assert_eq!(preview.title, "Acme Issues");
        assert_eq!(preview.required_hosts, vec!["api.acme.example"]);
        assert_eq!(preview.tools.len(), 2);
        let get_op = preview.tools.iter().find(|t| t.method == "GET").unwrap();
        assert_eq!(get_op.risk_class, RiskClass::External);
        assert_eq!(get_op.tool_name, "listissues");
        let post_op = preview.tools.iter().find(|t| t.method == "POST").unwrap();
        assert_eq!(post_op.risk_class, RiskClass::Destructive);

        let bad = json!({ "swagger": "2.0", "paths": {} });
        assert!(preview_openapi_spec(&bad).is_err());
    }
}
