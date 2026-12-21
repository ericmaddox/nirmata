//! Declarative `handoff` tool schema and argument validation for Lead-to-Worker delegation.
//!
//! Actual 1-hop execution is intercepted by `nirmata-daemon` so it can enforce
//! Lead-only, hop-0-only delegation and run `execute_handoff`. Calling
//! [`HandoffTool::execute`] directly outside the daemon fails closed.

use async_trait::async_trait;
use nirmata_core::RiskClass;
use nirmata_policy::ToolProposal;
use serde_json::json;

use crate::error::ToolError;
use crate::registry::{Tool, ToolContext, ToolOutput, ToolSpec};

/// Validates an optional JSON parameter as an array of strings if present.
fn validate_optional_string_array(
    raw_args: &serde_json::Value,
    field: &str,
) -> Result<(), ToolError> {
    let Some(val) = raw_args.get(field) else {
        return Ok(());
    };
    if val.is_null() {
        return Ok(());
    }
    let arr = val.as_array().ok_or_else(|| {
        ToolError::InvalidArguments(format!("parameter '{field}' must be an array of strings"))
    })?;
    for (idx, item) in arr.iter().enumerate() {
        if item.as_str().is_none() {
            return Err(ToolError::InvalidArguments(format!(
                "parameter '{field}[{idx}]' must be a string"
            )));
        }
    }
    Ok(())
}

/// Lead-to-Worker 1-hop delegation tool.
///
/// Exposed in [`crate::ToolRegistry::with_default_tools`] so Lead bots receive the
/// `handoff` JSON Schema in their model tool definitions. Execution is intercepted
/// by `nirmata-daemon`; direct execution fails closed.
#[derive(Debug, Default, Clone, Copy)]
pub struct HandoffTool;

#[async_trait]
impl Tool for HandoffTool {
    fn spec(&self) -> ToolSpec {
        ToolSpec {
            name: "handoff".to_string(),
            description: "Delegate a scoped task to a Worker bot (1-hop Lead-to-Worker handoff) and receive its evidenced result. Workers know nothing of your conversation: pass all user constraints verbatim in 'assignment' (such as 'do not execute') and pass the minimal 'tool_scope' needed (omit 'python', 'shell', or 'browser_control' unless execution or browsing was explicitly requested).".to_string(),
            risk_class: RiskClass::ReadOnly,
            parameters_schema: json!({
                "type": "object",
                "properties": {
                    "to_bot": {
                        "type": "string",
                        "description": "ID of the target Worker bot to delegate the task to."
                    },
                    "assignment": {
                        "type": "string",
                        "description": "Clear, self-contained task instructions for the target Worker bot, preserving any explicit user constraints (e.g. 'do not execute') verbatim."
                    },
                    "allowed_paths": {
                        "type": "array",
                        "items": { "type": "string" },
                        "description": "Optional list of workspace paths restricting the worker's file access (never expands beyond the worker's own allowlist)."
                    },
                    "tool_scope": {
                        "type": "array",
                        "items": { "type": "string" },
                        "description": "Minimal subset of the worker's enabled tools permitted for this handoff (e.g. omit 'python' when only asking for a code block; include 'python' only when execution is requested)."
                    },
                    "claims_to_verify": {
                        "type": "array",
                        "items": { "type": "string" },
                        "description": "Optional list of specific claims or deliverables the worker should verify and report."
                    }
                },
                "required": ["to_bot", "assignment"],
                "additionalProperties": false
            }),
            tags: vec![
                "handoff".to_string(),
                "delegate".to_string(),
                "worker".to_string(),
                "orchestration".to_string(),
            ],
        }
    }

    fn prepare_proposal(
        &self,
        _ctx: &ToolContext,
        proposal: &ToolProposal,
    ) -> Result<ToolProposal, ToolError> {
        let to_bot = proposal
            .raw_args
            .get("to_bot")
            .and_then(|v| v.as_str())
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .ok_or_else(|| {
                ToolError::InvalidArguments(
                    "missing or empty required string parameter 'to_bot'".to_string(),
                )
            })?;

        let assignment = proposal
            .raw_args
            .get("assignment")
            .and_then(|v| v.as_str())
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .ok_or_else(|| {
                ToolError::InvalidArguments(
                    "missing or empty required string parameter 'assignment'".to_string(),
                )
            })?;

        validate_optional_string_array(&proposal.raw_args, "allowed_paths")?;
        validate_optional_string_array(&proposal.raw_args, "tool_scope")?;
        validate_optional_string_array(&proposal.raw_args, "claims_to_verify")?;

        let _ = (to_bot, assignment);
        let mut cleaned = proposal.clone();
        // Silently strip hallucinated `required_fields` from LLM handoff calls so small models
        // mimicking old history neither error out nor force workers into raw JSON replies.
        if let Some(obj) = cleaned.raw_args.as_object_mut() {
            obj.remove("required_fields");
        }
        Ok(cleaned)
    }

    async fn execute(
        &self,
        _ctx: &ToolContext,
        _proposal: &ToolProposal,
    ) -> Result<ToolOutput, ToolError> {
        Err(ToolError::ExecutionFailed(
            "handoff must be executed by nirmata-daemon".to_string(),
        ))
    }
}

#[cfg(test)]
mod tests {
    use std::path::PathBuf;
    use std::sync::Arc;

    use nirmata_core::BotConfig;
    use nirmata_policy::PolicyEngine;
    use nirmata_sandbox::FailingTestBackend;
    use tokio::sync::watch;

    use super::*;
    use crate::ToolRegistry;

    fn test_context() -> ToolContext {
        let toml_str = r#"
[bot]
id = "coordinator"
name = "Coordinator"
role = "lead"

[model]
provider = "ollama"
endpoint = "http://127.0.0.1:11434"
model = "qwen2.5-coder:14b"

[tools]
enabled = ["handoff"]

[permissions]
profile = "lead_coordinator"
allowed_paths = []
"#;
        let cfg = BotConfig::from_toml_str(toml_str).unwrap();
        let (_tx, rx) = watch::channel(false);
        ToolContext::new(
            cfg,
            PathBuf::from("/bot"),
            PathBuf::from("/ws"),
            Arc::new(PolicyEngine::new()),
            Arc::new(FailingTestBackend::default()),
            rx,
        )
    }

    #[test]
    fn spec_has_expected_name_risk_and_schema() {
        let spec = HandoffTool.spec();
        assert_eq!(spec.name, "handoff");
        assert_eq!(spec.risk_class, RiskClass::ReadOnly);

        let required = spec.parameters_schema["required"]
            .as_array()
            .expect("required must be array");
        assert!(required.iter().any(|v| v == "to_bot"));
        assert!(required.iter().any(|v| v == "assignment"));

        let props = spec.parameters_schema["properties"]
            .as_object()
            .expect("properties must be object");
        assert!(props.contains_key("to_bot"));
        assert!(props.contains_key("assignment"));
        assert!(props.contains_key("allowed_paths"));
        assert!(props.contains_key("tool_scope"));
        assert!(props.contains_key("claims_to_verify"));
    }

    #[test]
    fn prepare_proposal_accepts_valid_arguments() {
        let ctx = test_context();
        let proposal = ToolProposal {
            tool_name: "handoff".to_string(),
            argv: None,
            resolved_paths: Vec::new(),
            raw_args: json!({
                "to_bot": "forge",
                "assignment": "Create delegated.txt with hello world",
                "allowed_paths": ["delegated.txt"],
                "tool_scope": ["file_write"],
                "claims_to_verify": ["delegated.txt exists"]
            }),
            is_repaired: false,
        };
        let prepared = HandoffTool.prepare_proposal(&ctx, &proposal).unwrap();
        assert_eq!(prepared.tool_name, "handoff");
    }

    #[test]
    fn prepare_proposal_rejects_missing_or_empty_required_fields() {
        let ctx = test_context();
        let invalid_cases = [
            json!({ "assignment": "do work" }),
            json!({ "to_bot": "", "assignment": "do work" }),
            json!({ "to_bot": "   ", "assignment": "do work" }),
            json!({ "to_bot": "forge" }),
            json!({ "to_bot": "forge", "assignment": "" }),
            json!({ "to_bot": "forge", "assignment": "   " }),
            json!({ "to_bot": 42, "assignment": "do work" }),
            json!({ "to_bot": "forge", "assignment": "do work", "allowed_paths": "not-an-array" }),
            json!({ "to_bot": "forge", "assignment": "do work", "tool_scope": [123] }),
            json!({ "to_bot": "forge", "assignment": "do work", "claims_to_verify": [true] }),
        ];

        for raw_args in invalid_cases {
            let proposal = ToolProposal {
                tool_name: "handoff".to_string(),
                argv: None,
                resolved_paths: Vec::new(),
                raw_args,
                is_repaired: false,
            };
            let err = HandoffTool.prepare_proposal(&ctx, &proposal).unwrap_err();
            assert!(
                matches!(err, ToolError::InvalidArguments(_)),
                "expected InvalidArguments, got {err:?}"
            );
        }
    }

    #[tokio::test]
    async fn execute_fails_closed_outside_daemon() {
        let ctx = test_context();
        let proposal = ToolProposal {
            tool_name: "handoff".to_string(),
            argv: None,
            resolved_paths: Vec::new(),
            raw_args: json!({
                "to_bot": "forge",
                "assignment": "Run check"
            }),
            is_repaired: false,
        };
        let err = HandoffTool.execute(&ctx, &proposal).await.unwrap_err();
        match err {
            ToolError::ExecutionFailed(msg) => {
                assert!(msg.contains("handoff must be executed by nirmata-daemon"));
            }
            other => panic!("expected ExecutionFailed, got {other:?}"),
        }
    }

    #[test]
    fn default_registry_registers_handoff_tool() {
        let registry = ToolRegistry::with_default_tools();
        let spec = registry.spec("handoff").expect("handoff must be registered");
        assert_eq!(spec.name, "handoff");
        assert_eq!(spec.risk_class, RiskClass::ReadOnly);

        let search = registry.tool_search("handoff", &["handoff".to_string()]);
        assert_eq!(search.len(), 1);
        assert_eq!(search[0].name, "handoff");
    }

    #[test]
    fn prepare_proposal_strips_hallucinated_required_fields() {
        let ctx = test_context();
        let proposal = ToolProposal {
            tool_name: "handoff".to_string(),
            argv: None,
            resolved_paths: Vec::new(),
            raw_args: json!({
                "to_bot": "forge",
                "assignment": "Check the version",
                "required_fields": ["question_reply"]
            }),
            is_repaired: false,
        };
        let prepared = HandoffTool.prepare_proposal(&ctx, &proposal).unwrap();
        assert!(
            prepared.raw_args.get("required_fields").is_none(),
            "hallucinated required_fields must be stripped on LLM handoff calls"
        );
        assert_eq!(prepared.raw_args["to_bot"], "forge");
        assert_eq!(prepared.raw_args["assignment"], "Check the version");
    }
}
