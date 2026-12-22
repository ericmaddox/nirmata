//! Progressive skill disclosure tool (`load_skill`) for on-demand loading of enabled
//! `skills/*.md` documents from a bot's folder.

use std::fs;

use async_trait::async_trait;
use nirmata_core::{parse_skill_frontmatter, validate_skill_name, RiskClass};
use nirmata_policy::ToolProposal;
use serde_json::json;

use crate::error::ToolError;
use crate::registry::{Tool, ToolContext, ToolOutput, ToolSpec};

/// Read-only Tier-1 tool that loads the full Markdown instructions of an enabled bot skill
/// from `<bot_folder_root>/skills/<name>.md` on demand.
#[derive(Debug, Default, Clone, Copy)]
pub struct LoadSkillTool;

/// Extracts and strictly validates the required `"name"` parameter from `raw_args`.
fn extract_validated_skill_name(raw_args: &serde_json::Value) -> Result<&str, ToolError> {
    let raw_name = raw_args
        .get("name")
        .and_then(|v| v.as_str())
        .ok_or_else(|| {
            ToolError::InvalidArguments(
                "missing or non-string required parameter 'name'".to_string(),
            )
        })?;

    if !validate_skill_name(raw_name) {
        return Err(ToolError::InvalidArguments(format!(
            "invalid skill name '{raw_name}': only ASCII alphanumeric, '-', and '_' characters are permitted"
        )));
    }

    Ok(raw_name)
}

#[async_trait]
impl Tool for LoadSkillTool {
    fn spec(&self) -> ToolSpec {
        ToolSpec {
            name: "load_skill".to_string(),
            description:
                "Load the full Markdown instructions of an enabled bot skill by name.".to_string(),
            risk_class: RiskClass::ReadOnly,
            parameters_schema: json!({
                "type": "object",
                "properties": {
                    "name": {
                        "type": "string",
                        "description": "Name of the enabled skill to load (without .md extension; alphanumeric, '-', '_' only)."
                    }
                },
                "required": ["name"],
                "additionalProperties": false
            }),
            tags: vec![
                "skill".to_string(),
                "skills".to_string(),
                "instructions".to_string(),
                "progressive".to_string(),
                "read".to_string(),
            ],
        }
    }

    fn prepare_proposal(
        &self,
        _ctx: &ToolContext,
        proposal: &ToolProposal,
    ) -> Result<ToolProposal, ToolError> {
        let _ = extract_validated_skill_name(&proposal.raw_args)?;
        Ok(proposal.clone())
    }

    async fn execute(
        &self,
        ctx: &ToolContext,
        proposal: &ToolProposal,
    ) -> Result<ToolOutput, ToolError> {
        let name = extract_validated_skill_name(&proposal.raw_args)?;

        // Fail-closed: if the daemon provided the live enabled skill set, refuse disabled skills.
        if let Some(ref enabled_skills) = ctx.enabled_skills {
            if !enabled_skills.contains(name) {
                return Err(ToolError::ExecutionFailed(format!(
                    "skill '{name}' is disabled or not available for bot '{}'",
                    ctx.bot_config.bot.id
                )));
            }
        }

        let skills_dir = ctx.bot_folder_root.join("skills");
        let canonical_skills_dir = fs::canonicalize(&skills_dir).map_err(|_| {
            ToolError::ExecutionFailed(format!(
                "skill '{name}' not found (bot skills directory does not exist)"
            ))
        })?;

        let candidate_path = canonical_skills_dir.join(format!("{name}.md"));
        let canonical_skill = fs::canonicalize(&candidate_path).map_err(|_| {
            ToolError::ExecutionFailed(format!("skill '{name}' not found in bot skills directory"))
        })?;

        // Fail-closed containment check against symlink escapes outside `<bot_dir>/skills/`.
        if !canonical_skill.starts_with(&canonical_skills_dir) || !canonical_skill.is_file() {
            return Err(ToolError::ExecutionFailed(format!(
                "skill '{name}' escapes bot skills directory"
            )));
        }

        const MAX_SKILL_FILE_BYTES: u64 = 1024 * 1024;
        let raw_content = {
            use std::io::Read;
            let file = fs::File::open(&canonical_skill)?;
            let mut buf = Vec::new();
            file.take(MAX_SKILL_FILE_BYTES + 1).read_to_end(&mut buf)?;
            if buf.len() as u64 > MAX_SKILL_FILE_BYTES {
                return Err(ToolError::ExecutionFailed(format!(
                    "skill '{name}' exceeds the {MAX_SKILL_FILE_BYTES} byte read limit"
                )));
            }
            String::from_utf8(buf).map_err(|_| {
                ToolError::ExecutionFailed(format!("skill '{name}' is not valid UTF-8"))
            })?
        };
        let (description, body) = parse_skill_frontmatter(name, &raw_content);

        let payload = json!({
            "name": name,
            "description": description,
            "content": body,
        });
        let output = serde_json::to_string_pretty(&payload)
            .unwrap_or_else(|_| payload.to_string());

        Ok(ToolOutput {
            success: true,
            output,
            exit_code: None,
            changed_files: Vec::new(),
            risk_class: RiskClass::ReadOnly,
            screenshot_base64: None,
        })
    }
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeSet;
    use std::fs;
    use std::sync::Arc;

    use nirmata_core::BotConfig;
    use nirmata_policy::PolicyEngine;
    use nirmata_sandbox::FailingTestBackend;
    use tempfile::TempDir;
    use tokio::sync::watch;

    use super::*;
    use crate::{ToolExecutionOutcome, ToolRegistry};

    fn make_bot_dir_and_ctx(
        role: &str,
        profile: &str,
        enabled_skills: Option<BTreeSet<String>>,
    ) -> (TempDir, ToolContext) {
        let dir = TempDir::new().unwrap();
        let bot_dir = dir.path().join("bot");
        let ws_dir = dir.path().join("workspace");
        fs::create_dir_all(bot_dir.join("skills")).unwrap();
        fs::create_dir_all(&ws_dir).unwrap();

        let toml_str = format!(
            r#"
[bot]
id = "test-{role}"
name = "Test {role}"
role = "{role}"

[model]
provider = "ollama"
endpoint = "http://127.0.0.1:11434"
model = "qwen2.5:14b"

[tools]
enabled = []

[permissions]
profile = "{profile}"
allowed_paths = []
"#
        );
        fs::write(bot_dir.join("bot.toml"), &toml_str).unwrap();
        fs::write(
            bot_dir.join("skills").join("rust-audit.md"),
            "---\nname: rust-audit\ndescription: Audit Rust crates for safety\n---\n\n# Rust Audit\nRun `cargo clippy -- -D warnings`.\n",
        )
        .unwrap();
        fs::write(
            bot_dir.join("skills").join("disabled_skill.md"),
            "# Disabled Skill\nSecret instructions that must not load when disabled.",
        )
        .unwrap();

        let cfg = BotConfig::from_toml_str(&toml_str).unwrap();
        let (_tx, rx) = watch::channel(false);
        let mut ctx = ToolContext::new(
            cfg,
            bot_dir,
            ws_dir,
            Arc::new(PolicyEngine::new()),
            Arc::new(FailingTestBackend::default()),
            rx,
        );
        if let Some(skills) = enabled_skills {
            ctx = ctx.with_enabled_skills(skills);
        }
        (dir, ctx)
    }

    #[tokio::test]
    async fn load_skill_loads_enabled_skill_for_worker_and_lead() {
        let mut enabled = BTreeSet::new();
        enabled.insert("rust-audit".to_string());

        for (role, profile) in [("worker", "read_only"), ("lead", "lead_coordinator")] {
            let (_dir, ctx) = make_bot_dir_and_ctx(role, profile, Some(enabled.clone()));
            let registry = ToolRegistry::with_default_tools();

            let proposal = ToolProposal {
                tool_name: "load_skill".to_string(),
                argv: None,
                resolved_paths: Vec::new(),
                raw_args: json!({ "name": "rust-audit" }),
                is_repaired: false,
            };

            let outcome = registry.execute(&ctx, &proposal, None).await.unwrap();
            match outcome {
                ToolExecutionOutcome::Executed(out) => {
                    assert!(out.success);
                    assert_eq!(out.risk_class, RiskClass::ReadOnly);
                    let parsed: serde_json::Value = serde_json::from_str(&out.output).unwrap();
                    assert_eq!(parsed["name"], "rust-audit");
                    assert_eq!(parsed["description"], "Audit Rust crates for safety");
                    assert!(parsed["content"]
                        .as_str()
                        .unwrap()
                        .contains("cargo clippy -- -D warnings"));
                }
                other => panic!("expected Executed for {role}, got {other:?}"),
            }
        }
    }

    #[tokio::test]
    async fn load_skill_rejects_disabled_skill() {
        let mut enabled = BTreeSet::new();
        enabled.insert("rust-audit".to_string());

        let (_dir, ctx) = make_bot_dir_and_ctx("worker", "workspace_writer", Some(enabled));
        let registry = ToolRegistry::with_default_tools();

        let proposal = ToolProposal {
            tool_name: "load_skill".to_string(),
            argv: None,
            resolved_paths: Vec::new(),
            raw_args: json!({ "name": "disabled_skill" }),
            is_repaired: false,
        };

        let err = registry.execute(&ctx, &proposal, None).await.unwrap_err();
        assert!(
            matches!(err, ToolError::ExecutionFailed(ref msg) if msg.contains("disabled")),
            "expected ExecutionFailed for disabled skill, got {err:?}"
        );
    }

    #[tokio::test]
    async fn load_skill_rejects_path_traversal_and_invalid_names() {
        let (_dir, ctx) = make_bot_dir_and_ctx("worker", "workspace_writer", None);
        let registry = ToolRegistry::with_default_tools();

        for bad_name in [
            "../bot.toml",
            "..\\bot.toml",
            "..",
            "../SOUL",
            "sub/skill",
            "sub\\skill",
            "rust-audit.md",
            "bad\0name",
            "",
        ] {
            let proposal = ToolProposal {
                tool_name: "load_skill".to_string(),
                argv: None,
                resolved_paths: Vec::new(),
                raw_args: json!({ "name": bad_name }),
                is_repaired: false,
            };

            let err = registry.execute(&ctx, &proposal, None).await.unwrap_err();
            assert!(
                matches!(err, ToolError::InvalidArguments(_)),
                "expected InvalidArguments for '{bad_name}', got {err:?}"
            );
        }
    }

    #[tokio::test]
    async fn load_skill_rejects_oversized_skill_file() {
        let (_dir, ctx) = make_bot_dir_and_ctx("worker", "workspace_writer", None);
        let skills_dir = ctx.bot_folder_root.join("skills");
        std::fs::create_dir_all(&skills_dir).unwrap();
        let big = "a".repeat(1024 * 1024 + 64);
        std::fs::write(skills_dir.join("rust-audit.md"), big).unwrap();

        let registry = ToolRegistry::with_default_tools();
        let proposal = ToolProposal {
            tool_name: "load_skill".to_string(),
            argv: None,
            resolved_paths: Vec::new(),
            raw_args: json!({ "name": "rust-audit" }),
            is_repaired: false,
        };
        let err = registry.execute(&ctx, &proposal, None).await.unwrap_err();
        assert!(
            matches!(err, ToolError::ExecutionFailed(ref msg) if msg.contains("read limit")),
            "expected read limit error, got {err:?}"
        );
    }
}