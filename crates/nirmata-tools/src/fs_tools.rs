//! Structured filesystem tools with fail-closed path canonicalization and SHA-256 verification.

use std::collections::HashSet;
use std::fs;
use std::path::{Path, PathBuf};

use async_trait::async_trait;
use nirmata_core::{ChangedFile, RiskClass};
use nirmata_policy::{resolve_and_check_path, ToolProposal};
use serde_json::json;

use crate::error::ToolError;
use crate::registry::{
    anchor_path, compute_file_sha256, format_changed_path, Tool, ToolContext, ToolOutput, ToolSpec,
};

/// Maximum file size scanned for content matches by `search_files` (2 MiB).
const MAX_SEARCH_FILE_BYTES: u64 = 2 * 1024 * 1024;
/// Default maximum results returned by `search_files`.
const DEFAULT_MAX_SEARCH_RESULTS: usize = 100;
/// Hard ceiling on results returned by `search_files`.
const HARD_MAX_SEARCH_RESULTS: usize = 500;

/// Extracts a single target path from `proposal.raw_args["path"]` (anchored against
/// `workspace_root`) or falls back to `proposal.resolved_paths[0]`.
fn extract_required_path(ctx: &ToolContext, proposal: &ToolProposal) -> Result<PathBuf, ToolError> {
    if let Some(path_str) = proposal.raw_args.get("path").and_then(|v| v.as_str()) {
        return Ok(anchor_path(Path::new(path_str), &ctx.workspace_root));
    }
    if let Some(existing) = proposal.resolved_paths.first() {
        return Ok(anchor_path(existing, &ctx.workspace_root));
    }
    Err(ToolError::InvalidArguments(
        "missing required string parameter 'path'".to_string(),
    ))
}

/// Extracts an optional target path (defaulting to `ctx.workspace_root`).
fn extract_optional_path(ctx: &ToolContext, proposal: &ToolProposal) -> PathBuf {
    if let Some(path_str) = proposal.raw_args.get("path").and_then(|v| v.as_str()) {
        return anchor_path(Path::new(path_str), &ctx.workspace_root);
    }
    if let Some(existing) = proposal.resolved_paths.first() {
        return anchor_path(existing, &ctx.workspace_root);
    }
    ctx.workspace_root.clone()
}

/// Reads UTF-8 file contents (optionally bounded by a 1-based inclusive line range).
#[derive(Debug, Default, Clone, Copy)]
pub struct FileReadTool;

#[async_trait]
impl Tool for FileReadTool {
    fn spec(&self) -> ToolSpec {
        ToolSpec {
            name: "file_read".to_string(),
            description: "Read a UTF-8 file (with optional 1-based inclusive line range) or list entries of a directory inside allowed workspace paths."
                .to_string(),
            risk_class: RiskClass::ReadOnly,
            parameters_schema: json!({
                "type": "object",
                "properties": {
                    "path": {
                        "type": "string",
                        "description": "Path to the file or directory to inspect (workspace-relative or absolute within allowed paths)."
                    },
                    "start_line": {
                        "type": "integer",
                        "minimum": 1,
                        "description": "Optional 1-based inclusive starting line number."
                    },
                    "end_line": {
                        "type": "integer",
                        "minimum": 1,
                        "description": "Optional 1-based inclusive ending line number."
                    }
                },
                "required": ["path"],
                "additionalProperties": false
            }),
            tags: vec![
                "fs".to_string(),
                "file".to_string(),
                "read".to_string(),
                "inspect".to_string(),
            ],
        }
    }

    fn prepare_proposal(
        &self,
        ctx: &ToolContext,
        proposal: &ToolProposal,
    ) -> Result<ToolProposal, ToolError> {
        let target = extract_required_path(ctx, proposal)?;
        let mut prepared = proposal.clone();
        prepared.resolved_paths = vec![target];
        Ok(prepared)
    }

    async fn execute(
        &self,
        ctx: &ToolContext,
        proposal: &ToolProposal,
    ) -> Result<ToolOutput, ToolError> {
        let target = extract_required_path(ctx, proposal)?;
        let canonical = resolve_and_check_path(
            &target,
            &ctx.bot_config.permissions.allowed_paths,
            &ctx.bot_folder_root,
            false,
        )?;

        let start_line = parse_optional_line(&proposal.raw_args, "start_line")?;
        let end_line = parse_optional_line(&proposal.raw_args, "end_line")?;
        if let (Some(s), Some(e)) = (start_line, end_line) {
            if e < s {
                return Err(ToolError::InvalidArguments(format!(
                    "end_line ({e}) must be >= start_line ({s})"
                )));
            }
        }

        let meta = tokio::fs::metadata(&canonical).await?;
        if meta.is_dir() {
            const MAX_DIR_ENTRIES: usize = 200;
            let mut dirs = Vec::new();
            let mut files = Vec::new();
            let mut rd = tokio::fs::read_dir(&canonical).await?;
            while let Some(entry) = rd.next_entry().await? {
                let name = entry.file_name().to_string_lossy().to_string();
                let is_dir = entry
                    .file_type()
                    .await
                    .map(|ft| ft.is_dir())
                    .unwrap_or(false);
                if is_dir {
                    dirs.push(format!("{name}/"));
                } else {
                    files.push(name);
                }
            }
            dirs.sort();
            files.sort();
            let total = dirs.len() + files.len();
            let mut entries: Vec<String> = dirs.into_iter().chain(files).collect();
            let truncated = entries.len() > MAX_DIR_ENTRIES;
            if truncated {
                entries.truncate(MAX_DIR_ENTRIES);
            }
            let display_path = proposal
                .raw_args
                .get("path")
                .and_then(|v| v.as_str())
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .unwrap_or(".");
            let output = if entries.is_empty() {
                format!("Directory '{display_path}' is empty.")
            } else {
                let mut lines = vec![format!("Directory listing of '{display_path}':")];
                for item in entries {
                    lines.push(format!("- {item}"));
                }
                if truncated {
                    lines.push(format!(
                        "... ({} more entries omitted)",
                        total.saturating_sub(MAX_DIR_ENTRIES)
                    ));
                }
                lines.join("\n")
            };
            return Ok(ToolOutput {
                success: true,
                output,
                exit_code: None,
                changed_files: Vec::new(),
                risk_class: RiskClass::ReadOnly,
                screenshot_base64: None,
            });
        }

        let content = tokio::fs::read_to_string(&canonical).await?;

        let output = if start_line.is_some() || end_line.is_some() {
            let lines: Vec<&str> = content.lines().collect();
            let start_idx = start_line.unwrap_or(1).saturating_sub(1);
            let end_idx = end_line.unwrap_or(lines.len()).min(lines.len());
            if start_idx >= lines.len() {
                String::new()
            } else {
                lines[start_idx..end_idx].join("\n")
            }
        } else {
            content
        };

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

/// Writes full UTF-8 content to a file inside allowed workspace paths and returns its SHA-256 hash.
#[derive(Debug, Default, Clone, Copy)]
pub struct FileWriteTool;

#[async_trait]
impl Tool for FileWriteTool {
    fn spec(&self) -> ToolSpec {
        ToolSpec {
            name: "file_write".to_string(),
            description: "Create or overwrite a UTF-8 file inside allowed workspace paths (unconditionally blocked on bot_folder_root)."
                .to_string(),
            risk_class: RiskClass::Write,
            parameters_schema: json!({
                "type": "object",
                "properties": {
                    "path": {
                        "type": "string",
                        "description": "Target file path (workspace-relative or absolute within allowed paths)."
                    },
                    "content": {
                        "type": "string",
                        "description": "Full UTF-8 text content to write."
                    },
                    "create_dirs": {
                        "type": "boolean",
                        "default": false,
                        "description": "Create missing parent directories inside allowed paths."
                    }
                },
                "required": ["path", "content"],
                "additionalProperties": false
            }),
            tags: vec![
                "fs".to_string(),
                "file".to_string(),
                "write".to_string(),
                "create".to_string(),
            ],
        }
    }

    fn prepare_proposal(
        &self,
        ctx: &ToolContext,
        proposal: &ToolProposal,
    ) -> Result<ToolProposal, ToolError> {
        let target = extract_required_path(ctx, proposal)?;
        let mut prepared = proposal.clone();
        prepared.resolved_paths = vec![target];
        Ok(prepared)
    }

    async fn execute(
        &self,
        ctx: &ToolContext,
        proposal: &ToolProposal,
    ) -> Result<ToolOutput, ToolError> {
        let target = extract_required_path(ctx, proposal)?;
        let content = proposal
            .raw_args
            .get("content")
            .and_then(|v| v.as_str())
            .ok_or_else(|| {
                ToolError::InvalidArguments(
                    "missing required string parameter 'content'".to_string(),
                )
            })?;
        let create_dirs = proposal
            .raw_args
            .get("create_dirs")
            .and_then(serde_json::Value::as_bool)
            .unwrap_or(false);

        let canonical = resolve_and_check_path(
            &target,
            &ctx.bot_config.permissions.allowed_paths,
            &ctx.bot_folder_root,
            true,
        )?;

        if create_dirs {
            if let Some(parent) = canonical.parent() {
                tokio::fs::create_dir_all(parent).await?;
            }
        }

        // Re-verify containment right before writing (guards against symlink changes).
        let final_path = resolve_and_check_path(
            &canonical,
            &ctx.bot_config.permissions.allowed_paths,
            &ctx.bot_folder_root,
            true,
        )?;

        tokio::fs::write(&final_path, content.as_bytes()).await?;
        let sha256 = compute_file_sha256(&final_path)?;
        let display_path = format_changed_path(&final_path, &ctx.workspace_root);

        Ok(ToolOutput {
            success: true,
            output: format!("wrote {} bytes to {display_path}", content.len()),
            exit_code: None,
            changed_files: vec![ChangedFile {
                path: display_path,
                sha256,
            }],
            risk_class: RiskClass::Write,
            screenshot_base64: None,
        })
    }
}

/// Performs exact-text replacement inside an existing file within allowed workspace paths.
#[derive(Debug, Default, Clone, Copy)]
pub struct FileEditTool;

#[async_trait]
impl Tool for FileEditTool {
    fn spec(&self) -> ToolSpec {
        ToolSpec {
            name: "file_edit".to_string(),
            description: "Exact-replace text in an existing file inside allowed workspace paths (unconditionally blocked on bot_folder_root)."
                .to_string(),
            risk_class: RiskClass::Write,
            parameters_schema: json!({
                "type": "object",
                "properties": {
                    "path": {
                        "type": "string",
                        "description": "Target file path (workspace-relative or absolute within allowed paths)."
                    },
                    "old_text": {
                        "type": "string",
                        "description": "Exact existing text to replace (must be non-empty)."
                    },
                    "new_text": {
                        "type": "string",
                        "description": "Replacement text."
                    },
                    "replace_all": {
                        "type": "boolean",
                        "default": false,
                        "description": "Replace all occurrences instead of requiring a single match."
                    }
                },
                "required": ["path", "old_text", "new_text"],
                "additionalProperties": false
            }),
            tags: vec![
                "fs".to_string(),
                "file".to_string(),
                "edit".to_string(),
                "patch".to_string(),
                "replace".to_string(),
            ],
        }
    }

    fn prepare_proposal(
        &self,
        ctx: &ToolContext,
        proposal: &ToolProposal,
    ) -> Result<ToolProposal, ToolError> {
        let target = extract_required_path(ctx, proposal)?;
        let mut prepared = proposal.clone();
        prepared.resolved_paths = vec![target];
        Ok(prepared)
    }

    async fn execute(
        &self,
        ctx: &ToolContext,
        proposal: &ToolProposal,
    ) -> Result<ToolOutput, ToolError> {
        let target = extract_required_path(ctx, proposal)?;
        let old_text = proposal
            .raw_args
            .get("old_text")
            .and_then(|v| v.as_str())
            .ok_or_else(|| {
                ToolError::InvalidArguments(
                    "missing required string parameter 'old_text'".to_string(),
                )
            })?;
        if old_text.is_empty() {
            return Err(ToolError::InvalidArguments(
                "'old_text' must not be empty".to_string(),
            ));
        }

        let new_text = proposal
            .raw_args
            .get("new_text")
            .and_then(|v| v.as_str())
            .ok_or_else(|| {
                ToolError::InvalidArguments(
                    "missing required string parameter 'new_text'".to_string(),
                )
            })?;
        let replace_all = proposal
            .raw_args
            .get("replace_all")
            .and_then(serde_json::Value::as_bool)
            .unwrap_or(false);

        let canonical = resolve_and_check_path(
            &target,
            &ctx.bot_config.permissions.allowed_paths,
            &ctx.bot_folder_root,
            true,
        )?;

        let original = tokio::fs::read_to_string(&canonical).await?;
        let match_count = original.matches(old_text).count();

        if match_count == 0 {
            return Ok(ToolOutput {
                success: false,
                output: "old_text not found in target file".to_string(),
                exit_code: None,
                changed_files: Vec::new(),
                risk_class: RiskClass::Write,
                screenshot_base64: None,
            });
        }

        if match_count > 1 && !replace_all {
            return Ok(ToolOutput {
                success: false,
                output: format!(
                    "old_text matched {match_count} times; set replace_all=true or supply more surrounding context"
                ),
                exit_code: None,
                changed_files: Vec::new(),
                risk_class: RiskClass::Write,
                screenshot_base64: None,
            });
        }

        let updated = if replace_all {
            original.replace(old_text, new_text)
        } else {
            original.replacen(old_text, new_text, 1)
        };

        tokio::fs::write(&canonical, updated.as_bytes()).await?;
        let sha256 = compute_file_sha256(&canonical)?;
        let display_path = format_changed_path(&canonical, &ctx.workspace_root);
        let replacements = if replace_all { match_count } else { 1 };

        Ok(ToolOutput {
            success: true,
            output: format!("applied {replacements} replacement(s) in {display_path}"),
            exit_code: None,
            changed_files: vec![ChangedFile {
                path: display_path,
                sha256,
            }],
            risk_class: RiskClass::Write,
            screenshot_base64: None,
        })
    }
}

/// Searches filenames and/or file contents recursively inside allowed workspace paths
/// without escaping via symlinks or directory junctions.
#[derive(Debug, Default, Clone, Copy)]
pub struct SearchFilesTool;

#[async_trait]
impl Tool for SearchFilesTool {
    fn spec(&self) -> ToolSpec {
        ToolSpec {
            name: "search_files".to_string(),
            description: "Search filenames and/or UTF-8 file contents recursively inside allowed workspace paths without escaping via symlinks."
                .to_string(),
            risk_class: RiskClass::ReadOnly,
            parameters_schema: json!({
                "type": "object",
                "properties": {
                    "path": {
                        "type": "string",
                        "description": "Root directory to search (defaults to workspace_root)."
                    },
                    "query": {
                        "type": "string",
                        "description": "Optional substring to search for inside file contents."
                    },
                    "filename_pattern": {
                        "type": "string",
                        "description": "Optional substring to match against relative file paths."
                    },
                    "case_sensitive": {
                        "type": "boolean",
                        "default": true,
                        "description": "Whether matching is case-sensitive."
                    },
                    "max_results": {
                        "type": "integer",
                        "minimum": 1,
                        "maximum": 500,
                        "default": 100,
                        "description": "Maximum number of matches to return."
                    }
                },
                "additionalProperties": false
            }),
            tags: vec![
                "fs".to_string(),
                "file".to_string(),
                "search".to_string(),
                "grep".to_string(),
                "find".to_string(),
            ],
        }
    }

    fn prepare_proposal(
        &self,
        ctx: &ToolContext,
        proposal: &ToolProposal,
    ) -> Result<ToolProposal, ToolError> {
        let target = extract_optional_path(ctx, proposal);
        let mut prepared = proposal.clone();
        prepared.resolved_paths = vec![target];
        Ok(prepared)
    }

    async fn execute(
        &self,
        ctx: &ToolContext,
        proposal: &ToolProposal,
    ) -> Result<ToolOutput, ToolError> {
        let root_raw = extract_optional_path(ctx, proposal);
        let canonical_root = resolve_and_check_path(
            &root_raw,
            &ctx.bot_config.permissions.allowed_paths,
            &ctx.bot_folder_root,
            false,
        )?;

        let content_query = proposal
            .raw_args
            .get("query")
            .and_then(|v| v.as_str())
            .filter(|s| !s.is_empty())
            .map(ToString::to_string);
        let filename_pattern = proposal
            .raw_args
            .get("filename_pattern")
            .and_then(|v| v.as_str())
            .filter(|s| !s.is_empty())
            .map(ToString::to_string);

        if content_query.is_none() && filename_pattern.is_none() {
            return Err(ToolError::InvalidArguments(
                "search_files requires at least one of 'query' or 'filename_pattern'".to_string(),
            ));
        }

        let case_sensitive = proposal
            .raw_args
            .get("case_sensitive")
            .and_then(serde_json::Value::as_bool)
            .unwrap_or(true);
        let max_results = proposal
            .raw_args
            .get("max_results")
            .and_then(serde_json::Value::as_u64)
            .and_then(|v| usize::try_from(v).ok())
            .unwrap_or(DEFAULT_MAX_SEARCH_RESULTS)
            .clamp(1, HARD_MAX_SEARCH_RESULTS);

        let allowed_paths = ctx.bot_config.permissions.allowed_paths.clone();
        let bot_folder_root = ctx.bot_folder_root.clone();
        let workspace_root = ctx.workspace_root.clone();

        let matches = tokio::task::spawn_blocking(move || {
            walk_and_search(
                &canonical_root,
                &allowed_paths,
                &bot_folder_root,
                &workspace_root,
                content_query.as_deref(),
                filename_pattern.as_deref(),
                case_sensitive,
                max_results,
            )
        })
        .await
        .map_err(|e| ToolError::ExecutionFailed(format!("search task failed: {e}")))??;

        let output = if matches.is_empty() {
            "no matches found".to_string()
        } else {
            matches.join("\n")
        };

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

#[allow(clippy::too_many_arguments)]
fn walk_and_search(
    canonical_root: &Path,
    allowed_paths: &[PathBuf],
    bot_folder_root: &Path,
    workspace_root: &Path,
    content_query: Option<&str>,
    filename_pattern: Option<&str>,
    case_sensitive: bool,
    max_results: usize,
) -> Result<Vec<String>, ToolError> {
    let mut results = Vec::new();
    let mut visited_dirs: HashSet<PathBuf> = HashSet::new();
    let mut stack: Vec<PathBuf> = vec![canonical_root.to_path_buf()];

    let query_cmp = content_query.map(|q| {
        if case_sensitive {
            q.to_string()
        } else {
            q.to_ascii_lowercase()
        }
    });
    let file_pat_cmp = filename_pattern.map(|p| {
        if case_sensitive {
            p.to_string()
        } else {
            p.to_ascii_lowercase()
        }
    });

    while let Some(dir) = stack.pop() {
        if results.len() >= max_results {
            break;
        }
        if !visited_dirs.insert(dir.clone()) {
            continue;
        }

        let read_dir = match fs::read_dir(&dir) {
            Ok(rd) => rd,
            Err(_) => continue,
        };

        let mut entries: Vec<PathBuf> = read_dir
            .filter_map(Result::ok)
            .map(|e| e.path())
            .collect();
        entries.sort();

        for entry_path in entries {
            if results.len() >= max_results {
                break;
            }

            // Never follow symlinks during recursive traversal.
            let Ok(sym_meta) = fs::symlink_metadata(&entry_path) else {
                continue;
            };
            if sym_meta.file_type().is_symlink() {
                continue;
            }

            // Also verify containment via policy engine (blocks Windows NTFS junctions
            // and any reparse points that resolve outside allowed_paths).
            let Ok(canonical_entry) =
                resolve_and_check_path(&entry_path, allowed_paths, bot_folder_root, false)
            else {
                continue;
            };

            if sym_meta.is_dir() {
                stack.push(canonical_entry);
                continue;
            }

            if !sym_meta.is_file() {
                continue;
            }

            let display_path = format_changed_path(&canonical_entry, workspace_root);

            if let Some(ref pat) = file_pat_cmp {
                let hay = if case_sensitive {
                    display_path.clone()
                } else {
                    display_path.to_ascii_lowercase()
                };
                if !hay.contains(pat) {
                    continue;
                }
                if query_cmp.is_none() {
                    results.push(display_path);
                    continue;
                }
            }

            if let Some(ref q) = query_cmp {
                if sym_meta.len() > MAX_SEARCH_FILE_BYTES {
                    continue;
                }
                let Ok(text) = fs::read_to_string(&canonical_entry) else {
                    continue;
                };
                for (idx, line) in text.lines().enumerate() {
                    if results.len() >= max_results {
                        break;
                    }
                    let matched = if case_sensitive {
                        line.contains(q.as_str())
                    } else {
                        line.to_ascii_lowercase().contains(q.as_str())
                    };
                    if matched {
                        results.push(format!("{display_path}:{}:{}", idx + 1, line));
                    }
                }
            }
        }
    }

    Ok(results)
}

fn parse_optional_line(args: &serde_json::Value, key: &str) -> Result<Option<usize>, ToolError> {
    let Some(val) = args.get(key) else {
        return Ok(None);
    };
    if val.is_null() {
        return Ok(None);
    }
    let Some(n) = val.as_u64() else {
        return Err(ToolError::InvalidArguments(format!(
            "'{key}' must be a positive integer"
        )));
    };
    if n == 0 {
        return Err(ToolError::InvalidArguments(format!(
            "'{key}' must be >= 1"
        )));
    }
    let line = usize::try_from(n).map_err(|_| {
        ToolError::InvalidArguments(format!("'{key}' value {n} is out of range"))
    })?;
    Ok(Some(line))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_optional_line_validates_bounds() {
        assert_eq!(parse_optional_line(&json!({}), "start_line").unwrap(), None);
        assert_eq!(
            parse_optional_line(&json!({"start_line": null}), "start_line").unwrap(),
            None
        );
        assert_eq!(
            parse_optional_line(&json!({"start_line": 5}), "start_line").unwrap(),
            Some(5)
        );
        assert!(matches!(
            parse_optional_line(&json!({"start_line": 0}), "start_line"),
            Err(ToolError::InvalidArguments(_))
        ));
        assert!(matches!(
            parse_optional_line(&json!({"start_line": -1}), "start_line"),
            Err(ToolError::InvalidArguments(_))
        ));
        assert!(matches!(
            parse_optional_line(&json!({"start_line": "3"}), "start_line"),
            Err(ToolError::InvalidArguments(_))
        ));
    }

    #[tokio::test]
    async fn file_read_on_directory_returns_sorted_listing() {
        use std::sync::Arc;
        use nirmata_core::BotConfig;
        use nirmata_policy::PolicyEngine;
        use nirmata_sandbox::FailingTestBackend;
        use tokio::sync::watch;

        let tmp = tempfile::tempdir().unwrap();
        let ws = tmp.path().join("workspace");
        std::fs::create_dir_all(ws.join("sub")).unwrap();
        std::fs::write(ws.join("b.txt"), "b").unwrap();
        std::fs::write(ws.join("a.py"), "print(1)").unwrap();

        let ws_escaped = serde_json::to_string(&ws.display().to_string()).unwrap();
        let toml_str = format!(
            r#"
[bot]
id = "forge"
name = "Forge"
role = "worker"
[model]
provider = "ollama"
endpoint = "http://127.0.0.1:11434/v1"
model = "qwen2.5-coder:3b"
[tools]
enabled = ["file_read"]
[permissions]
profile = "workspace_writer"
allowed_paths = [{ws_escaped}]
"#
        );
        let bot_config = BotConfig::from_toml_str(&toml_str).unwrap();
        let (_tx, rx) = watch::channel(false);
        let ctx = ToolContext::new(
            bot_config,
            tmp.path().to_path_buf(),
            ws.clone(),
            Arc::new(PolicyEngine::new()),
            Arc::new(FailingTestBackend::default()),
            rx,
        );

        let proposal = ToolProposal {
            tool_name: "file_read".to_string(),
            argv: None,
            resolved_paths: Vec::new(),
            raw_args: json!({ "path": "." }),
            is_repaired: false,
        };
        let out = FileReadTool.execute(&ctx, &proposal).await.unwrap();
        assert!(out.success);
        assert!(out.output.contains("- sub/"), "got: {}", out.output);
        assert!(out.output.contains("- a.py"), "got: {}", out.output);
        assert!(out.output.contains("- b.txt"), "got: {}", out.output);
        assert!(
            out.output.find("- sub/").unwrap() < out.output.find("- a.py").unwrap(),
            "subdirectories should be listed before files: {}",
            out.output
        );
    }
}
