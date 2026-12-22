//! Safe JSON repair for local-model tool calls and registered-tool validation.

use serde_json::Value;

use crate::error::ModelError;

/// Parses raw tool-call arguments as JSON, applying safe deterministic repairs for common
/// local-model formatting errors without ever fabricating missing arguments.
///
/// Returns `(parsed_value, was_repaired)`:
/// - `was_repaired == false` when `raw` (trimmed) is already valid JSON.
/// - `was_repaired == true` when one or more safe structural repairs were required:
///   1. Stripping markdown code fences (```` ```json ... ``` ````).
///   2. Extracting a JSON object/array from leading or trailing prose.
///   3. Converting single-quoted JSON keys/strings to double-quoted strings.
///   4. Removing trailing commas before `}` or `]`.
///   5. Closing unclosed trailing `{` / `[` delimiters.
///
/// If the input remains unparseable after repair, returns [`ModelError::MalformedToolCall`].
pub fn repair_tool_call_json(raw: &str) -> Result<(Value, bool), ModelError> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err(ModelError::MalformedToolCall(
            "tool call arguments are empty".to_string(),
        ));
    }

    // Fast path: already valid JSON.
    if let Ok(val) = serde_json::from_str::<Value>(trimmed) {
        return Ok((val, false));
    }

    // Repair pipeline (order matters: strip fences -> extract container -> fix quotes ->
    // strip trailing commas -> close unclosed braces/brackets).
    let mut candidate = strip_markdown_fence(trimmed);
    if let Ok(val) = serde_json::from_str::<Value>(&candidate) {
        return Ok((val, true));
    }

    if let Some(extracted) = extract_json_container(&candidate) {
        candidate = extracted;
        if let Ok(val) = serde_json::from_str::<Value>(&candidate) {
            return Ok((val, true));
        }
    }

    candidate = escape_control_chars_in_strings(&candidate);
    if let Ok(val) = serde_json::from_str::<Value>(&candidate) {
        return Ok((val, true));
    }

    candidate = repair_single_quotes(&candidate);
    if let Ok(val) = serde_json::from_str::<Value>(&candidate) {
        return Ok((val, true));
    }

    candidate = strip_trailing_commas(&candidate);
    if let Ok(val) = serde_json::from_str::<Value>(&candidate) {
        return Ok((val, true));
    }

    if let Some(closed) = close_unclosed_delimiters(&candidate) {
        // Re-strip trailing commas in case the truncation left one right before EOF.
        let cleaned = strip_trailing_commas(&closed);
        if let Ok(val) = serde_json::from_str::<Value>(&cleaned) {
            return Ok((val, true));
        }
    }

    Err(ModelError::MalformedToolCall(format!(
        "unable to parse or safely repair tool call JSON: {trimmed}"
    )))
}

/// Validates that a model-proposed tool name exists in the bot's registered tools list.
///
/// Rejects empty names and invented/unregistered tools (fail-closed).
pub fn validate_tool_exists(name: &str, registered_tools: &[String]) -> Result<(), ModelError> {
    if name.trim().is_empty() || !registered_tools.iter().any(|t| t == name) {
        return Err(ModelError::UnknownTool {
            tool: name.to_string(),
            registered: registered_tools.to_vec(),
        });
    }
    Ok(())
}

/// Prefix used on synthetic [`crate::types::ToolCall`] IDs extracted from `message.content`
/// that required structural JSON repair, bare-object recovery, or target a non-read-only tool.
/// Always sets `is_repaired = true` so human re-approval is mandatory.
pub const CONTENT_REPAIRED_CALL_PREFIX: &str = "content-repaired-";

/// Prefix used on synthetic [`crate::types::ToolCall`] IDs extracted from `message.content`
/// when the JSON is already structurally valid (only optional whitespace / markdown fence)
/// and targets a clean-extraction allowlisted tool (`file_read`, `load_skill`, `search_files`, `tool_search`, `handoff`, or `web_search`).
/// Policy still enforces allowed-path containment and tainted-session escalation.
pub const CONTENT_EXTRACTED_CALL_PREFIX: &str = "content-extracted-";

/// Attempts to extract a content-embedded JSON tool call when a local model emits
/// `{"name": "<tool>", "arguments": {...}}` in `message.content` instead of populating
/// the OpenAI `tool_calls` array.
///
/// Fail-closed: only extracts when `name` matches an entry in `registered_tools` and
/// `arguments` is a JSON object (or a JSON string that repairs to an object).
pub fn extract_content_tool_call(
    content: &str,
    registered_tools: &[String],
) -> Option<crate::types::ToolCall> {
    // Check if the content (with ONLY optional whitespace and a pure markdown fence —
    // zero leading/trailing prose and zero JSON syntax mutations) is structurally valid JSON.
    let trimmed = content.trim();
    let pure_json_or_fence =
        trimmed.starts_with('{') || (trimmed.starts_with("```") && trimmed.ends_with("```"));
    let unfenced = strip_markdown_fence(trimmed);
    let json_structurally_valid =
        pure_json_or_fence && serde_json::from_str::<Value>(&unfenced).is_ok();

    let (val, _) = repair_tool_call_json(content).ok()?;
    let obj = val.as_object()?;

    let (name_opt, used_canonical_name_key) =
        if let Some(n) = obj.get("name").and_then(|v| v.as_str()).map(str::trim) {
            (Some(n), true)
        } else if let Some(n) = obj
            .get("function")
            .or_else(|| obj.get("tool"))
            .and_then(|v| v.as_str())
            .map(str::trim)
        {
            (Some(n), false)
        } else {
            (None, false)
        };

    if let Some(name) = name_opt {
        if validate_tool_exists(name, registered_tools).is_err() {
            return None;
        }

        let (raw_args_val, used_canonical_args_key) = if let Some(a) = obj.get("arguments") {
            (Some(a), true)
        } else if let Some(p) = obj.get("parameters") {
            (Some(p), false)
        } else {
            (None, false)
        };

        let (args_val, args_already_object) = match raw_args_val {
            Some(Value::Object(map)) => (Value::Object(map.clone()), true),
            Some(Value::String(raw_args)) => {
                let (parsed, _) = repair_tool_call_json(raw_args).ok()?;
                if !parsed.is_object() {
                    return None;
                }
                (parsed, false)
            }
            _ => return None,
        };

        let serialized_args = serde_json::to_string(&args_val).ok()?;
        let id_prefix = if json_structurally_valid
            && used_canonical_name_key
            && used_canonical_args_key
            && args_already_object
            && matches!(
                name,
                "file_read"
                    | "load_skill"
                    | "search_files"
                    | "tool_search"
                    | "handoff"
                    | "web_search"
            )
        {
            CONTENT_EXTRACTED_CALL_PREFIX
        } else {
            CONTENT_REPAIRED_CALL_PREFIX
        };

        return Some(crate::types::ToolCall {
            id: format!("{id_prefix}{name}"),
            call_type: "function".to_string(),
            function: crate::types::FunctionCall {
                name: name.to_string(),
                arguments: serialized_args,
            },
        });
    }

    // Bare handoff recovery: local Lead models sometimes emit the handoff arguments object
    // directly (`{"to_bot": "...", "assignment": "...", ...}`) without the outer
    // `{"name": "handoff", "arguments": ...}` wrapper. Recover ONLY when `handoff` is
    // registered and both `to_bot` and `assignment` are non-empty strings, always flagging
    // `CONTENT_REPAIRED_CALL_PREFIX` so `is_repaired = true` and approval binding stays intact.
    if validate_tool_exists("handoff", registered_tools).is_ok() {
        let to_bot_ok = obj
            .get("to_bot")
            .and_then(|v| v.as_str())
            .is_some_and(|s| !s.trim().is_empty());
        let assignment_str = obj
            .get("assignment")
            .and_then(|v| v.as_str())
            .map(str::trim)
            .unwrap_or("");
        let assignment_ok = !assignment_str.is_empty() && !is_chatter_handoff_assignment(assignment_str);
        if to_bot_ok && assignment_ok {
            let serialized_args = serde_json::to_string(&val).ok()?;
            return Some(crate::types::ToolCall {
                id: format!("{CONTENT_REPAIRED_CALL_PREFIX}handoff"),
                call_type: "function".to_string(),
                function: crate::types::FunctionCall {
                    name: "handoff".to_string(),
                    arguments: serialized_args,
                },
            });
        }
    }

    None
}

/// Returns `true` when a bare `{"to_bot": ..., "assignment": ...}` object emitted by a
/// small local model is actually conversational chatter (e.g. `"Congratulations!"`,
/// `"No, thank you!"`, `"Understood. Here are the tasks tried..."`) rather than a real task
/// assignment, so it is never mistakenly dispatched as a tool call.
#[must_use]
pub fn is_chatter_handoff_assignment(text: &str) -> bool {
    let lower = text.trim().to_ascii_lowercase();
    if lower.is_empty() {
        return true;
    }
    const CHATTER_PREFIXES: &[&str] = &[
        "congratulations",
        "thank you",
        "thanks!",
        "thanks for",
        "no, thank you",
        "no thank you",
        "you're welcome",
        "understood.",
        "understood!",
        "i'm here to help",
        "here are the tasks tried",
        "feel free to ask",
        "is there anything else",
        "let me know if you need",
    ];
    CHATTER_PREFIXES.iter().any(|p| lower.starts_with(p))
}

/// Strips a markdown fenced code block (e.g. ```` ```json ... ``` ````), including any
/// surrounding prose outside the fence if a fence is present.
fn strip_markdown_fence(input: &str) -> String {
    let Some(fence_start) = input.find("```") else {
        return input.to_string();
    };

    let after_open = &input[fence_start + 3..];
    // Skip optional language tag up to the first newline.
    let body_start = match after_open.find('\n') {
        Some(nl) => &after_open[nl + 1..],
        None => after_open,
    };

    let body = match body_start.rfind("```") {
        Some(end_idx) => &body_start[..end_idx],
        None => body_start,
    };

    body.trim().to_string()
}

/// Extracts the first JSON object (`{...}`) or array (`[...]`) from text that may contain
/// leading or trailing prose.
///
/// Respects both double- and single-quoted string literals so braces inside strings do not
/// prematurely terminate extraction. If the container is unclosed, returns the slice from
/// the opening delimiter to the end of `input` so later stages can attempt delimiter closure.
fn extract_json_container(input: &str) -> Option<String> {
    let bytes = input.as_bytes();
    let start = bytes.iter().position(|&b| b == b'{' || b == b'[')?;
    let slice = &input[start..];

    let mut stack: Vec<char> = Vec::new();
    let mut in_string: Option<char> = None;
    let mut escaped = false;

    for (idx, ch) in slice.char_indices() {
        if let Some(quote) = in_string {
            if escaped {
                escaped = false;
                continue;
            }
            if ch == '\\' {
                escaped = true;
            } else if ch == quote {
                in_string = None;
            }
            continue;
        }

        match ch {
            '"' | '\'' => {
                in_string = Some(ch);
            }
            '{' => stack.push('}'),
            '[' => stack.push(']'),
            '}' | ']' if stack.pop_if(|c| *c == ch).is_some() && stack.is_empty() => {
                return Some(slice[..idx + ch.len_utf8()].to_string());
            }
            _ => {}
        }
    }

    // Unclosed container: return from opening delimiter to end so delimiter closure can run.
    Some(slice.trim().to_string())
}

/// Converts single-quoted JSON keys and string literals (`'...'`) into standard
/// double-quoted JSON strings while leaving existing double-quoted strings untouched.
fn repair_single_quotes(input: &str) -> String {
    let mut out = String::with_capacity(input.len() + 8);
    let mut chars = input.chars().peekable();
    let mut in_double = false;
    let mut escaped = false;

    while let Some(ch) = chars.next() {
        if in_double {
            out.push(ch);
            if escaped {
                escaped = false;
            } else if ch == '\\' {
                escaped = true;
            } else if ch == '"' {
                in_double = false;
            }
            continue;
        }

        match ch {
            '"' => {
                in_double = true;
                out.push('"');
            }
            '\'' => {
                out.push('"');
                let mut inner_escaped = false;
                for inner in chars.by_ref() {
                    if inner_escaped {
                        if inner == '\'' {
                            // Unescape \' inside double-quoted JSON string.
                            out.push('\'');
                        } else {
                            out.push('\\');
                            out.push(inner);
                        }
                        inner_escaped = false;
                    } else if inner == '\\' {
                        inner_escaped = true;
                    } else if inner == '\'' {
                        break;
                    } else if inner == '"' {
                        out.push('\\');
                        out.push('"');
                    } else {
                        out.push(inner);
                    }
                }
                out.push('"');
            }
            _ => out.push(ch),
        }
    }

    out
}

/// Removes trailing commas immediately preceding `}` or `]` outside of string literals.
fn strip_trailing_commas(input: &str) -> String {
    let chars: Vec<char> = input.chars().collect();
    let mut out = String::with_capacity(input.len());
    let mut in_double = false;
    let mut escaped = false;
    let mut i = 0;

    while i < chars.len() {
        let ch = chars[i];
        if in_double {
            out.push(ch);
            if escaped {
                escaped = false;
            } else if ch == '\\' {
                escaped = true;
            } else if ch == '"' {
                in_double = false;
            }
            i += 1;
            continue;
        }

        if ch == '"' {
            in_double = true;
            out.push(ch);
            i += 1;
            continue;
        }

        if ch == ',' {
            // Look ahead past whitespace for a closing '}' or ']'.
            let mut j = i + 1;
            while j < chars.len() && chars[j].is_whitespace() {
                j += 1;
            }
            if j < chars.len() && (chars[j] == '}' || chars[j] == ']') {
                // Skip this trailing comma.
                i += 1;
                continue;
            }
        }

        out.push(ch);
        i += 1;
    }

    out
}

/// Appends missing closing `}` / `]` delimiters if the JSON stopped with unclosed
/// containers (and is NOT inside an unclosed string literal).
fn close_unclosed_delimiters(input: &str) -> Option<String> {
    let mut stack: Vec<char> = Vec::new();
    let mut in_double = false;
    let mut escaped = false;

    for ch in input.chars() {
        if in_double {
            if escaped {
                escaped = false;
            } else if ch == '\\' {
                escaped = true;
            } else if ch == '"' {
                in_double = false;
            }
            continue;
        }

        match ch {
            '"' => in_double = true,
            '{' => stack.push('}'),
            '[' => stack.push(']'),
            '}' | ']' => {
                stack.pop_if(|c| *c == ch)?;
            }
            _ => {}
        }
    }

    // Refuse to fabricate closing quotes for truncated string values.
    if in_double || stack.is_empty() {
        return None;
    }

    let mut out = input.to_string();
    while let Some(closer) = stack.pop() {
        out.push(closer);
    }
    Some(out)
}

/// Escapes unescaped literal newline (`\n`), carriage return (`\r`), and tab (`\t`) characters
/// occurring inside double-quoted JSON string literals (common in local-model `file_write`
/// tool calls), leaving structural whitespace outside strings untouched.
fn escape_control_chars_in_strings(input: &str) -> String {
    let mut out = String::with_capacity(input.len() + 16);
    let mut in_string = false;
    let mut escaped = false;

    for ch in input.chars() {
        if in_string {
            if escaped {
                out.push(ch);
                escaped = false;
            } else {
                match ch {
                    '\\' => {
                        out.push(ch);
                        escaped = true;
                    }
                    '"' => {
                        out.push(ch);
                        in_string = false;
                    }
                    '\n' => out.push_str("\\n"),
                    '\r' => out.push_str("\\r"),
                    '\t' => out.push_str("\\t"),
                    other => out.push(other),
                }
            }
        } else {
            if ch == '"' {
                in_string = true;
            }
            out.push(ch);
        }
    }

    out
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::*;

    #[test]
    fn valid_json_passes_without_repair() {
        let (val, repaired) = repair_tool_call_json(r#"{"path": "Cargo.toml", "limit": 50}"#)
            .expect("valid JSON should parse");
        assert!(!repaired);
        assert_eq!(val, json!({"path": "Cargo.toml", "limit": 50}));
    }

    #[test]
    fn repairs_markdown_code_fences() {
        let raw = "```json\n{\"path\": \"src/lib.rs\"}\n```";
        let (val, repaired) = repair_tool_call_json(raw).expect("fenced JSON should repair");
        assert!(repaired);
        assert_eq!(val, json!({"path": "src/lib.rs"}));
    }

    #[test]
    fn repairs_trailing_commas_in_objects_and_arrays() {
        let raw = r#"{"files": ["a.rs", "b.rs",], "note": "keep,}", }"#;
        let (val, repaired) = repair_tool_call_json(raw).expect("trailing commas should repair");
        assert!(repaired);
        assert_eq!(val, json!({"files": ["a.rs", "b.rs"], "note": "keep,}"}));
    }

    #[test]
    fn repairs_single_quoted_keys_and_strings() {
        let raw = "{'path': 'src/main.rs', 'message': 'it\\'s \"ok\"'}";
        let (val, repaired) = repair_tool_call_json(raw).expect("single quotes should repair");
        assert!(repaired);
        assert_eq!(
            val,
            json!({"path": "src/main.rs", "message": "it's \"ok\""})
        );
    }

    #[test]
    fn preserves_apostrophes_inside_double_quoted_strings() {
        let raw = "Sure: {\"note\": \"don't touch\",}";
        let (val, repaired) = repair_tool_call_json(raw).expect("should repair");
        assert!(repaired);
        assert_eq!(val, json!({"note": "don't touch"}));
    }

    #[test]
    fn repairs_unclosed_trailing_braces_and_brackets() {
        let raw = r#"{"cmd": "cargo", "args": ["test", "--quiet""#;
        let (val, repaired) = repair_tool_call_json(raw).expect("unclosed delimiters should repair");
        assert!(repaired);
        assert_eq!(val, json!({"cmd": "cargo", "args": ["test", "--quiet"]}));
    }

    #[test]
    fn repairs_leading_and_trailing_prose() {
        let raw = "I will read the file now: {\"path\": \"README.md\"} Hope that helps!";
        let (val, repaired) = repair_tool_call_json(raw).expect("prose around JSON should repair");
        assert!(repaired);
        assert_eq!(val, json!({"path": "README.md"}));
    }

    #[test]
    fn repairs_combined_local_model_defects() {
        let raw = "Calling tool:\n```json\n{'path': 'src/lib.rs', 'lines': [1, 2,],\n```";
        let (val, repaired) = repair_tool_call_json(raw).expect("combined defects should repair");
        assert!(repaired);
        assert_eq!(val, json!({"path": "src/lib.rs", "lines": [1, 2]}));
    }

    #[test]
    fn rejects_unparseable_and_never_fabricates_arguments() {
        for bad in [
            "",
            "   ",
            "I don't know which tool to call",
            r#"{"path": "#,
            r#"{"path": "unterminated string"#,
        ] {
            let err = repair_tool_call_json(bad).unwrap_err();
            assert!(
                matches!(err, ModelError::MalformedToolCall(_)),
                "expected MalformedToolCall for {bad:?}, got {err:?}"
            );
        }
    }

    #[test]
    fn validates_registered_tools_and_rejects_invented_tools() {
        let registered = vec!["read_file".to_string(), "write_file".to_string()];
        assert!(validate_tool_exists("read_file", &registered).is_ok());

        let err = validate_tool_exists("delete_everything", &registered).unwrap_err();
        assert!(matches!(
            err,
            ModelError::UnknownTool { ref tool, .. } if tool == "delete_everything"
        ));

        let empty_err = validate_tool_exists("", &registered).unwrap_err();
        assert!(matches!(empty_err, ModelError::UnknownTool { .. }));
    }

    #[test]
    fn extracts_content_embedded_tool_call_for_registered_tool_only() {
        let registered = vec![
            "file_read".to_string(),
            "load_skill".to_string(),
            "file_edit".to_string(),
        ];

        // Structurally valid read-only `file_read` / `load_skill` uses CONTENT_EXTRACTED_CALL_PREFIX.
        let raw = r#"{"name": "file_read", "arguments": {"path": "README.md"}}"#;
        let tc = extract_content_tool_call(raw, &registered).expect("should extract");
        assert!(tc.id.starts_with(CONTENT_EXTRACTED_CALL_PREFIX));
        assert_eq!(tc.function.name, "file_read");
        assert_eq!(tc.function.arguments, r#"{"path":"README.md"}"#);

        let valid_fenced_skill = "```json\n{\"name\": \"load_skill\", \"arguments\": {\"name\": \"rust-engineering\"}}\n```";
        let tc_skill = extract_content_tool_call(valid_fenced_skill, &registered)
            .expect("should extract valid fenced load_skill");
        assert!(tc_skill.id.starts_with(CONTENT_EXTRACTED_CALL_PREFIX));

        // Leading prose or syntax repair still flags CONTENT_REPAIRED_CALL_PREFIX even for file_read.
        let prose_fenced = "Sure!\n```json\n{\"name\": \"file_read\", \"arguments\": {\"path\": \"README.md\"}}\n```";
        let tc2 = extract_content_tool_call(prose_fenced, &registered).expect("should extract fenced");
        assert!(tc2.id.starts_with(CONTENT_REPAIRED_CALL_PREFIX));
        assert_eq!(tc2.function.name, "file_read");

        // Write tools ALWAYS flag CONTENT_REPAIRED_CALL_PREFIX even when JSON is structurally valid.
        let valid_edit = r#"{"name": "file_edit", "arguments": {"path": "a.rs", "old_text": "a", "new_text": "b"}}"#;
        let tc_edit = extract_content_tool_call(valid_edit, &registered).expect("should extract edit");
        assert!(tc_edit.id.starts_with(CONTENT_REPAIRED_CALL_PREFIX));

        // Unregistered tool name is NOT extracted (fail-closed).
        let unknown = r#"{"name": "shell", "arguments": {"command": "rm -rf /"}}"#;
        assert!(extract_content_tool_call(unknown, &registered).is_none());

        // Plain prose without a tool call returns None.
        assert!(extract_content_tool_call("The README summarizes Nirmata.", &registered).is_none());
    }

    #[test]
    fn web_search_clean_extraction_vs_prose_mutated_and_bare_handoff() {
        let registered = vec![
            "web_search".to_string(),
            "handoff".to_string(),
            "file_read".to_string(),
        ];

        // (a) Pure JSON and fenced web_search -> content-extracted-
        let pure_ws = r#"{"name": "web_search", "arguments": {"query": "rust async"}}"#;
        let tc_pure = extract_content_tool_call(pure_ws, &registered).expect("extract pure ws");
        assert!(tc_pure.id.starts_with(CONTENT_EXTRACTED_CALL_PREFIX));
        assert_eq!(tc_pure.function.name, "web_search");

        let fenced_ws = "```json\n{\"name\": \"web_search\", \"arguments\": {\"query\": \"rust async\"}}\n```";
        let tc_fenced = extract_content_tool_call(fenced_ws, &registered).expect("extract fenced ws");
        assert!(tc_fenced.id.starts_with(CONTENT_EXTRACTED_CALL_PREFIX));

        // (b) Prose-wrapped JSON -> still content-repaired-
        let prose_ws = "Searching now:\n```json\n{\"name\": \"web_search\", \"arguments\": {\"query\": \"rust async\"}}\n```";
        let tc_prose = extract_content_tool_call(prose_ws, &registered).expect("extract prose ws");
        assert!(tc_prose.id.starts_with(CONTENT_REPAIRED_CALL_PREFIX));

        // (c) Mutated / trailing-comma JSON and bare handoff -> still content-repaired-
        let trailing_comma = r#"{"name": "web_search", "arguments": {"query": "rust async",}}"#;
        let tc_tc = extract_content_tool_call(trailing_comma, &registered).expect("extract trailing comma ws");
        assert!(tc_tc.id.starts_with(CONTENT_REPAIRED_CALL_PREFIX));

        let bare_handoff = r#"{"to_bot": "scout", "assignment": "Check docs"}"#;
        let tc_bare = extract_content_tool_call(bare_handoff, &registered).expect("extract bare handoff");
        assert!(tc_bare.id.starts_with(CONTENT_REPAIRED_CALL_PREFIX));
    }

    #[test]
    fn repairs_unescaped_literal_newlines_inside_json_string_values() {
        let registered = vec!["file_write".to_string()];
        let raw = "```json\n{\n  \"name\": \"file_write\",\n  \"arguments\": {\n    \"path\": \"src/lib.rs\",\n    \"content\": \"pub fn a() {}\n\npub fn b() {}\"\n  }\n}\n```";
        let (val, repaired) = repair_tool_call_json(raw).expect("should repair raw newlines");
        assert!(repaired);
        assert_eq!(val["name"], "file_write");
        assert_eq!(val["arguments"]["content"], "pub fn a() {}\n\npub fn b() {}");

        let tc = extract_content_tool_call(raw, &registered).expect("should extract file_write");
        assert_eq!(tc.function.name, "file_write");
    }

    #[test]
    fn recovers_bare_handoff_arguments_object_only_when_handoff_is_registered() {
        let lead_tools = vec!["file_read".to_string(), "handoff".to_string()];
        let worker_tools = vec!["file_read".to_string(), "file_write".to_string()];

        let bare_fenced = "```json\n{\n  \"to_bot\": \"forge\",\n  \"assignment\": \"Inspect README.md\",\n  \"allowed_paths\": [\"workspace\"],\n  \"tool_scope\": [\"file_read\"]\n}\n```";

        // Lead bot with `handoff` registered recovers bare object with CONTENT_REPAIRED_CALL_PREFIX (is_repaired=true).
        let tc = extract_content_tool_call(bare_fenced, &lead_tools)
            .expect("should recover bare handoff object for lead bot");
        assert!(tc.id.starts_with(CONTENT_REPAIRED_CALL_PREFIX));
        assert_eq!(tc.function.name, "handoff");
        let parsed: Value = serde_json::from_str(&tc.function.arguments).unwrap();
        assert_eq!(parsed["to_bot"], "forge");
        assert_eq!(parsed["assignment"], "Inspect README.md");

        // Clean, structurally valid `{"name": "handoff", "arguments": {...}}` uses CONTENT_EXTRACTED_CALL_PREFIX.
        let clean_handoff = r#"{"name": "handoff", "arguments": {"to_bot": "forge", "assignment": "Create hello.py"}}"#;
        let tc_clean = extract_content_tool_call(clean_handoff, &lead_tools)
            .expect("should extract clean handoff");
        assert!(tc_clean.id.starts_with(CONTENT_EXTRACTED_CALL_PREFIX));
        assert_eq!(tc_clean.function.name, "handoff");

        // Prose-wrapped handoff still flags CONTENT_REPAIRED_CALL_PREFIX.
        let prose_handoff = "Delegating now:\n```json\n{\"name\": \"handoff\", \"arguments\": {\"to_bot\": \"forge\", \"assignment\": \"Create hello.py\"}}\n```";
        let tc_prose = extract_content_tool_call(prose_handoff, &lead_tools)
            .expect("should extract prose-wrapped handoff");
        assert!(tc_prose.id.starts_with(CONTENT_REPAIRED_CALL_PREFIX));

        // Worker bot without `handoff` registered must NOT recover it (fail-closed).
        assert!(extract_content_tool_call(bare_fenced, &worker_tools).is_none());

        // Missing or empty required fields must NOT recover.
        let missing_assignment = r#"{"to_bot": "forge", "assignment": "   "}"#;
        assert!(extract_content_tool_call(missing_assignment, &lead_tools).is_none());

        // Conversational chatter wrapped in bare handoff JSON must NOT dispatch as a tool call.
        for chatter in [
            r#"{"to_bot": "forge", "assignment": "Congratulations! The 'Hello, World!' program executed successfully."}"#,
            r#"{"to_bot": "forge", "assignment": "No, thank you! I'm here to help."}"#,
            r#"{"to_bot": "forge", "assignment": "Understood. Here are the tasks tried before the budget was exhausted."}"#,
        ] {
            assert!(
                extract_content_tool_call(chatter, &lead_tools).is_none(),
                "chatter must not recover as handoff: {chatter}"
            );
        }
    }

    #[test]
    fn extract_content_tool_call_accepts_function_and_tool_key_aliases() {
        let tools = vec!["search_files".to_string(), "file_read".to_string()];

        let fn_alias = r#"{"function": "search_files", "arguments": {"query": "error", "path": "src"}}"#;
        let tc = extract_content_tool_call(fn_alias, &tools)
            .expect("should extract function alias tool call");
        assert!(tc.id.starts_with(CONTENT_REPAIRED_CALL_PREFIX));
        assert_eq!(tc.function.name, "search_files");
        let parsed: Value = serde_json::from_str(&tc.function.arguments).unwrap();
        assert_eq!(parsed["query"], "error");

        let tool_params_alias = r#"{"tool": "file_read", "parameters": {"path": "README.md"}}"#;
        let tc2 = extract_content_tool_call(tool_params_alias, &tools)
            .expect("should extract tool+parameters alias");
        assert!(tc2.id.starts_with(CONTENT_REPAIRED_CALL_PREFIX));
        assert_eq!(tc2.function.name, "file_read");
        let parsed2: Value = serde_json::from_str(&tc2.function.arguments).unwrap();
        assert_eq!(parsed2["path"], "README.md");
    }
}
