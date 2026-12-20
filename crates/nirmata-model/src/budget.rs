//! Context window token budgeting, conservative estimation, and history compaction.

use nirmata_core::bot::DEFAULT_MAX_CONTEXT_TOKENS;

use crate::types::{ChatMessage, Role, TokenUsage};

/// Compaction trigger threshold as a percentage of `max_context_tokens` (80%).
pub const COMPACTION_THRESHOLD_PERCENT: usize = 80;

/// Fixed per-item framing overhead added to conservative token estimates.
const TOKEN_ESTIMATE_OVERHEAD: usize = 4;

/// Maximum preview characters preserved per collapsed message in a compaction summary.
const COMPACT_PREVIEW_CHARS: usize = 160;

/// Tracks prompt, completion, and reasoning token usage against a model's context window.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ContextBudget {
    /// Maximum context window size in tokens (defaults to `131_072`, i.e., 128k).
    pub max_context_tokens: usize,
    /// Prompt tokens currently accounted for.
    pub used_prompt_tokens: usize,
    /// Visible completion tokens currently accounted for.
    pub used_completion_tokens: usize,
    /// Hidden/chain-of-thought reasoning tokens currently accounted for.
    pub used_reasoning_tokens: usize,
}

impl Default for ContextBudget {
    fn default() -> Self {
        Self::new(DEFAULT_MAX_CONTEXT_TOKENS)
    }
}

impl ContextBudget {
    /// Creates a new [`ContextBudget`] with the given `max_context_tokens`.
    #[must_use]
    pub fn new(max_context_tokens: usize) -> Self {
        Self {
            max_context_tokens,
            used_prompt_tokens: 0,
            used_completion_tokens: 0,
            used_reasoning_tokens: 0,
        }
    }

    /// Records token usage from a completed model turn (including reasoning tokens).
    ///
    /// Provider APIs (Ollama, OpenAI, Anthropic, Gemini) report `prompt_tokens` as the
    /// total prompt occupancy of that request, not a delta from the previous turn. Replace
    /// `used_prompt_tokens` / `used_completion_tokens` when non-zero so multi-turn tool loops
    /// do not cumulatively inflate context occupancy and trigger premature compaction.
    pub fn record_usage(&mut self, usage: &TokenUsage) {
        if usage.prompt_tokens > 0 {
            self.used_prompt_tokens = usage.prompt_tokens;
        }
        if usage.completion_tokens > 0 {
            self.used_completion_tokens = usage.completion_tokens;
        }
        self.used_reasoning_tokens = self
            .used_reasoning_tokens
            .saturating_add(usage.reasoning_tokens);
    }

    /// Returns total tokens currently accounted for across prompt, completion, and reasoning.
    #[must_use]
    pub fn total_used_tokens(&self) -> usize {
        self.used_prompt_tokens
            .saturating_add(self.used_completion_tokens)
            .saturating_add(self.used_reasoning_tokens)
    }

    /// Returns remaining token headroom before hitting `max_context_tokens`.
    #[must_use]
    pub fn remaining_tokens(&self) -> usize {
        self.max_context_tokens
            .saturating_sub(self.total_used_tokens())
    }

    /// Returns current utilization ratio in `[0.0, +inf)` (`1.0` when `max_context_tokens == 0`).
    #[must_use]
    pub fn utilization(&self) -> f64 {
        if self.max_context_tokens == 0 {
            return 1.0;
        }
        (self.total_used_tokens() as f64) / (self.max_context_tokens as f64)
    }

    /// Returns `true` when used tokens reach or exceed 80% of `max_context_tokens`.
    ///
    /// Fails closed (`true`) if `max_context_tokens == 0`.
    #[must_use]
    pub fn needs_compaction(&self) -> bool {
        if self.max_context_tokens == 0 {
            return true;
        }
        let used = u128::from(self.total_used_tokens() as u64);
        let limit = u128::from(self.max_context_tokens as u64);
        used * 100 >= limit * (COMPACTION_THRESHOLD_PERCENT as u128)
    }

    /// Re-baselines the tracked token counters after [`compact_messages`] has been applied.
    pub fn reset_after_compaction(&mut self, compacted_messages: &[ChatMessage]) {
        self.used_prompt_tokens = estimate_messages_tokens(compacted_messages);
        self.used_completion_tokens = 0;
        self.used_reasoning_tokens = 0;
    }
}

/// Conservatively estimates the token count of `text` using `ceil(chars / 3.5) + overhead`.
///
/// Empty strings return `0`.
#[must_use]
pub fn estimate_tokens(text: &str) -> usize {
    if text.is_empty() {
        return 0;
    }
    let char_count = text.chars().count();
    let base = ((char_count as f64) / 3.5).ceil() as usize;
    base.saturating_add(TOKEN_ESTIMATE_OVERHEAD)
}

/// Conservatively estimates total tokens across a slice of [`ChatMessage`]s.
#[must_use]
pub fn estimate_messages_tokens(messages: &[ChatMessage]) -> usize {
    messages
        .iter()
        .map(|msg| {
            let mut total = TOKEN_ESTIMATE_OVERHEAD;
            if let Some(content) = &msg.content {
                total = total.saturating_add(estimate_tokens(content));
            }
            if let Some(name) = &msg.name {
                total = total.saturating_add(estimate_tokens(name));
            }
            if let Some(tool_calls) = &msg.tool_calls {
                for tc in tool_calls {
                    total = total
                        .saturating_add(estimate_tokens(&tc.function.name))
                        .saturating_add(estimate_tokens(&tc.function.arguments));
                }
            }
            total
        })
        .sum()
}

/// Compacts a conversation history while preserving leading system prompts, the initial
/// user task brief (protected head, mirroring Hermes's `pin_task_turn`), and the most
/// recent `keep_recent` non-system turns intact.
///
/// Older middle turns (including verbose `Role::Tool` outputs) are collapsed into a single
/// compact summary message inserted between the protected head and recent tail.
#[must_use]
pub fn compact_messages(messages: &[ChatMessage], keep_recent: usize) -> Vec<ChatMessage> {
    if messages.is_empty() {
        return Vec::new();
    }

    // Preserve all leading system messages verbatim.
    let first_non_system = messages
        .iter()
        .position(|m| m.role != Role::System)
        .unwrap_or(messages.len());

    let system_prefix = &messages[..first_non_system];
    let body = &messages[first_non_system..];

    // Protect the leading user task message so compaction never erases the active assignment.
    let protected_head_len = usize::from(body.first().is_some_and(|m| m.role == Role::User));
    let protected_head = &body[..protected_head_len];
    let middle_and_tail = &body[protected_head_len..];

    if middle_and_tail.len() <= keep_recent {
        return messages.to_vec();
    }

    let split_idx = middle_and_tail.len() - keep_recent;
    let older = &middle_and_tail[..split_idx];
    let recent = &middle_and_tail[split_idx..];

    let summary_text = summarize_older_messages(older);

    let mut compacted =
        Vec::with_capacity(system_prefix.len() + protected_head.len() + 1 + recent.len());
    compacted.extend_from_slice(system_prefix);
    compacted.extend_from_slice(protected_head);
    compacted.push(ChatMessage::system(summary_text));
    compacted.extend_from_slice(recent);
    compacted
}

fn summarize_older_messages(older: &[ChatMessage]) -> String {
    let mut tool_outputs_collapsed = 0usize;
    let mut completed_actions = Vec::new();
    let mut context_lines = Vec::new();

    for msg in older {
        match msg.role {
            Role::Tool => {
                tool_outputs_collapsed += 1;
                let tool_name = msg.name.as_deref().unwrap_or("unknown_tool");
                let raw = msg.content.as_deref().unwrap_or("");
                let preview = truncate_preview(raw, COMPACT_PREVIEW_CHARS);
                completed_actions.push(format!(
                    "- tool({tool_name}, {} chars): {preview}",
                    raw.chars().count()
                ));
            }
            Role::Assistant => {
                if let Some(calls) = &msg.tool_calls {
                    let names: Vec<&str> = calls.iter().map(|c| c.function.name.as_str()).collect();
                    context_lines.push(format!("- assistant requested tools: [{}]", names.join(", ")));
                } else {
                    let preview =
                        truncate_preview(msg.content.as_deref().unwrap_or(""), COMPACT_PREVIEW_CHARS);
                    context_lines.push(format!("- assistant: {preview}"));
                }
            }
            Role::User => {
                let preview =
                    truncate_preview(msg.content.as_deref().unwrap_or(""), COMPACT_PREVIEW_CHARS);
                context_lines.push(format!("- user: {preview}"));
            }
            Role::System => {
                let preview =
                    truncate_preview(msg.content.as_deref().unwrap_or(""), COMPACT_PREVIEW_CHARS);
                context_lines.push(format!("- system: {preview}"));
            }
        }
    }

    let mut out = format!(
        "[Compacted conversation summary: {} older messages ({} tool outputs) collapsed]",
        older.len(),
        tool_outputs_collapsed
    );
    if !completed_actions.is_empty() {
        out.push_str("\nCompleted Actions (do not repeat unless re-requested):\n");
        out.push_str(&completed_actions.join("\n"));
    }
    if !context_lines.is_empty() {
        out.push_str("\nPrior Context:\n");
        out.push_str(&context_lines.join("\n"));
    }
    out
}

fn truncate_preview(text: &str, max_chars: usize) -> String {
    let single_line: String = text
        .split_whitespace()
        .collect::<Vec<_>>()
        .join(" ");
    let mut chars = single_line.chars();
    let preview: String = chars.by_ref().take(max_chars).collect();
    if chars.next().is_some() {
        format!("{preview}...")
    } else {
        preview
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::types::ToolCall;

    #[test]
    fn default_budget_is_128k_and_triggers_at_80_percent() {
        let mut budget = ContextBudget::default();
        assert_eq!(budget.max_context_tokens, 131_072);
        assert!(!budget.needs_compaction());

        // 79.9% should not trigger compaction.
        budget.record_usage(&TokenUsage {
            prompt_tokens: 100_000,
            completion_tokens: 2_000,
            reasoning_tokens: 2_857,
            total_tokens: 104_857,
        });
        assert_eq!(budget.total_used_tokens(), 104_857);
        assert!(!budget.needs_compaction());

        // +1 reasoning token reaches 104_858 >= 80% of 131_072 (104_857.6).
        budget.record_usage(&TokenUsage {
            prompt_tokens: 0,
            completion_tokens: 0,
            reasoning_tokens: 1,
            total_tokens: 1,
        });
        assert!(budget.needs_compaction());
    }

    #[test]
    fn reasoning_tokens_count_toward_compaction_budget() {
        let mut budget = ContextBudget::new(1_000);
        budget.record_usage(&TokenUsage {
            prompt_tokens: 300,
            completion_tokens: 100,
            reasoning_tokens: 400,
            total_tokens: 800,
        });
        assert_eq!(budget.used_reasoning_tokens, 400);
        assert_eq!(budget.total_used_tokens(), 800);
        assert!(budget.needs_compaction());
        assert_eq!(budget.remaining_tokens(), 200);
    }

    #[test]
    fn estimate_tokens_is_conservative() {
        assert_eq!(estimate_tokens(""), 0);
        // 35 chars -> ceil(35 / 3.5) + 4 = 10 + 4 = 14
        let sample = "a".repeat(35);
        assert_eq!(estimate_tokens(&sample), 14);
    }

    #[test]
    fn record_usage_tracks_latest_prompt_occupancy_without_cumulative_inflation() {
        let mut budget = ContextBudget::new(16_384);
        for prompt in [4_500, 4_600, 4_700] {
            budget.record_usage(&TokenUsage {
                prompt_tokens: prompt,
                completion_tokens: 50,
                reasoning_tokens: 0,
                total_tokens: prompt + 50,
            });
        }
        assert_eq!(budget.used_prompt_tokens, 4_700);
        assert_eq!(budget.used_completion_tokens, 50);
        assert_eq!(budget.total_used_tokens(), 4_750);
        assert!(
            !budget.needs_compaction(),
            "3 turns of ~4.6k prompt tokens on a 16k window must not prematurely trigger compaction"
        );
    }

    #[test]
    fn compact_messages_preserves_system_and_recent_and_collapses_old_tool_outputs() {
        let huge_output = "line of verbose compiler output\n".repeat(200);
        let messages = vec![
            ChatMessage::system("You are a strict Rust engineer."),
            ChatMessage::user("Fix the build."),
            ChatMessage::assistant_tool_calls(
                None,
                vec![ToolCall::new("call-1", "read_file", r#"{"path":"src/lib.rs"}"#)],
            ),
            ChatMessage::tool_result("call-1", "read_file", huge_output.clone()),
            ChatMessage::assistant("Found the bug, editing now."),
            ChatMessage::user("Great, run tests next."),
        ];

        let compacted = compact_messages(&messages, 2);
        // 1 system + 1 protected head user brief + 1 compacted summary + 2 recent = 5 messages.
        assert_eq!(compacted.len(), 5);
        assert_eq!(compacted[0], messages[0]);
        assert_eq!(compacted[1], messages[1]);
        assert_eq!(compacted[2].role, Role::System);
        let summary = compacted[2].content.as_deref().unwrap();
        assert!(summary.contains("2 older messages (1 tool outputs) collapsed"));
        assert!(summary.contains("tool(read_file"));
        assert!(summary.len() < huge_output.len());
        assert_eq!(compacted[3], messages[4]);
        assert_eq!(compacted[4], messages[5]);

        let before_tokens = estimate_messages_tokens(&messages);
        let after_tokens = estimate_messages_tokens(&compacted);
        assert!(after_tokens < before_tokens);

        let mut budget = ContextBudget::new(10_000);
        budget.used_prompt_tokens = 9_000;
        assert!(budget.needs_compaction());
        budget.reset_after_compaction(&compacted);
        assert!(!budget.needs_compaction());
    }
}
