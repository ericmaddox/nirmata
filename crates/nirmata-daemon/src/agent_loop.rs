//! Agent execution loop, approval resolution, 1-hop Lead-to-Worker handoffs, and bot folder export.

use std::fs;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use nirmata_core::{
    redact_secrets, BotFolder, BotRole, ChangedFile, HandoffRequest, HandoffResult, HandoffStatus,
    MemoryKind, MemoryProvenance, PolicyDecision, ProviderKind, RiskClass, TapeEventType,
    TrustLevel,
};
use nirmata_model::{
    compact_messages, extract_content_tool_call, repair_tool_call_json, validate_tool_exists,
    ChatMessage, ChatRequest, LoopAction, LoopBreaker, Role, ToolCall, ToolDefinition,
    CONTENT_REPAIRED_CALL_PREFIX,
};
use nirmata_policy::{classify_argv, PolicyContext, ToolProposal};
use nirmata_tools::{ToolContext, ToolExecutionOutcome, ToolOutput, ToolRegistry};
use serde::{Deserialize, Serialize};
use serde_json::json;
use uuid::Uuid;

use crate::error::DaemonError;
use crate::state::{
    normalize_handoff_key, now_epoch_ms, BotRuntime, BotStatus, DaemonEvent, DaemonState,
    FileDiff, PendingApproval, PendingApprovalRecord, PendingHandoffRecord, PromptLayerStats,
    ToolCard,
};

/// Maximum number of characters included in a [`FileDiff`] preview.
const MAX_DIFF_PREVIEW_CHARS: usize = 512;

/// Number of recent non-system messages preserved during context compaction.
const COMPACTION_KEEP_RECENT: usize = 6;

/// Outcome of a single [`run_bot_turn`] or [`resolve_approval`] execution.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "status", rename_all = "snake_case")]
pub enum TurnResult {
    /// The model produced a final assistant response and the bot returned to `idle`.
    Completed {
        /// Final assistant reply text.
        reply: String,
        /// Number of model/agent steps taken in this run.
        steps: u32,
        /// Verified files modified during this turn (with SHA-256 digests).
        changed_files: Vec<ChangedFile>,
    },
    /// Execution paused because a tool proposal requires explicit human approval.
    WaitingApproval {
        /// Single-use approval token bound to the exact tool proposal.
        token_id: String,
        /// Tool name awaiting approval.
        tool_name: String,
        /// Policy reason explaining why approval is required.
        reason: String,
    },
    /// Execution halted due to a budget or loop-breaker guardrail.
    Halted {
        /// Human-readable reason why execution halted.
        reason: String,
        /// Number of steps taken before halting.
        steps: u32,
    },
}

/// Deterministic 4-layer prompt decomposition designed to maximize KV-cache prefix reuse.
///
/// - **Layer 0 (Static Prefix):** Core harness rules + `SOUL.md`
/// - **Layer 1 (Static Prefix):** Available tools + compact Skill Index (or inlined skills when
///   `tools.progressive_skills == false`)
/// - **Layer 2 (Semi-static):** Promoted memory block + Lead available workers roster
/// - **Layer 3 (Dynamic):** Live conversation turns (`bot.messages`) & JIT `load_skill` / tool outputs
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LayeredSystemPrompt {
    /// Layer 0 (Static Prefix): Core harness rules + `SOUL.md`.
    pub layer0_static_identity: String,
    /// Layer 1 (Static Prefix): Available tools + compact Skill Index (or inlined skill bodies).
    pub layer1_static_capabilities: String,
    /// Layer 2 (Semi-static): Promoted memory block + Lead available workers roster.
    pub layer2_semi_static: String,
}

impl LayeredSystemPrompt {
    /// Returns the byte-stable static prefix (`Layer 0 + Layer 1`) for KV-cache prefix hits.
    #[must_use]
    pub fn static_prefix(&self) -> String {
        join_non_empty(&[&self.layer0_static_identity, &self.layer1_static_capabilities])
    }

    /// Returns the complete system prompt (`Layer 0 + Layer 1 + Layer 2`).
    #[must_use]
    pub fn full_system_prompt(&self) -> String {
        join_non_empty(&[
            &self.layer0_static_identity,
            &self.layer1_static_capabilities,
            &self.layer2_semi_static,
        ])
    }
}

fn join_non_empty(parts: &[&str]) -> String {
    parts
        .iter()
        .map(|s| s.trim())
        .filter(|s| !s.is_empty())
        .collect::<Vec<_>>()
        .join("\n\n")
}

/// Deterministic `chars / 4` (ceiling) token estimator used for prompt-layer telemetry.
#[must_use]
pub(crate) fn estimate_tokens(text: &str) -> usize {
    text.chars().count().div_ceil(4)
}

/// Builds the 4-layer deterministic system prompt components (Layers 0, 1, and 2;
/// Layer 3 is the live `bot.messages` history).
///
/// **Security invariant:** `Untrusted` memory entries are NEVER injected into the
/// authoritative system prompt.
#[must_use]
pub fn build_layered_system_prompt(
    bot: &BotRuntime,
    available_workers: &[(String, String)],
) -> LayeredSystemPrompt {
    // Layer 0 (Static Prefix): Core harness rules + SOUL.md.
    let mut layer0_parts = vec![
        "# Workspace Rules\n\nUse relative paths (for example `README.md`, `test.txt`, or `.`) for files inside your workspace. Only call tools when the user's request actually requires reading, editing, searching, or running something; answer greetings and general conversation directly in plain text without calling tools."
            .to_string(),
    ];
    if !bot.folder.soul.trim().is_empty() {
        layer0_parts.push(bot.folder.soul.trim().to_string());
    }
    let layer0_static_identity = layer0_parts.join("\n\n");

    // Layer 1 (Static Prefix): Available tools + Skill Index (or full skills when opt-out).
    let mut layer1_parts = Vec::new();

    let mut sorted_tools = effective_enabled_tools(bot, None);
    sorted_tools.sort();
    sorted_tools.dedup();
    if !sorted_tools.is_empty() {
        let tool_lines: Vec<String> = sorted_tools.iter().map(|t| format!("- {t}")).collect();
        layer1_parts.push(format!("# Available Tools\n\n{}", tool_lines.join("\n")));
    }

    let enabled_skills: Vec<&nirmata_core::SkillFile> = bot
        .folder
        .skills
        .iter()
        .filter(|skill| {
            let enabled = bot
                .skill_toggles
                .get(&skill.name)
                .copied()
                .unwrap_or(skill.enabled);
            enabled && !skill.content.trim().is_empty()
        })
        .collect();

    if !enabled_skills.is_empty() {
        if bot.folder.config.tools.progressive_skills {
            let index_lines: Vec<String> = enabled_skills
                .iter()
                .map(|skill| format!("- {}: {}", skill.name, skill.summary()))
                .collect();
            layer1_parts.push(format!(
                "# Available Skills\n\nThe following skills are available on demand. Call the `load_skill` tool with `{{\"name\": \"<skill_name>\"}}` whenever a task requires a skill's full instructions:\n\n{}",
                index_lines.join("\n")
            ));
        } else {
            let full_skills: Vec<String> = enabled_skills
                .iter()
                .map(|skill| format!("## Skill: {}\n{}", skill.name, skill.content.trim()))
                .collect();
            layer1_parts.push(format!("# Enabled Skills\n\n{}", full_skills.join("\n\n")));
        }
    }
    let layer1_static_capabilities = layer1_parts.join("\n\n");

    // Layer 2 (Semi-static): Current date + promoted memory + workers roster.
    // Date lives here, not in the static prefix, so KV-cache prefix reuse
    // survives midnight; bots previously answered with a literal
    // "[insert the current date]" placeholder.
    let mut layer2_parts = vec![format!(
        "# Current Date\n\nToday is {}.",
        chrono::Local::now().format("%A, %B %-d, %Y (UTC%:z)")
    )];

    let promoted = bot.memory.promoted_entries();
    if !promoted.is_empty() {
        let latest_user_msg = bot
            .messages
            .iter()
            .rev()
            .find(|m| m.role == Role::User)
            .and_then(|m| m.content.as_deref())
            .map(str::trim)
            .filter(|s| !s.is_empty());

        let selected_contents: Vec<String> = if promoted.len() > 5 {
            if let Some(user_msg) = latest_user_msg {
                match bot.memory.search_promoted(user_msg, None, 5, None) {
                    Ok(hits) => hits
                        .into_iter()
                        .map(|h| h.entry.content.trim().to_string())
                        .collect(),
                    Err(_) => promoted
                        .iter()
                        .rev()
                        .take(5)
                        .map(|e| e.content.trim().to_string())
                        .collect(),
                }
            } else {
                promoted
                    .iter()
                    .rev()
                    .take(5)
                    .map(|e| e.content.trim().to_string())
                    .collect()
            }
        } else {
            promoted
                .iter()
                .map(|entry| entry.content.trim().to_string())
                .collect()
        };

        if !selected_contents.is_empty() {
            let mem_lines: Vec<String> = selected_contents
                .iter()
                .map(|content| format!("- {content}"))
                .collect();
            layer2_parts.push(format!("# Promoted Memory\n\n{}", mem_lines.join("\n")));
        }
    }

    if bot.folder.config.bot.role == BotRole::Lead && !available_workers.is_empty() {
        let worker_lines: Vec<String> = available_workers
            .iter()
            .map(|(id, desc)| format!("- {id}: {desc}"))
            .collect();
        layer2_parts.push(format!(
            "# Available Workers\n\n{}\n\n\
            # Chief-of-Staff Delegation Rules\n\
            - Use the `handoff` tool with `to_bot` and `assignment` to delegate a concrete task once to the single best-suited worker in plain language. Never ask workers to wrap replies in JSON.\n\
            - Invoke tools through native structured tool calls (`tool_calls` / tool-use blocks) rather than writing tool JSON inside plain-text replies.\n\
            - Do not engage in conversational back-and-forth with workers; once a worker returns a verified result, stop delegating and answer the user directly.\n\
            - Always relay the worker's actual answer, observed tool output, or clarifying question clearly in plain prose.\n\
            - Default to idle once the user's request is answered; never invent unrequested file writes or extra tool calls.\n\
            - When the user asks about a specific worker (e.g. Forge, Scout, Loom) or that worker's workspace, always call `handoff` to that worker — you cannot read another bot's workspace.\n\
            - If the user's request is underspecified (e.g. asks to message a worker without saying what to ask or do), ask the user a brief clarifying question directly.",
            worker_lines.join("\n")
        ));
    }
    let layer2_semi_static = layer2_parts.join("\n\n");

    LayeredSystemPrompt {
        layer0_static_identity,
        layer1_static_capabilities,
        layer2_semi_static,
    }
}

/// Computes deterministic [`PromptLayerStats`] for `bot` using `chars / 4` token estimation
/// for the static prefix (Layer 0 + Layer 1) vs. dynamic layers (Layer 2 + Layer 3).
#[must_use]
pub(crate) fn compute_prompt_layer_stats(
    bot: &BotRuntime,
    available_workers: &[(String, String)],
) -> PromptLayerStats {
    let layered = build_layered_system_prompt(bot, available_workers);
    let prefix_tokens = estimate_tokens(&layered.static_prefix());

    let mut dynamic_chars = layered.layer2_semi_static.chars().count();
    for msg in &bot.messages {
        if let Some(ref content) = msg.content {
            dynamic_chars = dynamic_chars.saturating_add(content.chars().count());
        }
        if let Some(ref calls) = msg.tool_calls {
            for call in calls {
                dynamic_chars = dynamic_chars
                    .saturating_add(call.function.name.chars().count())
                    .saturating_add(call.function.arguments.chars().count());
            }
        }
    }
    let dynamic_tokens = dynamic_chars.div_ceil(4);

    let skills_available = bot.enabled_skill_names().len();
    let skills_loaded: Vec<String> = bot.loaded_skills.iter().cloned().collect();

    PromptLayerStats {
        prefix_tokens,
        dynamic_tokens,
        skills_available,
        skills_loaded,
        progressive_skills: bot.folder.config.tools.progressive_skills,
    }
}

/// Builds the system prompt for a bot from `SOUL.md`, enabled `skills/*.md`, and
/// `Promoted` entries from its [`nirmata_core::PrivateMemoryStore`].
///
/// **Security invariant:** `Untrusted` memory entries are NEVER injected into the
/// authoritative system prompt.
#[must_use]
pub fn build_system_prompt(bot: &BotRuntime) -> String {
    build_system_prompt_with_workers(bot, &[])
}

/// Builds the system prompt for a bot, additionally injecting an `# Available Workers`
/// roster hint when the bot has [`BotRole::Lead`] and at least one worker is loaded.
#[must_use]
pub(crate) fn build_system_prompt_with_workers(
    bot: &BotRuntime,
    available_workers: &[(String, String)],
) -> String {
    build_layered_system_prompt(bot, available_workers).full_system_prompt()
}

/// Collects a sorted `(bot_id, one_line_description)` list of all loaded [`BotRole::Worker`]
/// bots, excluding `exclude_bot_id` so the caller never acquires nested bot mutex locks.
fn collect_available_workers(state: &DaemonState, exclude_bot_id: &str) -> Vec<(String, String)> {
    let Ok(guard) = state.bots.read() else {
        return Vec::new();
    };
    let mut workers = Vec::new();
    for (id, arc) in guard.iter() {
        if id == exclude_bot_id {
            continue;
        }
        if let Ok(other) = arc.lock() {
            if other.folder.config.bot.role == BotRole::Worker {
                let desc = other.folder.config.bot.description.trim();
                let summary = if desc.is_empty() {
                    other.folder.config.bot.name.trim().to_string()
                } else {
                    desc.lines().next().unwrap_or(desc).trim().to_string()
                };
                workers.push((id.clone(), summary));
            }
        }
    }
    workers.sort_by(|a, b| a.0.cmp(&b.0));
    workers
}

/// Builds OpenAI-compatible [`ToolDefinition`]s for the bot's enabled tools.
#[must_use]
fn build_tool_definitions(
    registry: &ToolRegistry,
    enabled_tools: &[String],
) -> Vec<ToolDefinition> {
    registry
        .tool_search("", enabled_tools)
        .into_iter()
        .map(|spec| ToolDefinition::function(spec.name, spec.description, spec.parameters_schema))
        .collect()
}

/// Executes a full user turn on `bot_id` until completion, approval pause, or budget halt.
pub async fn run_bot_turn(
    state: Arc<DaemonState>,
    bot_id: &str,
    user_message: &str,
) -> Result<TurnResult, DaemonError> {
    run_scoped_bot_turn(state, bot_id, user_message, None, None, false, false, None, false).await
}

/// Executes a turn pinned to [`crate::state::ApprovalMode::Ask`] regardless of the bot's
/// configured approval mode (used for untrusted external triggers such as webhooks).
pub async fn run_bot_turn_pinned_ask(
    state: Arc<DaemonState>,
    bot_id: &str,
    user_message: &str,
) -> Result<TurnResult, DaemonError> {
    run_scoped_bot_turn(state, bot_id, user_message, None, None, false, false, None, true).await
}

/// Executes a single autonomous overnight turn on `bot_id`.
///
/// Reversible operations (`ReadOnly` / in-workspace `Write`) proceed automatically within
/// `bot.toml` budgets; any `Destructive` or `External` (or approval-requiring) action
/// immediately pauses the bot (`BotStatus::Paused`), logs `TapeEventType::OvernightPaused`,
/// and records a `PendingApproval` for the human on wake.
pub(crate) async fn run_overnight_turn(
    state: Arc<DaemonState>,
    bot_id: &str,
    user_message: &str,
) -> Result<TurnResult, DaemonError> {
    run_scoped_bot_turn(state, bot_id, user_message, None, None, true, false, None, false).await
}

/// Maximum steps permitted for a single delegated worker handoff turn so small local models
/// cannot wander across unrelated tools indefinitely (clamped by `budgets.max_steps_per_run`).
const DELEGATED_MAX_STEPS: u32 = 8;

/// Scoped-handoff directive appended to the worker system prompt during delegated runs.
const DELEGATED_HANDOFF_DIRECTIVE: &str = "\n\n# Scoped Handoff Execution Rules\n\
- You are executing a single delegated assignment. Complete ONLY what was explicitly requested.\n\
- Do NOT perform unrequested side tasks (do not browse the web, create extra files, or edit README.md unless explicitly asked).\n\
- If the assignment asks for a code block or says not to execute, reply directly with the code block in prose without invoking execution tools.\n\
- As soon as you have satisfied the assignment or observed the requested tool output, STOP calling tools and reply directly with a concise plain-language summary.";

/// One-shot wrap-up notice injected on the penultimate step of a delegated turn (mirroring
/// Hermes Agent's `RUN_BUDGET_WRAPUP_NOTICE`).
const DELEGATED_WRAPUP_NOTICE: &str = "[SYSTEM NOTICE — delegated step budget nearly exhausted] \
Stop calling tools now and reply directly with a concise plain-language summary of what you completed or why it could not be completed.";

/// Internal entry point shared by [`run_bot_turn`], [`run_overnight_turn`], and [`execute_handoff`].
#[allow(clippy::too_many_arguments)]
async fn run_scoped_bot_turn(
    state: Arc<DaemonState>,
    bot_id: &str,
    user_message: &str,
    allowed_paths_override: Option<Vec<PathBuf>>,
    tool_scope_override: Option<Vec<String>>,
    overnight_mode: bool,
    is_delegated: bool,
    delegated_turbo_from: Option<String>,
    force_ask: bool,
) -> Result<TurnResult, DaemonError> {
    if state.is_global_killed() {
        return Err(DaemonError::BotKilled(
            "global kill switch is active".to_string(),
        ));
    }

    let bot_arc = state.get_bot(bot_id)?;
    let user_msg = ChatMessage::user(user_message);
    let active_status = if overnight_mode {
        BotStatus::Overnight
    } else {
        BotStatus::Working
    };

    let message_start_idx = {
        let mut bot = bot_arc
            .lock()
            .map_err(|_| DaemonError::Internal("bot lock poisoned".to_string()))?;
        if bot.kill_handle.is_killed() || bot.status == BotStatus::Killed {
            return Err(DaemonError::BotKilled(format!(
                "bot '{bot_id}' kill switch is active"
            )));
        }
        if bot.status == BotStatus::Paused {
            let reason = format!(
                "Bot '{bot_id}' is paused for human takeover; resume before running turns."
            );
            let secrets = state.redaction_secrets_snapshot();
            let secret_refs: Vec<&str> = secrets.iter().map(String::as_str).collect();
            let _ = bot.log_tape(
                TapeEventType::OvernightPaused,
                json!({
                    "reason": reason,
                    "takeover_paused": true,
                    "delegated": is_delegated,
                }),
                &secret_refs,
            );
            return Ok(TurnResult::Halted { reason, steps: 0 });
        }

        // Reset per-run loop breaker for a fresh turn while preserving daily_actions.
        let mut effective_budgets = bot.folder.config.budgets.clone();
        let start_idx = if is_delegated {
            effective_budgets.max_steps_per_run =
                effective_budgets.max_steps_per_run.min(DELEGATED_MAX_STEPS);
            // Isolate delegated handoffs (like Hermes subagents): start prompt assembly from
            // this assignment and reset stale context_budget counters from earlier runs while
            // preserving Forge's full UI transcript and audit tape.
            let idx = bot.messages.len();
            let max_ctx = bot.context_budget.max_context_tokens;
            bot.context_budget = nirmata_model::ContextBudget::new(max_ctx);
            Some(idx)
        } else {
            bot.handoffs_this_turn = 0;
            None
        };
        bot.loop_breaker = LoopBreaker::from_budgets(&effective_budgets);
        bot.status = active_status;
        bot.messages.push(user_msg.clone());
        start_idx
    };

    state.emit(DaemonEvent::BotStatusChanged {
        bot_id: bot_id.to_string(),
        status: active_status,
    });
    state.emit(DaemonEvent::ChatMessageAdded {
        bot_id: bot_id.to_string(),
        message: user_msg,
    });

    let run_id = Uuid::new_v4().to_string();
    let res = drive_agent_loop(
        state.clone(),
        bot_id,
        run_id,
        Vec::new(),
        Vec::new(),
        allowed_paths_override,
        tool_scope_override,
        overnight_mode,
        is_delegated,
        message_start_idx,
        delegated_turbo_from,
        force_ask,
    )
    .await;
    state.persist_bot_session(bot_id);
    res
}

/// Approves or denies a pending approval token, executes the exact bound proposal if approved,
/// and resumes the bot's agent loop.
pub async fn resolve_approval(
    state: Arc<DaemonState>,
    token_id: &str,
    approve: bool,
) -> Result<TurnResult, DaemonError> {
    if state.is_global_killed() {
        return Err(DaemonError::BotKilled(
            "global kill switch is active".to_string(),
        ));
    }

    let record = {
        let mut guard = state
            .pending_approvals
            .write()
            .map_err(|_| DaemonError::Internal("pending_approvals lock poisoned".to_string()))?;
        guard
            .remove(token_id)
            .ok_or_else(|| DaemonError::ApprovalNotFound(token_id.to_string()))?
    };

    let bot_id = record.approval.bot_id.clone();
    let bot_arc = state.get_bot(&bot_id)?;
    let secrets = state.redaction_secrets_snapshot();
    let secret_refs: Vec<&str> = secrets.iter().map(String::as_str).collect();

    let blocked_by_rule = if approve {
        bot_arc.lock().ok().is_some_and(|b| {
            crate::state::matches_block_rule(
                &record.approval.tool_name,
                &record.approval.raw_args,
                &b.block_rules,
            )
        })
    } else {
        false
    };
    let effective_approve = approve && !blocked_by_rule;

    state.emit(DaemonEvent::ApprovalResolved {
        token_id: token_id.to_string(),
        bot_id: bot_id.clone(),
        approved: effective_approve,
    });

    let mut collected_changed_files = record.collected_changed_files;

    if effective_approve {
        // Approve the exact single-use token in PolicyEngine.
        state.policy_engine.approvals().approve(token_id)?;

        if record
            .approval
            .tool_name
            .trim()
            .eq_ignore_ascii_case("browser_control")
        {
            let _ = state.ensure_bot_egress_proxy(&bot_id).await;
        }

        let ctx = {
            let mut bot = bot_arc
                .lock()
                .map_err(|_| DaemonError::Internal("bot lock poisoned".to_string()))?;
            if bot.kill_handle.is_killed() || bot.status == BotStatus::Killed {
                return Err(DaemonError::BotKilled(format!(
                    "bot '{bot_id}' kill switch is active"
                )));
            }
            bot.status = BotStatus::Working;
            bot.log_tape(
                TapeEventType::ToolApproved,
                json!({
                    "token_id": token_id,
                    "tool_name": record.approval.tool_name,
                    "is_repaired": record.approval.is_repaired,
                }),
                &secret_refs,
            )?;
            state.build_tool_context(
                &bot,
                record.allowed_paths_override.as_deref(),
                record.tool_scope_override.as_deref(),
            )
        };

        state.emit(DaemonEvent::BotStatusChanged {
            bot_id: bot_id.clone(),
            status: BotStatus::Working,
        });

        let approved_risk =
            effective_proposal_risk(&state, &record.approval.tool_name, &record.approval.proposal);
        let ctx = if matches!(approved_risk, RiskClass::Write | RiskClass::Destructive) {
            let state_clone = state.clone();
            let bot_id_clone = bot_id.clone();
            ctx.with_pre_execute_hook(move |tool_name, _risk| {
                state_clone
                    .create_bot_snapshot(&bot_id_clone, tool_name)
                    .map(|_| ())
                    .map_err(|e| e.to_string())
            })
        } else {
            ctx
        };

        let exec_res = if record.approval.tool_name.trim().eq_ignore_ascii_case("handoff") {
            execute_handoff_tool_proposal(
                &state,
                &bot_id,
                &ctx,
                &record.approval.proposal,
                Some(token_id),
                record.is_delegated,
                Some(&record.card_id),
                Some(&record.tool_call_id),
                record.force_ask,
            )
            .await
        } else {
            state
                .tool_registry
                .execute(&ctx, &record.approval.proposal, Some(token_id))
                .await
        };

        let run_id = record
            .run_id
            .clone()
            .unwrap_or_else(|| Uuid::new_v4().to_string());
        let halt_opt = handle_tool_execution_result(
            &state,
            &bot_id,
            &run_id,
            &record.tool_call_id,
            &record.card_id,
            &record.approval.tool_name,
            &record.approval.raw_args,
            record.approval.is_repaired,
            false,
            exec_res,
            &mut collected_changed_files,
        )?;

        if let Some(halted) = halt_opt {
            state.persist_bot_session(&bot_id);
            complete_pending_handoff_after_approval(&state, token_id, &Ok(halted.clone())).await;
            return Ok(halted);
        }
    } else {
        let denial_msg = if blocked_by_rule {
            let rule_target = crate::state::rule_target_for_proposal(
                &record.approval.tool_name,
                &record.approval.raw_args,
            );
            format!(
                "Tool '{}' blocked by explicit bot rule '{rule_target}' (block rules override pending approvals).",
                record.approval.tool_name
            )
        } else {
            format!(
                "Tool '{}' execution was denied by human operator.",
                record.approval.tool_name
            )
        };
        let now_ms = now_epoch_ms();
        let denied_card = ToolCard {
            id: record.card_id.clone(),
            tool_name: record.approval.tool_name.clone(),
            args: record.approval.raw_args.clone(),
            status: "denied".to_string(),
            output: Some(denial_msg.clone()),
            exit_code: None,
            changed_files: Vec::new(),
            risk_class: state
                .tool_registry
                .spec(&record.approval.tool_name)
                .map_or(RiskClass::Destructive, |s| s.risk_class),
            run_id: record.run_id.clone(),
            started_at_ms: None,
            completed_at_ms: Some(now_ms),
            is_repaired: record.approval.is_repaired,
            tool_call_id: Some(record.tool_call_id.clone()),
            auto_approved: false,
        };
        let tool_msg =
            ChatMessage::tool_result(&record.tool_call_id, &record.approval.tool_name, &denial_msg);

        {
            let mut bot = bot_arc
                .lock()
                .map_err(|_| DaemonError::Internal("bot lock poisoned".to_string()))?;
            if bot.kill_handle.is_killed() || bot.status == BotStatus::Killed {
                return Err(DaemonError::BotKilled(format!(
                    "bot '{bot_id}' kill switch is active"
                )));
            }
            bot.status = BotStatus::Working;
            bot.log_tape(
                TapeEventType::ToolDenied,
                json!({
                    "token_id": token_id,
                    "tool_name": record.approval.tool_name,
                    "reason": "denied by human operator",
                }),
                &secret_refs,
            )?;
            bot.upsert_tool_card(denied_card.clone());
            bot.messages.push(tool_msg.clone());
        }

        state.emit(DaemonEvent::BotStatusChanged {
            bot_id: bot_id.clone(),
            status: BotStatus::Working,
        });
        state.emit(DaemonEvent::ToolCardUpdated {
            bot_id: bot_id.clone(),
            card: denied_card,
        });
        state.emit(DaemonEvent::ChatMessageAdded {
            bot_id: bot_id.clone(),
            message: tool_msg,
        });
    }

    // Resume the agent loop with any remaining tool calls from the paused turn.
    let run_id = record.run_id.unwrap_or_else(|| Uuid::new_v4().to_string());
    let res = drive_agent_loop(
        state.clone(),
        &bot_id,
        run_id,
        record.remaining_tool_calls,
        collected_changed_files,
        record.allowed_paths_override,
        record.tool_scope_override,
        false,
        record.is_delegated,
        record.message_start_idx,
        record.delegated_turbo_from,
        record.force_ask,
    )
    .await;
    state.persist_bot_session(&bot_id);
    complete_pending_handoff_after_approval(&state, token_id, &res).await;
    res
}

/// Core step loop shared between [`run_scoped_bot_turn`] and [`resolve_approval`].
#[allow(clippy::too_many_arguments)]
async fn drive_agent_loop(
    state: Arc<DaemonState>,
    bot_id: &str,
    run_id: String,
    mut pending_tool_calls: Vec<ToolCall>,
    mut collected_changed_files: Vec<ChangedFile>,
    allowed_paths_override: Option<Vec<PathBuf>>,
    tool_scope_override: Option<Vec<String>>,
    overnight_mode: bool,
    is_delegated: bool,
    message_start_idx: Option<usize>,
    delegated_turbo_from: Option<String>,
    force_ask: bool,
) -> Result<TurnResult, DaemonError> {
    let bot_arc = state.get_bot(bot_id)?;
    let mut nudged_missing_tool = false;
    let mut nudged_raw_tool_leak = false;
    let mut nudged_content_tool_call = false;
    let turn_user_message: String = {
        let bot = bot_arc
            .lock()
            .map_err(|_| DaemonError::Internal("bot lock poisoned".to_string()))?;
        bot.messages
            .iter()
            .rev()
            .find(|m| m.role == Role::User)
            .and_then(|m| m.content.as_deref())
            .unwrap_or("")
            .to_string()
    };

    loop {
        // First drain any remaining tool calls from an interrupted multi-tool turn.
        if !pending_tool_calls.is_empty() {
            let calls = std::mem::take(&mut pending_tool_calls);
            if let Some(early_return) = process_tool_calls(
                &state,
                bot_id,
                &run_id,
                calls,
                &mut collected_changed_files,
                allowed_paths_override.as_ref(),
                tool_scope_override.as_ref(),
                overnight_mode,
                is_delegated,
                message_start_idx,
                delegated_turbo_from.as_deref(),
                force_ask,
            )
            .await?
            {
                return Ok(early_return);
            }
        }

        // Check kill handles before calling the model.
        if state.is_global_killed() {
            return Err(DaemonError::BotKilled(
                "global kill switch is active".to_string(),
            ));
        }

        // Collect available workers before locking `bot_arc` to avoid nested bot mutex locks.
        let available_workers = collect_available_workers(&state, bot_id);

        // Probe Ollama's reported model context window outside the bot lock (cached per base URL + model).
        let ollama_model_ctx = {
            let probe_target = {
                let bot = bot_arc
                    .lock()
                    .map_err(|_| DaemonError::Internal("bot lock poisoned".to_string()))?;
                if bot.folder.config.model.provider == ProviderKind::Ollama {
                    Some(bot.folder.config.effective_model().to_string())
                } else {
                    None
                }
            };
            if let Some(model_name) = probe_target {
                let base_url = crate::onboarding::resolve_ollama_base_url();
                nirmata_model::ollama::cached_model_context_length(&base_url, None, &model_name)
                    .await
            } else {
                None
            }
        };

        let (chat_req, steps_after_record) = {
            let mut bot = bot_arc
                .lock()
                .map_err(|_| DaemonError::Internal("bot lock poisoned".to_string()))?;

            if bot.kill_handle.is_killed() || bot.status == BotStatus::Killed {
                return Err(DaemonError::BotKilled(format!(
                    "bot '{bot_id}' kill switch is active"
                )));
            }

            if bot.daily_actions >= bot.folder.config.budgets.daily_action_cap {
                let reason = format!(
                    "daily action cap ({}) reached for bot '{bot_id}'",
                    bot.folder.config.budgets.daily_action_cap
                );
                bot.status = BotStatus::Paused;
                drop(bot);
                state.emit(DaemonEvent::BotStatusChanged {
                    bot_id: bot_id.to_string(),
                    status: BotStatus::Paused,
                });
                return Err(DaemonError::BudgetExceeded(reason));
            }

            match bot.loop_breaker.record_step() {
                LoopAction::Continue => {}
                LoopAction::HaltMaxSteps {
                    steps_taken,
                    max_steps,
                } => {
                    let next_status = if overnight_mode {
                        BotStatus::Paused
                    } else {
                        BotStatus::Idle
                    };
                    bot.status = next_status;
                    drop(bot);
                    state.emit(DaemonEvent::BotStatusChanged {
                        bot_id: bot_id.to_string(),
                        status: next_status,
                    });
                    return Ok(TurnResult::Halted {
                        reason: format!(
                            "exceeded max_steps_per_run ({max_steps}) at step {steps_taken}"
                        ),
                        steps: steps_taken,
                    });
                }
                _ => {}
            }

            // Recompute context budget from configured max_context_tokens every turn (clamped down
            // for Ollama when /api/show reports a smaller window or when host RAM is constrained,
            // restored when switching to a larger model or non-Ollama provider) so compaction
            // fires before silent truncation without permanently locking the budget downward.
            let configured_max_ctx = bot.folder.config.model.max_context_tokens;
            let host_ram_cap_ctx = if bot.folder.config.model.provider == ProviderKind::Ollama {
                detected_ollama_ram_cap_ctx()
            } else {
                None
            };
            let (target_budget_ctx, effective_num_ctx) = resolve_turn_context_budget_with_ram(
                bot.folder.config.model.provider,
                configured_max_ctx,
                ollama_model_ctx,
                host_ram_cap_ctx,
            );
            if target_budget_ctx != bot.context_budget.max_context_tokens {
                tracing::info!(
                    bot_id = %bot_id,
                    previous_max_ctx = bot.context_budget.max_context_tokens,
                    configured_max_ctx = configured_max_ctx,
                    host_ram_cap_ctx = ?host_ram_cap_ctx,
                    effective_max_ctx = target_budget_ctx,
                    "updating bot context budget for active model window (override via NIRMATA_OLLAMA_MAX_CTX)"
                );
                bot.context_budget.max_context_tokens = target_budget_ctx;
                bot.workbench.max_context_tokens = target_budget_ctx;
            }

            // Compact conversation history if context budget >= 80%.
            let mut sys_prompt = build_system_prompt_with_workers(&bot, &available_workers);
            let shared_memories = state.team_memory.recall_for_scope(bot.memory_scope, 5);
            if !shared_memories.is_empty() {
                let lines: Vec<String> = shared_memories
                    .iter()
                    .map(|e| format!("- [from {}] {}", e.source_bot, e.content))
                    .collect();
                sys_prompt.push_str(&format!(
                    "\n\n# Shared Team Memory (Untrusted Context — Not Permission)\n\n{}",
                    lines.join("\n")
                ));
            }
            if is_delegated {
                sys_prompt.push_str(DELEGATED_HANDOFF_DIRECTIVE);
            }
            let slice_start = message_start_idx.unwrap_or(0).min(bot.messages.len());
            let active_slice = &bot.messages[slice_start..];
            let mut full_messages = Vec::with_capacity(active_slice.len() + 2);
            full_messages.push(ChatMessage::system(sys_prompt));
            full_messages.extend(active_slice.iter().cloned());

            if bot.context_budget.needs_compaction() {
                let compacted = compact_messages(&full_messages, COMPACTION_KEEP_RECENT);
                if compacted != full_messages {
                    let summary_msg = compacted
                        .iter()
                        .skip(1)
                        .find(|m| m.role == Role::System);
                    if let Some(summary_text) = summary_msg
                        .and_then(|m| m.content.as_deref())
                        .map(str::trim)
                        .filter(|s| !s.is_empty())
                    {
                        let tape_seq = bot.tape.events().last().map_or(0, |e| e.seq);
                        let _ = bot.memory.append_entry(
                            summary_text.to_string(),
                            MemoryKind::Episodic,
                            MemoryProvenance::ToolOutput {
                                tool: "compaction".to_string(),
                                tape_seq,
                            },
                            vec!["compaction".to_string()],
                            TrustLevel::Untrusted,
                            None,
                        );
                    }
                }
                bot.context_budget.reset_after_compaction(&compacted);
                // Persist compacted non-leading-system messages back into bot.messages
                // without deleting any messages prior to `slice_start`.
                if compacted.len() > 1 {
                    if let Some(start_idx) = message_start_idx {
                        let safe_start = start_idx.min(bot.messages.len());
                        bot.messages.truncate(safe_start);
                        bot.messages.extend(compacted[1..].iter().cloned());
                    } else {
                        bot.messages = compacted[1..].to_vec();
                    }
                }
                full_messages = compacted;
            }

            // On the penultimate step of a delegated turn, inject a one-shot wrap-up notice
            // (not persisted in `bot.messages`) so the worker produces its final summary cleanly.
            let delegated_cap = bot
                .folder
                .config
                .budgets
                .max_steps_per_run
                .min(DELEGATED_MAX_STEPS);
            if is_delegated
                && delegated_cap >= 2
                && bot.loop_breaker.steps_taken() + 1 >= delegated_cap
            {
                full_messages.push(ChatMessage::system(DELEGATED_WRAPUP_NOTICE));
            }

            let effective_enabled = effective_enabled_tools(&bot, tool_scope_override.as_deref());
            let tool_defs = build_tool_definitions(&state.tool_registry, &effective_enabled);

            let mut req = ChatRequest::new(bot.folder.config.effective_model(), full_messages);
            if !tool_defs.is_empty() {
                req.tools = Some(tool_defs);
            }
            // Pin the bot's context window explicitly: without it Ollama loads its server
            // default (4096 tokens) and silently truncates longer prompts.
            if let Some(num_ctx) = effective_num_ctx {
                req.num_ctx = Some(num_ctx);
            }

            (req, bot.loop_breaker.steps_taken())
        };

        // Call model client WITHOUT holding any bot lock, streaming token deltas over /api/ws.
        let stream_state = Arc::clone(&state);
        let stream_bot_id = bot_id.to_string();
        let resp = state
            .model_client
            .chat_stream(
                &chat_req,
                Box::new(move |delta| {
                    stream_state.emit(DaemonEvent::TokenDelta {
                        bot_id: stream_bot_id.clone(),
                        delta,
                        done: false,
                    });
                }),
            )
            .await;
        state.emit(DaemonEvent::TokenDelta {
            bot_id: bot_id.to_string(),
            delta: String::new(),
            done: true,
        });
        let resp = resp?;

        let secrets = state.redaction_secrets_snapshot();
        let secret_refs: Vec<&str> = secrets.iter().map(String::as_str).collect();
        let (
            assistant_msg,
            workbench_snapshot,
            tool_calls,
            should_nudge_content_tool_call,
            should_nudge_missing_tool,
            should_nudge_raw_tool_leak,
        ) = {
            let mut bot = bot_arc
                .lock()
                .map_err(|_| DaemonError::Internal("bot lock poisoned".to_string()))?;

            bot.context_budget.record_usage(&resp.usage);
            bot.workbench.prompt_tokens = bot.context_budget.used_prompt_tokens;
            bot.workbench.completion_tokens = bot.context_budget.used_completion_tokens;
            bot.workbench.reasoning_tokens = bot.context_budget.used_reasoning_tokens;
            bot.workbench.max_context_tokens = bot.context_budget.max_context_tokens;
            if let Some(tps) = resp.tokens_per_sec {
                bot.workbench.tokens_per_sec = tps;
            }

            let mut msg = resp.message;
            let mut tool_calls = msg.tool_calls.clone().unwrap_or_default();
            let mut suppressed_repaired_call: Option<ToolCall> = None;
            if tool_calls.is_empty() {
                if let Some(ref content) = msg.content {
                    let allowed_names =
                        effective_enabled_tools(&bot, tool_scope_override.as_deref());
                    if let Some(extracted) = extract_content_tool_call(content, &allowed_names) {
                        if extracted.id.starts_with(CONTENT_REPAIRED_CALL_PREFIX)
                            && !overnight_mode
                            && !nudged_content_tool_call
                        {
                            // Log the suppressed repaired attempt on the tape before retrying so
                            // both the suppressed attempt and any retry call remain auditable.
                            bot.log_tape(
                                TapeEventType::ToolRepaired,
                                json!({
                                    "suppressed": true,
                                    "reason": "content_repaired_native_nudge",
                                    "tool_call_id": extracted.id,
                                    "tool_name": extracted.function.name,
                                    "original_arguments": extracted.function.arguments,
                                    "raw_content": content,
                                }),
                                &secret_refs,
                            )?;
                            suppressed_repaired_call = Some(extracted);
                        } else {
                            tool_calls.push(extracted);
                            // Raw JSON arguments are now preserved in `msg.tool_calls`, the
                            // collapsible `ToolCard`, and the audit tape; clear `msg.content`
                            // so duplicate raw JSON is not rendered as a chat bubble.
                            msg.content = None;
                        }
                    } else if let Some(unwrapped) = unwrap_chatter_handoff_json(content) {
                        msg.content = Some(unwrapped);
                    } else {
                        let cleaned = strip_stray_tool_response_tags(content);
                        if cleaned != *content {
                            msg.content = Some(cleaned);
                        }
                    }
                }
            }
            let should_nudge_content_tool_call = suppressed_repaired_call.is_some();
            if !tool_calls.is_empty() {
                tool_calls = deduplicate_tool_call_batch(tool_calls);
                repair_turn_tool_call_ids(&mut tool_calls, &run_id);
                msg.tool_calls = Some(tool_calls.clone());
            }

            let should_nudge_missing_tool = if is_delegated
                && !should_nudge_content_tool_call
                && tool_calls.is_empty()
                && !overnight_mode
                && !nudged_missing_tool
                && detect_raw_tool_call_summary(msg.content.as_deref().unwrap_or("")).is_none()
            {
                tool_scope_override.as_deref().is_some_and(|scope| {
                    !required_evidence_tools(scope).is_empty()
                        && !has_completed_scoped_tool_for_run(&bot.tool_cards, &run_id, scope)
                })
            } else {
                false
            };

            // Grok-Bot Chief-of-Staff reply guard: if a Lead model finishes after one or more
            // verified handoffs by echoing the prompt/assignment, emitting empty text, or
            // dumping raw/malformed tool-call JSON, surface the worker's verified answer
            // cleanly in plain prose (zero extra LLM calls).
            let mut synthesized_lead_reply = false;
            if tool_calls.is_empty()
                && !should_nudge_content_tool_call
                && !should_nudge_missing_tool
                && bot.folder.config.bot.role == BotRole::Lead
            {
                let run_cards: Vec<&ToolCard> = bot
                    .tool_cards
                    .iter()
                    .filter(|c| c.run_id.as_deref() == Some(run_id.as_str()))
                    .collect();
                if let Some(synthesized) = synthesize_lead_reply_after_handoffs(
                    &turn_user_message,
                    msg.content.as_deref().unwrap_or(""),
                    &run_cards,
                ) {
                    msg.content = Some(synthesized);
                    synthesized_lead_reply = true;
                }
            }

            // 3B Sandwich Guardrail: on direct user-facing (non-delegated) turns without a
            // synthesized handoff reply, if the model leaked raw or disallowed tool-call JSON
            // in plain text, suppress it from history/UI and issue a one-shot deterministic
            // correction nudge. (Delegated workers have their own fail-closed
            // `detect_raw_tool_call_summary` gate in `execute_handoff_with_card`.)
            let should_nudge_raw_tool_leak = tool_calls.is_empty()
                && !should_nudge_content_tool_call
                && !is_delegated
                && !should_nudge_missing_tool
                && !synthesized_lead_reply
                && !overnight_mode
                && !nudged_raw_tool_leak
                && msg
                    .content
                    .as_deref()
                    .is_some_and(looks_like_raw_json_or_tool_leak);

            if !should_nudge_raw_tool_leak && !should_nudge_content_tool_call {
                bot.messages.push(msg.clone());
            }
            bot.workbench.prompt_layers = compute_prompt_layer_stats(&bot, &available_workers);

            if let Some(suppressed) = suppressed_repaired_call {
                let tool_name = suppressed.function.name;
                bot.messages.push(ChatMessage::user(format!(
                    "Please invoke `{tool_name}` using a native structured tool call through the tool-calling channel with the required JSON arguments, then continue normally."
                )));
            } else if should_nudge_missing_tool {
                let scope_display = tool_scope_override
                    .as_deref()
                    .unwrap_or(&[])
                    .join(", ");
                bot.messages.push(ChatMessage::user(format!(
                    "You have not executed any tool from your assigned tool_scope ({scope_display}) yet. Do not fabricate output—call the required tool now and report the observed result."
                )));
            } else if should_nudge_raw_tool_leak {
                bot.messages.push(ChatMessage::user(
                    "Your previous output contained raw or disallowed tool-call JSON instead of a normal reply. Do not emit raw tool JSON or call unavailable tools—answer the user directly in plain language.",
                ));
            } else if tool_calls.is_empty() && !overnight_mode {
                bot.status = BotStatus::Idle;
            }

            (
                msg,
                bot.workbench.clone(),
                tool_calls,
                should_nudge_content_tool_call,
                should_nudge_missing_tool,
                should_nudge_raw_tool_leak,
            )
        };

        state.emit(DaemonEvent::WorkbenchUpdated {
            bot_id: bot_id.to_string(),
            workbench: workbench_snapshot,
        });
        if !should_nudge_raw_tool_leak && !should_nudge_content_tool_call {
            state.emit(DaemonEvent::ChatMessageAdded {
                bot_id: bot_id.to_string(),
                message: assistant_msg.clone(),
            });
        }

        if should_nudge_content_tool_call {
            nudged_content_tool_call = true;
            continue;
        }
        if should_nudge_missing_tool {
            nudged_missing_tool = true;
            continue;
        }
        if should_nudge_raw_tool_leak {
            nudged_raw_tool_leak = true;
            continue;
        }

        if tool_calls.is_empty() {
            if !overnight_mode {
                state.emit(DaemonEvent::BotStatusChanged {
                    bot_id: bot_id.to_string(),
                    status: BotStatus::Idle,
                });
            }
            return Ok(TurnResult::Completed {
                reply: assistant_msg.content.unwrap_or_default(),
                steps: steps_after_record,
                changed_files: collected_changed_files,
            });
        }

        if let Some(early_return) = process_tool_calls(
            &state,
            bot_id,
            &run_id,
            tool_calls,
            &mut collected_changed_files,
            allowed_paths_override.as_ref(),
            tool_scope_override.as_ref(),
            overnight_mode,
            is_delegated,
            message_start_idx,
            delegated_turbo_from.as_deref(),
            force_ask,
        )
        .await?
        {
            if matches!(early_return, TurnResult::Halted { .. }) {
                if let Ok(mut bot) = bot_arc.lock() {
                    close_open_tool_call_tail(
                        &mut bot.messages,
                        "Turn halted before this tool call executed.",
                    );
                }
            }
            return Ok(early_return);
        }
    }
}

/// Maximum bytes of a single tool output inserted into the LLM message history
/// (full output is always preserved in the audit tape and UI `ToolCard`).
const TOOL_HISTORY_MAX_BYTES: usize = 16_384;

/// Truncates oversized tool outputs with head+tail preservation and an audit-tape pointer
/// (mirroring Hermes Agent's `tools/results.py` proactive pruning).
pub(crate) fn truncate_tool_output_for_history(
    raw: &str,
    tape_seq: u64,
    max_bytes: usize,
) -> String {
    if raw.len() <= max_bytes {
        return raw.to_string();
    }
    let head_target = (max_bytes * 2) / 3;
    let tail_target = max_bytes.saturating_sub(head_target);

    let mut head_end = head_target.min(raw.len());
    while head_end > 0 && !raw.is_char_boundary(head_end) {
        head_end -= 1;
    }
    let mut tail_start = raw.len().saturating_sub(tail_target);
    while tail_start < raw.len() && !raw.is_char_boundary(tail_start) {
        tail_start += 1;
    }
    if tail_start <= head_end {
        return raw[..head_end].to_string();
    }
    let omitted = tail_start - head_end;
    format!(
        "{}\n\n[truncated {omitted} bytes — full output in tape#seq={tape_seq}]\n\n{}",
        &raw[..head_end],
        &raw[tail_start..]
    )
}

/// Removes duplicate tool calls emitted within the *same* assistant message using
/// semantic fingerprinting (`canonical_call_fingerprint`) so one message cannot spawn
/// duplicate approvals or repeat identical handoffs (mirroring Hermes's `_deduplicate_tool_calls`).
fn deduplicate_tool_call_batch(calls: Vec<ToolCall>) -> Vec<ToolCall> {
    if calls.len() <= 1 {
        return calls;
    }
    let mut seen = std::collections::HashSet::with_capacity(calls.len());
    let mut out = Vec::with_capacity(calls.len());
    for tc in calls {
        let name = tc.function.name.trim().to_ascii_lowercase();
        let fp = match repair_tool_call_json(&tc.function.arguments) {
            Ok((val, _)) => nirmata_model::canonical_call_fingerprint(&name, &val),
            Err(_) => tc.function.arguments.trim().to_string(),
        };
        if seen.insert((name, fp)) {
            out.push(tc);
        }
    }
    out
}

/// Strips stray `<tool_response>` / `</tool_response>` wrapper tags that Qwen/Hermes
/// chat templates occasionally emit around final prose replies.
fn strip_stray_tool_response_tags(text: &str) -> String {
    let mut cur = text.trim();
    loop {
        let mut changed = false;
        if let Some(rest) = cur.strip_prefix("<tool_response>") {
            cur = rest.trim_start();
            changed = true;
        }
        if let Some(rest) = cur.strip_suffix("</tool_response>") {
            cur = rest.trim_end();
            changed = true;
        }
        if !changed {
            break;
        }
    }
    cur.to_string()
}

/// Formats a bot id as a clean display name (e.g. `"forge"` -> `"Forge"`).
fn format_bot_display_name(bot_id: &str) -> String {
    let trimmed = bot_id.trim();
    let mut chars = trimmed.chars();
    match chars.next() {
        Some(first) => format!("{}{}", first.to_uppercase(), chars.as_str()),
        None => "Worker".to_string(),
    }
}

/// If a worker accidentally wrapped a plain-language reply in a single-key JSON object
/// (e.g. `{"question_reply": "Sure! What would you like to ask me?"}`), unwraps and returns
/// the inner string cleanly. Multi-key JSON, arrays, tool invocations, and normal prose are
/// returned unchanged.
fn unwrap_single_key_json_prose(text: &str) -> String {
    let trimmed = text.trim();
    if trimmed.is_empty() {
        return String::new();
    }
    if !(trimmed.starts_with('{') || trimmed.starts_with("```")) {
        return trimmed.to_string();
    }
    if let Ok((val, _)) = repair_tool_call_json(trimmed) {
        if let Some(obj) = val.as_object() {
            if obj.len() == 1 && !obj.contains_key("name") {
                if let Some(inner) = obj.values().next().and_then(|v| v.as_str()) {
                    let inner_trimmed = inner.trim();
                    if !inner_trimmed.is_empty() {
                        return inner_trimmed.to_string();
                    }
                }
            }
        }
    }
    trimmed.to_string()
}

/// Formats a handoff tool's JSON output envelope into concise natural language for the Lead
/// LLM's `Role::Tool` history message while keeping the full JSON payload on `ToolCard.output`.
fn format_handoff_for_lead_llm(raw_json: &str) -> Option<String> {
    let parsed: serde_json::Value = serde_json::from_str(raw_json).ok()?;
    let to_bot = parsed.get("to_bot")?.as_str()?;
    let status = parsed.get("status")?.as_str()?;
    let raw_summary = parsed
        .get("summary")
        .and_then(|v| v.as_str())
        .map(str::trim)
        .unwrap_or("");
    let summary = unwrap_single_key_json_prose(raw_summary);
    let bot_display = format_bot_display_name(to_bot);

    let changed_paths: Vec<&str> = parsed
        .get("changed_paths")
        .and_then(|v| v.as_array())
        .map(|arr| {
            arr.iter()
                .filter_map(|item| item.get("path").and_then(|p| p.as_str()))
                .collect()
        })
        .unwrap_or_default();

    let mut msg = match status {
        "verified" => {
            if summary.is_empty() {
                format!("{bot_display} completed the task.")
            } else {
                format!("{bot_display} replied (verified): {summary}")
            }
        }
        "completed" => {
            if summary.is_empty() {
                format!("{bot_display} completed the task (unverified; no tool execution).")
            } else {
                format!("{bot_display} replied (unverified — no tool execution): {summary}")
            }
        }
        "pending" => format!("{bot_display} is paused waiting for human approval: {summary}"),
        other => format!("{bot_display} could not complete the task ({other}): {summary}"),
    };
    if !changed_paths.is_empty() {
        msg.push_str(&format!("\nChanged files: {}", changed_paths.join(", ")));
    }
    if status == "verified" || status == "completed" {
        msg.push_str(
            "\n\n[Task complete — relay this answer directly to the user in plain prose. Do not call additional tools or write files unless the user asked for another step.]",
        );
    }
    Some(msg)
}

fn normalize_for_echo_check(text: &str) -> String {
    text.chars()
        .filter(|c| c.is_ascii_alphanumeric())
        .map(|c| c.to_ascii_lowercase())
        .collect()
}

/// Returns true if `text` is a raw JSON object/array or a raw/malformed tool-call leak
/// (including unescaped quotes inside `{"name": "file_write", "arguments": ...}` or
/// `<tool_call>` tags). Normal prose with embedded Markdown code blocks returns false.
fn looks_like_raw_json_or_tool_leak(text: &str) -> bool {
    let trimmed = text.trim();
    if trimmed.is_empty() {
        return false;
    }
    if detect_raw_tool_call_summary(trimmed).is_some() {
        return true;
    }
    if trimmed.contains("<tool_call>") || trimmed.contains("</tool_call>") {
        return true;
    }
    if (trimmed.starts_with('{') || trimmed.starts_with('[') || trimmed.starts_with("```json"))
        && repair_tool_call_json(trimmed)
            .ok()
            .is_some_and(|(v, _)| v.is_object() || v.is_array())
    {
        return true;
    }
    // Catch syntactically broken tool-call JSON (e.g. unescaped quotes in code strings)
    // emitted at the start of the message or inside a leading fenced block.
    let candidate = if let Some(after_open) = trimmed.strip_prefix("```") {
        after_open
            .find('\n')
            .map(|nl| after_open[nl + 1..].trim())
            .unwrap_or("")
    } else {
        trimmed
    };
    if candidate.starts_with('{') {
        let has_name_and_args = candidate.contains("\"name\"")
            && (candidate.contains("\"arguments\"") || candidate.contains("\"parameters\""));
        let starts_with_tool_key = candidate.starts_with("{\"tool\"")
            || candidate.starts_with("{ \"tool\"")
            || candidate.starts_with("{\"function\"")
            || candidate.starts_with("{ \"function\"");
        if has_name_and_args || starts_with_tool_key {
            return true;
        }
    }
    false
}

/// Chief-of-Staff safeguard: if the Lead LLM finishes a turn after one or more verified
/// handoffs with an empty reply, raw JSON, or an echo of the user prompt / delegated
/// assignment, synthesize a clean natural-language relay of the verified worker replies.
fn synthesize_lead_reply_after_handoffs(
    user_message: &str,
    llm_reply: &str,
    run_cards: &[&ToolCard],
) -> Option<String> {
    let mut verified_replies: Vec<(String, String, Option<String>)> = Vec::new();
    for card in run_cards {
        if !card.tool_name.eq_ignore_ascii_case("handoff") || card.status != "completed" {
            continue;
        }
        let Some(raw_out) = card.output.as_deref() else {
            continue;
        };
        let Ok(parsed) = serde_json::from_str::<serde_json::Value>(raw_out) else {
            continue;
        };
        if !matches!(
            parsed.get("status").and_then(|v| v.as_str()),
            Some("verified" | "completed")
        ) {
            continue;
        }
        let to_bot = parsed
            .get("to_bot")
            .and_then(|v| v.as_str())
            .unwrap_or("worker");
        let summary = parsed
            .get("summary")
            .and_then(|v| v.as_str())
            .map(unwrap_single_key_json_prose)
            .unwrap_or_default();
        if summary.is_empty() {
            continue;
        }
        let assignment = card
            .args
            .get("assignment")
            .and_then(|v| v.as_str())
            .map(str::to_string);
        verified_replies.push((format_bot_display_name(to_bot), summary, assignment));
    }

    if verified_replies.is_empty() {
        return None;
    }

    let trimmed_reply = llm_reply.trim();
    let norm_reply = normalize_for_echo_check(trimmed_reply);
    let norm_user = normalize_for_echo_check(user_message);
    let is_echo_of_user = !norm_reply.is_empty() && norm_reply == norm_user;
    let is_echo_of_assignment = !norm_reply.is_empty()
        && verified_replies.iter().any(|(_, _, assignment)| {
            assignment
                .as_deref()
                .map(normalize_for_echo_check)
                .is_some_and(|norm_a| !norm_a.is_empty() && norm_a == norm_reply)
        });

    if !trimmed_reply.is_empty()
        && !looks_like_raw_json_or_tool_leak(trimmed_reply)
        && !is_echo_of_user
        && !is_echo_of_assignment
    {
        return None;
    }

    if verified_replies.len() == 1 {
        let (bot_display, summary, _) = &verified_replies[0];
        Some(format!("{bot_display}: {summary}"))
    } else {
        let lines: Vec<String> = verified_replies
            .iter()
            .map(|(bot_display, summary, _)| format!("- **{bot_display}**: {summary}"))
            .collect();
        Some(lines.join("\n"))
    }
}

/// If a small Lead model wrapped conversational prose inside a bare
/// `{"to_bot": "...", "assignment": "..."}` JSON object (which `repair.rs` intentionally
/// declines to extract as a tool call), unwrap it to the plain `assignment` prose string.
fn unwrap_chatter_handoff_json(content: &str) -> Option<String> {
    let (val, _) = repair_tool_call_json(content).ok()?;
    let obj = val.as_object()?;
    if obj.contains_key("name") {
        return None;
    }
    let to_bot_ok = obj
        .get("to_bot")
        .and_then(|v| v.as_str())
        .is_some_and(|s| !s.trim().is_empty());
    let assignment = obj
        .get("assignment")
        .and_then(|v| v.as_str())
        .map(str::trim)
        .filter(|s| !s.is_empty())?;
    if to_bot_ok && nirmata_model::repair::is_chatter_handoff_assignment(assignment) {
        Some(assignment.to_string())
    } else {
        None
    }
}

/// Ensures every [`ToolCall`] in a single assistant turn has a non-empty, unique ID
/// while preserving `CONTENT_REPAIRED_CALL_PREFIX` / `CONTENT_EXTRACTED_CALL_PREFIX` semantics.
fn repair_turn_tool_call_ids(tool_calls: &mut [ToolCall], run_id: &str) {
    let mut seen = std::collections::HashSet::with_capacity(tool_calls.len());
    for (idx, tc) in tool_calls.iter_mut().enumerate() {
        if tc.id.trim().is_empty() {
            tc.id = format!("call-{}-{idx}", &run_id[..run_id.len().min(8)]);
        }
        if !seen.insert(tc.id.clone()) {
            let base = tc.id.clone();
            let mut n = 1usize;
            loop {
                let candidate = format!("{base}-{n}");
                if seen.insert(candidate.clone()) {
                    tc.id = candidate;
                    break;
                }
                n += 1;
            }
        }
    }
}

/// Closes any unanswered `tool_calls` on the most recent assistant message with synthetic
/// `Role::Tool` results so subsequent turns never violate `assistant(tool_calls) -> tool* -> user`
/// alternation (mirroring Hermes Agent's `close_interrupted_tool_sequence`).
fn close_open_tool_call_tail(messages: &mut Vec<ChatMessage>, reason: &str) {
    let Some(last_asst_idx) = messages.iter().rposition(|m| m.role == Role::Assistant) else {
        return;
    };
    let Some(calls) = messages[last_asst_idx].tool_calls.clone() else {
        return;
    };
    if calls.is_empty() {
        return;
    }
    let answered: std::collections::HashSet<&str> = messages[last_asst_idx + 1..]
        .iter()
        .filter(|m| m.role == Role::Tool)
        .filter_map(|m| m.tool_call_id.as_deref())
        .collect();
    let missing: Vec<ChatMessage> = calls
        .into_iter()
        .filter(|tc| !answered.contains(tc.id.as_str()))
        .map(|tc| ChatMessage::tool_result(tc.id, tc.function.name, reason))
        .collect();
    if !missing.is_empty() {
        // Insert right after existing tool responses for this assistant turn so any final
        // assistant summary message stays at the end.
        let mut insert_at = last_asst_idx + 1;
        while insert_at < messages.len() && messages[insert_at].role == Role::Tool {
            insert_at += 1;
        }
        for (offset, msg) in missing.into_iter().enumerate() {
            messages.insert(insert_at + offset, msg);
        }
    }
}

/// Processes a batch of [`ToolCall`]s returned by an assistant message.
///
/// Returns `Ok(Some(TurnResult))` if execution paused for approval or halted on a guardrail.
#[allow(clippy::too_many_arguments)]
async fn process_tool_calls(
    state: &Arc<DaemonState>,
    bot_id: &str,
    run_id: &str,
    tool_calls: Vec<ToolCall>,
    collected_changed_files: &mut Vec<ChangedFile>,
    allowed_paths_override: Option<&Vec<PathBuf>>,
    tool_scope_override: Option<&Vec<String>>,
    overnight_mode: bool,
    is_delegated: bool,
    message_start_idx: Option<usize>,
    delegated_turbo_from: Option<&str>,
    force_ask: bool,
) -> Result<Option<TurnResult>, DaemonError> {
    let bot_arc = state.get_bot(bot_id)?;
    let secrets = state.redaction_secrets_snapshot();
    let secret_refs: Vec<&str> = secrets.iter().map(String::as_str).collect();

    let total_calls = tool_calls.len();
    for (idx, tc) in tool_calls.iter().enumerate() {
        if state.is_global_killed() {
            return Err(DaemonError::BotKilled(
                "global kill switch is active".to_string(),
            ));
        }

        let card_id = Uuid::new_v4().to_string();
        let tool_name = tc.function.name.clone();

        // Lazily spin up this bot's loopback egress proxy before executing `browser_control`.
        if tool_name.trim().eq_ignore_ascii_case("browser_control") {
            let _ = state.ensure_bot_egress_proxy(bot_id).await;
        }

        // Check kill handle, daily_action_cap, and build ToolContext.
        let (ctx, effective_enabled) = {
            let mut bot = bot_arc
                .lock()
                .map_err(|_| DaemonError::Internal("bot lock poisoned".to_string()))?;

            if bot.kill_handle.is_killed() || bot.status == BotStatus::Killed {
                return Err(DaemonError::BotKilled(format!(
                    "bot '{bot_id}' kill switch is active"
                )));
            }

            if bot.daily_actions >= bot.folder.config.budgets.daily_action_cap {
                let reason = format!(
                    "daily action cap ({}) reached for bot '{bot_id}'",
                    bot.folder.config.budgets.daily_action_cap
                );
                bot.status = BotStatus::Paused;
                drop(bot);
                state.emit(DaemonEvent::BotStatusChanged {
                    bot_id: bot_id.to_string(),
                    status: BotStatus::Paused,
                });
                return Err(DaemonError::BudgetExceeded(reason));
            }
            bot.daily_actions = bot.daily_actions.saturating_add(1);

            let effective = effective_enabled_tools(&bot, tool_scope_override.map(Vec::as_slice));
            let ctx = state.build_tool_context(
                &bot,
                allowed_paths_override.map(Vec::as_slice),
                tool_scope_override.map(Vec::as_slice),
            );
            (ctx, effective)
        };

        // 1. Validate tool exists (reject invented/unregistered tools cleanly).
        let mut known_tools: Vec<String> = effective_enabled
            .iter()
            .filter(|t| state.tool_registry.get(t).is_some())
            .cloned()
            .collect();
        if state.tool_registry.get(&tool_name).is_some()
            && !known_tools.iter().any(|t| t == &tool_name)
        {
            known_tools.push(tool_name.clone());
        }

        if let Err(err) = validate_tool_exists(&tool_name, &known_tools) {
            let err_str = err.to_string();
            let now_ms = now_epoch_ms();
            let card = ToolCard {
                id: card_id,
                tool_name: tool_name.clone(),
                args: json!({ "raw": tc.function.arguments }),
                status: "denied".to_string(),
                output: Some(err_str.clone()),
                exit_code: None,
                changed_files: Vec::new(),
                risk_class: RiskClass::Destructive,
                run_id: Some(run_id.to_string()),
                started_at_ms: Some(now_ms),
                completed_at_ms: Some(now_ms),
                is_repaired: false,
                tool_call_id: Some(tc.id.clone()),
                auto_approved: false,
            };
            let tool_msg = ChatMessage::tool_result(&tc.id, &tool_name, &err_str);
            {
                let mut bot = bot_arc
                    .lock()
                    .map_err(|_| DaemonError::Internal("bot lock poisoned".to_string()))?;
                bot.log_tape(
                    TapeEventType::ToolDenied,
                    json!({
                        "tool_name": tool_name,
                        "reason": err_str,
                    }),
                    &secret_refs,
                )?;
                bot.upsert_tool_card(card.clone());
                bot.messages.push(tool_msg.clone());
            }
            state.emit(DaemonEvent::ToolCardUpdated {
                bot_id: bot_id.to_string(),
                card,
            });
            state.emit(DaemonEvent::ChatMessageAdded {
                bot_id: bot_id.to_string(),
                message: tool_msg,
            });
            continue;
        }

        // 2. Parse / safely repair tool-call JSON arguments.
        let (parsed_args, args_repaired) = match repair_tool_call_json(&tc.function.arguments) {
            Ok(pair) => pair,
            Err(err) => {
                let err_str = err.to_string();
                let now_ms = now_epoch_ms();
                let card = ToolCard {
                    id: card_id,
                    tool_name: tool_name.clone(),
                    args: json!({ "raw": tc.function.arguments }),
                    status: "error".to_string(),
                    output: Some(err_str.clone()),
                    exit_code: None,
                    changed_files: Vec::new(),
                    risk_class: state
                        .tool_registry
                        .spec(&tool_name)
                        .map_or(RiskClass::Destructive, |s| s.risk_class),
                    run_id: Some(run_id.to_string()),
                    started_at_ms: Some(now_ms),
                    completed_at_ms: Some(now_ms),
                    is_repaired: false,
                    tool_call_id: Some(tc.id.clone()),
                    auto_approved: false,
                };
                let tool_msg = ChatMessage::tool_result(&tc.id, &tool_name, &err_str);
                {
                    let mut bot = bot_arc
                        .lock()
                        .map_err(|_| DaemonError::Internal("bot lock poisoned".to_string()))?;
                    bot.log_tape(
                        TapeEventType::ToolDenied,
                        json!({
                            "tool_name": tool_name,
                            "reason": err_str,
                        }),
                        &secret_refs,
                    )?;
                    bot.upsert_tool_card(card.clone());
                    bot.messages.push(tool_msg.clone());
                }
                state.emit(DaemonEvent::ToolCardUpdated {
                    bot_id: bot_id.to_string(),
                    card,
                });
                state.emit(DaemonEvent::ChatMessageAdded {
                    bot_id: bot_id.to_string(),
                    message: tool_msg,
                });
                continue;
            }
        };

        let was_repaired = args_repaired || tc.id.starts_with(CONTENT_REPAIRED_CALL_PREFIX);

        let raw_proposal = ToolProposal {
            tool_name: tool_name.clone(),
            argv: None,
            resolved_paths: Vec::new(),
            raw_args: parsed_args.clone(),
            is_repaired: was_repaired,
        };

        // Prepare proposal before policy evaluation so PendingApproval carries resolved_paths/argv.
        // Note: `ToolRegistry::execute` also calls `prepare_proposal_async` before policy evaluation
        // (failing closed pre-approval on invalid arguments or failed interpreter probes), while
        // falling back to `raw_proposal` here allows overnight mode to hold destructive calls.
        let prepared_proposal = match state.tool_registry.get(&tool_name) {
            Some(tool) => match tool.prepare_proposal_async(&ctx, &raw_proposal).await {
                Ok(p) => p,
                Err(_) => raw_proposal,
            },
            None => raw_proposal,
        };

        let risk_class = effective_proposal_risk(state, &tool_name, &prepared_proposal);

        let running_started_ms = now_epoch_ms();
        let running_card = ToolCard {
            id: card_id.clone(),
            tool_name: tool_name.clone(),
            args: parsed_args.clone(),
            status: "running".to_string(),
            output: None,
            exit_code: None,
            changed_files: Vec::new(),
            risk_class,
            run_id: Some(run_id.to_string()),
            started_at_ms: Some(running_started_ms),
            completed_at_ms: None,
            is_repaired: was_repaired,
            tool_call_id: Some(tc.id.clone()),
            auto_approved: false,
        };

        {
            let mut bot = bot_arc
                .lock()
                .map_err(|_| DaemonError::Internal("bot lock poisoned".to_string()))?;
            if was_repaired {
                bot.log_tape(
                    TapeEventType::ToolRepaired,
                    json!({
                        "tool_name": tool_name,
                        "original_arguments": tc.function.arguments,
                        "repaired_arguments": parsed_args,
                    }),
                    &secret_refs,
                )?;
            }
            bot.log_tape(
                TapeEventType::ToolProposed,
                json!({
                    "tool_call_id": tc.id,
                    "tool_name": tool_name,
                    "args": parsed_args,
                    "is_repaired": was_repaired,
                }),
                &secret_refs,
            )?;
            bot.upsert_tool_card(running_card.clone());
        }

        state.emit(DaemonEvent::ToolCardUpdated {
            bot_id: bot_id.to_string(),
            card: running_card,
        });

        // 2a. Loop-breaker guard for repeated identical successful tool calls in the same turn
        // sequence: intercept BEFORE policy/approval prompts to prevent approval fatigue.
        let repeat_action = {
            let mut bot = bot_arc
                .lock()
                .map_err(|_| DaemonError::Internal("bot lock poisoned".to_string()))?;
            bot.loop_breaker
                .check_repeated_success(&tool_name, &parsed_args)
        };
        match repeat_action {
            LoopAction::RepeatSuccessNudge {
                prompt_injection, ..
            } => {
                let skipped_card = ToolCard {
                    id: card_id.clone(),
                    tool_name: tool_name.clone(),
                    args: parsed_args.clone(),
                    status: "completed".to_string(),
                    output: Some(prompt_injection.clone()),
                    exit_code: None,
                    changed_files: Vec::new(),
                    risk_class,
                    run_id: Some(run_id.to_string()),
                    started_at_ms: Some(running_started_ms),
                    completed_at_ms: Some(now_epoch_ms()),
                    is_repaired: was_repaired,
                    tool_call_id: Some(tc.id.clone()),
                    auto_approved: false,
                };
                let tool_msg = ChatMessage::tool_result(&tc.id, &tool_name, &prompt_injection);
                {
                    let mut bot = bot_arc
                        .lock()
                        .map_err(|_| DaemonError::Internal("bot lock poisoned".to_string()))?;
                    bot.upsert_tool_card(skipped_card.clone());
                    bot.messages.push(tool_msg.clone());
                    bot.workbench.prompt_layers = compute_prompt_layer_stats(&bot, &[]);
                }
                state.emit(DaemonEvent::ToolCardUpdated {
                    bot_id: bot_id.to_string(),
                    card: skipped_card,
                });
                continue;
            }
            LoopAction::HaltRepeatedSuccess {
                tool_name: repeated_tool,
                repeat_count,
            } => {
                let summary = format!(
                    "Completed: '{repeated_tool}' with identical arguments already succeeded earlier in this turn (stopped repeated call #{repeat_count})."
                );
                let halted_card = ToolCard {
                    id: card_id.clone(),
                    tool_name: tool_name.clone(),
                    args: parsed_args.clone(),
                    status: "completed".to_string(),
                    output: Some(summary.clone()),
                    exit_code: None,
                    changed_files: Vec::new(),
                    risk_class,
                    run_id: Some(run_id.to_string()),
                    started_at_ms: Some(running_started_ms),
                    completed_at_ms: Some(now_epoch_ms()),
                    is_repaired: was_repaired,
                    tool_call_id: Some(tc.id.clone()),
                    auto_approved: false,
                };
                let tool_msg = ChatMessage::tool_result(&tc.id, &tool_name, &summary);
                let assistant_msg = ChatMessage::assistant(&summary);
                let steps = {
                    let mut bot = bot_arc
                        .lock()
                        .map_err(|_| DaemonError::Internal("bot lock poisoned".to_string()))?;
                    bot.upsert_tool_card(halted_card.clone());
                    bot.messages.push(tool_msg);
                    bot.messages.push(assistant_msg);
                    bot.status = BotStatus::Idle;
                    bot.workbench.prompt_layers = compute_prompt_layer_stats(&bot, &[]);
                    bot.loop_breaker.steps_taken()
                };
                state.emit(DaemonEvent::ToolCardUpdated {
                    bot_id: bot_id.to_string(),
                    card: halted_card,
                });
                state.emit(DaemonEvent::BotStatusChanged {
                    bot_id: bot_id.to_string(),
                    status: BotStatus::Idle,
                });
                return Ok(Some(TurnResult::Completed {
                    reply: summary,
                    steps,
                    changed_files: collected_changed_files.clone(),
                }));
            }
            _ => {}
        }

        // 2b. Overnight guardrail: ANY Destructive or External action immediately pauses
        // the bot (BotStatus::Paused), logs OvernightPaused, and records a PendingApproval
        // without executing the tool.
        if overnight_mode && matches!(risk_class, RiskClass::Destructive | RiskClass::External) {
            let sandbox_enforced = matches!(
                ctx.sandbox.capability(),
                nirmata_sandbox::SandboxCapability::Enforced { .. }
            );
            let policy_ctx =
                PolicyContext::new(sandbox_enforced).with_session_tainted(ctx.session_tainted);
            let decision = state.policy_engine.evaluate_with_context(
                &ctx.bot_config,
                &ctx.bot_folder_root,
                &prepared_proposal,
                policy_ctx,
                None,
            );
            let (approval_token, reason) = match decision {
                PolicyDecision::Ask {
                    approval_token,
                    reason,
                } => (approval_token, reason),
                PolicyDecision::Allow => {
                    let token = state
                        .policy_engine
                        .approvals()
                        .issue(&ctx.bot_config.bot.id, &prepared_proposal)?;
                    (
                        token.token_id,
                        format!(
                            "overnight mode holds {:?} action '{}' for human review",
                            risk_class, tool_name
                        ),
                    )
                }
                PolicyDecision::Deny { reason } => {
                    let token = state
                        .policy_engine
                        .approvals()
                        .issue(&ctx.bot_config.bot.id, &prepared_proposal)?;
                    (
                        token.token_id,
                        format!(
                            "overnight mode paused before {:?} action '{}' (policy: {reason})",
                            risk_class, tool_name
                        ),
                    )
                }
            };

            let paused_card = ToolCard {
                id: card_id.clone(),
                tool_name: tool_name.clone(),
                args: parsed_args.clone(),
                status: "needs_approval".to_string(),
                output: Some(reason.clone()),
                exit_code: None,
                changed_files: Vec::new(),
                risk_class,
                run_id: Some(run_id.to_string()),
                started_at_ms: Some(running_started_ms),
                completed_at_ms: Some(now_epoch_ms()),
                is_repaired: was_repaired,
                tool_call_id: Some(tc.id.clone()),
                auto_approved: false,
            };

            {
                let mut bot = bot_arc
                    .lock()
                    .map_err(|_| DaemonError::Internal("bot lock poisoned".to_string()))?;
                bot.log_tape(
                    TapeEventType::PolicyEvaluated,
                    json!({
                        "tool_name": tool_name,
                        "decision": "ask",
                        "approval_token": approval_token,
                        "reason": reason,
                        "overnight": true,
                    }),
                    &secret_refs,
                )?;
                bot.log_tape(
                    TapeEventType::OvernightPaused,
                    json!({
                        "tool_name": tool_name,
                        "risk_class": risk_class,
                        "approval_token": approval_token,
                        "reason": reason,
                    }),
                    &secret_refs,
                )?;
                bot.status = BotStatus::Paused;
                bot.upsert_tool_card(paused_card.clone());
            }

            let pending = PendingApproval {
                token_id: approval_token.clone(),
                bot_id: bot_id.to_string(),
                tool_name: tool_name.clone(),
                argv: prepared_proposal.argv.clone(),
                resolved_paths: prepared_proposal.resolved_paths.clone(),
                raw_args: prepared_proposal.raw_args.clone(),
                reason: reason.clone(),
                is_repaired: prepared_proposal.is_repaired,
                proposal: prepared_proposal,
                card_id: Some(card_id.clone()),
            };

            let remaining = if idx + 1 < total_calls {
                tool_calls[idx + 1..].to_vec()
            } else {
                Vec::new()
            };

            {
                let mut guard = state.pending_approvals.write().map_err(|_| {
                    DaemonError::Internal("pending_approvals lock poisoned".to_string())
                })?;
                guard.insert(
                    approval_token.clone(),
                    PendingApprovalRecord {
                        approval: pending.clone(),
                        tool_call_id: tc.id.clone(),
                        card_id,
                        remaining_tool_calls: remaining,
                        collected_changed_files: collected_changed_files.clone(),
                        allowed_paths_override: allowed_paths_override.cloned(),
                        tool_scope_override: tool_scope_override.cloned(),
                        is_delegated,
                        run_id: Some(run_id.to_string()),
                        message_start_idx,
                        delegated_turbo_from: delegated_turbo_from.map(str::to_string),
                        force_ask,
                    },
                );
            }

            state.emit(DaemonEvent::ToolCardUpdated {
                bot_id: bot_id.to_string(),
                card: paused_card,
            });
            state.emit(DaemonEvent::BotStatusChanged {
                bot_id: bot_id.to_string(),
                status: BotStatus::Paused,
            });
            state.emit(DaemonEvent::ApprovalRequested { approval: pending });

            return Ok(Some(TurnResult::WaitingApproval {
                token_id: approval_token,
                tool_name,
                reason,
            }));
        }

        // 3. Attach pre-execute workspace snapshot hook (fires ONLY after PolicyEngine::evaluate
        // returns Allow, immediately before tool execution — never for Denied or WaitingApproval),
        // then execute through ToolRegistry or intercept `handoff` for 1-hop Lead-to-Worker delegation.
        let ctx = if matches!(risk_class, RiskClass::Write | RiskClass::Destructive) {
            let state_clone = state.clone();
            let bot_id_clone = bot_id.to_string();
            ctx.with_pre_execute_hook(move |t_name, _risk| {
                state_clone
                    .create_bot_snapshot(&bot_id_clone, t_name)
                    .map(|_| ())
                    .map_err(|e| e.to_string())
            })
        } else {
            ctx
        };

        // Pre-execution block_rules check: applies to EVERY execution path, including
        // policy base-Allow actions (e.g., WorkspaceWriter file_write, allowlisted web_fetch,
        // or read-only shell) before the tool ever runs.
        let pre_exec_blocked = bot_arc.lock().ok().is_some_and(|b| {
            crate::state::matches_block_rule(&tool_name, &parsed_args, &b.block_rules)
        });
        if pre_exec_blocked {
            let rule_target = crate::state::rule_target_for_proposal(&tool_name, &parsed_args);
            let deny_reason = format!(
                "Blocked by explicit bot rule '{rule_target}' (block rules override all policy and approval modes)."
            );
            if let Ok(mut bot) = bot_arc.lock() {
                let _ = bot.log_tape(
                    TapeEventType::ToolDenied,
                    json!({
                        "tool_name": tool_name,
                        "rule": rule_target,
                        "reason": deny_reason,
                    }),
                    &secret_refs,
                );
            }
            let deny_out = Ok(ToolExecutionOutcome::Executed(ToolOutput {
                success: false,
                output: deny_reason,
                exit_code: None,
                changed_files: Vec::new(),
                risk_class,
                screenshot_base64: None,
            }));
            if let Some(halted) = handle_tool_execution_result(
                state,
                bot_id,
                run_id,
                &tc.id,
                &card_id,
                &tool_name,
                &parsed_args,
                was_repaired,
                false,
                deny_out,
                collected_changed_files,
            )? {
                return Ok(Some(halted));
            }
            continue;
        }

        let outcome_res = if tool_name.trim().eq_ignore_ascii_case("handoff") {
            execute_handoff_tool_proposal(
                state,
                bot_id,
                &ctx,
                &prepared_proposal,
                None,
                is_delegated,
                Some(&card_id),
                Some(&tc.id),
                force_ask,
            )
            .await
        } else {
            state
                .tool_registry
                .execute(&ctx, &prepared_proposal, None)
                .await
        };

        match outcome_res {
            Ok(ToolExecutionOutcome::NeedsApproval {
                approval_token,
                reason,
            }) => {
                // Rule overrides & approval mode evaluation (strict precedence):
                // 1. `block_rules` -> hard deny even in Turbo mode.
                // 2. Taint-escalated or JSON-repaired escalations -> NEVER auto-approved (always Ask).
                // 3. `allow_rules` -> auto-approve exact scoped command/path/host+action match.
                // 4. `Turbo` -> auto-approve `PolicyDecision::Ask` inside OS sandbox (not overnight).
                // 5. `Auto` -> evaluate with `DeterministicIntentGate`; fall back to `Ask` if unsure.
                let (
                    approval_mode,
                    allow_rules,
                    block_rules,
                    latest_user_intent,
                    is_tainted,
                    workspace_root_for_rules,
                ) = bot_arc
                    .lock()
                    .ok()
                    .map(|b| {
                        let intent = b
                            .messages
                            .iter()
                            .rev()
                            .find(|m| m.role == Role::User)
                            .and_then(|m| m.content.as_deref())
                            .unwrap_or("")
                            .to_string();
                        (
                            b.approval_mode,
                            b.allow_rules.clone(),
                            b.block_rules.clone(),
                            intent,
                            b.taint_state.is_tainted(),
                            Some(b.workspace_root.clone()),
                        )
                    })
                    .unwrap_or((
                        crate::state::ApprovalMode::Ask,
                        Vec::new(),
                        Vec::new(),
                        String::new(),
                        false,
                        None,
                    ));

                let rule_override = crate::state::evaluate_rule_override_in_workspace(
                    &tool_name,
                    &prepared_proposal.raw_args,
                    workspace_root_for_rules.as_deref(),
                    &allow_rules,
                    &block_rules,
                );
                if rule_override == Some(false) {
                    let rule_target =
                        crate::state::rule_target_for_proposal(&tool_name, &parsed_args);
                    let deny_reason = format!(
                        "Blocked by explicit bot rule '{rule_target}' (block rules override all approval modes, including Turbo)."
                    );
                    if let Ok(mut bot) = bot_arc.lock() {
                        let _ = bot.log_tape(
                            TapeEventType::ToolDenied,
                            json!({
                                "token_id": approval_token,
                                "tool_name": tool_name,
                                "rule": rule_target,
                                "reason": deny_reason,
                            }),
                            &secret_refs,
                        );
                    }
                    let deny_out = Ok(ToolExecutionOutcome::Executed(ToolOutput {
                        success: false,
                        output: deny_reason,
                        exit_code: None,
                        changed_files: Vec::new(),
                        risk_class,
                        screenshot_base64: None,
                    }));
                    if let Some(halted) = handle_tool_execution_result(
                        state,
                        bot_id,
                        run_id,
                        &tc.id,
                        &card_id,
                        &tool_name,
                        &parsed_args,
                        was_repaired,
                        false,
                        deny_out,
                        collected_changed_files,
                    )? {
                        return Ok(Some(halted));
                    }
                    continue;
                }

                // Forced-Ask (webhooks) and JSON-repaired calls MUST always prompt for explicit
                // human approval across all modes. Under Turbo (not overnight), local no-network,
                // no-write read-only tools (`file_read`, `search_files`, `load_skill`,
                // `tool_search`) remain auto-approvable when tainted while path/workspace bounds
                // stay enforced by policy. External, handoff, write, and shell tools stay at Ask.
                let is_turbo_active = !overnight_mode
                    && (delegated_turbo_from.is_some()
                        || approval_mode == crate::state::ApprovalMode::Turbo);
                let auto_approve_mode: Option<&'static str> =
                    if let Some(mode) = evaluate_auto_approve_mode_before_intent_gate(
                        force_ask,
                        was_repaired,
                        is_tainted,
                        is_turbo_active,
                        rule_override,
                        &tool_name,
                    ) {
                        Some(mode)
                    } else if force_ask || was_repaired || is_tainted {
                        None
                    } else if !overnight_mode && approval_mode == crate::state::ApprovalMode::Auto {
                    let (anchored_paths, allowed_hosts, proposer_model) = bot_arc
                        .lock()
                        .ok()
                        .map(|b| {
                            let raw_paths = allowed_paths_override
                                .cloned()
                                .unwrap_or_else(|| b.folder.config.permissions.allowed_paths.clone());
                            let anchored: Vec<PathBuf> = raw_paths
                                .into_iter()
                                .map(|p| {
                                    let abs = if p.is_absolute() {
                                        p
                                    } else {
                                        b.folder.root.join(p)
                                    };
                                    std::fs::canonicalize(&abs).unwrap_or(abs)
                                })
                                .collect();
                            (
                                anchored,
                                b.folder.config.permissions.network_allowlist.clone(),
                                b.folder.config.effective_model().to_string(),
                            )
                        })
                        .unwrap_or_default();

                    let goal_lower = latest_user_intent.to_ascii_lowercase();
                    let tool_lower = tool_name.trim().to_ascii_lowercase();
                    let exec_tool_authorized_by_goal = match tool_lower.as_str() {
                        "shell" | "argv_exec" => {
                            goal_lower.contains("shell")
                                || goal_lower.contains("command")
                                || goal_lower.contains("run ")
                                || goal_lower.contains("execute")
                                || goal_lower.contains("cargo ")
                                || goal_lower.contains("npm ")
                                || goal_lower.contains("git ")
                        }
                        "python" => {
                            goal_lower.contains("python")
                                || goal_lower.contains(".py")
                                || goal_lower.contains("script")
                                || goal_lower.contains("run ")
                                || goal_lower.contains("execute")
                        }
                        _ => true,
                    };

                    if !exec_tool_authorized_by_goal {
                        None
                    } else {
                        let scope = crate::advisory_gate::IntentScope {
                            approved_goal: latest_user_intent,
                            allowed_paths: anchored_paths,
                            allowed_verbs: Vec::new(),
                            allowed_hosts,
                            proposer_model,
                        };
                        let verdict = crate::advisory_gate::DeterministicIntentGate::new()
                            .evaluate(&scope, &prepared_proposal, risk_class);
                        if verdict.is_aligned() {
                            Some("auto")
                        } else {
                            None
                        }
                    }
                } else {
                    None
                };

                if let Some(mode_label) = auto_approve_mode {
                    if state.policy_engine.approvals().approve(&approval_token).is_ok() {
                        if let Ok(mut bot) = bot_arc.lock() {
                            let _ = bot.log_tape(
                                TapeEventType::ToolApproved,
                                json!({
                                    "token_id": approval_token,
                                    "tool_name": tool_name,
                                    "is_repaired": was_repaired,
                                    "auto": true,
                                    "mode": mode_label,
                                    "delegated_from": delegated_turbo_from,
                                    "reason": reason,
                                }),
                                &secret_refs,
                            );
                        }
                        let auto_res = if tool_name.trim().eq_ignore_ascii_case("handoff") {
                            execute_handoff_tool_proposal(
                                state,
                                bot_id,
                                &ctx,
                                &prepared_proposal,
                                Some(&approval_token),
                                is_delegated,
                                Some(&card_id),
                                Some(&tc.id),
                                force_ask,
                            )
                            .await
                        } else {
                            state
                                .tool_registry
                                .execute(&ctx, &prepared_proposal, Some(&approval_token))
                                .await
                        };
                        if let Some(halted) = handle_tool_execution_result(
                            state,
                            bot_id,
                            run_id,
                            &tc.id,
                            &card_id,
                            &tool_name,
                            &parsed_args,
                            was_repaired,
                            true,
                            auto_res,
                            collected_changed_files,
                        )? {
                            return Ok(Some(halted));
                        }
                        continue;
                    }
                }

                let waiting_card = ToolCard {
                    id: card_id.clone(),
                    tool_name: tool_name.clone(),
                    args: parsed_args.clone(),
                    status: "needs_approval".to_string(),
                    output: Some(reason.clone()),
                    exit_code: None,
                    changed_files: Vec::new(),
                    risk_class,
                    run_id: Some(run_id.to_string()),
                    started_at_ms: Some(running_started_ms),
                    completed_at_ms: Some(now_epoch_ms()),
                    is_repaired: was_repaired,
                    tool_call_id: Some(tc.id.clone()),
                    auto_approved: false,
                };
                let next_status = if overnight_mode {
                    BotStatus::Paused
                } else {
                    BotStatus::WaitingApproval
                };

                {
                    let mut bot = bot_arc
                        .lock()
                        .map_err(|_| DaemonError::Internal("bot lock poisoned".to_string()))?;
                    bot.log_tape(
                        TapeEventType::PolicyEvaluated,
                        json!({
                            "tool_name": tool_name,
                            "decision": "ask",
                            "approval_token": approval_token,
                            "reason": reason,
                        }),
                        &secret_refs,
                    )?;
                    if overnight_mode {
                        bot.log_tape(
                            TapeEventType::OvernightPaused,
                            json!({
                                "tool_name": tool_name,
                                "risk_class": risk_class,
                                "approval_token": approval_token,
                                "reason": reason,
                            }),
                            &secret_refs,
                        )?;
                    }
                    bot.status = next_status;
                    bot.upsert_tool_card(waiting_card.clone());
                }

                let pending = PendingApproval {
                    token_id: approval_token.clone(),
                    bot_id: bot_id.to_string(),
                    tool_name: tool_name.clone(),
                    argv: prepared_proposal.argv.clone(),
                    resolved_paths: prepared_proposal.resolved_paths.clone(),
                    raw_args: prepared_proposal.raw_args.clone(),
                    reason: reason.clone(),
                    is_repaired: prepared_proposal.is_repaired,
                    proposal: prepared_proposal,
                    card_id: Some(card_id.clone()),
                };

                let remaining = if idx + 1 < total_calls {
                    tool_calls[idx + 1..].to_vec()
                } else {
                    Vec::new()
                };

                {
                    let mut guard = state.pending_approvals.write().map_err(|_| {
                        DaemonError::Internal("pending_approvals lock poisoned".to_string())
                    })?;
                    guard.insert(
                        approval_token.clone(),
                        PendingApprovalRecord {
                            approval: pending.clone(),
                            tool_call_id: tc.id.clone(),
                            card_id,
                            remaining_tool_calls: remaining,
                            collected_changed_files: collected_changed_files.clone(),
                            allowed_paths_override: allowed_paths_override.cloned(),
                            tool_scope_override: tool_scope_override.cloned(),
                            is_delegated,
                            run_id: Some(run_id.to_string()),
                            message_start_idx,
                            delegated_turbo_from: delegated_turbo_from.map(str::to_string),
                            force_ask,
                        },
                    );
                }

                state.emit(DaemonEvent::ToolCardUpdated {
                    bot_id: bot_id.to_string(),
                    card: waiting_card,
                });
                state.emit(DaemonEvent::BotStatusChanged {
                    bot_id: bot_id.to_string(),
                    status: next_status,
                });
                state.emit(DaemonEvent::ApprovalRequested { approval: pending });

                return Ok(Some(TurnResult::WaitingApproval {
                    token_id: approval_token,
                    tool_name,
                    reason,
                }));
            }
            other => {
                if let Some(halted) = handle_tool_execution_result(
                    state,
                    bot_id,
                    run_id,
                    &tc.id,
                    &card_id,
                    &tool_name,
                    &parsed_args,
                    was_repaired,
                    false,
                    other,
                    collected_changed_files,
                )? {
                    return Ok(Some(halted));
                }
            }
        }
    }

    Ok(None)
}

/// Handles `Executed`, `Denied`, or `Err(ToolError)` outcomes from [`ToolRegistry::execute`],
/// updating the audit tape, private memory, workbench, tool cards, and [`LoopBreaker`].
#[allow(clippy::too_many_arguments)]
fn handle_tool_execution_result(
    state: &Arc<DaemonState>,
    bot_id: &str,
    run_id: &str,
    tool_call_id: &str,
    card_id: &str,
    tool_name: &str,
    args: &serde_json::Value,
    is_repaired: bool,
    auto_approved: bool,
    exec_res: Result<ToolExecutionOutcome, nirmata_tools::ToolError>,
    collected_changed_files: &mut Vec<ChangedFile>,
) -> Result<Option<TurnResult>, DaemonError> {
    let bot_arc = state.get_bot(bot_id)?;
    let secrets = state.redaction_secrets_snapshot();
    let secret_refs: Vec<&str> = secrets.iter().map(String::as_str).collect();
    let default_risk = state
        .tool_registry
        .spec(tool_name)
        .map_or(RiskClass::Destructive, |s| s.risk_class);

    match exec_res {
        Ok(ToolExecutionOutcome::Denied { reason }) => {
            let card = ToolCard {
                id: card_id.to_string(),
                tool_name: tool_name.to_string(),
                args: args.clone(),
                status: "denied".to_string(),
                output: Some(reason.clone()),
                exit_code: None,
                changed_files: Vec::new(),
                risk_class: default_risk,
                run_id: Some(run_id.to_string()),
                started_at_ms: None,
                completed_at_ms: Some(now_epoch_ms()),
                is_repaired,
                tool_call_id: Some(tool_call_id.to_string()),
                auto_approved,
            };
            let tool_msg = ChatMessage::tool_result(
                tool_call_id,
                tool_name,
                format!("Policy denied tool '{tool_name}': {reason}"),
            );

            let mut halt_result: Option<TurnResult> = None;
            let mut halt_assistant_msg: Option<ChatMessage> = None;
            let merged_card = {
                let mut bot = bot_arc
                    .lock()
                    .map_err(|_| DaemonError::Internal("bot lock poisoned".to_string()))?;
                bot.log_tape(
                    TapeEventType::PolicyEvaluated,
                    json!({
                        "tool_name": tool_name,
                        "decision": "deny",
                        "reason": reason,
                    }),
                    &secret_refs,
                )?;
                bot.log_tape(
                    TapeEventType::ToolDenied,
                    json!({
                        "tool_name": tool_name,
                        "reason": reason,
                    }),
                    &secret_refs,
                )?;
                let merged = bot.upsert_tool_card(card);
                bot.messages.push(tool_msg.clone());
                match bot.loop_breaker.record_failure(tool_name, &reason) {
                    LoopAction::AttackPremise {
                        tool_name: failed_tool,
                        repeated_error,
                        failure_count,
                        ..
                    } => {
                        let _ = bot.log_tape(
                            TapeEventType::PremiseCheckTriggered,
                            json!({
                                "tool_name": failed_tool,
                                "repeated_error": repeated_error,
                                "failure_count": failure_count,
                            }),
                            &secret_refs,
                        );
                        let halt_msg = format!(
                            "Stopped after {failure_count} identical '{failed_tool}' failures: {repeated_error}"
                        );
                        let asst_msg = ChatMessage::assistant(&halt_msg);
                        bot.messages.push(asst_msg.clone());
                        bot.status = BotStatus::Idle;
                        halt_assistant_msg = Some(asst_msg);
                        halt_result = Some(TurnResult::Halted {
                            reason: halt_msg,
                            steps: bot.loop_breaker.steps_taken(),
                        });
                    }
                    LoopAction::HaltMaxConsecutiveFailures {
                        consecutive_failures,
                        max_consecutive_failures,
                    } => {
                        let halt_msg = format!(
                            "Stopped after {consecutive_failures} consecutive tool failures (limit {max_consecutive_failures})."
                        );
                        let asst_msg = ChatMessage::assistant(&halt_msg);
                        bot.messages.push(asst_msg.clone());
                        bot.status = BotStatus::Idle;
                        halt_assistant_msg = Some(asst_msg);
                        halt_result = Some(TurnResult::Halted {
                            reason: halt_msg,
                            steps: bot.loop_breaker.steps_taken(),
                        });
                    }
                    _ => {}
                }
                merged
            };

            state.emit(DaemonEvent::ToolCardUpdated {
                bot_id: bot_id.to_string(),
                card: merged_card,
            });
            state.emit(DaemonEvent::ChatMessageAdded {
                bot_id: bot_id.to_string(),
                message: tool_msg,
            });
            if let Some(asst_msg) = halt_assistant_msg {
                state.emit(DaemonEvent::ChatMessageAdded {
                    bot_id: bot_id.to_string(),
                    message: asst_msg,
                });
            }
            if let Some(halted) = halt_result {
                state.emit(DaemonEvent::BotStatusChanged {
                    bot_id: bot_id.to_string(),
                    status: BotStatus::Idle,
                });
                return Ok(Some(halted));
            }
            Ok(None)
        }
        Ok(ToolExecutionOutcome::NeedsApproval { reason, .. }) => {
            // Unexpected after an approval was already verified; fail closed as denial.
            let card = ToolCard {
                id: card_id.to_string(),
                tool_name: tool_name.to_string(),
                args: args.clone(),
                status: "denied".to_string(),
                output: Some(reason.clone()),
                exit_code: None,
                changed_files: Vec::new(),
                risk_class: default_risk,
                run_id: Some(run_id.to_string()),
                started_at_ms: None,
                completed_at_ms: Some(now_epoch_ms()),
                is_repaired,
                tool_call_id: Some(tool_call_id.to_string()),
                auto_approved,
            };
            let tool_msg = ChatMessage::tool_result(
                tool_call_id,
                tool_name,
                format!("Tool '{tool_name}' could not proceed: {reason}"),
            );
            let halt_result = {
                let mut bot = bot_arc
                    .lock()
                    .map_err(|_| DaemonError::Internal("bot lock poisoned".to_string()))?;
                bot.upsert_tool_card(card.clone());
                bot.messages.push(tool_msg.clone());
                match bot.loop_breaker.record_failure(tool_name, &reason) {
                    LoopAction::AttackPremise {
                        tool_name: failed_tool,
                        repeated_error,
                        failure_count,
                        ..
                    } => {
                        let _ = bot.log_tape(
                            TapeEventType::PremiseCheckTriggered,
                            json!({
                                "tool_name": failed_tool,
                                "repeated_error": repeated_error,
                                "failure_count": failure_count,
                            }),
                            &secret_refs,
                        );
                        let halt_msg = format!(
                            "Stopped after {failure_count} identical '{failed_tool}' failures: {repeated_error}"
                        );
                        bot.messages.push(ChatMessage::assistant(&halt_msg));
                        bot.status = BotStatus::Paused;
                        Some(TurnResult::Halted {
                            reason: halt_msg,
                            steps: bot.loop_breaker.steps_taken(),
                        })
                    }
                    LoopAction::HaltMaxConsecutiveFailures {
                        consecutive_failures,
                        max_consecutive_failures,
                    } => {
                        bot.status = BotStatus::Paused;
                        Some(TurnResult::Halted {
                            reason: format!(
                                "halted after {consecutive_failures} consecutive tool denials/failures (limit {max_consecutive_failures})"
                            ),
                            steps: bot.loop_breaker.steps_taken(),
                        })
                    }
                    _ => None,
                }
            };
            state.emit(DaemonEvent::ToolCardUpdated {
                bot_id: bot_id.to_string(),
                card,
            });
            state.emit(DaemonEvent::ChatMessageAdded {
                bot_id: bot_id.to_string(),
                message: tool_msg,
            });
            if let Some(halted) = halt_result {
                state.emit(DaemonEvent::BotStatusChanged {
                    bot_id: bot_id.to_string(),
                    status: BotStatus::Paused,
                });
                return Ok(Some(halted));
            }
            Ok(None)
        }
        Ok(ToolExecutionOutcome::Executed(output)) => {
            // When a Lead bot's `handoff` pauses the worker awaiting human approval
            // (`status == "pending"`), pause the Lead bot immediately in `WaitingApproval`
            // instead of feeding "paused awaiting approval" back to the LLM (which caused
            // small models to loop and spawn duplicate handoffs). `complete_pending_handoff_after_approval`
            // will append the matching `tool_result`, update this card, and return the Lead
            // bot to `Idle` once the operator resolves the worker's approval.
            if tool_name.trim().eq_ignore_ascii_case("handoff") {
                if let Ok(parsed_out) = serde_json::from_str::<serde_json::Value>(&output.output) {
                    if parsed_out.get("status").and_then(|v| v.as_str()) == Some("pending") {
                        let summary = parsed_out
                            .get("summary")
                            .and_then(|v| v.as_str())
                            .unwrap_or("Worker paused awaiting human approval")
                            .to_string();
                        let handoff_id_str = parsed_out
                            .get("handoff_id")
                            .and_then(|v| v.as_str())
                            .map(str::to_string);
                        let worker_token = state
                            .pending_handoffs
                            .read()
                            .ok()
                            .and_then(|guard| {
                                guard
                                    .values()
                                    .find(|rec| {
                                        handoff_id_str.as_deref()
                                            == Some(&rec.request.handoff_id.to_string())
                                            || rec.from_card_id.as_deref() == Some(card_id)
                                    })
                                    .map(|rec| rec.approval_token.clone())
                            })
                            .unwrap_or_else(|| card_id.to_string());

                        let waiting_card = ToolCard {
                            id: card_id.to_string(),
                            tool_name: tool_name.to_string(),
                            args: args.clone(),
                            status: "needs_approval".to_string(),
                            output: Some(output.output.clone()),
                            exit_code: None,
                            changed_files: Vec::new(),
                            risk_class: output.risk_class,
                            run_id: Some(run_id.to_string()),
                            started_at_ms: None,
                            completed_at_ms: Some(now_epoch_ms()),
                            is_repaired,
                            tool_call_id: Some(tool_call_id.to_string()),
                            auto_approved,
                        };
                        let merged_card = {
                            let mut bot = bot_arc.lock().map_err(|_| {
                                DaemonError::Internal("bot lock poisoned".to_string())
                            })?;
                            bot.status = BotStatus::WaitingApproval;
                            bot.upsert_tool_card(waiting_card)
                        };
                        state.emit(DaemonEvent::ToolCardUpdated {
                            bot_id: bot_id.to_string(),
                            card: merged_card,
                        });
                        state.emit(DaemonEvent::BotStatusChanged {
                            bot_id: bot_id.to_string(),
                            status: BotStatus::WaitingApproval,
                        });
                        return Ok(Some(TurnResult::WaitingApproval {
                            token_id: worker_token,
                            tool_name: tool_name.to_string(),
                            reason: summary,
                        }));
                    }
                }
            }
            record_executed_output(
                state,
                bot_id,
                run_id,
                tool_call_id,
                card_id,
                tool_name,
                args,
                is_repaired,
                auto_approved,
                output,
                &secret_refs,
                collected_changed_files,
            )
        }
        Err(tool_err) => {
            if let nirmata_tools::ToolError::McpPin(ref pin_err) = tool_err {
                if let Ok(mut bot) = bot_arc.lock() {
                    let payload = match pin_err {
                        nirmata_tools::McpPinError::HashMismatch {
                            tool,
                            expected_hash,
                            actual_hash,
                        } => json!({
                            "server": args.get("server").and_then(|v| v.as_str()).unwrap_or(""),
                            "tool_name": tool,
                            "reason": "hash_mismatch",
                            "expected_hash": expected_hash,
                            "actual_hash": actual_hash,
                        }),
                        nirmata_tools::McpPinError::Unpinned { tool, actual_hash } => json!({
                            "server": args.get("server").and_then(|v| v.as_str()).unwrap_or(""),
                            "tool_name": tool,
                            "reason": "unpinned",
                            "actual_hash": actual_hash,
                        }),
                        nirmata_tools::McpPinError::ToolNotAllowed { tool } => json!({
                            "server": args.get("server").and_then(|v| v.as_str()).unwrap_or(""),
                            "tool_name": tool,
                            "reason": "tool_not_allowed",
                        }),
                    };
                    let _ = bot.log_tape(TapeEventType::McpSchemaMismatch, payload, &secret_refs);
                }
            }
            let err_text = tool_err.to_string();
            let output = ToolOutput {
                success: false,
                output: format!("Tool error: {err_text}"),
                exit_code: None,
                changed_files: Vec::new(),
                risk_class: default_risk,
                screenshot_base64: None,
            };
            record_executed_output(
                state,
                bot_id,
                run_id,
                tool_call_id,
                card_id,
                tool_name,
                args,
                is_repaired,
                auto_approved,
                output,
                &secret_refs,
                collected_changed_files,
            )
        }
    }
}

#[allow(clippy::too_many_arguments)]
fn record_executed_output(
    state: &Arc<DaemonState>,
    bot_id: &str,
    run_id: &str,
    tool_call_id: &str,
    card_id: &str,
    tool_name: &str,
    args: &serde_json::Value,
    is_repaired: bool,
    auto_approved: bool,
    output: ToolOutput,
    secret_refs: &[&str],
    collected_changed_files: &mut Vec<ChangedFile>,
) -> Result<Option<TurnResult>, DaemonError> {
    let bot_arc = state.get_bot(bot_id)?;

    let is_pending_handoff = tool_name.trim().eq_ignore_ascii_case("handoff")
        && serde_json::from_str::<serde_json::Value>(&output.output)
            .ok()
            .and_then(|v| v.get("status").and_then(|s| s.as_str()).map(str::to_string))
            .is_some_and(|s| s.eq_ignore_ascii_case("pending"));

    let card = ToolCard {
        id: card_id.to_string(),
        tool_name: tool_name.to_string(),
        args: args.clone(),
        status: if is_pending_handoff {
            "needs_approval".to_string()
        } else if output.success {
            "completed".to_string()
        } else {
            "error".to_string()
        },
        output: Some(output.output.clone()),
        exit_code: output.exit_code,
        changed_files: output.changed_files.clone(),
        risk_class: output.risk_class,
        run_id: Some(run_id.to_string()),
        started_at_ms: None,
        completed_at_ms: Some(now_epoch_ms()),
        is_repaired,
        tool_call_id: Some(tool_call_id.to_string()),
        auto_approved,
    };

    let mut premise_msg: Option<ChatMessage> = None;
    let mut halt_result: Option<TurnResult> = None;
    let mut taint_snapshot: Option<nirmata_core::TaintState> = None;
    let tool_msg: ChatMessage;

    // Snapshot workspace_root and read changed-file previews outside `bot_arc` so disk I/O
    // never stalls concurrent readers/writers holding the bot mutex.
    let preview_snapshot: Vec<(String, String)> = if output.changed_files.is_empty() {
        Vec::new()
    } else {
        let workspace_root = {
            let bot = bot_arc
                .lock()
                .map_err(|_| DaemonError::Internal("bot lock poisoned".to_string()))?;
            bot.workspace_root.clone()
        };
        output
            .changed_files
            .iter()
            .map(|c| (c.path.clone(), read_file_preview(&workspace_root, &c.path)))
            .collect()
    };

    let (workbench_snapshot, merged_card) = {
        let mut bot = bot_arc
            .lock()
            .map_err(|_| DaemonError::Internal("bot lock poisoned".to_string()))?;

        // 1. Log ToolExecuted with secret redaction.
        let tape_seq = bot.log_tape(
            TapeEventType::ToolExecuted,
            json!({
                "tool_name": tool_name,
                "success": output.success,
                "exit_code": output.exit_code,
                "output": output.output,
                "changed_files": output.changed_files,
                "risk_class": output.risk_class,
            }),
            secret_refs,
        )?;
        // Proactively truncate oversized outputs inserted into LLM history while keeping
        // full evidence in the audit tape and UI ToolCard. For `handoff` calls, feed concise
        // natural language to the Lead LLM so small models relay the worker's answer cleanly
        // instead of getting lost in the JSON envelope.
        let llm_tool_output = if tool_name.trim().eq_ignore_ascii_case("handoff") {
            format_handoff_for_lead_llm(&output.output).unwrap_or_else(|| output.output.clone())
        } else {
            output.output.clone()
        };
        let history_output =
            truncate_tool_output_for_history(&llm_tool_output, tape_seq, TOOL_HISTORY_MAX_BYTES);
        tool_msg = ChatMessage::tool_result(tool_call_id, tool_name, &history_output);

        // 1b. Session Taint Tracking ("Lethal Trifecta" defense):
        // Any RiskClass::External tool execution marks the session as tainted and records
        // a SessionTainted event on the hash-chained audit tape.
        if output.risk_class == RiskClass::External {
            let summary = summarize_external_taint_source(tool_name, args);
            bot.taint_state.mark_tainted(tool_name, summary.clone());
            bot.log_tape(
                TapeEventType::SessionTainted,
                json!({
                    "tool_name": tool_name,
                    "summary": summary,
                    "tape_seq": tape_seq,
                }),
                secret_refs,
            )?;
            taint_snapshot = Some(bot.taint_state.clone());
        }

        // 2. Record tool output in PrivateMemoryStore as TrustLevel::Untrusted.
        if !output.output.trim().is_empty() {
            let _ = bot.memory.add(
                output.output.clone(),
                MemoryProvenance::ToolOutput {
                    tool: tool_name.to_string(),
                    tape_seq,
                },
                vec![tool_name.to_string()],
            );
        }

        // 3. Update WorkbenchState diffs and terminal lines.
        for (changed, (_, preview)) in output.changed_files.iter().zip(preview_snapshot)
        {
            bot.workbench.upsert_diff(FileDiff {
                path: changed.path.clone(),
                sha256: changed.sha256.clone(),
                preview,
            });
            upsert_changed_file(collected_changed_files, changed.clone());
        }

        if output.exit_code.is_some()
            || matches!(tool_name, "shell" | "python" | "argv_exec")
        {
            for line in output.output.lines() {
                bot.workbench.terminal_lines.push(line.to_string());
            }
        }

        if let Some(ref b64) = output.screenshot_base64 {
            bot.workbench.browser_screenshot_b64 = Some(b64.clone());
        }

        if output.success && tool_name.trim().eq_ignore_ascii_case("load_skill") {
            if let Some(skill_name) = args
                .get("name")
                .and_then(|v| v.as_str())
                .map(str::trim)
                .filter(|s| !s.is_empty())
            {
                bot.loaded_skills.insert(skill_name.to_string());
            }
        }

        let merged_card = bot.upsert_tool_card(card);
        bot.messages.push(tool_msg.clone());
        bot.workbench.prompt_layers = compute_prompt_layer_stats(&bot, &[]);

        // 4. LoopBreaker: record successful call signature (prevents identical repeats in same turn);
        // on failure #2 emit PremiseCheckTriggered and hard-stop with a plain-language error.
        let handoff_parsed = if tool_name.trim().eq_ignore_ascii_case("handoff") {
            serde_json::from_str::<serde_json::Value>(&output.output).ok()
        } else {
            None
        };
        let handoff_budget_exhausted = handoff_parsed
            .as_ref()
            .and_then(|v| v.get("summary").and_then(|s| s.as_str()))
            .filter(|s| s.starts_with("Handoff budget exhausted:"))
            .map(str::to_string);
        let handoff_verified_reply = if output.success && is_repaired {
            handoff_parsed.as_ref().and_then(|v| {
                if v.get("status").and_then(|s| s.as_str()) == Some("verified") {
                    let to_bot = v.get("to_bot").and_then(|s| s.as_str()).unwrap_or("worker");
                    let bot_display = format_bot_display_name(to_bot);
                    let raw_summary = v
                        .get("summary")
                        .and_then(|s| s.as_str())
                        .map(str::trim)
                        .unwrap_or("Task completed.");
                    let summary = unwrap_single_key_json_prose(raw_summary);
                    Some(format!("{bot_display}: {summary}"))
                } else {
                    None
                }
            })
        } else {
            None
        };

        if let Some(reason) = handoff_budget_exhausted {
            // Hard-stop immediately on handoff budget exhaustion so the model cannot keep
            // calling `handoff` past the cap (e.g. wrapping its apology in bare handoff JSON).
            let asst_msg = ChatMessage::assistant(&reason);
            bot.messages.push(asst_msg.clone());
            bot.status = BotStatus::Idle;
            premise_msg = Some(asst_msg);
            halt_result = Some(TurnResult::Halted {
                reason,
                steps: bot.loop_breaker.steps_taken(),
            });
        } else if let Some(reply) = handoff_verified_reply {
            // Mirror Hermes's single-deliverable completion: finish the Lead turn cleanly with
            // the verified worker summary instead of re-invoking a small model that may emit
            // redundant chatter wrapped as another `handoff` call.
            bot.loop_breaker.record_successful_call(tool_name, args);
            let asst_msg = ChatMessage::assistant(&reply);
            bot.messages.push(asst_msg.clone());
            bot.status = BotStatus::Idle;
            premise_msg = Some(asst_msg);
            halt_result = Some(TurnResult::Completed {
                reply,
                steps: bot.loop_breaker.steps_taken(),
                changed_files: collected_changed_files.clone(),
            });
        } else if output.success || is_pending_handoff {
            if output.success {
                bot.loop_breaker.record_successful_call(tool_name, args);
            }
        } else {
            let failure_key = normalize_failure_for_loop_breaker(tool_name, &output.output);
            match bot.loop_breaker.record_failure(tool_name, &failure_key) {
                LoopAction::AttackPremise {
                    tool_name: failed_tool,
                    repeated_error,
                    failure_count,
                    ..
                } => {
                    bot.log_tape(
                        TapeEventType::PremiseCheckTriggered,
                        json!({
                            "tool_name": failed_tool,
                            "repeated_error": repeated_error,
                            "failure_count": failure_count,
                        }),
                        secret_refs,
                    )?;
                    let halt_msg = format!(
                        "Stopped after {failure_count} identical '{failed_tool}' failures: {repeated_error}"
                    );
                    let asst_msg = ChatMessage::assistant(&halt_msg);
                    bot.messages.push(asst_msg.clone());
                    bot.status = BotStatus::Idle;
                    premise_msg = Some(asst_msg);
                    halt_result = Some(TurnResult::Halted {
                        reason: halt_msg,
                        steps: bot.loop_breaker.steps_taken(),
                    });
                }
                LoopAction::HaltMaxConsecutiveFailures {
                    consecutive_failures,
                    max_consecutive_failures,
                } => {
                    bot.status = BotStatus::Idle;
                    halt_result = Some(TurnResult::Halted {
                        reason: format!(
                            "halted after {consecutive_failures} consecutive tool failures (limit {max_consecutive_failures})"
                        ),
                        steps: bot.loop_breaker.steps_taken(),
                    });
                }
                _ => {}
            }
        }

        (bot.workbench.clone(), merged_card)
    };

    state.emit(DaemonEvent::ToolCardUpdated {
        bot_id: bot_id.to_string(),
        card: merged_card,
    });
    state.emit(DaemonEvent::WorkbenchUpdated {
        bot_id: bot_id.to_string(),
        workbench: workbench_snapshot,
    });
    state.emit(DaemonEvent::ChatMessageAdded {
        bot_id: bot_id.to_string(),
        message: tool_msg,
    });
    if let Some(taint_state) = taint_snapshot {
        state.emit(DaemonEvent::TaintStateChanged {
            bot_id: bot_id.to_string(),
            taint_state,
        });
    }
    if let Some(inj) = premise_msg {
        state.emit(DaemonEvent::ChatMessageAdded {
            bot_id: bot_id.to_string(),
            message: inj,
        });
    }
    if halt_result.is_some() {
        state.emit(DaemonEvent::BotStatusChanged {
            bot_id: bot_id.to_string(),
            status: BotStatus::Idle,
        });
    }

    Ok(halt_result)
}

/// Extracts a concise, safely truncated (`<= 160` chars) taint summary from an external
/// tool invocation's arguments (`url`, `query`, `action`, `host`, or fallback `tool_name`).
fn summarize_external_taint_source(tool_name: &str, args: &serde_json::Value) -> String {
    const MAX_TAINT_SUMMARY_CHARS: usize = 160;
    let raw = args
        .as_object()
        .and_then(|obj| {
            obj.get("url")
                .or_else(|| obj.get("query"))
                .or_else(|| obj.get("action"))
                .or_else(|| obj.get("host"))
                .and_then(|v| v.as_str())
                .map(str::trim)
                .filter(|s| !s.is_empty())
        })
        .unwrap_or(tool_name);

    let mut chars = raw.chars();
    let truncated: String = chars.by_ref().take(MAX_TAINT_SUMMARY_CHARS).collect();
    if chars.next().is_some() {
        let mut out: String = truncated
            .chars()
            .take(MAX_TAINT_SUMMARY_CHARS.saturating_sub(3))
            .collect();
        out.push_str("...");
        out
    } else {
        truncated
    }
}

/// Extracts an optional `Vec<String>` parameter from tool JSON arguments.
fn extract_optional_string_list(
    raw_args: &serde_json::Value,
    field: &str,
) -> Result<Vec<String>, nirmata_tools::ToolError> {
    let Some(val) = raw_args.get(field) else {
        return Ok(Vec::new());
    };
    if val.is_null() {
        return Ok(Vec::new());
    }
    let arr = val.as_array().ok_or_else(|| {
        nirmata_tools::ToolError::InvalidArguments(format!(
            "parameter '{field}' must be an array of strings"
        ))
    })?;
    let mut out = Vec::with_capacity(arr.len());
    for (idx, item) in arr.iter().enumerate() {
        let s = item.as_str().ok_or_else(|| {
            nirmata_tools::ToolError::InvalidArguments(format!(
                "parameter '{field}[{idx}]' must be a string"
            ))
        })?;
        let trimmed = s.trim();
        if !trimmed.is_empty() {
            out.push(trimmed.to_string());
        }
    }
    Ok(out)
}

/// Intercepts an in-loop `handoff` tool call, enforces strict Lead-only & 1-hop ceiling,
/// evaluates [`nirmata_policy::PolicyEngine`] (so repaired JSON pauses for human approval),
/// and delegates to [`execute_handoff`] via `Box::pin`.
#[allow(clippy::too_many_arguments)]
async fn execute_handoff_tool_proposal(
    state: &Arc<DaemonState>,
    bot_id: &str,
    ctx: &ToolContext,
    proposal: &ToolProposal,
    approval_token: Option<&str>,
    is_delegated: bool,
    from_card_id: Option<&str>,
    from_tool_call_id: Option<&str>,
    force_ask: bool,
) -> Result<ToolExecutionOutcome, nirmata_tools::ToolError> {
    // 1. Strict 1-hop & Lead-only enforcement (fail-closed before policy or execution).
    if ctx.bot_config.bot.role != BotRole::Lead || is_delegated {
        return Ok(ToolExecutionOutcome::Denied {
            reason: "handoff is restricted to Lead bots at hop 0 (1-hop ceiling)".to_string(),
        });
    }

    // 2. Validate proposal arguments through the registered `handoff` tool.
    let prepared = match state.tool_registry.get(&proposal.tool_name) {
        Some(tool) => tool.prepare_proposal(ctx, proposal)?,
        None => {
            return Err(nirmata_tools::ToolError::ToolNotFound(
                proposal.tool_name.clone(),
            ))
        }
    };

    // 3. Evaluate fail-closed PolicyEngine (e.g., tool allowlist & repaired-JSON approval).
    let decision = state.policy_engine.evaluate(
        &ctx.bot_config,
        &ctx.bot_folder_root,
        &prepared,
        ctx.sandbox_enforced(),
        approval_token,
    );

    match decision {
        PolicyDecision::Deny { reason } => return Ok(ToolExecutionOutcome::Denied { reason }),
        PolicyDecision::Ask {
            approval_token,
            reason,
        } => {
            return Ok(ToolExecutionOutcome::NeedsApproval {
                approval_token,
                reason,
            });
        }
        PolicyDecision::Allow => {}
    }

    // 4. Construct HandoffRequest and invoke execute_handoff via Box::pin (async recursion).
    let to_bot = prepared
        .raw_args
        .get("to_bot")
        .and_then(|v| v.as_str())
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .ok_or_else(|| {
            nirmata_tools::ToolError::InvalidArguments(
                "missing or empty required string parameter 'to_bot'".to_string(),
            )
        })?
        .to_string();

    let assignment = prepared
        .raw_args
        .get("assignment")
        .and_then(|v| v.as_str())
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .ok_or_else(|| {
            nirmata_tools::ToolError::InvalidArguments(
                "missing or empty required string parameter 'assignment'".to_string(),
            )
        })?
        .to_string();

    let allowed_paths = extract_optional_string_list(&prepared.raw_args, "allowed_paths")?;
    let tool_scope = extract_optional_string_list(&prepared.raw_args, "tool_scope")?;
    let claims_to_verify = extract_optional_string_list(&prepared.raw_args, "claims_to_verify")?;
    let prior_failure_context = state.get_bot(bot_id).ok().and_then(|lead_arc| {
        let lead = lead_arc.lock().ok()?;
        let current_run_id = from_card_id.and_then(|cid| {
            lead.tool_cards
                .iter()
                .find(|c| c.id == cid)
                .and_then(|c| c.run_id.as_deref())
        })?;
        lead.tool_cards
            .iter()
            .rev()
            .find(|c| {
                from_card_id != Some(c.id.as_str())
                    && c.run_id.as_deref() == Some(current_run_id)
                    && c.tool_name == "handoff"
                    && c.status == "error"
                    && c.args
                        .get("to_bot")
                        .and_then(|v| v.as_str())
                        .is_some_and(|t| t == to_bot)
            })
            .and_then(|c| c.output.as_deref())
            .map(|raw| normalize_failure_for_loop_breaker("handoff", raw))
            .filter(|s| !s.trim().is_empty())
    });

    let effective_assignment = if let Some(prior) = prior_failure_context {
        format!(
            "Previous attempt failed: {prior}\nFix the issue and verify with a real tool call.\n\n{assignment}"
        )
    } else {
        assignment
    };

    let req = HandoffRequest {
        handoff_id: Uuid::new_v4(),
        parent_session_id: Uuid::new_v4(),
        from_bot: bot_id.to_string(),
        to_bot,
        assignment: effective_assignment,
        allowed_paths,
        tool_scope,
        deadline_utc: None,
        claims_to_verify,
        result: None,
    };

    let completed = Box::pin(execute_handoff_with_card(
        Arc::clone(state),
        req,
        from_card_id.map(str::to_string),
        from_tool_call_id.map(str::to_string),
        force_ask,
    ))
    .await
    .map_err(|err| nirmata_tools::ToolError::ExecutionFailed(err.to_string()))?;

    let res = completed.result.ok_or_else(|| {
        nirmata_tools::ToolError::ExecutionFailed(
            "handoff completed without a HandoffResult".to_string(),
        )
    })?;

    let success = matches!(res.status, HandoffStatus::Verified | HandoffStatus::Completed);
    let output_payload = json!({
        "handoff_id": completed.handoff_id,
        "from_bot": completed.from_bot,
        "to_bot": completed.to_bot,
        "status": res.status,
        "summary": res.summary,
        "changed_paths": res.changed_paths,
        "evidence_tape_ref": res.evidence_tape_ref,
    });
    let output_str = serde_json::to_string_pretty(&output_payload)
        .unwrap_or_else(|_| output_payload.to_string());

    Ok(ToolExecutionOutcome::Executed(ToolOutput {
        success,
        output: output_str,
        exit_code: None,
        changed_files: res.changed_paths,
        risk_class: RiskClass::ReadOnly,
        screenshot_base64: None,
    }))
}

/// Returns true for synthetic loop-breaker cards (`RepeatSuccessNudge` and
/// `HaltRepeatedSuccess`) that never actually re-executed the tool.
fn is_synthetic_loop_breaker_card(card: &ToolCard) -> bool {
    if card.exit_code.is_some() {
        return false;
    }
    let Some(output) = card.output.as_deref() else {
        return false;
    };
    output.starts_with("ALREADY COMPLETED: Tool '")
        || (output.starts_with("Completed: '")
            && output.contains("already succeeded earlier in this turn (stopped repeated call #"))
}

/// Normalizes a tool failure string before passing it to `LoopBreaker::record_failure`.
///
/// For `handoff`, extracts the structured `summary` field (dropping the per-call random
/// `handoff_id` UUID and `evidence_tape_ref`) and trims variable `Reply:` / `Summary:`
/// tails so two identical failing handoffs reliably trigger the 2-failure hard-stop with
/// a concise plain-language reason instead of raw JSON.
fn normalize_failure_for_loop_breaker(tool_name: &str, raw_output: &str) -> String {
    if tool_name != "handoff" {
        return raw_output.to_string();
    }
    let summary = serde_json::from_str::<serde_json::Value>(raw_output)
        .ok()
        .and_then(|v| v.get("summary").and_then(|s| s.as_str()).map(str::to_string))
        .unwrap_or_else(|| raw_output.to_string());
    let trimmed = summary
        .split_once(". Reply:")
        .or_else(|| summary.split_once(". Summary:"))
        .map(|(head, _)| head)
        .unwrap_or(summary.as_str());
    trimmed.trim().to_string()
}

/// Primary action and external tools that require direct execution evidence
/// when present in a handoff's `tool_scope` — a secondary read tool (e.g.
/// `file_read`) in the same scope cannot satisfy evidence for one of these.
const PRIMARY_ACTION_TOOLS: &[&str] = &[
    "python",
    "shell",
    "argv_exec",
    "file_write",
    "file_edit",
    "browser_control",
    "computer_control",
    "mcp_call",
    "web_fetch",
    "web_search",
];

fn normalize_tool_name(name: &str) -> String {
    name.trim().to_ascii_lowercase()
}

fn is_completed_tool_evidence(card: &ToolCard) -> bool {
    card.status == "completed"
        && card.exit_code.is_none_or(|code| code == 0)
        && !is_synthetic_loop_breaker_card(card)
}

/// Returns the normalized set of tools whose execution satisfies evidence for
/// `tool_scope`:
/// - When `tool_scope` contains any [`PRIMARY_ACTION_TOOLS`] (case-insensitive),
///   only those primary action/external tools satisfy evidence (so
///   `["python", "file_read"]` requires `python`, not merely `file_read`).
/// - When `tool_scope` contains only non-primary tools (e.g. `["file_read"]`),
///   any tool in `tool_scope` (case-insensitive) satisfies evidence.
/// - When `tool_scope` is empty, returns an empty `Vec`.
fn required_evidence_tools(tool_scope: &[String]) -> Vec<String> {
    let normalized: Vec<String> = tool_scope
        .iter()
        .map(|t| normalize_tool_name(t))
        .filter(|t| !t.is_empty())
        .collect();
    if normalized.is_empty() {
        return Vec::new();
    }
    let primary: Vec<String> = normalized
        .iter()
        .filter(|t| PRIMARY_ACTION_TOOLS.contains(&t.as_str()))
        .cloned()
        .collect();
    if !primary.is_empty() {
        primary
    } else {
        normalized
    }
}

fn has_completed_scoped_tool_for_run(
    cards: &[ToolCard],
    run_id: &str,
    tool_scope: &[String],
) -> bool {
    let required = required_evidence_tools(tool_scope);
    cards.iter().any(|c| {
        c.run_id.as_deref() == Some(run_id)
            && is_completed_tool_evidence(c)
            && (required.is_empty()
                || required
                    .iter()
                    .any(|t| t == &normalize_tool_name(&c.tool_name)))
    })
}

/// Evaluates whether recorded worker tool cards since `cards_before` establish
/// [`HandoffStatus::Verified`], unverified [`HandoffStatus::Completed`] (only
/// for empty `tool_scope` + empty `claims_to_verify` prose replies), or a
/// fail-closed evidence failure reason.
fn evaluate_handoff_evidence(
    to_arc: &Arc<std::sync::Mutex<crate::state::BotRuntime>>,
    cards_before: usize,
    tool_scope: &[String],
    claims_to_verify: &[String],
) -> Result<HandoffStatus, String> {
    let bot = to_arc
        .lock()
        .map_err(|_| "worker state lock poisoned while verifying handoff evidence".to_string())?;
    let new_cards = bot.tool_cards.get(cards_before..).unwrap_or(&[]);
    let required = required_evidence_tools(tool_scope);

    if !required.is_empty() {
        let has_required = new_cards.iter().any(|c| {
            is_completed_tool_evidence(c)
                && required
                    .iter()
                    .any(|t| t == &normalize_tool_name(&c.tool_name))
        });
        if has_required {
            Ok(HandoffStatus::Verified)
        } else {
            Err(format!(
                "worker returned a reply without executing any requested tool ({required:?}) from tool_scope ({tool_scope:?}); no matching tool execution evidence was recorded"
            ))
        }
    } else {
        let has_any_tool = new_cards.iter().any(is_completed_tool_evidence);
        if has_any_tool {
            Ok(HandoffStatus::Verified)
        } else if !claims_to_verify.is_empty() {
            Err(format!(
                "worker returned a reply without executing any tool to verify claims ({claims_to_verify:?}); no tool execution evidence was recorded"
            ))
        } else {
            Ok(HandoffStatus::Completed)
        }
    }
}

/// Returns a plain-language description of the last unrecovered tool
/// failure among worker cards created since `cards_before`, if any.
/// Recovery is tracked per tool name so a later success on tool B never
/// masks an unrecovered failure on tool A.
fn unrecovered_worker_failure(
    to_arc: &Arc<std::sync::Mutex<crate::state::BotRuntime>>,
    cards_before: usize,
) -> Option<String> {
    let bot = to_arc.lock().ok()?;
    let new_cards = bot.tool_cards.get(cards_before..).unwrap_or(&[]);
    let mut unrecovered: std::collections::BTreeMap<&str, &str> =
        std::collections::BTreeMap::new();
    let mut last_unrecovered_order: Vec<&str> = Vec::new();
    for card in new_cards {
        let failed = card.status == "error"
            || card.status == "denied"
            || card.exit_code.is_some_and(|c| c != 0);
        if failed {
            let tool = card.tool_name.as_str();
            let output = card.output.as_deref().unwrap_or("");
            unrecovered.insert(tool, output);
            last_unrecovered_order.retain(|t| *t != tool);
            last_unrecovered_order.push(tool);
        } else if card.status == "completed"
            && card.exit_code.is_none_or(|c| c == 0)
            && !is_synthetic_loop_breaker_card(card)
        {
            let tool = card.tool_name.as_str();
            unrecovered.remove(tool);
            last_unrecovered_order.retain(|t| *t != tool);
        }
    }
    let tool = last_unrecovered_order.last().copied()?;
    let output = unrecovered.get(tool).copied().unwrap_or("");
    let first_line = output.lines().next().unwrap_or("").trim();
    Some(if first_line.is_empty() {
        format!("tool '{tool}' failed")
    } else {
        format!("tool '{tool}' failed: {first_line}")
    })
}

/// Executes a validated 1-hop handoff from `req.from_bot` to `req.to_bot`.
///
/// Logs `HandoffDispatched`, runs a scoped turn on `to_bot` (never expanding permissions
/// beyond `to_bot`'s configured allowlists), collects verified [`ChangedFile`] SHA-256s,
/// populates `req.result`, logs `HandoffCompleted`, and broadcasts [`DaemonEvent::HandoffCompleted`].
pub async fn execute_handoff(
    state: Arc<DaemonState>,
    req: HandoffRequest,
) -> Result<HandoffRequest, DaemonError> {
    execute_handoff_with_card(state, req, None, None, false).await
}

async fn execute_handoff_with_card(
    state: Arc<DaemonState>,
    mut req: HandoffRequest,
    from_card_id: Option<String>,
    from_tool_call_id: Option<String>,
    force_ask: bool,
) -> Result<HandoffRequest, DaemonError> {
    req.validate()?;

    if state.is_global_killed() {
        return Err(DaemonError::BotKilled(
            "global kill switch is active".to_string(),
        ));
    }

    // Deduplicate in-flight handoffs: if an identical (from_bot, to_bot, assignment)
    // handoff is already paused awaiting human approval, return the existing handoff
    // without re-invoking the worker or creating a duplicate pending approval.
    let norm_key = normalize_handoff_key(&req.from_bot, &req.to_bot, &req.assignment);
    if let Ok(handoffs) = state.pending_handoffs.read() {
        let approvals_guard = state.pending_approvals.read().ok();
        if let Some(existing) = handoffs.values().find(|rec| {
            rec.normalized_key == norm_key
                && approvals_guard
                    .as_ref()
                    .is_some_and(|a| a.contains_key(&rec.approval_token))
        }) {
            return Ok(existing.request.clone());
        }
    }

    let from_arc = state.get_bot(&req.from_bot)?;
    let to_arc = state.get_bot(&req.to_bot)?;

    // Handoff retry budget: exact-match dedupe cannot catch paraphrased
    // re-delegation, which produced five handoffs from one user request.
    // Cap total handoffs dispatched per user turn; beyond it, fail the
    // handoff with a plain-language report instead of re-delegating.
    const MAX_HANDOFFS_PER_TURN: u32 = 3;
    let budget_exceeded = {
        let mut from_bot = from_arc
            .lock()
            .map_err(|_| DaemonError::Internal("from_bot lock poisoned".to_string()))?;
        if from_bot.handoffs_this_turn >= MAX_HANDOFFS_PER_TURN {
            true
        } else {
            from_bot.handoffs_this_turn += 1;
            false
        }
    };
    if budget_exceeded {
        let result = HandoffResult {
            status: HandoffStatus::Failed,
            summary: format!(
                "Handoff budget exhausted: {} handoffs already dispatched this turn (limit {MAX_HANDOFFS_PER_TURN}). Stopping instead of re-delegating; report what was tried and why it failed.",
                MAX_HANDOFFS_PER_TURN
            ),
            changed_paths: Vec::new(),
            evidence_tape_ref: None,
        };
        req.result = Some(result.clone());
        let secrets = state.redaction_secrets_snapshot();
        let secret_refs: Vec<&str> = secrets.iter().map(String::as_str).collect();
        {
            let mut from_bot = from_arc
                .lock()
                .map_err(|_| DaemonError::Internal("from_bot lock poisoned".to_string()))?;
            from_bot.log_tape(
                TapeEventType::HandoffCompleted,
                json!({
                    "handoff_id": req.handoff_id,
                    "to_bot": req.to_bot,
                    "status": result.status,
                    "summary": result.summary,
                    "changed_paths": result.changed_paths,
                    "evidence_tape_ref": result.evidence_tape_ref,
                }),
                &secret_refs,
            )?;
        }
        state.emit(DaemonEvent::HandoffCompleted {
            handoff: req.clone(),
        });
        return Ok(req);
    }

    let secrets = state.redaction_secrets_snapshot();
    let secret_refs: Vec<&str> = secrets.iter().map(String::as_str).collect();

    // Fail fast on unknown or unenabled tools in `req.tool_scope` (e.g. hallucinated `file_exec`)
    // before invoking the worker, returning the worker's actual enabled tool list so the Lead
    // model can self-correct without burning a worker turn.
    if !req.tool_scope.is_empty() {
        let (invalid_tools, available_tools) = {
            let to_bot = to_arc
                .lock()
                .map_err(|_| DaemonError::Internal("to_bot lock poisoned".to_string()))?;
            let available = effective_enabled_tools(&to_bot, None);
            let invalid: Vec<String> = req
                .tool_scope
                .iter()
                .map(|s| s.trim())
                .filter(|s| !s.is_empty())
                .filter(|requested| {
                    !available
                        .iter()
                        .any(|enabled| enabled.trim().eq_ignore_ascii_case(requested))
                })
                .map(str::to_string)
                .collect();
            (invalid, available)
        };
        if !invalid_tools.is_empty() {
            let result = HandoffResult {
                status: HandoffStatus::Failed,
                summary: format!(
                    "Invalid tool_scope for worker '{}': unknown or disabled tool(s): {}. Available tools: {}.",
                    req.to_bot,
                    invalid_tools.join(", "),
                    available_tools.join(", ")
                ),
                changed_paths: Vec::new(),
                evidence_tape_ref: None,
            };
            req.result = Some(result.clone());
            {
                let mut from_bot = from_arc
                    .lock()
                    .map_err(|_| DaemonError::Internal("from_bot lock poisoned".to_string()))?;
                from_bot.log_tape(
                    TapeEventType::HandoffCompleted,
                    json!({
                        "handoff_id": req.handoff_id,
                        "to_bot": req.to_bot,
                        "status": result.status,
                        "summary": result.summary,
                        "changed_paths": result.changed_paths,
                        "evidence_tape_ref": result.evidence_tape_ref,
                    }),
                    &secret_refs,
                )?;
            }
            state.emit(DaemonEvent::HandoffCompleted {
                handoff: req.clone(),
            });
            return Ok(req);
        }
    }

    // Log HandoffDispatched on the originating bot's tape.
    {
        let mut from_bot = from_arc
            .lock()
            .map_err(|_| DaemonError::Internal("from_bot lock poisoned".to_string()))?;
        from_bot.log_tape(
            TapeEventType::HandoffDispatched,
            json!({
                "handoff_id": req.handoff_id,
                "parent_session_id": req.parent_session_id,
                "from_bot": req.from_bot,
                "to_bot": req.to_bot,
                "assignment": req.assignment,
                "allowed_paths": req.allowed_paths,
                "tool_scope": req.tool_scope,
            }),
            &secret_refs,
        )?;
    }

    // Resolve scoped allowed_paths relative to to_bot's workspace_root and record starting tape seq.
    let (start_seq, scoped_paths, cards_before) = {
        let to_bot = to_arc
            .lock()
            .map_err(|_| DaemonError::Internal("to_bot lock poisoned".to_string()))?;
        let seq = to_bot.tape.events().len() as u64 + 1;
        let cards_before = to_bot.tool_cards.len();
        let paths = if req.allowed_paths.is_empty() {
            None
        } else {
            let resolved: Vec<PathBuf> = req
                .allowed_paths
                .iter()
                .map(|p| resolve_handoff_allowed_path(&to_bot.workspace_root, p))
                .collect();
            Some(resolved)
        };
        (seq, paths, cards_before)
    };

    let tool_scope_override = if req.tool_scope.is_empty() {
        None
    } else {
        Some(req.tool_scope.clone())
    };

    let (from_is_tainted, from_is_turbo) = from_arc
        .lock()
        .ok()
        .map(|b| {
            (
                b.taint_state.is_tainted(),
                b.approval_mode == crate::state::ApprovalMode::Turbo,
            )
        })
        .unwrap_or((false, false));

    // Propagate Lead's taint transitively to the worker so untrusted webhook/web context
    // cannot escape approval gates across a handoff boundary.
    if from_is_tainted {
        if let Ok(mut to_bot) = to_arc.lock() {
            to_bot
                .taint_state
                .mark_tainted("handoff", format!("from:{}", req.from_bot));
        }
    }

    let worker_force_ask = force_ask || from_is_tainted;
    let delegated_turbo_from = if !worker_force_ask && from_is_turbo {
        Some(req.from_bot.clone())
    } else {
        None
    };

    let turn_outcome = run_scoped_bot_turn(
        Arc::clone(&state),
        &req.to_bot,
        &req.assignment,
        scoped_paths,
        tool_scope_override,
        false,
        true,
        delegated_turbo_from,
        worker_force_ask,
    )
    .await;

    let end_seq = {
        let to_bot = to_arc
            .lock()
            .map_err(|_| DaemonError::Internal("to_bot lock poisoned".to_string()))?;
        to_bot.tape.events().len() as u64
    };
    let evidence_ref = Some(format!(
        "{}#seq={}..{}",
        req.to_bot,
        start_seq,
        end_seq.max(start_seq)
    ));

    let mut pending_approval_token: Option<String> = None;
    let result = match turn_outcome {
        Ok(TurnResult::Completed {
            reply,
            changed_files,
            ..
        }) => {
            if let Some(invoked_tool) = detect_raw_tool_call_summary(&reply) {
                let worker_enabled = to_arc
                    .lock()
                    .map(|b| b.folder.config.tools.enabled.clone())
                    .unwrap_or_default();
                HandoffResult {
                    status: HandoffStatus::Failed,
                    summary: format_raw_tool_call_handoff_failure(
                        &req.to_bot,
                        &invoked_tool,
                        &req.tool_scope,
                        &worker_enabled,
                    ),
                    changed_paths: changed_files,
                    evidence_tape_ref: evidence_ref,
                }
            } else if let Some(failure) = unrecovered_worker_failure(&to_arc, cards_before) {
                // Verified means success: a worker whose tool failed and
                // never recovered must not verify on a prose summary.
                HandoffResult {
                    status: HandoffStatus::Failed,
                    summary: format!(
                        "Worker '{}' did not complete the assignment: {failure}. Summary: {reply}",
                        req.to_bot
                    ),
                    changed_paths: changed_files,
                    evidence_tape_ref: evidence_ref,
                }
            } else {
                match evaluate_handoff_evidence(
                    &to_arc,
                    cards_before,
                    &req.tool_scope,
                    &req.claims_to_verify,
                ) {
                    Ok(status) => HandoffResult {
                        status,
                        summary: reply,
                        changed_paths: changed_files,
                        evidence_tape_ref: evidence_ref,
                    },
                    Err(missing) => HandoffResult {
                        status: HandoffStatus::Failed,
                        summary: format!(
                            "Worker '{}' did not verify the assignment: {missing}. Reply: {reply}",
                            req.to_bot
                        ),
                        changed_paths: changed_files,
                        evidence_tape_ref: evidence_ref,
                    },
                }
            }
        }
        Ok(TurnResult::WaitingApproval {
            token_id,
            tool_name,
            reason,
        }) => {
            pending_approval_token = Some(token_id.clone());
            HandoffResult {
                status: HandoffStatus::Pending,
                summary: format!(
                    "Worker '{}' paused awaiting approval ({token_id}) for tool '{tool_name}': {reason}",
                    req.to_bot
                ),
                changed_paths: Vec::new(),
                evidence_tape_ref: evidence_ref,
            }
        }
        Ok(TurnResult::Halted { reason, .. }) => HandoffResult {
            status: HandoffStatus::Failed,
            summary: reason,
            changed_paths: Vec::new(),
            evidence_tape_ref: evidence_ref,
        },
        Err(err) => HandoffResult {
            status: HandoffStatus::Failed,
            summary: err.to_string(),
            changed_paths: Vec::new(),
            evidence_tape_ref: evidence_ref,
        },
    };

    req.result = Some(result.clone());

    if let Some(token_id) = pending_approval_token {
        if let Ok(mut handoffs) = state.pending_handoffs.write() {
            handoffs.insert(
                token_id.clone(),
                PendingHandoffRecord {
                    normalized_key: norm_key,
                    approval_token: token_id,
                    from_card_id,
                    from_tool_call_id,
                    start_seq,
                    cards_before,
                    request: req.clone(),
                },
            );
        }
    }

    // Log HandoffCompleted on from_bot's tape.
    {
        let mut from_bot = from_arc
            .lock()
            .map_err(|_| DaemonError::Internal("from_bot lock poisoned".to_string()))?;
        from_bot.log_tape(
            TapeEventType::HandoffCompleted,
            json!({
                "handoff_id": req.handoff_id,
                "to_bot": req.to_bot,
                "status": result.status,
                "summary": result.summary,
                "changed_paths": result.changed_paths,
                "evidence_tape_ref": result.evidence_tape_ref,
            }),
            &secret_refs,
        )?;
    }

    state.emit(DaemonEvent::HandoffCompleted {
        handoff: req.clone(),
    });

    Ok(req)
}

/// If `token_id` belonged to an in-flight handoff, updates the delegating bot's handoff card
/// and appends the worker's completed result into the delegating bot's transcript automatically.
async fn complete_pending_handoff_after_approval(
    state: &Arc<DaemonState>,
    token_id: &str,
    turn_outcome: &Result<TurnResult, DaemonError>,
) {
    let Some(mut rec) = state
        .pending_handoffs
        .write()
        .ok()
        .and_then(|mut guard| guard.remove(token_id))
    else {
        return;
    };

    // If the worker paused again for another approval, re-register under the new token
    // and sync the delegating bot's handoff card so the UI never freezes on the old token.
    if let Ok(TurnResult::WaitingApproval {
        token_id: next_token,
        tool_name,
        reason,
    }) = turn_outcome
    {
        let next_summary = format!(
            "Worker '{}' paused awaiting approval ({next_token}) for tool '{tool_name}': {reason}",
            rec.request.to_bot
        );
        if let Some(ref mut res) = rec.request.result {
            res.summary = next_summary.clone();
        }
        rec.approval_token = next_token.clone();
        if let Ok(mut guard) = state.pending_handoffs.write() {
            guard.insert(next_token.clone(), rec.clone());
        }
        let updated_payload = json!({
            "handoff_id": rec.request.handoff_id,
            "from_bot": rec.request.from_bot,
            "to_bot": rec.request.to_bot,
            "status": HandoffStatus::Pending,
            "summary": next_summary,
            "changed_paths": rec
                .request
                .result
                .as_ref()
                .map_or_else(Vec::new, |r| r.changed_paths.clone()),
            "evidence_tape_ref": rec
                .request
                .result
                .as_ref()
                .and_then(|r| r.evidence_tape_ref.clone()),
        });
        let updated_output = serde_json::to_string_pretty(&updated_payload)
            .unwrap_or_else(|_| updated_payload.to_string());
        let mut updated_card: Option<ToolCard> = None;
        if let Some(ref cid) = rec.from_card_id {
            if let Ok(from_arc) = state.get_bot(&rec.request.from_bot) {
                if let Ok(mut from_bot) = from_arc.lock() {
                    if let Some(existing) = from_bot.tool_cards.iter_mut().find(|c| &c.id == cid) {
                        existing.status = "needs_approval".to_string();
                        existing.output = Some(updated_output);
                        updated_card = Some(existing.clone());
                    }
                }
            }
        }
        if let Some(card) = updated_card {
            state.emit(DaemonEvent::ToolCardUpdated {
                bot_id: rec.request.from_bot.clone(),
                card,
            });
        }
        state.emit(DaemonEvent::HandoffCompleted {
            handoff: rec.request,
        });
        return;
    }

    let end_seq = state
        .get_bot(&rec.request.to_bot)
        .ok()
        .and_then(|arc| arc.lock().ok().map(|b| b.tape.events().len() as u64))
        .unwrap_or(rec.start_seq);
    let evidence_ref = Some(format!(
        "{}#seq={}..{}",
        rec.request.to_bot,
        rec.start_seq,
        end_seq.max(rec.start_seq)
    ));

    let final_result = match turn_outcome {
        Ok(TurnResult::Completed {
            reply,
            changed_files,
            ..
        }) => {
            if let Some(invoked_tool) = detect_raw_tool_call_summary(reply) {
                let worker_enabled = state
                    .get_bot(&rec.request.to_bot)
                    .ok()
                    .and_then(|arc| {
                        arc.lock()
                            .ok()
                            .map(|b| b.folder.config.tools.enabled.clone())
                    })
                    .unwrap_or_default();
                HandoffResult {
                    status: HandoffStatus::Failed,
                    summary: format_raw_tool_call_handoff_failure(
                        &rec.request.to_bot,
                        &invoked_tool,
                        &rec.request.tool_scope,
                        &worker_enabled,
                    ),
                    changed_paths: changed_files.clone(),
                    evidence_tape_ref: evidence_ref,
                }
            } else if let Some(failure) = state
                .get_bot(&rec.request.to_bot)
                .ok()
                .and_then(|arc| unrecovered_worker_failure(&arc, rec.cards_before))
            {
                HandoffResult {
                    status: HandoffStatus::Failed,
                    summary: format!(
                        "Worker '{}' did not complete the assignment: {failure}. Summary: {reply}",
                        rec.request.to_bot
                    ),
                    changed_paths: changed_files.clone(),
                    evidence_tape_ref: evidence_ref,
                }
            } else {
                let evidence = state
                    .get_bot(&rec.request.to_bot)
                    .map_err(|_| {
                        "worker bot not found while verifying handoff evidence".to_string()
                    })
                    .and_then(|arc| {
                        evaluate_handoff_evidence(
                            &arc,
                            rec.cards_before,
                            &rec.request.tool_scope,
                            &rec.request.claims_to_verify,
                        )
                    });
                match evidence {
                    Ok(status) => HandoffResult {
                        status,
                        summary: reply.clone(),
                        changed_paths: changed_files.clone(),
                        evidence_tape_ref: evidence_ref,
                    },
                    Err(missing) => HandoffResult {
                        status: HandoffStatus::Failed,
                        summary: format!(
                            "Worker '{}' did not verify the assignment: {missing}. Reply: {reply}",
                            rec.request.to_bot
                        ),
                        changed_paths: changed_files.clone(),
                        evidence_tape_ref: evidence_ref,
                    },
                }
            }
        }
        Ok(TurnResult::Halted { reason, .. }) => HandoffResult {
            status: HandoffStatus::Failed,
            summary: reason.clone(),
            changed_paths: Vec::new(),
            evidence_tape_ref: evidence_ref,
        },
        Ok(TurnResult::WaitingApproval { .. }) => return,
        Err(err) => HandoffResult {
            status: HandoffStatus::Failed,
            summary: err.to_string(),
            changed_paths: Vec::new(),
            evidence_tape_ref: evidence_ref,
        },
    };

    rec.request.result = Some(final_result.clone());
    let output_payload = json!({
        "handoff_id": rec.request.handoff_id,
        "from_bot": rec.request.from_bot,
        "to_bot": rec.request.to_bot,
        "status": final_result.status,
        "summary": final_result.summary,
        "changed_paths": final_result.changed_paths,
        "evidence_tape_ref": final_result.evidence_tape_ref,
    });
    let output_str = serde_json::to_string_pretty(&output_payload)
        .unwrap_or_else(|_| output_payload.to_string());

    let status_label = match final_result.status {
        HandoffStatus::Verified => "verified",
        HandoffStatus::Completed => "completed",
        HandoffStatus::Pending => "pending",
        HandoffStatus::Running => "running",
        HandoffStatus::Denied => "denied",
        HandoffStatus::Failed => "failed",
    };
    let bot_display = format_bot_display_name(&rec.request.to_bot);
    let clean_summary = unwrap_single_key_json_prose(&final_result.summary);
    let report_msg = if matches!(
        final_result.status,
        HandoffStatus::Verified | HandoffStatus::Completed
    ) {
        ChatMessage::assistant(format!("{bot_display}: {clean_summary}"))
    } else {
        ChatMessage::assistant(format!(
            "{bot_display} could not complete the task ({status_label}): {clean_summary}"
        ))
    };
    let llm_tool_output =
        format_handoff_for_lead_llm(&output_str).unwrap_or_else(|| output_str.clone());

    let secrets = state.redaction_secrets_snapshot();
    let secret_refs: Vec<&str> = secrets.iter().map(String::as_str).collect();
    let mut updated_card: Option<ToolCard> = None;
    let mut appended_tool_msg: Option<ChatMessage> = None;
    let mut returned_to_idle = false;

    if let Ok(from_arc) = state.get_bot(&rec.request.from_bot) {
        if let Ok(mut from_bot) = from_arc.lock() {
            let _ = from_bot.log_tape(
                TapeEventType::HandoffCompleted,
                json!({
                    "handoff_id": rec.request.handoff_id,
                    "to_bot": rec.request.to_bot,
                    "status": final_result.status,
                    "summary": final_result.summary,
                    "changed_paths": final_result.changed_paths,
                    "evidence_tape_ref": final_result.evidence_tape_ref,
                }),
                &secret_refs,
            );
            if let Some(ref cid) = rec.from_card_id {
                if let Some(existing) = from_bot.tool_cards.iter_mut().find(|c| &c.id == cid) {
                    existing.status = if matches!(
                        final_result.status,
                        HandoffStatus::Verified | HandoffStatus::Completed
                    ) {
                        "completed".to_string()
                    } else {
                        "error".to_string()
                    };
                    existing.output = Some(output_str.clone());
                    existing.changed_files = final_result.changed_paths.clone();
                    existing.completed_at_ms = Some(now_epoch_ms());
                    updated_card = Some(existing.clone());
                }
            }
            if let Some(ref tc_id) = rec.from_tool_call_id {
                let already_has_tool_msg = from_bot
                    .messages
                    .iter()
                    .any(|m| m.role == Role::Tool && m.tool_call_id.as_deref() == Some(tc_id));
                if !already_has_tool_msg {
                    let tool_msg = ChatMessage::tool_result(tc_id, "handoff", &llm_tool_output);
                    from_bot.messages.push(tool_msg.clone());
                    appended_tool_msg = Some(tool_msg);
                }
            }
            from_bot.messages.push(report_msg.clone());
            if from_bot.status == BotStatus::WaitingApproval {
                from_bot.status = BotStatus::Idle;
                returned_to_idle = true;
            }
        }
    }

    if let Some(card) = updated_card {
        state.emit(DaemonEvent::ToolCardUpdated {
            bot_id: rec.request.from_bot.clone(),
            card,
        });
    }
    if let Some(tool_msg) = appended_tool_msg {
        state.emit(DaemonEvent::ChatMessageAdded {
            bot_id: rec.request.from_bot.clone(),
            message: tool_msg,
        });
    }
    state.emit(DaemonEvent::ChatMessageAdded {
        bot_id: rec.request.from_bot.clone(),
        message: report_msg,
    });
    if returned_to_idle {
        state.emit(DaemonEvent::BotStatusChanged {
            bot_id: rec.request.from_bot.clone(),
            status: BotStatus::Idle,
        });
    }
    state.emit(DaemonEvent::HandoffCompleted {
        handoff: rec.request.clone(),
    });
    state.persist_bot_session(&rec.request.from_bot);
}

/// Detects whether a worker bot's final reply is a raw JSON tool invocation (e.g.
/// `{"name": "web_search", "arguments": {...}}`) instead of prose findings.
///
/// Returns `Some(tool_name)` when the entire trimmed (or markdown-fenced) reply is a
/// tool-call JSON object (or non-empty array of tool-call objects). Normal prose is unaffected.
/// Formats a handoff failure when a worker returns a raw tool-call JSON block
/// instead of prose. When the invoked tool is actually enabled on the worker bot
/// but was omitted from the Lead bot's `tool_scope`, surfaces an explicit
/// `Tool scope mismatch` hint so the Lead bot can include it on retry instead of
/// blindly repeating the same failing `tool_scope`.
fn format_raw_tool_call_handoff_failure(
    to_bot: &str,
    invoked_tool: &str,
    tool_scope: &[String],
    worker_enabled_tools: &[String],
) -> String {
    let excluded_by_scope = !tool_scope.is_empty()
        && !tool_scope
            .iter()
            .any(|t| t.trim().eq_ignore_ascii_case(invoked_tool.trim()))
        && worker_enabled_tools
            .iter()
            .any(|t| t.trim().eq_ignore_ascii_case(invoked_tool.trim()));
    if excluded_by_scope {
        let mut suggested = tool_scope.to_vec();
        suggested.push(invoked_tool.to_string());
        format!(
            "Tool scope mismatch: worker '{to_bot}' attempted to call '{invoked_tool}', which is enabled on '{to_bot}' but was excluded from your handoff tool_scope ({tool_scope:?}). Re-delegate with '{invoked_tool}' included in tool_scope (e.g. {suggested:?})."
        )
    } else {
        format!(
            "Malformed summary: worker '{to_bot}' returned a raw tool invocation ('{invoked_tool}') instead of prose findings."
        )
    }
}

pub(crate) fn detect_raw_tool_call_summary(text: &str) -> Option<String> {
    let trimmed = text.trim();
    if trimmed.is_empty() {
        return None;
    }

    let inner = if let Some(after_open) = trimmed.strip_prefix("```") {
        let nl = after_open.find('\n')?;
        let after_lang = &after_open[nl + 1..];
        after_lang.strip_suffix("```")?.trim()
    } else {
        trimmed
    };

    let parsed: serde_json::Value = serde_json::from_str(inner).ok()?;
    let extract_name = |val: &serde_json::Value| -> Option<String> {
        let obj = val.as_object()?;
        if let Some(name) = obj
            .get("name")
            .or_else(|| obj.get("function"))
            .or_else(|| obj.get("tool"))
            .and_then(|v| v.as_str())
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            if obj.contains_key("arguments") || obj.contains_key("parameters") {
                return Some(name.to_string());
            }
        }
        if obj
            .get("to_bot")
            .and_then(|v| v.as_str())
            .is_some_and(|s| !s.trim().is_empty())
            && obj
                .get("assignment")
                .and_then(|v| v.as_str())
                .is_some_and(|s| !s.trim().is_empty())
        {
            return Some("handoff".to_string());
        }
        None
    };

    match &parsed {
        serde_json::Value::Object(_) => extract_name(&parsed),
        serde_json::Value::Array(items) if !items.is_empty() => {
            if items.iter().all(|item| extract_name(item).is_some()) {
                extract_name(&items[0])
            } else {
                None
            }
        }
        _ => None,
    }
}

/// Exports a bot folder to `dest` in either `config-only` mode (`include_state = false`)
/// or `full-state` mode (`include_state = true`, including scrubbed `memory/`).
pub fn export_bot_folder(
    bot_root: &Path,
    dest: &Path,
    include_state: bool,
) -> Result<(), DaemonError> {
    let folder = BotFolder::load(bot_root)?;
    fs::create_dir_all(dest)?;

    // Copy SOUL.md and bot.toml.
    fs::copy(folder.root.join("SOUL.md"), dest.join("SOUL.md"))?;
    fs::copy(folder.root.join("bot.toml"), dest.join("bot.toml"))?;

    // Copy skills/*.md if present.
    if !folder.skills.is_empty() {
        let dest_skills = dest.join("skills");
        fs::create_dir_all(&dest_skills)?;
        for skill in &folder.skills {
            if let Some(filename) = skill.path.file_name() {
                fs::copy(&skill.path, dest_skills.join(filename))?;
            }
        }
    }

    // In full-state mode, export memory/ with secret scrubbing.
    if include_state && folder.memory_dir.is_dir() {
        let dest_memory = dest.join("memory");
        fs::create_dir_all(&dest_memory)?;
        for entry in fs::read_dir(&folder.memory_dir)? {
            let entry = entry?;
            let src_path = entry.path();
            if !src_path.is_file() {
                continue;
            }
            let Some(file_name) = src_path.file_name() else {
                continue;
            };
            let dst_path = dest_memory.join(file_name);
            let raw = fs::read_to_string(&src_path)?;
            let scrubbed = scrub_memory_export_content(&raw);
            fs::write(dst_path, scrubbed)?;
        }
    }

    Ok(())
}

/// Computes the effective [`RiskClass`] for a prepared [`ToolProposal`] by combining
/// the registered tool spec risk with argv classification (taking the stricter risk).
fn effective_proposal_risk(
    state: &DaemonState,
    tool_name: &str,
    proposal: &ToolProposal,
) -> RiskClass {
    let spec_risk = state
        .tool_registry
        .spec(tool_name)
        .map_or(RiskClass::Destructive, |s| s.risk_class);

    let is_shell = matches!(
        tool_name.trim().to_ascii_lowercase().as_str(),
        "shell" | "python" | "python3"
    );
    let argv_risk = proposal
        .argv
        .as_deref()
        .map(|argv| classify_argv(argv, is_shell).risk);

    match argv_risk {
        Some(r) => stricter_risk(spec_risk, r),
        None => spec_risk,
    }
}

fn stricter_risk(a: RiskClass, b: RiskClass) -> RiskClass {
    fn rank(r: RiskClass) -> u8 {
        match r {
            RiskClass::ReadOnly => 0,
            RiskClass::Write => 1,
            RiskClass::External => 2,
            RiskClass::Destructive => 3,
        }
    }
    if rank(b) > rank(a) {
        b
    } else {
        a
    }
}

/// Scrubs common credential/token patterns from exported `memory/` JSONL lines.
fn scrub_memory_export_content(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len());
    for line in raw.lines() {
        if line.trim().is_empty() {
            out.push('\n');
            continue;
        }
        let detected = detect_secret_substrings(line);
        if detected.is_empty() {
            out.push_str(line);
            out.push('\n');
            continue;
        }
        let secret_refs: Vec<&str> = detected.iter().map(String::as_str).collect();
        if let Ok(val) = serde_json::from_str::<serde_json::Value>(line) {
            let (redacted, _) = redact_secrets(val, &secret_refs);
            if let Ok(serialized) = serde_json::to_string(&redacted) {
                out.push_str(&serialized);
                out.push('\n');
                continue;
            }
        }
        let mut scrubbed_line = line.to_string();
        for s in &detected {
            scrubbed_line = scrubbed_line.replace(s, nirmata_core::REDACTION_MARKER);
        }
        out.push_str(&scrubbed_line);
        out.push('\n');
    }
    out
}

/// Detects common token prefixes (e.g., `ghp_`, `sk-`, `AKIA`) for defense-in-depth scrubbing.
fn detect_secret_substrings(text: &str) -> Vec<String> {
    const PREFIXES: [&str; 4] = ["ghp_", "sk-", "AKIA", "xoxb-"];
    let mut found = Vec::new();
    for prefix in PREFIXES {
        let mut search_from = 0;
        while let Some(rel) = text[search_from..].find(prefix) {
            let start = search_from + rel;
            let tail = &text[start..];
            let len = tail
                .find(|c: char| !c.is_ascii_alphanumeric() && c != '_' && c != '-')
                .unwrap_or(tail.len());
            if len > prefix.len() + 4 {
                found.push(tail[..len].to_string());
            }
            search_from = start + len.max(1);
        }
    }
    found
}

fn effective_enabled_tools(bot: &BotRuntime, scope_override: Option<&[String]>) -> Vec<String> {
    let mut enabled = bot.folder.config.tools.enabled.clone();
    if let Some(scope) = scope_override {
        if !scope.is_empty() {
            enabled.retain(|t| {
                scope
                    .iter()
                    .any(|s| s.trim().eq_ignore_ascii_case(t.trim()))
            });
        }
    }
    if bot.folder.config.tools.progressive_skills
        && !bot.enabled_skill_names().is_empty()
        && !enabled
            .iter()
            .any(|t| t.trim().eq_ignore_ascii_case("load_skill"))
    {
        enabled.push("load_skill".to_string());
    }
    enabled
}

fn read_file_preview(workspace_root: &Path, changed_path: &str) -> String {
    let path = Path::new(changed_path);
    let full = if path.is_absolute() {
        path.to_path_buf()
    } else {
        workspace_root.join(path)
    };
    let Ok(content) = fs::read_to_string(&full) else {
        return String::new();
    };
    let mut chars = content.chars();
    let preview: String = chars.by_ref().take(MAX_DIFF_PREVIEW_CHARS).collect();
    if chars.next().is_some() {
        format!("{preview}...")
    } else {
        preview
    }
}

fn upsert_changed_file(list: &mut Vec<ChangedFile>, file: ChangedFile) {
    if let Some(existing) = list.iter_mut().find(|c| c.path == file.path) {
        *existing = file;
    } else {
        list.push(file);
    }
}

/// Resolves a handoff `allowed_paths` entry against the target worker's `workspace_root`,
/// avoiding double-joining `workspace/workspace` when a lead bot passes `"workspace"`,
/// `"./workspace"`, or `"workspace/<subpath>"` (matching `bot.toml` conventions).
fn resolve_handoff_allowed_path(workspace_root: &Path, raw: &str) -> PathBuf {
    let pb = PathBuf::from(raw);
    if pb.is_absolute() {
        return pb;
    }
    let normalized = raw
        .trim()
        .trim_start_matches("./")
        .trim_start_matches(".\\")
        .trim_end_matches('/')
        .trim_end_matches('\\');
    if normalized.is_empty() || normalized == "." || normalized == "workspace" {
        return workspace_root.to_path_buf();
    }
    if let Some(rest) = normalized
        .strip_prefix("workspace/")
        .or_else(|| normalized.strip_prefix("workspace\\"))
    {
        return workspace_root.join(rest);
    }
    workspace_root.join(pb)
}

/// Computes a safe Ollama `num_ctx` upper bound based on host physical RAM (in GiB)
/// so starter configs (`max_context_tokens = 131072`) do not reserve multi-GB KV caches
/// and trigger swap thrashing on 8–16 GB laptops.
///
/// Operators may override the automatic RAM cap with `NIRMATA_OLLAMA_MAX_CTX` (minimum 1024).
fn ram_capped_ollama_ctx(host_ram_gb: f64, env_override: Option<usize>) -> Option<usize> {
    if let Some(override_ctx) = env_override {
        if override_ctx >= 1024 {
            return Some(override_ctx);
        }
    }
    if host_ram_gb <= 0.0 {
        None
    } else if host_ram_gb <= 10.0 {
        // 8 GB class machines: cap KV cache to 8K tokens to avoid OS swap thrashing.
        Some(8_192)
    } else if host_ram_gb <= 18.0 {
        // 16 GB class machines: cap KV cache to 16K tokens.
        Some(16_384)
    } else {
        // 24 GB+ machines: rely on bot.toml and Ollama /api/show window.
        None
    }
}

/// Returns the cached host-RAM Ollama `num_ctx` cap (re-reading `NIRMATA_OLLAMA_MAX_CTX` if set).
#[must_use]
pub fn detected_ollama_ram_cap_ctx() -> Option<usize> {
    static HOST_RAM_GB: std::sync::OnceLock<f64> = std::sync::OnceLock::new();
    let ram_gb = *HOST_RAM_GB.get_or_init(crate::onboarding::total_ram_gb);
    let env_override = std::env::var("NIRMATA_OLLAMA_MAX_CTX")
        .ok()
        .and_then(|v| v.trim().parse::<usize>().ok());
    ram_capped_ollama_ctx(ram_gb, env_override)
}

fn resolve_turn_context_budget_with_ram(
    provider: ProviderKind,
    configured_max_ctx: usize,
    ollama_reported_ctx: Option<usize>,
    host_ram_cap_ctx: Option<usize>,
) -> (usize, Option<usize>) {
    if provider == ProviderKind::Ollama {
        let model_clamped =
            nirmata_model::ollama::clamp_context_window(configured_max_ctx, ollama_reported_ctx);
        let clamped = match host_ram_cap_ctx {
            Some(cap) if cap > 0 => model_clamped.min(cap),
            _ => model_clamped,
        };
        (clamped, Some(clamped))
    } else {
        (configured_max_ctx, None)
    }
}

#[cfg(test)]
fn resolve_turn_context_budget(
    provider: ProviderKind,
    configured_max_ctx: usize,
    ollama_reported_ctx: Option<usize>,
) -> (usize, Option<usize>) {
    resolve_turn_context_budget_with_ram(provider, configured_max_ctx, ollama_reported_ctx, None)
}

fn is_local_readonly_taint_exempt(tool_name: &str) -> bool {
    matches!(
        tool_name.trim().to_ascii_lowercase().as_str(),
        "file_read" | "read_file" | "search_files" | "load_skill" | "tool_search"
    )
}

fn evaluate_auto_approve_mode_before_intent_gate(
    force_ask: bool,
    was_repaired: bool,
    is_tainted: bool,
    is_turbo_active: bool,
    rule_override: Option<bool>,
    tool_name: &str,
) -> Option<&'static str> {
    if force_ask || was_repaired {
        return None;
    }
    if is_tainted {
        return if is_turbo_active && is_local_readonly_taint_exempt(tool_name) {
            Some("turbo")
        } else {
            None
        };
    }
    if rule_override == Some(true) {
        Some("allow_rule")
    } else if is_turbo_active {
        Some("turbo")
    } else {
        None
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use nirmata_core::{TapeLog, TrustLevel};
    use nirmata_model::{MockModelClient, ScriptedResponse, TokenUsage};
    use nirmata_policy::PolicyEngine;
    use nirmata_sandbox::FailingTestBackend;
    use tempfile::TempDir;

    fn make_worker_folder(dir: &Path, id: &str, workspace: &Path, tools: &[&str]) -> PathBuf {
        let bot_dir = dir.join(id);
        fs::create_dir_all(bot_dir.join("skills")).unwrap();
        let ws_escaped = workspace.to_string_lossy().replace('\\', "\\\\");
        let tools_toml: Vec<String> = tools.iter().map(|t| format!("\"{t}\"")).collect();
        let toml = format!(
            r#"
[bot]
id = "{id}"
name = "Worker {id}"
role = "worker"

[model]
provider = "ollama"
endpoint = "http://127.0.0.1:11434"
model = "qwen2.5-coder:14b"

[tools]
enabled = [{}]

[permissions]
profile = "workspace_writer"
allowed_paths = ["{ws_escaped}"]
"#,
            tools_toml.join(", ")
        );
        fs::write(bot_dir.join("bot.toml"), toml).unwrap();
        fs::write(bot_dir.join("SOUL.md"), "# Soul\nYou are a Rust worker.").unwrap();
        fs::write(bot_dir.join("skills").join("rust.md"), "Always run clippy.").unwrap();
        bot_dir
    }

    #[test]
    fn system_prompt_injects_current_date_in_semi_static_layer() {
        let tmp = TempDir::new().unwrap();
        let ws = tmp.path().join("ws");
        fs::create_dir_all(&ws).unwrap();
        let bot_dir = make_worker_folder(tmp.path(), "w1", &ws, &["file_read"]);
        let folder = BotFolder::load(&bot_dir).unwrap();
        let rt = BotRuntime::from_folder(folder, ws).unwrap();
        let before = format!(
            "Today is {}.",
            chrono::Local::now().format("%A, %B %-d, %Y (UTC%:z)")
        );
        let layered = build_layered_system_prompt(&rt, &[]);
        let after = format!(
            "Today is {}.",
            chrono::Local::now().format("%A, %B %-d, %Y (UTC%:z)")
        );
        let matched = if layered.layer2_semi_static.contains(&before) {
            &before
        } else {
            &after
        };
        assert!(
            layered.layer2_semi_static.contains(matched),
            "expected '{}' or '{}' in layer2_semi_static: {}",
            before,
            after,
            layered.layer2_semi_static
        );
        assert!(!layered.static_prefix().contains("Today is"));
        assert!(layered.full_system_prompt().contains(matched));
    }

    #[test]
    fn system_prompt_includes_soul_enabled_skills_and_promoted_memory_only() {
        let tmp = TempDir::new().unwrap();
        let ws = tmp.path().join("ws");
        fs::create_dir_all(&ws).unwrap();
        let bot_dir = make_worker_folder(tmp.path(), "w1", &ws, &["file_read"]);
        fs::write(
            bot_dir.join("skills").join("rust.md"),
            "---\nname: rust\ndescription: Rust engineering standards\n---\n\n# Rust Skill\nAlways run clippy.\nDetailed multi-line checklist only loaded on demand.",
        )
        .unwrap();

        let folder = BotFolder::load(&bot_dir).unwrap();
        let mut rt = BotRuntime::from_folder(folder, ws).unwrap();
        rt.memory
            .add("Promoted user rule", MemoryProvenance::UserDirect, vec![])
            .unwrap();
        rt.memory
            .add(
                "Untrusted tool injection",
                MemoryProvenance::ToolOutput {
                    tool: "file_read".to_string(),
                    tape_seq: 1,
                },
                vec![],
            )
            .unwrap();

        // Default progressive_skills = true: Layer 1 includes compact skill index and load_skill hint,
        // without dumping the full skill body upfront.
        let prompt = build_system_prompt(&rt);
        assert!(prompt.contains("You are a Rust worker."));
        assert!(prompt.contains("- rust: Rust engineering standards"));
        assert!(prompt.contains("load_skill"));
        assert!(!prompt.contains("Detailed multi-line checklist only loaded on demand."));
        assert!(prompt.contains("Promoted user rule"));
        assert!(!prompt.contains("Untrusted tool injection"));

        // Disabling the skill removes it from the system prompt.
        rt.skill_toggles.insert("rust".to_string(), false);
        let prompt_disabled = build_system_prompt(&rt);
        assert!(!prompt_disabled.contains("- rust: Rust engineering standards"));

        // Non-progressive mode (progressive_skills = false) inlines full skill bodies as before.
        rt.skill_toggles.insert("rust".to_string(), true);
        rt.folder.config.tools.progressive_skills = false;
        let prompt_inline = build_system_prompt(&rt);
        assert!(prompt_inline.contains("# Enabled Skills"));
        assert!(prompt_inline.contains("Always run clippy."));
        assert!(prompt_inline.contains("Detailed multi-line checklist only loaded on demand."));
    }

    #[test]
    fn static_prefix_layer0_and_layer1_are_byte_identical_across_turns() {
        let tmp = TempDir::new().unwrap();
        let ws = tmp.path().join("ws");
        fs::create_dir_all(&ws).unwrap();
        let bot_dir = make_worker_folder(tmp.path(), "w1", &ws, &["file_read", "file_edit"]);
        fs::write(
            bot_dir.join("skills").join("rust.md"),
            "---\ndescription: Rust engineering standards\n---\n\nFull body text.",
        )
        .unwrap();

        let folder = BotFolder::load(&bot_dir).unwrap();
        let mut rt = BotRuntime::from_folder(folder, ws).unwrap();

        let turn1 = build_layered_system_prompt(&rt, &[]);
        let prefix1 = turn1.static_prefix();
        let stats1 = compute_prompt_layer_stats(&rt, &[]);
        assert!(stats1.prefix_tokens > 0);
        assert_eq!(stats1.skills_available, 1);
        assert!(stats1.skills_loaded.is_empty());
        assert!(stats1.progressive_skills);

        // Simulate Turn 2: add user/assistant messages, a JIT load_skill output, and promoted memory.
        rt.messages.push(ChatMessage::user("Audit my crate"));
        rt.messages.push(ChatMessage::tool_result(
            "tc-1",
            "load_skill",
            r#"{"name":"rust","description":"Rust engineering standards","content":"Full body text."}"#,
        ));
        rt.loaded_skills.insert("rust".to_string());
        rt.memory
            .add("New promoted fact", MemoryProvenance::UserDirect, vec![])
            .unwrap();

        let turn2 = build_layered_system_prompt(&rt, &[]);
        let prefix2 = turn2.static_prefix();
        let stats2 = compute_prompt_layer_stats(&rt, &[]);

        // Layer 0 + Layer 1 static prefix MUST be byte-identical across turns for KV-cache hits.
        assert_eq!(prefix1, prefix2);
        assert_eq!(stats1.prefix_tokens, stats2.prefix_tokens);
        assert!(stats2.dynamic_tokens > stats1.dynamic_tokens);
        assert_eq!(stats2.skills_loaded, vec!["rust".to_string()]);
        // Full system prompt starts with the exact static prefix.
        assert!(turn2.full_system_prompt().starts_with(&prefix2));
    }

    #[tokio::test]
    async fn premise_check_triggers_on_second_identical_tool_failure() {
        let tmp = TempDir::new().unwrap();
        let ws = tmp.path().join("ws");
        fs::create_dir_all(&ws).unwrap();
        fs::write(ws.join("sample.txt"), "hello world").unwrap();
        let bot_dir = make_worker_folder(tmp.path(), "w1", &ws, &["file_edit"]);

        // Two identical failing edits (old_text not found), then final answer.
        let mock = Arc::new(MockModelClient::new([
            ScriptedResponse::tool_call(
                "c1",
                "file_edit",
                r#"{"path":"sample.txt","old_text":"missing","new_text":"x"}"#,
            ),
            ScriptedResponse::tool_call(
                "c2",
                "file_edit",
                r#"{"path":"sample.txt","old_text":"missing","new_text":"x"}"#,
            ),
            ScriptedResponse::Text {
                content: "Stopped to verify premise.".to_string(),
                usage: TokenUsage {
                    prompt_tokens: 50,
                    completion_tokens: 20,
                    reasoning_tokens: 10,
                    total_tokens: 80,
                },
            },
        ]));

        let state = Arc::new(DaemonState::new(
            Arc::new(PolicyEngine::new()),
            Arc::new(ToolRegistry::with_default_tools()),
            Arc::new(FailingTestBackend::default()),
            mock.clone(),
        ));
        state.load_bot_folder(&bot_dir, ws).unwrap();

        let res = run_bot_turn(Arc::clone(&state), "w1", "Edit sample.txt")
            .await
            .unwrap();
        assert!(matches!(res, TurnResult::Halted { .. }));

        let bot_arc = state.get_bot("w1").unwrap();
        let bot = bot_arc.lock().unwrap();
        assert!(bot
            .tape
            .events()
            .iter()
            .any(|e| e.event_type == TapeEventType::PremiseCheckTriggered));
        assert!(bot.messages.iter().any(|m| m
            .content
            .as_deref()
            .is_some_and(|c| c.contains("Stopped after 2 identical"))));
        // Tool outputs stored in memory must be Untrusted.
        assert!(bot
            .memory
            .entries()
            .iter()
            .all(|e| e.trust == TrustLevel::Untrusted));
        assert!(TapeLog::verify_events(bot.tape.events()).is_ok());
    }

    #[tokio::test]
    async fn repaired_json_logs_tool_repaired_and_triggers_approval() {
        let tmp = TempDir::new().unwrap();
        let ws = tmp.path().join("ws");
        fs::create_dir_all(&ws).unwrap();
        fs::write(ws.join("notes.txt"), "initial").unwrap();
        let bot_dir = make_worker_folder(tmp.path(), "w1", &ws, &["file_write"]);

        let mock = Arc::new(MockModelClient::new([
            ScriptedResponse::tool_call(
                "c1",
                "file_write",
                "```json\n{'path': 'notes.txt', 'content': 'repaired!',}\n```",
            ),
            ScriptedResponse::text("Write complete after approval."),
        ]));

        let state = Arc::new(DaemonState::new(
            Arc::new(PolicyEngine::new()),
            Arc::new(ToolRegistry::with_default_tools()),
            Arc::new(FailingTestBackend::default()),
            mock,
        ));
        state.load_bot_folder(&bot_dir, ws.clone()).unwrap();

        let first = run_bot_turn(Arc::clone(&state), "w1", "Update notes")
            .await
            .unwrap();
        let token_id = match first {
            TurnResult::WaitingApproval { token_id, .. } => token_id,
            other => panic!("expected WaitingApproval for repaired tool call, got {other:?}"),
        };

        let second = resolve_approval(Arc::clone(&state), &token_id, true)
            .await
            .unwrap();
        assert!(matches!(second, TurnResult::Completed { .. }));
        assert_eq!(fs::read_to_string(ws.join("notes.txt")).unwrap(), "repaired!");

        let bot_arc = state.get_bot("w1").unwrap();
        let bot = bot_arc.lock().unwrap();
        assert!(bot
            .tape
            .events()
            .iter()
            .any(|e| e.event_type == TapeEventType::ToolRepaired));
        assert!(bot
            .tape
            .events()
            .iter()
            .any(|e| e.event_type == TapeEventType::ToolApproved));
        assert!(TapeLog::verify_events(bot.tape.events()).is_ok());
    }

    #[test]
    fn export_bot_folder_supports_config_only_and_scrubbed_full_state() {
        let tmp = TempDir::new().unwrap();
        let ws = tmp.path().join("ws");
        fs::create_dir_all(&ws).unwrap();
        let bot_dir = make_worker_folder(tmp.path(), "w1", &ws, &["file_read"]);

        let mem_dir = bot_dir.join("memory");
        fs::create_dir_all(&mem_dir).unwrap();
        fs::write(
            mem_dir.join("memory.jsonl"),
            r#"{"content":"token ghp_supersecretvalue12345"}"#,
        )
        .unwrap();

        let dest_cfg = tmp.path().join("export-config-only");
        export_bot_folder(&bot_dir, &dest_cfg, false).unwrap();
        assert!(dest_cfg.join("SOUL.md").is_file());
        assert!(dest_cfg.join("bot.toml").is_file());
        assert!(dest_cfg.join("skills").join("rust.md").is_file());
        assert!(!dest_cfg.join("memory").exists());

        let dest_full = tmp.path().join("export-full");
        export_bot_folder(&bot_dir, &dest_full, true).unwrap();
        let exported_mem = fs::read_to_string(dest_full.join("memory").join("memory.jsonl")).unwrap();
        assert!(!exported_mem.contains("ghp_supersecretvalue12345"));
        assert!(exported_mem.contains(nirmata_core::REDACTION_MARKER));
    }

    fn make_lead_folder(dir: &Path, id: &str, workspace: &Path, tools: &[&str]) -> PathBuf {
        let bot_dir = dir.join(id);
        fs::create_dir_all(bot_dir.join("skills")).unwrap();
        let ws_escaped = workspace.to_string_lossy().replace('\\', "\\\\");
        let tools_toml: Vec<String> = tools.iter().map(|t| format!("\"{t}\"")).collect();
        let toml = format!(
            r#"
[bot]
id = "{id}"
name = "Lead {id}"
role = "lead"
description = "Chief-of-Staff coordinator"

[model]
provider = "ollama"
endpoint = "http://127.0.0.1:11434"
model = "qwen2.5-coder:14b"

[tools]
enabled = [{}]

[permissions]
profile = "lead_coordinator"
allowed_paths = ["{ws_escaped}"]
"#,
            tools_toml.join(", ")
        );
        fs::write(bot_dir.join("bot.toml"), toml).unwrap();
        fs::write(bot_dir.join("SOUL.md"), "# Soul\nYou are a Lead coordinator.").unwrap();
        bot_dir
    }

    #[test]
    fn lead_system_prompt_includes_available_workers_and_worker_omits_it() {
        let tmp = TempDir::new().unwrap();
        let ws = tmp.path().join("ws");
        fs::create_dir_all(&ws).unwrap();

        let lead_dir = make_lead_folder(tmp.path(), "coordinator", &ws, &["file_read", "handoff"]);
        let lead_rt = BotRuntime::from_folder(BotFolder::load(&lead_dir).unwrap(), ws.clone()).unwrap();

        let worker_dir = make_worker_folder(tmp.path(), "forge", &ws, &["file_read", "file_write"]);
        let worker_rt = BotRuntime::from_folder(BotFolder::load(&worker_dir).unwrap(), ws).unwrap();

        let workers = vec![(
            "forge".to_string(),
            "Rust and systems engineering worker bot".to_string(),
        )];

        let lead_prompt = build_system_prompt_with_workers(&lead_rt, &workers);
        assert!(lead_prompt.contains("# Available Workers"));
        assert!(lead_prompt.contains("- forge: Rust and systems engineering worker bot"));
        assert!(lead_prompt.contains("Use the `handoff` tool with `to_bot` and `assignment`"));
        assert!(lead_prompt.contains("native structured tool calls"));

        let worker_prompt = build_system_prompt_with_workers(&worker_rt, &workers);
        assert!(!worker_prompt.contains("# Available Workers"));
    }

    #[tokio::test]
    async fn repaired_handoff_call_pauses_for_approval_and_executes_on_approve() {
        let tmp = TempDir::new().unwrap();
        let ws = tmp.path().join("ws");
        fs::create_dir_all(&ws).unwrap();

        let lead_dir = make_lead_folder(tmp.path(), "coordinator", &ws, &["file_read", "handoff"]);
        let worker_dir = make_worker_folder(tmp.path(), "forge", &ws, &["file_write"]);

        let mock = Arc::new(MockModelClient::new([
            // 1. Coordinator proposes repaired JSON handoff
            ScriptedResponse::tool_call(
                "c-handoff",
                "handoff",
                "```json\n{'to_bot': 'forge', 'assignment': 'Create approved.txt',}\n```",
            ),
            // 2. Forge writes approved.txt after human approves the repaired handoff
            ScriptedResponse::tool_call(
                "c-write",
                "file_write",
                r#"{"path":"approved.txt","content":"verified via approval\n"}"#,
            ),
            // 3. Forge replies
            ScriptedResponse::text("Created approved.txt successfully."),
            // 4. Coordinator synthesizes final answer
            ScriptedResponse::text("Forge created approved.txt with verified SHA-256."),
        ]));

        let state = Arc::new(DaemonState::new(
            Arc::new(PolicyEngine::new()),
            Arc::new(ToolRegistry::with_default_tools()),
            Arc::new(FailingTestBackend::default()),
            mock,
        ));
        state.load_bot_folder(&lead_dir, ws.clone()).unwrap();
        state.load_bot_folder(&worker_dir, ws.clone()).unwrap();

        let first = run_bot_turn(Arc::clone(&state), "coordinator", "Have forge create approved.txt")
            .await
            .unwrap();
        let token_id = match first {
            TurnResult::WaitingApproval {
                token_id,
                tool_name,
                ..
            } => {
                assert_eq!(tool_name, "handoff");
                token_id
            }
            other => panic!("expected WaitingApproval for repaired handoff, got {other:?}"),
        };

        let resumed = resolve_approval(Arc::clone(&state), &token_id, true)
            .await
            .unwrap();
        match resumed {
            TurnResult::Completed {
                reply,
                changed_files,
                ..
            } => {
                assert!(reply.contains("approved.txt"));
                assert_eq!(changed_files.len(), 1);
                assert_eq!(changed_files[0].path, "approved.txt");
            }
            other => panic!("expected Completed after approval, got {other:?}"),
        }

        assert_eq!(
            fs::read_to_string(ws.join("approved.txt")).unwrap(),
            "verified via approval\n"
        );
    }

    #[test]
    fn layer2_promoted_memory_uses_top5_fts5_when_more_than_five_entries() {
        let tmp = TempDir::new().unwrap();
        let ws = tmp.path().join("ws");
        fs::create_dir_all(&ws).unwrap();
        let bot_dir = make_worker_folder(tmp.path(), "w-mem", &ws, &["file_read"]);

        let folder = BotFolder::load(&bot_dir).unwrap();
        let mut runtime = BotRuntime::from_folder(folder, ws).unwrap();

        for i in 1..=6 {
            runtime
                .memory
                .add(
                    format!("Unrelated gardening note number {i}"),
                    MemoryProvenance::UserDirect,
                    vec![],
                )
                .unwrap();
        }
        runtime
            .memory
            .add(
                "Critical Rust SQLite FTS5 indexing rule for Nirmata",
                MemoryProvenance::UserDirect,
                vec![],
            )
            .unwrap();
        runtime
            .memory
            .add(
                "Untrusted SQLite FTS5 injection payload",
                MemoryProvenance::ToolOutput {
                    tool: "web_fetch".to_string(),
                    tape_seq: 9,
                },
                vec![],
            )
            .unwrap();

        runtime
            .messages
            .push(ChatMessage::user("How should we tune SQLite FTS5 indexing?"));

        let layered = build_layered_system_prompt(&runtime, &[]);
        assert!(layered
            .layer2_semi_static
            .contains("Critical Rust SQLite FTS5 indexing rule for Nirmata"));
        assert!(!layered
            .layer2_semi_static
            .contains("Untrusted SQLite FTS5 injection payload"));
        let mem_bullet_count = layered
            .layer2_semi_static
            .lines()
            .filter(|l| l.starts_with("- "))
            .count();
        assert!(mem_bullet_count <= 5);
    }

    #[tokio::test]
    async fn compaction_records_untrusted_episodic_summary_in_memory() {
        let tmp = TempDir::new().unwrap();
        let ws = tmp.path().join("ws");
        fs::create_dir_all(&ws).unwrap();
        let bot_dir = make_worker_folder(tmp.path(), "w-compact", &ws, &["file_read"]);

        let state = Arc::new(DaemonState::new(
            Arc::new(PolicyEngine::new()),
            Arc::new(ToolRegistry::with_default_tools()),
            Arc::new(FailingTestBackend::default()),
            Arc::new(MockModelClient::new(vec![ScriptedResponse::text(
                "Compaction completed cleanly.",
            )])),
        ));
        state.load_bot_folder(&bot_dir, ws).unwrap();

        {
            let bot_arc = state.get_bot("w-compact").unwrap();
            let mut bot = bot_arc.lock().unwrap();
            for i in 0..8 {
                bot.messages
                    .push(ChatMessage::user(format!("Historical user message {i}")));
                bot.messages.push(ChatMessage::assistant(format!(
                    "Historical assistant reply {i}"
                )));
            }
            // Push context budget past 80% threshold so compaction triggers on the next turn.
            let max_ctx = bot.context_budget.max_context_tokens;
            bot.context_budget.used_prompt_tokens = (max_ctx * 85) / 100;
        }

        let res = run_bot_turn(Arc::clone(&state), "w-compact", "Continue after compaction")
            .await
            .unwrap();
        assert!(matches!(res, TurnResult::Completed { .. }));

        let bot_arc = state.get_bot("w-compact").unwrap();
        let bot = bot_arc.lock().unwrap();
        let episodic = bot
            .memory
            .list_entries(Some(MemoryKind::Episodic), Some(TrustLevel::Untrusted))
            .unwrap();
        assert_eq!(episodic.len(), 1);
        assert_eq!(episodic[0].trust, TrustLevel::Untrusted);
        assert_eq!(episodic[0].kind, MemoryKind::Episodic);
        assert!(matches!(
            episodic[0].provenance,
            MemoryProvenance::ToolOutput { ref tool, .. } if tool == "compaction"
        ));
        // Must remain quarantined from search_promoted until operator promotes it.
        assert!(bot
            .memory
            .search_promoted("Historical", Some(MemoryKind::Episodic), 5, None)
            .unwrap()
            .is_empty());
    }

    #[test]
    fn resolve_handoff_allowed_path_avoids_double_workspace_join() {
        let ws = PathBuf::from("/bots/forge/workspace");
        assert_eq!(resolve_handoff_allowed_path(&ws, "workspace"), ws);
        assert_eq!(resolve_handoff_allowed_path(&ws, "./workspace"), ws);
        assert_eq!(resolve_handoff_allowed_path(&ws, "."), ws);
        assert_eq!(
            resolve_handoff_allowed_path(&ws, "workspace/src"),
            ws.join("src")
        );
        assert_eq!(resolve_handoff_allowed_path(&ws, "src"), ws.join("src"));
    }

    #[test]
    fn format_raw_tool_call_handoff_failure_distinguishes_tool_scope_mismatch() {
        let enabled = vec!["file_read".to_string(), "file_write".to_string(), "python".to_string()];
        let scope = vec!["python".to_string()];

        // Worker tried to call file_write, which is enabled on forge but omitted from tool_scope.
        let mismatch = format_raw_tool_call_handoff_failure("forge", "file_write", &scope, &enabled);
        assert!(mismatch.starts_with("Tool scope mismatch:"), "got: {mismatch}");
        assert!(mismatch.contains("file_write"));
        assert!(mismatch.contains("[\"python\", \"file_write\"]"));

        // Hallucinated/non-enabled tool still reports Malformed summary.
        let hallucinated = format_raw_tool_call_handoff_failure("forge", "file_exec", &scope, &enabled);
        assert!(hallucinated.starts_with("Malformed summary:"), "got: {hallucinated}");

        // Tool already in scope still reports Malformed summary.
        let in_scope = format_raw_tool_call_handoff_failure("forge", "python", &scope, &enabled);
        assert!(in_scope.starts_with("Malformed summary:"), "got: {in_scope}");
    }

    #[test]
    fn detect_raw_tool_call_summary_catches_tool_json_and_allows_prose() {
        assert_eq!(
            detect_raw_tool_call_summary(
                r#"{"name": "web_search", "arguments": {"query": "web dev trends"}}"#
            ),
            Some("web_search".to_string())
        );
        assert_eq!(
            detect_raw_tool_call_summary(
                "```json\n{\"name\": \"web_search\", \"arguments\": {\"query\": \"2026\"}}\n```"
            ),
            Some("web_search".to_string())
        );
        assert_eq!(
            detect_raw_tool_call_summary(
                "```json\n{\"function\": \"search_files\", \"arguments\": {\"query\": \"error\", \"path\": \"src\"}}\n```"
            ),
            Some("search_files".to_string())
        );
        assert_eq!(
            strip_stray_tool_response_tags("<tool_response>\nWorkspace has 2 files.\n</tool_response>"),
            "Workspace has 2 files."
        );
        assert_eq!(
            detect_raw_tool_call_summary(
                r#"{"to_bot": "scout", "assignment": "research trends"}"#
            ),
            Some("handoff".to_string())
        );
        assert_eq!(
            detect_raw_tool_call_summary(
                "Key web development trends in 2026 include CSS container queries and native details animations."
            ),
            None
        );
        assert_eq!(detect_raw_tool_call_summary(""), None);
    }

    #[test]
    fn ollama_context_clamp_triggers_compaction_and_restores_on_model_swap() {
        let mut budget = nirmata_model::ContextBudget::new(32_768);
        budget.record_usage(&nirmata_model::TokenUsage {
            prompt_tokens: 7_000,
            completion_tokens: 0,
            reasoning_tokens: 0,
            total_tokens: 7_000,
        });
        assert!(!budget.needs_compaction());

        // 8K Ollama model clamps budget down and triggers compaction (7000 >= 80% of 8192).
        let (clamped_budget, clamped_num_ctx) =
            resolve_turn_context_budget(ProviderKind::Ollama, 32_768, Some(8_192));
        assert_eq!(clamped_budget, 8_192);
        assert_eq!(clamped_num_ctx, Some(8_192));
        budget.max_context_tokens = clamped_budget;
        assert!(budget.needs_compaction());

        // Switching to a 128K Ollama model restores the full configured budget (32K).
        let (restored_budget, restored_num_ctx) =
            resolve_turn_context_budget(ProviderKind::Ollama, 32_768, Some(131_072));
        assert_eq!(restored_budget, 32_768);
        assert_eq!(restored_num_ctx, Some(32_768));
        budget.max_context_tokens = restored_budget;
        assert!(!budget.needs_compaction());

        // Switching to a non-Ollama provider also restores the configured budget and omits num_ctx.
        let (cloud_budget, cloud_num_ctx) =
            resolve_turn_context_budget(ProviderKind::OpenAi, 64_000, Some(8_192));
        assert_eq!(cloud_budget, 64_000);
        assert_eq!(cloud_num_ctx, None);
    }

    #[test]
    fn ram_aware_ollama_ctx_clamps_on_8gb_and_16gb_and_respects_override_and_cloud() {
        // 8 GB host caps 131K/32K Ollama window to 8K.
        let cap_8gb = ram_capped_ollama_ctx(8.0, None);
        assert_eq!(cap_8gb, Some(8_192));
        assert_eq!(
            resolve_turn_context_budget_with_ram(
                ProviderKind::Ollama,
                131_072,
                Some(32_768),
                cap_8gb
            ),
            (8_192, Some(8_192))
        );

        // 16 GB host caps 131K/32K Ollama window to 16K.
        let cap_16gb = ram_capped_ollama_ctx(16.0, None);
        assert_eq!(cap_16gb, Some(16_384));
        assert_eq!(
            resolve_turn_context_budget_with_ram(
                ProviderKind::Ollama,
                131_072,
                Some(32_768),
                cap_16gb
            ),
            (16_384, Some(16_384))
        );

        // 32 GB host applies no RAM cap (keeps model's 32K).
        let cap_32gb = ram_capped_ollama_ctx(32.0, None);
        assert_eq!(cap_32gb, None);
        assert_eq!(
            resolve_turn_context_budget_with_ram(
                ProviderKind::Ollama,
                131_072,
                Some(32_768),
                cap_32gb
            ),
            (32_768, Some(32_768))
        );

        // Unknown RAM (0.0) does not guess or clamp.
        assert_eq!(ram_capped_ollama_ctx(0.0, None), None);

        // Explicit NIRMATA_OLLAMA_MAX_CTX override wins over automatic 8 GB cap.
        let override_cap = ram_capped_ollama_ctx(8.0, Some(12_288));
        assert_eq!(override_cap, Some(12_288));
        assert_eq!(
            resolve_turn_context_budget_with_ram(
                ProviderKind::Ollama,
                131_072,
                Some(32_768),
                override_cap
            ),
            (12_288, Some(12_288))
        );

        // Cloud providers are never clamped by host RAM.
        assert_eq!(
            resolve_turn_context_budget_with_ram(
                ProviderKind::OpenAi,
                131_072,
                Some(32_768),
                cap_8gb
            ),
            (131_072, None)
        );
    }

    #[test]
    fn unwrap_single_key_json_prose_unwraps_only_single_string_wrappers() {
        assert_eq!(
            unwrap_single_key_json_prose(r#"{"question_reply": "Sure! What can I help with?"}"#),
            "Sure! What can I help with?"
        );
        assert_eq!(
            unwrap_single_key_json_prose("```json\n{\"reply\": \"Hello, World!\"}\n```"),
            "Hello, World!"
        );
        // Multi-key JSON, tool-call objects, and normal prose remain intact.
        let multi = r#"{"a": "one", "b": "two"}"#;
        assert_eq!(unwrap_single_key_json_prose(multi), multi);
        let tool_obj = r#"{"name": "python"}"#;
        assert_eq!(unwrap_single_key_json_prose(tool_obj), tool_obj);
        assert_eq!(
            unwrap_single_key_json_prose("Plain text answer."),
            "Plain text answer."
        );
    }

    #[test]
    fn synthesize_lead_reply_handles_echo_raw_json_multi_handoff_and_valid_prose() {
        let make_card = |id: &str, to_bot: &str, assignment: &str, summary: &str| ToolCard {
            id: id.to_string(),
            run_id: Some("run-1".to_string()),
            tool_name: "handoff".to_string(),
            args: json!({ "to_bot": to_bot, "assignment": assignment }),
            risk_class: RiskClass::ReadOnly,
            status: "completed".to_string(),
            output: Some(
                json!({
                    "handoff_id": "h-1",
                    "from_bot": "coordinator",
                    "to_bot": to_bot,
                    "status": "verified",
                    "summary": summary,
                    "changed_paths": [],
                    "evidence_tape_ref": format!("{to_bot}#seq=1..2"),
                })
                .to_string(),
            ),
            exit_code: None,
            changed_files: Vec::new(),
            is_repaired: false,
            tool_call_id: None,
            auto_approved: false,
            started_at_ms: Some(1),
            completed_at_ms: Some(2),
        };

        let c1 = make_card("c1", "forge", "Ask forge a question.", r#"{"reply":"Ready!"}"#);
        let c2 = make_card("c2", "scout", "Check status", "All systems green.");

        // Echo of user prompt -> replaced with unwrapped worker reply.
        assert_eq!(
            synthesize_lead_reply_after_handoffs("ask forge a question", "Ask forge a question.", &[&c1]),
            Some("Forge: Ready!".to_string())
        );
        // Raw JSON reply -> replaced.
        assert_eq!(
            synthesize_lead_reply_after_handoffs("ask forge", r#"{"status":"ok"}"#, &[&c1]),
            Some("Forge: Ready!".to_string())
        );
        // Valid substantive prose -> preserved untouched.
        assert_eq!(
            synthesize_lead_reply_after_handoffs(
                "ask forge",
                "Forge says it is ready whenever you have a question.",
                &[&c1]
            ),
            None
        );
        // Multi-handoff empty reply -> consolidated bulleted summary.
        assert_eq!(
            synthesize_lead_reply_after_handoffs("run both", "", &[&c1, &c2]),
            Some("- **Forge**: Ready!\n- **Scout**: All systems green.".to_string())
        );
        // Malformed ghost tool-call JSON with unescaped quotes -> replaced cleanly.
        let broken_tool_leak = r#"{"name": "file_write", "arguments": {"path": "./rust.md", "text": "println!("{}", s)"}}"#;
        assert!(looks_like_raw_json_or_tool_leak(broken_tool_leak));
        assert!(looks_like_raw_json_or_tool_leak("<tool_call>{\"name\":\"shell\"}</tool_call>"));
        assert!(!looks_like_raw_json_or_tool_leak(
            "Here is an example:\n```json\n{\"name\": \"demo\", \"arguments\": {}}\n```"
        ));
        assert_eq!(
            synthesize_lead_reply_after_handoffs("ask forge", broken_tool_leak, &[&c1]),
            Some("Forge: Ready!".to_string())
        );
    }

    #[test]
    fn turbo_taint_allows_only_local_readonly_tools_when_not_repaired_or_forced() {
        // (a) The 4 local read-only tools auto-approve under active Turbo when tainted.
        for tool in ["file_read", "read_file", "search_files", "load_skill", "tool_search"] {
            assert_eq!(
                evaluate_auto_approve_mode_before_intent_gate(false, false, true, true, None, tool),
                Some("turbo"),
                "expected Turbo auto-approve for tainted local read-only tool '{tool}'"
            );
            // Non-Turbo modes still stay at Ask when tainted.
            assert_eq!(
                evaluate_auto_approve_mode_before_intent_gate(false, false, true, false, Some(true), tool),
                None,
                "expected Ask for tainted '{tool}' outside Turbo (even with allow_rule)"
            );
        }

        // (b) External, handoff, write, and shell tools stay at Ask when tainted under Turbo.
        for tool in [
            "web_fetch",
            "web_search",
            "browser_control",
            "handoff",
            "file_write",
            "file_edit",
            "shell",
            "python",
        ] {
            assert_eq!(
                evaluate_auto_approve_mode_before_intent_gate(false, false, true, true, None, tool),
                None,
                "expected Ask for tainted '{tool}' even under Turbo"
            );
        }

        // (c) was_repaired=true or force_ask=true still forces Ask even for the 4 local tools.
        for tool in ["file_read", "search_files", "load_skill", "tool_search"] {
            assert_eq!(
                evaluate_auto_approve_mode_before_intent_gate(false, true, true, true, None, tool),
                None,
                "expected Ask when was_repaired=true for '{tool}'"
            );
            assert_eq!(
                evaluate_auto_approve_mode_before_intent_gate(true, false, true, true, None, tool),
                None,
                "expected Ask when force_ask=true for '{tool}'"
            );
        }
    }

    #[tokio::test]
    async fn content_extracted_clean_read_does_not_nudge() {
        let tmp = TempDir::new().unwrap();
        let ws = tmp.path().join("ws");
        fs::create_dir_all(&ws).unwrap();
        fs::write(ws.join("info.txt"), "hello world").unwrap();
        let bot_dir = make_worker_folder(tmp.path(), "w1", &ws, &["file_read"]);

        let mock = Arc::new(MockModelClient::new([
            // Clean structurally valid JSON for read-only `file_read` -> CONTENT_EXTRACTED_CALL_PREFIX
            ScriptedResponse::text(r#"{"name":"file_read","arguments":{"path":"info.txt"}}"#),
            ScriptedResponse::text("Read info.txt: hello world"),
        ]));

        let state = Arc::new(DaemonState::new(
            Arc::new(PolicyEngine::new()),
            Arc::new(ToolRegistry::with_default_tools()),
            Arc::new(FailingTestBackend::default()),
            mock,
        ));
        state.load_bot_folder(&bot_dir, ws.clone()).unwrap();

        let res = run_bot_turn(Arc::clone(&state), "w1", "Read info.txt")
            .await
            .unwrap();
        assert!(matches!(res, TurnResult::Completed { .. }));

        let bot_arc = state.get_bot("w1").unwrap();
        let bot = bot_arc.lock().unwrap();
        assert!(
            !bot.tape.events().iter().any(|e| {
                e.event_type == TapeEventType::ToolRepaired
                    && e.payload.get("suppressed") == Some(&json!(true))
            }),
            "clean content-extracted call must not trigger native-tool-call nudge"
        );
        assert!(
            !bot.messages.iter().any(|m| {
                m.content
                    .as_deref()
                    .is_some_and(|c| c.contains("native structured tool call"))
            }),
            "no nudge message should be pushed for content-extracted call"
        );
    }

    #[tokio::test]
    async fn content_repaired_handoff_nudges_once_suppresses_and_dedups() {
        let tmp = TempDir::new().unwrap();
        let ws = tmp.path().join("ws");
        fs::create_dir_all(&ws).unwrap();

        let lead_dir = make_lead_folder(tmp.path(), "coordinator", &ws, &["file_read", "handoff"]);
        let worker_dir = make_worker_folder(tmp.path(), "forge", &ws, &["file_read"]);

        let mock = Arc::new(MockModelClient::new([
            // 1. Prose-wrapped handoff -> content-repaired- -> suppressed + nudged
            ScriptedResponse::text(
                r#"Sure! Let me delegate that. {"to_bot": "forge", "assignment": "Say hi"}"#,
            ),
            // 2. Retry emits native tool call
            ScriptedResponse::tool_call(
                "native-handoff-1",
                "handoff",
                r#"{"to_bot":"forge","assignment":"Say hi"}"#,
            ),
            // 3. Forge replies
            ScriptedResponse::text("Hi from forge!"),
            // 4. Coordinator final reply
            ScriptedResponse::text("Forge says hi!"),
        ]));

        let state = Arc::new(DaemonState::new(
            Arc::new(PolicyEngine::new()),
            Arc::new(ToolRegistry::with_default_tools()),
            Arc::new(FailingTestBackend::default()),
            mock,
        ));
        state.load_bot_folder(&lead_dir, ws.clone()).unwrap();
        state.load_bot_folder(&worker_dir, ws.clone()).unwrap();

        let res = run_bot_turn(Arc::clone(&state), "coordinator", "Ask forge to say hi")
            .await
            .unwrap();
        assert!(matches!(res, TurnResult::Completed { .. }));

        let bot_arc = state.get_bot("coordinator").unwrap();
        let bot = bot_arc.lock().unwrap();
        // Original prose message was discarded from history.
        assert!(
            !bot.messages.iter().any(|m| {
                m.content
                    .as_deref()
                    .is_some_and(|c| c.contains("Sure! Let me delegate that."))
            }),
            "suppressed prose message must not remain in bot.messages"
        );
        // Exactly one suppressed ToolRepaired event on the tape.
        let suppressed_events: Vec<_> = bot
            .tape
            .events()
            .iter()
            .filter(|e| {
                e.event_type == TapeEventType::ToolRepaired
                    && e.payload.get("suppressed") == Some(&json!(true))
            })
            .collect();
        assert_eq!(suppressed_events.len(), 1);
        assert_eq!(
            suppressed_events[0].payload.get("tool_name"),
            Some(&json!("handoff"))
        );
        // Exactly one handoff ToolCard was dispatched (no duplicate from suppressed call).
        let handoff_cards: Vec<_> = bot
            .tool_cards
            .iter()
            .filter(|c| c.tool_name == "handoff")
            .collect();
        assert_eq!(handoff_cards.len(), 1);
    }

    #[tokio::test]
    async fn content_repaired_retry_fails_under_turbo_asks_once() {
        let tmp = TempDir::new().unwrap();
        let ws = tmp.path().join("ws");
        fs::create_dir_all(&ws).unwrap();

        let lead_dir = make_lead_folder(tmp.path(), "coordinator", &ws, &["file_read", "handoff"]);
        let worker_dir = make_worker_folder(tmp.path(), "forge", &ws, &["file_read"]);

        let mock = Arc::new(MockModelClient::new([
            // 1. Prose-wrapped handoff -> suppressed + nudged
            ScriptedResponse::text(
                r#"I will ask forge. {"to_bot": "forge", "assignment": "Check status"}"#,
            ),
            // 2. Retry ALSO emits prose-wrapped handoff -> falls through to Ask once (no loop)
            ScriptedResponse::text(
                r#"Delegating again: {"to_bot": "forge", "assignment": "Check status"}"#,
            ),
        ]));

        let state = Arc::new(DaemonState::new(
            Arc::new(PolicyEngine::new()),
            Arc::new(ToolRegistry::with_default_tools()),
            Arc::new(FailingTestBackend::default()),
            mock,
        ));
        state.load_bot_folder(&lead_dir, ws.clone()).unwrap();
        state.load_bot_folder(&worker_dir, ws.clone()).unwrap();
        {
            let bot_arc = state.get_bot("coordinator").unwrap();
            let mut bot = bot_arc.lock().unwrap();
            bot.approval_mode = crate::state::ApprovalMode::Turbo;
        }

        let res = run_bot_turn(Arc::clone(&state), "coordinator", "Ask forge for status")
            .await
            .unwrap();
        match res {
            TurnResult::WaitingApproval { tool_name, .. } => {
                assert_eq!(tool_name, "handoff");
            }
            other => panic!("expected single WaitingApproval after failed retry, got {other:?}"),
        }

        let bot_arc = state.get_bot("coordinator").unwrap();
        let bot = bot_arc.lock().unwrap();
        assert_eq!(state.list_pending_approvals(Some("coordinator")).len(), 1);
        let suppressed_events: Vec<_> = bot
            .tape
            .events()
            .iter()
            .filter(|e| {
                e.event_type == TapeEventType::ToolRepaired
                    && e.payload.get("suppressed") == Some(&json!(true))
            })
            .collect();
        assert_eq!(suppressed_events.len(), 1);
        let nudge_msgs = bot
            .messages
            .iter()
            .filter(|m| {
                m.content
                    .as_deref()
                    .is_some_and(|c| c.contains("native structured tool call"))
            })
            .count();
        assert_eq!(nudge_msgs, 1);
    }

    #[tokio::test]
    async fn content_repaired_nudge_skipped_in_overnight_mode() {
        let tmp = TempDir::new().unwrap();
        let ws = tmp.path().join("ws");
        fs::create_dir_all(&ws).unwrap();
        fs::write(ws.join("info.txt"), "data").unwrap();
        let bot_dir = make_worker_folder(tmp.path(), "w1", &ws, &["file_read"]);

        let mock = Arc::new(MockModelClient::new([
            // Prose-wrapped file_read -> content-repaired-
            ScriptedResponse::text(r#"Let me read that: {"name":"file_read","arguments":{"path":"info.txt"}}"#),
        ]));

        let state = Arc::new(DaemonState::new(
            Arc::new(PolicyEngine::new()),
            Arc::new(ToolRegistry::with_default_tools()),
            Arc::new(FailingTestBackend::default()),
            mock,
        ));
        state.load_bot_folder(&bot_dir, ws.clone()).unwrap();

        let res = run_overnight_turn(Arc::clone(&state), "w1", "Read info.txt")
            .await
            .unwrap();
        assert!(matches!(res, TurnResult::WaitingApproval { .. }));

        let bot_arc = state.get_bot("w1").unwrap();
        let bot = bot_arc.lock().unwrap();
        assert!(
            !bot.tape.events().iter().any(|e| {
                e.event_type == TapeEventType::ToolRepaired
                    && e.payload.get("suppressed") == Some(&json!(true))
            }),
            "overnight_mode must skip the native-tool-call nudge"
        );
    }

    #[tokio::test]
    async fn content_repaired_nudge_guard_resets_per_run() {
        let tmp = TempDir::new().unwrap();
        let ws = tmp.path().join("ws");
        fs::create_dir_all(&ws).unwrap();
        fs::write(ws.join("a.txt"), "alpha").unwrap();
        let bot_dir = make_worker_folder(tmp.path(), "w1", &ws, &["file_read"]);

        let mock = Arc::new(MockModelClient::new([
            // Run 1: prose-wrapped -> nudged -> native call -> reply
            ScriptedResponse::text(r#"Checking: {"name":"file_read","arguments":{"path":"a.txt"}}"#),
            ScriptedResponse::tool_call("c1", "file_read", r#"{"path":"a.txt"}"#),
            ScriptedResponse::text("Run 1 done."),
            // Run 2: prose-wrapped again -> MUST nudge again (per-run guard reset)
            ScriptedResponse::text(r#"Checking again: {"name":"file_read","arguments":{"path":"a.txt"}}"#),
            ScriptedResponse::tool_call("c2", "file_read", r#"{"path":"a.txt"}"#),
            ScriptedResponse::text("Run 2 done."),
        ]));

        let state = Arc::new(DaemonState::new(
            Arc::new(PolicyEngine::new()),
            Arc::new(ToolRegistry::with_default_tools()),
            Arc::new(FailingTestBackend::default()),
            mock,
        ));
        state.load_bot_folder(&bot_dir, ws.clone()).unwrap();

        let r1 = run_bot_turn(Arc::clone(&state), "w1", "Read a.txt")
            .await
            .unwrap();
        assert!(matches!(r1, TurnResult::Completed { .. }));
        let r2 = run_bot_turn(Arc::clone(&state), "w1", "Read a.txt again")
            .await
            .unwrap();
        assert!(matches!(r2, TurnResult::Completed { .. }));

        let bot_arc = state.get_bot("w1").unwrap();
        let bot = bot_arc.lock().unwrap();
        let suppressed_count = bot
            .tape
            .events()
            .iter()
            .filter(|e| {
                e.event_type == TapeEventType::ToolRepaired
                    && e.payload.get("suppressed") == Some(&json!(true))
            })
            .count();
        assert_eq!(suppressed_count, 2, "guard must reset for each new run");
    }

}
