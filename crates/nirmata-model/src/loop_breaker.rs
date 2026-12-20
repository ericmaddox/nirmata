//! Loop-breaker guardrail implementing the "Attack the premise" operating pattern
//! and enforcing step/refill/failure run budgets.

use std::collections::{BTreeMap, HashSet};

use nirmata_core::bot::{
    BudgetsConfig, DEFAULT_MAX_CONSECUTIVE_FAILURES, DEFAULT_MAX_REFILLS, DEFAULT_MAX_STEPS_PER_RUN,
};
use serde_json::Value;

/// Default consecutive identical failures required to trigger an "Attack the premise" check.
pub const DEFAULT_PREMISE_CHECK_THRESHOLD: u32 = 2;

/// Normalized signature identifying a repeated tool failure.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct FailureSignature {
    /// Name of the tool that failed.
    pub tool_name: String,
    /// Deterministic normalized fingerprint of the error message.
    pub error_fingerprint: String,
}

/// Normalized signature identifying a successful tool call with canonicalized arguments.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct SuccessCallSignature {
    /// Lowercased tool name that succeeded.
    pub tool_name: String,
    /// Canonical JSON representation of the arguments (sorted object keys).
    pub args_fingerprint: String,
}

/// Control decision emitted by [`LoopBreaker`] after recording a step, refill, or tool failure.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum LoopAction {
    /// Safe to proceed with the agent loop.
    Continue,
    /// Two identical failures in a row occurred: pause retries, emit a `PremiseCheckTriggered`
    /// tape event, and inject `prompt_injection` forcing the model to state and verify its
    /// underlying assumption before attempting fix #3.
    AttackPremise {
        /// Tool name involved in the repeated failure.
        tool_name: String,
        /// The repeated error text/fingerprint.
        repeated_error: String,
        /// Number of consecutive identical failures observed.
        failure_count: u32,
        /// System/developer prompt injection to pause retries and challenge the premise.
        prompt_injection: String,
    },
    /// Run exceeded `max_steps_per_run`.
    HaltMaxSteps {
        /// Steps taken so far.
        steps_taken: u32,
        /// Configured maximum steps per run.
        max_steps: u32,
    },
    /// Run exceeded `max_refills`.
    HaltMaxRefills {
        /// Budget refills used so far.
        refills_used: u32,
        /// Configured maximum refills.
        max_refills: u32,
    },
    /// Run exceeded `max_consecutive_failures`.
    HaltMaxConsecutiveFailures {
        /// Consecutive failures observed.
        consecutive_failures: u32,
        /// Configured maximum consecutive failures.
        max_consecutive_failures: u32,
    },
    /// Model proposed an identical tool call (same tool + canonical arguments) that already
    /// succeeded earlier in this turn sequence. First repeat nudges the model to conclude
    /// without issuing another approval prompt.
    RepeatSuccessNudge {
        /// Tool name being repeated.
        tool_name: String,
        /// Number of repeated proposals observed in this turn sequence.
        repeat_count: u32,
        /// Nudge text returned to the model telling it to conclude.
        prompt_injection: String,
    },
    /// Model ignored the repeat-success nudge and proposed the identical successful tool call
    /// again; hard-stop the turn cleanly to prevent approval fatigue and infinite loops.
    HaltRepeatedSuccess {
        /// Tool name being repeated.
        tool_name: String,
        /// Number of repeated proposals observed in this turn sequence.
        repeat_count: u32,
    },
}

/// Produces a deterministic canonical JSON string for tool arguments (recursively sorting
/// object keys) so semantically identical JSON objects produce the same fingerprint.
#[must_use]
pub fn canonical_args_fingerprint(value: &Value) -> String {
    fn canonicalize(v: &Value) -> Value {
        match v {
            Value::Object(map) => {
                let sorted: BTreeMap<String, Value> = map
                    .iter()
                    .map(|(k, val)| (k.clone(), canonicalize(val)))
                    .collect();
                let mut out = serde_json::Map::new();
                for (k, val) in sorted {
                    out.insert(k, val);
                }
                Value::Object(out)
            }
            Value::Array(items) => Value::Array(items.iter().map(canonicalize).collect()),
            other => other.clone(),
        }
    }
    serde_json::to_string(&canonicalize(value)).unwrap_or_default()
}

/// Computes a deterministic semantic fingerprint for a tool invocation used by
/// [`LoopBreaker::record_successful_call`] and [`LoopBreaker::check_repeated_success`].
///
/// - For `handoff`, ignores cosmetic `claims_to_verify` churn and keys on `(to_bot, assignment)`.
/// - For `python`, ignores daemon/prepare-injected keys (`interpreter`, `timeout_ms`,
///   `max_output_bytes`, `script_sha256`) so post-approval calls match subsequent model proposals.
/// - For all other tools, falls back to [`canonical_args_fingerprint`].
#[must_use]
pub fn canonical_call_fingerprint(tool_name: &str, args: &Value) -> String {
    let tool = tool_name.trim().to_ascii_lowercase();
    if tool == "handoff" {
        let to_bot = args
            .get("to_bot")
            .and_then(Value::as_str)
            .map(|s| s.trim().to_ascii_lowercase())
            .unwrap_or_default();
        let assignment = args
            .get("assignment")
            .and_then(Value::as_str)
            .map(|s| {
                s.split_whitespace()
                    .collect::<Vec<_>>()
                    .join(" ")
                    .to_ascii_lowercase()
            })
            .unwrap_or_default();
        if !to_bot.is_empty() && !assignment.is_empty() {
            return format!(
                "{{\"assignment\":{},\"to_bot\":{}}}",
                serde_json::to_string(&assignment).unwrap_or_default(),
                serde_json::to_string(&to_bot).unwrap_or_default()
            );
        }
    } else if tool == "python" {
        if let Some(map) = args.as_object() {
            let mut filtered = serde_json::Map::new();
            for (k, v) in map {
                if matches!(
                    k.as_str(),
                    "interpreter" | "timeout_ms" | "max_output_bytes" | "script_sha256"
                ) {
                    continue;
                }
                filtered.insert(k.clone(), v.clone());
            }
            return canonical_args_fingerprint(&Value::Object(filtered));
        }
    }
    canonical_args_fingerprint(args)
}

/// Normalizes an error string into a stable fingerprint for duplicate-failure detection.
#[must_use]
pub fn fingerprint_error(error: &str) -> String {
    let normalized = error
        .split_whitespace()
        .collect::<Vec<_>>()
        .join(" ")
        .to_ascii_lowercase();
    normalized.chars().take(256).collect()
}

/// Stateful loop-breaker that detects repeated identical failures ("Attack the premise")
/// and enforces `max_steps_per_run`, `max_refills`, and `max_consecutive_failures`.
#[derive(Debug, Clone)]
pub struct LoopBreaker {
    max_steps_per_run: u32,
    max_refills: u32,
    max_consecutive_failures: u32,
    premise_check_threshold: u32,
    steps_taken: u32,
    refills_used: u32,
    consecutive_failures: u32,
    last_failure: Option<FailureSignature>,
    identical_failure_streak: u32,
    premise_checks_triggered: u32,
    completed_success_calls: HashSet<SuccessCallSignature>,
    repeated_success_count: u32,
}

impl Default for LoopBreaker {
    fn default() -> Self {
        Self::new(DEFAULT_MAX_STEPS_PER_RUN, DEFAULT_MAX_REFILLS)
    }
}

impl LoopBreaker {
    /// Creates a new [`LoopBreaker`] with explicit step and refill limits.
    #[must_use]
    pub fn new(max_steps_per_run: u32, max_refills: u32) -> Self {
        Self {
            max_steps_per_run,
            max_refills,
            max_consecutive_failures: DEFAULT_MAX_CONSECUTIVE_FAILURES,
            premise_check_threshold: DEFAULT_PREMISE_CHECK_THRESHOLD,
            steps_taken: 0,
            refills_used: 0,
            consecutive_failures: 0,
            last_failure: None,
            identical_failure_streak: 0,
            premise_checks_triggered: 0,
            completed_success_calls: HashSet::new(),
            repeated_success_count: 0,
        }
    }

    /// Creates a [`LoopBreaker`] from a bot's validated [`BudgetsConfig`].
    #[must_use]
    pub fn from_budgets(budgets: &BudgetsConfig) -> Self {
        Self {
            max_steps_per_run: budgets.max_steps_per_run,
            max_refills: budgets.max_refills,
            max_consecutive_failures: budgets.max_consecutive_failures,
            premise_check_threshold: DEFAULT_PREMISE_CHECK_THRESHOLD,
            steps_taken: 0,
            refills_used: 0,
            consecutive_failures: 0,
            last_failure: None,
            identical_failure_streak: 0,
            premise_checks_triggered: 0,
            completed_success_calls: HashSet::new(),
            repeated_success_count: 0,
        }
    }

    /// Overrides the maximum consecutive failures before halting.
    #[must_use]
    pub fn with_max_consecutive_failures(mut self, max_consecutive_failures: u32) -> Self {
        self.max_consecutive_failures = max_consecutive_failures;
        self
    }

    /// Records a single agent step and checks `max_steps_per_run`.
    pub fn record_step(&mut self) -> LoopAction {
        self.steps_taken = self.steps_taken.saturating_add(1);
        if self.steps_taken > self.max_steps_per_run {
            return LoopAction::HaltMaxSteps {
                steps_taken: self.steps_taken,
                max_steps: self.max_steps_per_run,
            };
        }
        LoopAction::Continue
    }

    /// Records a budget/context refill and checks `max_refills`.
    pub fn record_refill(&mut self) -> LoopAction {
        self.refills_used = self.refills_used.saturating_add(1);
        if self.refills_used > self.max_refills {
            return LoopAction::HaltMaxRefills {
                refills_used: self.refills_used,
                max_refills: self.max_refills,
            };
        }
        LoopAction::Continue
    }

    /// Resets failure streaks after a tool call succeeds.
    pub fn record_success(&mut self) {
        self.consecutive_failures = 0;
        self.last_failure = None;
        self.identical_failure_streak = 0;
    }

    /// Records a successful tool call with its canonicalized arguments so identical repeats
    /// within the same turn sequence can be intercepted before policy/approval prompts.
    pub fn record_successful_call(&mut self, tool_name: &str, args: &Value) {
        self.record_success();
        let sig = SuccessCallSignature {
            tool_name: tool_name.trim().to_ascii_lowercase(),
            args_fingerprint: canonical_call_fingerprint(tool_name, args),
        };
        self.completed_success_calls.insert(sig);
    }

    /// Checks whether a proposed `(tool_name, args)` call already succeeded earlier in this
    /// turn sequence. Returns [`LoopAction::Continue`] for new calls,
    /// [`LoopAction::RepeatSuccessNudge`] on the first identical repeat, and
    /// [`LoopAction::HaltRepeatedSuccess`] if the model keeps repeating after the nudge.
    pub fn check_repeated_success(&mut self, tool_name: &str, args: &Value) -> LoopAction {
        let sig = SuccessCallSignature {
            tool_name: tool_name.trim().to_ascii_lowercase(),
            args_fingerprint: canonical_call_fingerprint(tool_name, args),
        };
        if !self.completed_success_calls.contains(&sig) {
            return LoopAction::Continue;
        }
        self.repeated_success_count = self.repeated_success_count.saturating_add(1);
        if self.repeated_success_count == 1 {
            LoopAction::RepeatSuccessNudge {
                tool_name: tool_name.to_string(),
                repeat_count: self.repeated_success_count,
                prompt_injection: format!(
                    "ALREADY COMPLETED: Tool '{tool_name}' with identical arguments already \
                     succeeded earlier in this turn. Do NOT call it again; respond directly \
                     to the user in plain text summarizing what was done."
                ),
            }
        } else {
            LoopAction::HaltRepeatedSuccess {
                tool_name: tool_name.to_string(),
                repeat_count: self.repeated_success_count,
            }
        }
    }

    /// Records a tool failure and returns the appropriate [`LoopAction`].
    ///
    /// On the 2nd identical failure in a row, returns [`LoopAction::AttackPremise`] so the
    /// agent pauses retries, emits a `PremiseCheckTriggered` tape event, and tests its
    /// underlying assumption before attempting fix #3.
    pub fn record_failure(&mut self, tool_name: &str, error: &str) -> LoopAction {
        self.consecutive_failures = self.consecutive_failures.saturating_add(1);

        let signature = FailureSignature {
            tool_name: tool_name.to_string(),
            error_fingerprint: fingerprint_error(error),
        };

        if self.last_failure.as_ref() == Some(&signature) {
            self.identical_failure_streak = self.identical_failure_streak.saturating_add(1);
        } else {
            self.last_failure = Some(signature);
            self.identical_failure_streak = 1;
        }

        if self.identical_failure_streak == self.premise_check_threshold {
            self.premise_checks_triggered = self.premise_checks_triggered.saturating_add(1);
            let prompt_injection = format!(
                "PREMISE CHECK REQUIRED (Attack the Premise): Tool '{tool_name}' has failed {} \
                 consecutive times with the same error: \"{error}\". STOP retrying the same \
                 approach. Before attempting fix #3, explicitly: (1) state the underlying \
                 assumption you have been relying on, (2) identify how that assumption could be \
                 false, and (3) run a minimal read-only verification to test the assumption.",
                self.identical_failure_streak
            );
            return LoopAction::AttackPremise {
                tool_name: tool_name.to_string(),
                repeated_error: error.to_string(),
                failure_count: self.identical_failure_streak,
                prompt_injection,
            };
        }

        if self.consecutive_failures >= self.max_consecutive_failures {
            return LoopAction::HaltMaxConsecutiveFailures {
                consecutive_failures: self.consecutive_failures,
                max_consecutive_failures: self.max_consecutive_failures,
            };
        }

        LoopAction::Continue
    }

    /// Returns the number of steps recorded so far.
    #[must_use]
    pub fn steps_taken(&self) -> u32 {
        self.steps_taken
    }

    /// Returns the number of refills recorded so far.
    #[must_use]
    pub fn refills_used(&self) -> u32 {
        self.refills_used
    }

    /// Returns how many times `AttackPremise` has been triggered in this run.
    #[must_use]
    pub fn premise_checks_triggered(&self) -> u32 {
        self.premise_checks_triggered
    }

    /// Returns the most recent failure signature, if any.
    #[must_use]
    pub fn last_failure(&self) -> Option<&FailureSignature> {
        self.last_failure.as_ref()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn attack_premise_fires_on_second_identical_failure_and_halts_on_third() {
        let mut lb = LoopBreaker::new(10, 2);

        // Failure #1 -> Continue
        let a1 = lb.record_failure("shell", "error[E0433]: failed to resolve crate");
        assert_eq!(a1, LoopAction::Continue);

        // Failure #2 with same signature (even with extra whitespace/case) -> AttackPremise
        let a2 = lb.record_failure("shell", "  ERROR[E0433]:   failed to resolve crate  ");
        match a2 {
            LoopAction::AttackPremise {
                tool_name,
                repeated_error,
                failure_count,
                prompt_injection,
            } => {
                assert_eq!(tool_name, "shell");
                assert!(repeated_error.contains("E0433"));
                assert_eq!(failure_count, 2);
                assert!(prompt_injection.contains("Attack the Premise"));
                assert!(prompt_injection.contains("fix #3"));
            }
            other => panic!("expected AttackPremise on failure #2, got {other:?}"),
        }
        assert_eq!(lb.premise_checks_triggered(), 1);

        // Failure #3 -> HaltMaxConsecutiveFailures (default 3)
        let a3 = lb.record_failure("shell", "error[E0433]: failed to resolve crate");
        assert_eq!(
            a3,
            LoopAction::HaltMaxConsecutiveFailures {
                consecutive_failures: 3,
                max_consecutive_failures: 3,
            }
        );
    }

    #[test]
    fn success_resets_identical_failure_streak() {
        let mut lb = LoopBreaker::new(10, 2);
        assert_eq!(
            lb.record_failure("read_file", "permission denied"),
            LoopAction::Continue
        );
        lb.record_success();
        assert_eq!(
            lb.record_failure("read_file", "permission denied"),
            LoopAction::Continue
        );
        assert_eq!(lb.premise_checks_triggered(), 0);
    }

    #[test]
    fn distinct_errors_do_not_trigger_premise_check_early() {
        let mut lb = LoopBreaker::new(10, 2);
        assert_eq!(
            lb.record_failure("shell", "error A"),
            LoopAction::Continue
        );
        assert_eq!(
            lb.record_failure("shell", "error B"),
            LoopAction::Continue
        );
        assert_eq!(lb.premise_checks_triggered(), 0);
    }

    #[test]
    fn enforces_max_steps_and_max_refills() {
        let mut lb = LoopBreaker::new(2, 1);
        assert_eq!(lb.record_step(), LoopAction::Continue);
        assert_eq!(lb.record_step(), LoopAction::Continue);
        assert_eq!(
            lb.record_step(),
            LoopAction::HaltMaxSteps {
                steps_taken: 3,
                max_steps: 2,
            }
        );

        assert_eq!(lb.record_refill(), LoopAction::Continue);
        assert_eq!(
            lb.record_refill(),
            LoopAction::HaltMaxRefills {
                refills_used: 2,
                max_refills: 1,
            }
        );
    }

    #[test]
    fn repeated_successful_call_nudges_once_then_halts_and_normalizes_json_key_order() {
        let mut lb = LoopBreaker::new(10, 2);
        let args_a = serde_json::json!({"path": "a.txt", "content": "hello"});
        let args_b = serde_json::json!({"content": "hello", "path": "a.txt"});
        let args_diff = serde_json::json!({"path": "a.txt", "content": "updated"});

        // Before recording success -> Continue
        assert_eq!(lb.check_repeated_success("file_write", &args_a), LoopAction::Continue);

        lb.record_successful_call("file_write", &args_a);

        // Different arguments -> Continue
        assert_eq!(
            lb.check_repeated_success("file_write", &args_diff),
            LoopAction::Continue
        );

        // Identical call (different key order) #1 -> RepeatSuccessNudge
        match lb.check_repeated_success("file_write", &args_b) {
            LoopAction::RepeatSuccessNudge {
                tool_name,
                repeat_count,
                prompt_injection,
            } => {
                assert_eq!(tool_name, "file_write");
                assert_eq!(repeat_count, 1);
                assert!(prompt_injection.contains("ALREADY COMPLETED"));
            }
            other => panic!("expected RepeatSuccessNudge, got {other:?}"),
        }

        // Identical call #2 -> HaltRepeatedSuccess
        assert_eq!(
            lb.check_repeated_success("file_write", &args_a),
            LoopAction::HaltRepeatedSuccess {
                tool_name: "file_write".to_string(),
                repeat_count: 2,
            }
        );
    }

    #[test]
    fn canonical_call_fingerprint_handles_handoff_claims_churn_and_python_injected_keys() {
        let mut lb = LoopBreaker::new(10, 2);

        // Handoff: varying `claims_to_verify` on same (to_bot, assignment) is detected as repeat.
        let h1 = serde_json::json!({
            "to_bot": "forge",
            "assignment": "Create a hello world Python code block",
            "claims_to_verify": ["claim A"]
        });
        let h2 = serde_json::json!({
            "to_bot": "FORGE",
            "assignment": "  create a   hello world python code block ",
            "claims_to_verify": ["claim B", "claim C"]
        });
        lb.record_successful_call("handoff", &h1);
        assert!(matches!(
            lb.check_repeated_success("handoff", &h2),
            LoopAction::RepeatSuccessNudge { .. }
        ));

        // Python: post-approval prepared raw_args (with injected keys) matches model's raw call.
        let mut lb_py = LoopBreaker::new(10, 2);
        let py_prepared = serde_json::json!({
            "code": "print('Hello')",
            "interpreter": "/Library/Frameworks/Python.framework/Versions/3.13/bin/python3.13",
            "timeout_ms": 15000,
            "max_output_bytes": 65536
        });
        let py_raw = serde_json::json!({ "code": "print('Hello')" });
        lb_py.record_successful_call("python", &py_prepared);
        assert!(matches!(
            lb_py.check_repeated_success("python", &py_raw),
            LoopAction::RepeatSuccessNudge { .. }
        ));
    }
}
