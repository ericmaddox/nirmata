//! Streaming repetition guard mirroring Hermes Agent's `agent/repetition_guard.py`.
//!
//! Detects degenerate verbatim echo loops during streaming so a model stuck repeating
//! a fragment aborts cleanly instead of exhausting output tokens or hanging the UI.

use std::collections::HashMap;

/// Minimum character length before repetition detection activates (fail-open for short replies).
pub const MIN_FRAGMENT_LENGTH: usize = 400;

/// Exact-repeat sliding window length in characters.
const REPEAT_WINDOW: usize = 60;

/// Minimum number of verbatim window occurrences required to trigger detection.
const MIN_REPEAT_COUNT: usize = 5;

/// Fraction of the fragment that must be covered by repeated windows to trigger.
const DOMINANCE_RATIO: f64 = 0.5;

/// Returns `true` when `text` is dominated by verbatim repetition (a degenerate echo loop).
///
/// Conservative and fail-open: short replies (`< 400` chars) and normal prose with occasional
/// repeated phrases always return `false`.
#[must_use]
pub fn is_repetition_dominated(text: &str) -> bool {
    let chars: Vec<char> = text.chars().collect();
    let n = chars.len();
    if n < MIN_FRAGMENT_LENGTH {
        return false;
    }

    // Fast path: check single normalized line repetition.
    if line_repetition_dominated(text, n) {
        return true;
    }

    // Sliding window count scan over 60-character windows.
    let needed = ((n as f64 * DOMINANCE_RATIO) / REPEAT_WINDOW as f64)
        .ceil()
        .max(MIN_REPEAT_COUNT as f64) as usize;
    let mut counts: HashMap<&[char], usize> = HashMap::new();
    for window in chars.windows(REPEAT_WINDOW) {
        let count = counts.entry(window).or_insert(0);
        *count += 1;
        if *count >= needed {
            return true;
        }
    }
    false
}

fn line_repetition_dominated(text: &str, total_chars: usize) -> bool {
    let mut counts: HashMap<&str, (usize, usize)> = HashMap::new();
    for raw_line in text.lines() {
        let line = raw_line.trim();
        if line.len() < 16 {
            continue;
        }
        let entry = counts.entry(line).or_insert((0, line.chars().count()));
        entry.0 += 1;
        if entry.0 >= MIN_REPEAT_COUNT && entry.0 * entry.1 * 2 >= total_chars {
            return true;
        }
    }
    false
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn allows_short_text_and_normal_prose() {
        assert!(!is_repetition_dominated("short reply"));
        let normal = (0..25)
            .map(|i| format!("Step {i}: inspect the module structure and verify invariant #{i} holds.\n"))
            .collect::<String>();
        assert!(!is_repetition_dominated(&normal));
    }

    #[test]
    fn detects_verbatim_echo_loop() {
        let unit = "The quick brown fox jumps over the lazy dog repeatedly in a loop. ";
        let looped = unit.repeat(12);
        assert!(looped.chars().count() >= MIN_FRAGMENT_LENGTH);
        assert!(is_repetition_dominated(&looped));
    }

    #[test]
    fn detects_repeated_line_loop() {
        let line = "I am checking the file again now.\n";
        let looped = line.repeat(20);
        assert!(is_repetition_dominated(&looped));
    }
}
