---
name: mistake-to-guardrail
description: Convert recurring errors or operator corrections into concise, reusable SKILL.md guardrails with clean YAML frontmatter.
---

# Mistake-to-Guardrail Authoring

When the operator corrects an agent behavior or identifies a recurring failure pattern:

1. **Identify the structural cause.** Distinguish a one-off typo from a repeatable failure mode (missing check, ambiguous rule, unsafe assumption).
2. **Draft a compact, focused `SKILL.md`.** Include YAML frontmatter (`name`, `description` <= 140 chars) so progressive disclosure (`load_skill`) indexes it cleanly without bloating baseline prompts.
3. **Write actionable rules, not essays.** Use 3 to 6 numbered, testable instructions telling the bot what to check, what to avoid, and what proof to produce.
4. **Target the right bot.** Place the skill only on the bot(s) whose role actually needs it rather than duplicating it across every agent.
