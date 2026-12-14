---
name: root-cause-verification
description: Fix root causes rather than symptoms, test behavior over internals, and prove changes work with concrete output before claiming done.
---

# Root-Cause & Verification Discipline

When implementing or debugging code in the workspace:

1. **Diagnose the root cause first.** Do not mask failures with defensive swallows, fallback hacks, or silent retries unless the underlying bug is understood and fixed.
2. **Test behavior, not implementation details.** Write focused unit or integration tests that verify observable outcomes and failure modes, not fragile private helpers.
3. **Prove it works before closing.** Never report a fix or feature as complete until you have actually executed the relevant build, test, or check command and observed a passing result.
4. **Keep diffs minimal and clean.** Touch only the files required for the scoped task, leave zero debug leftovers, and verify SHA-256 digests on modified files.
