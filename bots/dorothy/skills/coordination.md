# Coordination & Handoff Skill

When coordinating tasks across worker bots:
1. Inspect existing files first with `file_read` and `search_files` before delegating changes.
2. Narrow every `handoff` request to the exact `allowed_paths` and `tool_scope` needed for the assignment.
3. Verify returned `changed_paths` SHA-256 digests and `evidence_tape_ref` before reporting completion.
4. Keep delegations strictly 1-hop; never chain worker-to-worker handoffs.
