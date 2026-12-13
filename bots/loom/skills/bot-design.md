# Bot & Skill Design Reference

Use this specification whenever weaving a new Nirmata bot blueprint under `workspace/blueprints/<bot-id>/`.

## 1. Nirmata `bot.toml` Schema Reference

```toml
[bot]
id = "my-bot"                         # Required: ^[a-z0-9][a-z0-9_-]{0,47}$
name = "My Bot"                       # Required: human-readable display name
role = "worker"                       # "worker" | "lead"
description = "Concise one-sentence mission."

[model]
provider = "ollama"
endpoint = "http://127.0.0.1:11434/v1"
model = "qwen3-coder:30b"
windows_override = "qwen2.5-coder:3b" # Optional Windows override
max_context_tokens = 131072           # Must be > 0

[tools]
enabled = ["file_read", "search_files", "tool_search"]

[permissions]
profile = "read_only"                 # "read_only" | "workspace_writer" | "lead_coordinator"
allowed_paths = ["workspace"]
network_allowlist = []                # Named hosts only (e.g. "docs.rs"), NEVER "*" or "https://..."

[budgets]
max_steps_per_run = 30                # Must be > 0
max_refills = 2
daily_action_cap = 150                # Must be > 0
max_consecutive_failures = 3          # Must be > 0
```

## 2. Least-Privilege Profile Selection Matrix

| Use Case | `role` | `profile` | Typical `tools.enabled` | `network_allowlist` |
| --- | --- | --- | --- | --- |
| Research, auditing, log/code review | `worker` | `read_only` | `file_read`, `search_files`, `tool_search` (+ `web_fetch` if needed) | `[]` or explicit named hosts |
| Coding, research reports, drafting blueprints | `worker` | `workspace_writer` | `file_read`, `file_write`, `file_edit`, `search_files`, `tool_search` (+ `argv_exec` or `web_fetch` if needed) | `[]` or explicit named hosts |
| Planning & 1-hop delegation | `lead` | `lead_coordinator` | `file_read`, `search_files`, `handoff`, `tool_search` | `[]` |

> **Fail-Closed Rules**: `lead` bots can NEVER use `power_user`, `shell`, or `python`. Wildcard hosts (`*`, `*.example.com`) and URL schemes (`https://...`) are always rejected.

## 3. Blueprint Checklist

Before presenting a blueprint in `workspace/blueprints/<bot-id>/`:
1. `bot.toml` uses a valid lowercase `id`, least-privilege `profile`, minimal `tools.enabled`, and valid `network_allowlist`.
2. `SOUL.md` states the bot's mission, hard boundaries, and honest reporting rules.
3. `skills/<skill-name>.md` provides a concise, actionable checklist for the bot's primary workflow.
4. Remind the operator to review the drafted files and install the bot via the **`+ New` Create Agent** drawer.
