# Nirmata Daemon HTTP, WebSocket & CLI Contract (`v1.0`)

This document freezes the stability contract for Nirmata's local daemon HTTP/WebSocket API, on-disk schemas, and CLI JSON output formats starting in `v1.0.x`.

## SemVer Compatibility Guarantees (`v1.x`)

- **Additive changes only**: New optional JSON fields, new endpoints, and new `DaemonEvent` variants may be added in minor releases (`1.x`). Existing fields, status codes, and CLI JSON keys are not removed or renamed without a major release (`2.0`).
- **Fail-closed schema versioning**:
  - `bot.toml`: `schema_version = 1` (omitted defaults to `1`; `> 1` fails closed).
  - `session.json`: `schema_version = 1` (`0` backs up to `session.json.bak.<ts>` and normalizes; `> 1` fails closed).
  - `schedules.json`: `schema_version = 1` (`0` backs up to `schedules.json.bak.<ts>`; `> 1` fails closed).
  - `memory.db`: SQLite `PRAGMA user_version = 1` (pre-v1 `0` with existing `memories` table backs up to `memory.db.bak.<ts>` before upgrading; `> 1` fails closed).

## Authentication & CORS

- **Embedded Tauri desktop daemon**: Generates a 256-bit CSPRNG per-launch bearer token and enforces it on all routes except `GET /api/health` and secret-authenticated `POST /api/webhooks/{id}`. The desktop UI retrieves the token in memory via Tauri IPC (`get_embedded_daemon_token`) and never writes it to disk or `localStorage`.
- **Standalone `nirmata-cli daemon`**: Set `NIRMATA_DAEMON_TOKEN` to enforce bearer auth on all routes except `GET /api/health` and `POST /api/webhooks/{id}` (which authenticates via per-routine `x-webhook-secret`). Binding a non-loopback address without `NIRMATA_DAEMON_TOKEN` fails closed at startup; loopback binds without a token log a startup warning.
- **Headers & WebSocket**:
  - HTTP: `Authorization: Bearer <token>`
  - WebSocket (`/api/ws`): `?token=<url-encoded-token>`
  - Webhooks (`POST /api/webhooks/{id}`): `x-webhook-secret: <secret>` (or `x-nirmata-webhook-secret`)
  - Unauthenticated requests to bearer-protected routes (or webhooks with invalid/missing secrets) return `401 Unauthorized` with `{ "error": "..." }`.

## HTTP Endpoints (51 Registered Routes)

### Health & System Control
| Method | Path | Description |
| :--- | :--- | :--- |
| `GET` | `/api/health` | Unauthenticated liveness, sandbox backend name & enforcement status, bot count, global kill flag. |
| `POST` | `/api/kill-all` | Immediately terminate all bots and sandboxed child process trees. |
| `POST` | `/api/reset-all` | Clear global kill switch and re-arm bots. |
| `POST` | `/api/replay` | Replay a curated golden tape suite against `PolicyEngine`. |
| `POST` | `/api/diagnostics/export` | Export a redacted JSON diagnostics bundle (version, OS/sandbox status, per-bot status, recent tape slice; vault keys & bearer token stripped). |

### Bots, Chat, Approvals & Modes
| Method | Path | Description |
| :--- | :--- | :--- |
| `GET` | `/api/bots` | List all loaded bots with status, model, skills, taint state, and `approval_mode`. |
| `POST` | `/api/bots` | Scaffold and register a new bot folder. |
| `GET` | `/api/bots/{id}/session` | Full session state (`messages`, `tool_cards`, `workbench`, `pending_approvals`, `taint_state`, `approval_mode`). |
| `POST` | `/api/bots/{id}/chat` | Submit `{ "message": "..." }` and run an agent turn (`TurnResult`). |
| `POST` | `/api/bots/{id}/overnight` | Execute bounded overnight task list and return a `MorningReport`. |
| `POST` | `/api/bots/{id}/approval-mode` | Set `{ "approval_mode": "ask" \| "auto" \| "turbo" }` (persisted in `session.json`). |
| `GET` / `DELETE` | `/api/bots/{id}/rules` | List or revoke scoped per-bot `allow_rules` and `block_rules`. |
| `GET` / `PUT` / `DELETE` | `/api/bots/{id}/avatar` | Fetch, save validated `256×256` PNG avatar + optional recipe, or delete custom avatar. |
| `GET` | `/api/bots/{id}/pages` | List allowlisted workspace artifact files (symlinks and dotfiles excluded). |
| `GET` | `/api/bots/{id}/pages/content` | Fetch allowlisted workspace artifact content (symlinks and dotfiles denied). |
| `POST` | `/api/bots/{id}/browser/takeover` | Pause a bot (`BotStatus::Paused`) for human browser takeover (refuses new turns until resumed). |
| `POST` | `/api/bots/{id}/browser/handback` | Resume a paused bot back to `BotStatus::Idle`. |
| `GET` / `POST` | `/api/team/session` / `/api/team/chat` / `/api/team/reset` | Shared Team Room transcript, deterministic `@mention` chat (concurrency-capped), and reset. |
| `GET` / `POST` / `DELETE` | `/api/team/memory` / `/api/team/memory/{id}` / `/api/bots/{id}/memory-scope` | Opt-in shared team memory pool (`MemoryScope::Isolated` default, `MemoryScope::Shared` opt-in). |
| `POST` | `/api/webhooks/{id}` | Secret-authenticated routine trigger (exempt from daemon bearer auth; pinned to `Ask` mode; replay & rate guarded). |
| `POST` | `/api/integrations/openapi/preview` | Preview policy allowlist proposals from an OpenAPI 3.x specification. |
| `POST` | `/api/bots/{id}/taint/clear` | Clear external session taint after operator review. |
| `POST` | `/api/bots/{id}/kill` | Terminate a single bot and its sandboxed child process tree. |
| `POST` | `/api/bots/{id}/reset` | Clear kill flag for a single bot. |
| `POST` | `/api/bots/{id}/skills/{skill}/toggle` | Enable or disable a progressive skill. |
| `PATCH` | `/api/bots/{id}/model` | Update bot provider, model tag, and daily spend caps. |
| `POST` | `/api/approvals/{token}/approve` | Approve a single-use SHA-256 argument-bound token and resume execution. |
| `POST` | `/api/approvals/{token}/deny` | Deny a pending approval token. |
| `POST` | `/api/handoffs` | Dispatch a scoped 1-hop Lead → Worker handoff. |

### Audit Tape, Snapshots, Memory, MCP, Schedules & Onboarding
| Method | Path | Description |
| :--- | :--- | :--- |
| `GET` | `/api/bots/{id}/tape` | Read hash-chained audit tape entries and chain verification status. |
| `POST` | `/api/bots/{id}/tape/{seq}/export-eval` | Export an audit tape tool event as a `nirmata-cli replay` JSONL case. |
| `GET` / `POST` | `/api/bots/{id}/snapshots` | List or manually create a content-addressed SHA-256 workspace snapshot. |
| `POST` | `/api/bots/{id}/snapshots/{snap_id}/rollback` | Restore workspace byte-for-byte from a snapshot (path traversal rejected fail-closed). |
| `GET` | `/api/bots/{id}/memory` | List per-bot SQLite memory entries. |
| `GET` | `/api/bots/{id}/memory/search` | Search promoted memory via FTS5 BM25 + optional embeddings. |
| `POST` | `/api/bots/{id}/memory/{mem_id}/promote` | Promote an `untrusted` memory entry to `promoted`. |
| `DELETE` | `/api/bots/{id}/memory/{mem_id}` | Delete/reject a memory entry. |
| `GET` | `/api/bots/{id}/mcp` | Inspect configured MCP servers and pinned tool schema hashes. |
| `POST` | `/api/bots/{id}/mcp/{server}/pin` | Pin a canonical SHA-256 MCP tool schema hash. |
| `GET` / `POST` | `/api/schedules` | List or create persisted recurring bot schedules. |
| `POST` | `/api/schedules/{id}/toggle` | Enable or pause a schedule. |
| `POST` | `/api/schedules/{id}/reset` | Reset consecutive-failure auto-pause counter. |
| `DELETE` | `/api/schedules/{id}` | Delete a schedule. |
| `GET` | `/api/providers/status` | Check OS Keychain status for cloud providers (`openai`, `anthropic`, `gemini`). |
| `POST` / `DELETE` | `/api/providers/{provider}/key` | Store or delete a cloud provider API key in the OS Keychain. |
| `GET` | `/api/onboarding/models` | List RAM-aware curated Ollama models and host RAM fit classification. |
| `POST` | `/api/onboarding/pull` | Pull an Ollama model tag and verify completion. |

## WebSocket Event Stream (`/api/ws`)

Events are JSON objects tagged with `"type"`:
- `token_delta`: Streaming assistant tokens for a bot turn.
- `tool_card_created` / `tool_card_updated`: Live tool and handoff activity updates.
- `approval_requested` / `approval_resolved`: Pending approval lifecycle.
- `bot_status_changed`: `idle`, `running`, `waiting_approval`, `killed`.
- `approval_mode_changed`: Per-bot `ask` / `turbo` mode updates.
- `taint_changed`: Session taint escalation / clear notifications.
- `workbench_updated`: Diffs, terminal lines, browser screenshots, and token/cache telemetry.

## CLI Machine-Readable Output Contracts

- `nirmata-cli eval --json`: Exits `0` when `failed == 0`, non-zero otherwise. Emits `{ runtime_version, model_digest, host_os, timestamp_utc, total, passed, skipped, failed, results: [{ id, category, name, passed, skipped, detail, duration_ms }] }`.
- `nirmata-cli replay --suite <path> --json`: Exits `0` when all golden cases match expected decisions, non-zero on regression.
