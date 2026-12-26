# Changelog

All notable changes to Nirmata are documented in this file.

## [1.2.6] - 2026-12-26

### Performance & Reliability
- **RAM-Aware Ollama `num_ctx` Clamping & Batched `token_delta` Streaming (`#73`):** Automatically caps Ollama's `num_ctx` by detected host physical RAM (`8,192` on ≤10 GiB machines, `16,384` on ≤18 GiB, uncapped above or if undetectable; overridable via `NIRMATA_OLLAMA_MAX_CTX`, never affecting cloud providers) so starter configs no longer reserve multi-GB KV caches on 8–16 GB laptops. Added `TokenDeltaBatcher` in the desktop UI to coalesce incoming WebSocket `token_delta` chunks into a single React state flush every 50 ms (~20 Hz), with immediate clearing on `done`, `chat_message_added`, kill switch, and unmount.
- **Rust 1.101 Clippy Compatibility (`#73`):** Replaced `or_else` with `or` in `crates/nirmata-cli/src/bench.rs` to satisfy Rust 1.101's `clippy::unnecessary_lazy_evaluations` lint.

## [1.2.5] - 2026-12-22

### Fixed
- **Native tool-call prompt reinforcement & one-shot `content-repaired-` nudge (`#71`):** Add a concise positive rule in `# Chief-of-Staff Delegation Rules` instructing models to invoke tools through native structured tool calls (`tool_calls` / tool-use blocks) rather than writing tool JSON inside plain-text replies. In `drive_agent_loop`, suppress and nudge once (per run, skipped in `overnight_mode`) on `content-repaired-` calls only—logging `ToolRepaired` (`suppressed: true`, redacted `raw_content`) on the audit tape before retrying and discarding the prose message and synthetic call so duplicate `handoff` calls never fire. Clean `content-extracted-` calls proceed without nudging, and if the retry also emits a `content-repaired-` call it falls through unchanged to `repair.rs` `Ask`/Turbo gating.

## [1.2.4] - 2026-12-22

### Fixed
- **Clean content-extraction allowlist & UI toggle (`#66`):** Add `"web_search"` to `CONTENT_EXTRACTED_CALL_PREFIX` so structurally valid pure-JSON or fenced `web_search` calls emitted in `message.content` are no longer mislabeled `Repaired` or forced to `Ask` under Turbo (prose-wrapped, mutated-argument, and bare handoff calls remain `content-repaired-`). Align `CenterChat` `Ask`/`Auto` active checks with `approvalMode`.
- **DuckDuckGo challenge/empty diagnostics & Scout fallback (`#67`):** Keep the honest `NirmataBot/0.1` `User-Agent`, detect HTTP `202`/non-2xx responses, empty bodies, bot/CAPTCHA challenge markers, and silent HTTP `200` pages with zero parseable results, returning `success: false` with structured diagnostic JSON instead of silent `[]`. Add a retry-once-then-`browser_control`/report-block rule to `bots/scout/skills/research-verification.md`.
- **Turbo taint read-only local exception (`#68`, `#69`):** Under active non-overnight `Turbo` mode (when `!force_ask && !was_repaired`), allow local no-network, no-write read-only tools (`file_read`/`read_file`, `search_files`, `load_skill`, `tool_search`) on tainted sessions while keeping workspace path bounds enforced and keeping `web_fetch`, `web_search`, `browser_control`, `handoff`, write, and shell tools strictly at `Ask`. Documented in `README.md`.

## [1.2.3] - 2026-12-21

### Fixed
- **Egress proxy (`#62`):** Bound upstream HTTP response body reads to `MAX_BODY_BYTES` (16 MiB) before emitting status/headers so oversized responses and mid-body read failures return an explicit `502 Bad Gateway` JSON error (`upstream_response_too_large` / `upstream_response_read_failed`) instead of buffering unboundedly or silently returning an empty `200 OK`. Preserve `Content-Encoding` headers for raw forwarded bytes while recomputing `Content-Length`. Wrap the entire `read_http_head` read in a single 15s total timeout (logged at `debug`) to prevent slowloris hangs.
- **File reading & MCP stdio lifecycle (`#63`):** Replace `BufReader::lines()` in `read_file_line_range_bounded` with 16 KiB chunked byte scanning for `b'\n'`, enforcing both `max_output_bytes` and a 64 MiB `MAX_FILE_SCAN_BYTES` cap with CRLF stripping and end-of-read UTF-8 validation. Store `child: Option<Child>` in `StdioTransport` and spawn a detached 2s bounded reaper task in `Drop` when a Tokio runtime handle is available (with `try_wait()` fallback).
- **Desktop UI (`#64`):** Add monotonic generation and active `botId` guards across `PagesTab` `refresh()`, `openPage()`, and their `catch`/`finally` paths so stale responses or errors from a previous bot never overwrite the current bot's state. Bound `BotAvatar`'s `avatarBlobCache` to a 32-entry LRU that revokes object URLs only on eviction.

## [1.2.2] - 2026-12-21

### Fixed
- **MCP, Scheduler & Skills Hardening (PR #55)**: Rejected non-empty `cron_expr` fail-closed at schedule creation/update (while warning on legacy persisted disk loads without crashing startup), relaxed the scheduler loop to `duration_until_next_due` (30s cap) with `Notify` wakeup debounce, added an 8 KiB bounded and secret-redacted stderr tail for MCP stdio servers, moved `read_file_preview` disk I/O outside the `bot_arc` mutex, and removed unused `jsonrpc` field / `#[allow(dead_code)]`.
- **Scheduler Notify Recompute & Interval Bounds (PR #57)**: Changed the `scheduler.notified()` branch in `api.rs` to `continue;` so the loop recomputes `duration_until_next_due` (clamped to `>= MIN_SCHEDULER_SLEEP`) instead of ticking unconditionally, and rejected `interval_secs > i64::MAX as u64` in `validate_core()`.
- **Sandbox & Tool Resource Bounds + MCP Child Reaping (PR #58)**:
  - Capped sandbox stdout/stderr at 4 MiB across Linux, macOS Seatbelt, and Windows with concurrent remainder draining (preventing pipe-buffer deadlocks), visible truncation notices, and a 500ms post-kill drain timeout with `abort()` fallback.
  - Replaced unbounded reads in `fs_tools.rs` (10 MiB) and `skill_tool.rs` (1 MiB) with TOCTOU-safe `File::open` + `.take(cap + 1)` reads, streamed line-ranged `file_read` via `BufReader::lines()`, and included cap + line-range guidance in errors.
  - Added `kill_and_reap_stdio(child)` (2s bounded `wait().await`) across all MCP stdio kill paths plus best-effort `try_wait()` in `Drop`.
- **Atomic Snapshot Writes & Oversized File Skip (PR #59)**: Wrote snapshot blobs, manifests, and rollback restores via same-directory temp file + `sync_all()` + `fs::rename()` (with Unix parent-dir sync), verified existing blob size and SHA-256 before trusting (repairing corrupt/truncated blobs and handling Windows rename-over-existing errors), and skipped files exceeding 16 MiB with a `skipped_files` manifest note.
- **UI Cron Input & WebSocket Lifecycle (PR #60)**: Removed the editable `Cron (optional)` creation input and omitted `cron_expr` from the `POST /api/schedules` payload (keeping read-only display for legacy schedules), and guarded `DaemonWebSocketClient` with monotonic generation IDs, `detachAndCloseSocket()`, and `.catch()` routing token-init failures to capped exponential reconnect backoff.

### Performance
- **HTTP Client Reuse & CI Cache (PR #56)**: Reused `base_url`-scoped `OpenAiLocalClient` HTTP pools on `MultiProviderClient`, switched local Ollama `/api/show` and onboarding clients to `.no_proxy()` `OnceLock` pools with per-request timeouts, added SHA-pinned `Swatinem/rust-cache` to the `tauri-ui` CI job, and enabled PR-only `concurrency:` cancellation in `.github/workflows/ci.yml`.

## [1.2.1] - 2026-12-21

### Security & Hardening
- **Approvals & Scoped Rules Hardening (PR #49)**: Enforced `block_rules` on every execution path (including base-`Allow` and pending-approval resolution), scoped `allow_rules` to full canonicalized `raw_args` + live `script_sha256` (eliminating broad tool-name allow rules and TOCTOU script swaps), excluded tainted and repaired calls from all auto-approve paths, anchored `Auto` mode `allowed_paths` to absolute canonical paths, persisted `reset_bot` revocations across restarts against `bot.toml`, and shipped `RulesDrawer` UI with `Legacy · inert` badges.
- **Redacted Diagnostics Export (PR #50)**: Replaced raw tape payload embedding with an allowlisted metadata summary (`seq`, `timestamp`, `event_type`, `tool_name`, `status`), hydrated OS Keychain vault keys and daemon bearer token for redaction at startup, and added UTF-8-safe field-name and token-pattern scrubbing.
- **Webhook Authentication & Transitive Ask Pinning (PR #51)**: Returned plaintext `webhook_secret` once at routine creation (never exposing `webhook_secret_sha256`), exempted `POST /api/webhooks/{id}` from daemon bearer auth with uniform `401 Unauthorized` + anti-enumeration dummy verification, added replay/timestamp/rate/concurrency guards, and propagated `Ask`-mode pinning and webhook taint transitively across delegated handoffs and approval-resume.
- **Evidence-Backed `Verified` Handoffs (PR #52)**: Added `HandoffStatus::Completed` (unverified prose) distinct from `HandoffStatus::Verified`, and enforced case-insensitive primary action/external tool execution evidence (`python`, `shell`, `argv_exec`, `file_write`, `file_edit`, `browser_control`, `computer_control`, `mcp_call`, `web_fetch`, `web_search`) before marking any handoff `Verified`.
- **Inert Features, Pages/Avatar/Team Room & Supply-Chain Hardening (PR #53)**:
  - Wired `TeamMemoryStore::recall_for_scope` into Layer 3 prompts for opt-in `MemoryScope::Shared` bots (`Isolated` default) with 4 KiB entry cap, serialized atomic persistence, fail-closed corrupt-file recovery, and `source_bot` validation.
  - Enforced `BotStatus::Paused` across chat, webhook, scheduler, overnight, and handoff turns during browser takeover until resumed.
  - Added loopback-without-token startup warning and updated `docs/remote-access.md` with auth verification steps.
  - Hardened Pages Viewer (`form-action 'none'; base-uri 'none'` CSP, extension allowlist blocking `.env`/dotfiles, symlink refusal), Avatar Studio (bounded disk reads, full PNG chunk validation through `IEND`, unique atomic temp filenames), Team Room (deterministic Lead selection, concurrency cap with `429`, no plaintext approval tokens in `team_session.json`), and CI/release workflows (draft-then-publish after `SHA256SUMS.txt` + provenance attestations, tag-to-version check, least-privilege job permissions, SHA-pinned actions).

## [1.2.0] - 2026-12-21

### Added
- **Bot Avatar Studio (PR #46)**: Replaced single-letter monograms (`C`, `F`, `L`, `S`) across the sidebar, Team Room, active chat header/empty state, and top bar with expressive, customizable bot avatars. Includes a Grok-Bot-style layered SVG mascot designer (6 silhouettes, 6 eye styles, 6 expressions, 7 accessories, 8+ custom colors, 4 backdrops, Randomize/Default) and a drag-and-drop `256×256` PNG crop/upload studio. Validated PNGs and optional editable recipes are stored outside each bot's sandboxed `workspace/` at `bots/<id>/avatar.png` via `GET`/`PUT`/`DELETE /api/bots/{id}/avatar` (raw SVG uploads rejected) and rendered via authenticated `blob:` URLs without relaxing Tauri's CSP.
- **README Desktop Screenshots & v1.2 Documentation (PR #47)**: Added desktop workbench, RAM-aware local model picker, and cloud provider vault screenshots to `docs/assets/` and updated `README.md` for all v1.1–v1.2 features.

### Fixed
- **Team Room UI, Global Drawers & Responsive TopBar (PR #45)**: Rebuilt `TeamRoom` directly on Nirmata's `CenterChat` design system (fixing header overlap, floating unstyled composer, and markdown/code rendering), wired **Models** / **MCP** / **+ New** drawers to work while Team Room is open, moved the daemon URL editor into an anchored popover, tightened right-workbench tab spacing so all 6 tabs fit cleanly, and added responsive TopBar/workspace breakpoints for non-fullscreen windows.
- **CORS `PUT` Support (PR #46)**: Added `PUT` to `cors_layer()` in `nirmata-daemon` so browser/Tauri webviews can save custom bot avatars without preflight rejection.

## [1.1.0] - 2026-12-21

### Added
- **Team Room & Deterministic `@mention` Routing (PR #38)**: Shared multi-agent thread with `@bot` autocomplete and deterministic routing.
- **3-Mode Approvals (`Ask · Auto · Turbo`) & Exact Per-Bot Rules (PR #39)**: Added `DeterministicIntentGate` (`Auto` mode) and per-bot `allow_rules`/`block_rules` (`Block > Allow > Turbo > Auto > Ask`).
- **Sandboxed Pages Workspace Artifact Viewer (PR #40)**: Inspect generated HTML, SVG, Markdown, JSON, and Python files from the right workbench.
- **Routines with Constant-Time Authenticated Webhooks & Run History (PR #41)**: Added `POST /api/webhooks/{id}` with SHA-256 secret verification and automatic payload tainting.
- **Opt-In Shared Team Memory (PR #42)**: Isolated per-bot memory by default with explicit `MemoryScope::Shared` opt-in.
- **Interactive Browser Takeover, OpenAPI 3.x Policy Previewer & Tailscale Serve Guide (PR #43)**: Pause/resume live browser takeover, OpenAPI allowlist previewer, and `docs/remote-access.md`.

## [1.0.3] - 2026-12-21

### Added
- **Grok-Bot Chief-of-Staff Handoff UX (PR #34)**: Natural-language Lead handoff formatting, echo/raw-JSON reply guard, and cleaner delegation prompts.

### Fixed
- **Slim Dev Builds & Headless Chrome Cleanup (PR #33)**: Reduced debug artifact size (`debug = "line-tables-only"`, `incremental = false`) and ensured headless Chrome sessions shut down cleanly without leaking temp profiles.
- **Chief-of-Staff Tool-Leak Guardrails & Tool Aliases (PRs #35–#36)**: Suppressed raw tool-call JSON leaks on Lead replies, accepted `function`/`tool` aliases, supported directory listing in `file_read`, and stripped `<tool_response>` tags.

## [1.0.2] - 2026-12-20

### Fixed
- **Handoff Schema & Worker Tool-Use Reliability (PR #31)**: Removed `required_fields` from `HandoffTool::spec()`'s advertised JSON schema (retaining programmatic & `P18` enforcement) so small local Lead models stop locking workers into JSON-only replies that skip tool execution.
- **`Role::User` Anti-Fabrication Nudge (PR #31)**: Switched the one-shot missing-tool nudge from mid-conversation `Role::System` to `Role::User` with explicit anti-fabrication instructions.
- **2-Failure `LoopBreaker` Normalization & Retry Context (PR #31)**: Normalized `handoff` failure keys (stripping per-call `handoff_id` UUIDs and variable `Reply:` tails) so 2 identical failing handoffs hard-stop cleanly with a plain-language reason, and prepended a 1-line `Previous attempt failed:` note when re-delegating to the same worker within a run.

## [1.0.1] - 2026-12-20

### Fixed
- **Evidence-Backed `Verified` Handoffs (PR #29)**: When a delegated handoff includes an action tool in `tool_scope` (`python`, `shell`, `argv_exec`, `file_write`, `file_edit`, `browser_control`) and the worker replies without executing any scoped tool, the daemon now injects one bounded nudge and fails closed (`HandoffStatus::Failed`, never `Verified`) if zero tool executions occurred.
- **Clean Transcript Bubbles (PR #29)**: Stripped raw extracted tool-call JSON from `msg.content` once promoted to `msg.tool_calls`, eliminating duplicate debug JSON blocks above `"Worked for Xs"` while preserving full arguments in `ToolCard` and the audit tape.
- **Tool-First `required_fields` & Coordinator Guidance (PR #29)**: Updated the `required_fields` worker prompt suffix to require tool execution before JSON formatting and guided Coordinator to omit `required_fields` unless structured JSON was explicitly requested.

## [1.0.0] - 2026-12-20

First stable production release of Nirmata across macOS, Windows, and Linux.

### Added
- **Default-On Embedded Loopback Auth & Tauri CSP (PR #22)**: Embedded desktop daemon automatically generates and enforces a 256-bit CSPRNG per-launch bearer token on `127.0.0.1:7742` (held strictly in memory via Tauri IPC, never written to disk or `localStorage`). Replaced `"csp": null` in `tauri.conf.json` with a strict Content Security Policy.
- **Supply-Chain CI Gate (PR #22)**: Added `rust-toolchain.toml`, `deny.toml`, and a `Supply Chain Audit` CI job enforcing `cargo-deny` (advisories, licenses, bans, sources) and `npm audit --audit-level=high`.
- **Automated Frontend, E2E, Property & Soak Testing (PR #23)**: Added Vitest + React Testing Library unit tests (12 tests), Playwright E2E smoke tests (`UI E2E Smoke` CI job), `proptest` security suites across `nirmata-model`, `nirmata-policy`, `nirmata-sandbox`, and `nirmata-egress`, plus a 1,200-event audit-tape soak & restart crash-recovery test.
- **Frozen `v1.0` Schema Versioning & API/CLI Contracts (PR #24)**: Added `BOT_CONFIG_SCHEMA_VERSION = 1` (`bot.toml`), `MEMORY_SCHEMA_VERSION = 1` (`PRAGMA user_version` in `memory.db`), backup-before-migrate (`*.bak.<ts>`), fail-closed future-version refusal across all 4 persisted formats, CLI JSON contract tests, `docs/api.md`, and `docs/release-checklist.md`.
- **Cryptographic Release Integrity (PR #25)**: Added a two-stage `release.yml` pipeline publishing a combined `SHA256SUMS.txt`, GitHub Build Provenance Attestations (`actions/attest-build-provenance@v2`), unsigned first-launch guidance, and `docs/releasing.md`.
- **Redacted Diagnostics Export & First-Run Resilience (PR #26)**: Added bearer-protected `POST /api/diagnostics/export` (recursively stripping vault keys, daemon bearer tokens, and provider env vars), a **Diagnostics** download button in `TopBar`, and actionable first-run error guidance for unreachable daemon, stopped Ollama, and missing models.

### Fixed
- **SQLite CVE-2026-119375 / RUSTSEC-2026-0459 (PR #22)**: Upgraded bundled `rusqlite` `0.32.1` → `0.41.1` (`libsqlite3-sys 0.39.1`, SQLite `3.54.1`) and added `license = "MIT"` + `publish = false` across all workspace crates.

## [0.6.0] - 2026-12-20

### Added
- **Per-Bot Approval Mode (`Ask | Turbo`) & Scoped Lead Delegation**: Added a per-bot `ApprovalMode` (`ask` default, `turbo` opt-in) persisted in `session.json` and controlled via `POST /api/bots/{id}/approval-mode` and a segmented composer pill toggle in the desktop UI. Turbo mode auto-approves `PolicyDecision::Ask` prompts inside the active OS sandbox and propagates scoped single-handoff Turbo from a Lead bot to a Worker bot with `delegated_from` audit tape attribution, while preserving all hard `PolicyDecision::Deny` boundaries (path containment, egress allowlist, DLP, interpreter allowlist).
- **Phase B Resilience & Phase C Ergonomics (`P16`–`P19`, 32/32 Eval Gate)**:
  - Streaming repetition loop detector (`ModelError::RepetitionLoop`) wired into Ollama and OpenAI-compatible streams.
  - 16 KiB head+tail tool-output truncation for conversation history with `tape#seq=N` audit tape pointers.
  - Idempotent compaction summaries (`Completed Actions (do not repeat)`) and protected-head task-brief preservation.
  - Intra-turn tool-call batch deduplication, optional `required_fields` JSON deliverable contract on `handoff`, and 4 new Phase-0 eval fixtures (`P16`–`P19`) bringing the gate to 32 fixtures (`B01`–`B13`, `P01`–`P19`).

### Fixed
- **macOS Python Sandbox & Interpreter Probing**: Added Seatbelt `(literal ".../Resources/Python.app/Contents/MacOS/Python")` `process-exec*` support for macOS `Python.framework` installs, async sandboxed `--version` probing before approval tokens are issued, and automatic macOS default-allowlist redirect when a model requests `/usr/bin/python3` or `/usr/bin/python`.
- **Ollama `num_ctx` Clamping (PR #20)**: Clamped `num_ctx` and per-turn compaction budgets to Ollama `/api/show` `context_length` with negative-cache TTL.
- **Delegated Handoff Reliability & Loop-Breaker Hardening**:
  - Fixed `ContextBudget::record_usage` occupancy accounting so long tool-using turns do not compact prematurely.
  - Isolated delegated handoff prompt windows with a dedicated step cap, chained-approval UI sync, Lead pause/resume on pending handoffs, and immediate halt on handoff budget exhaustion.
  - Hardened canonical call fingerprinting (ignoring injected `python` metadata and `claims_to_verify` churn), blocked bare-handoff conversational chatter, normalized double-escaped Python newlines and `-c` `args` aliases, and added fail-fast `handoff.tool_scope` validation.
  - Added Python `Code` / `Script` previews to approval and tool cards and fixed `.composer-card` popover clipping.

## [0.5.2] - 2026-12-19

### Added
- **Onboarding Model Manifest (PR #15)**: Added `muse-glimmer-1.5` (30B Apache 2.0 coding/agent model, 19.0 GB download, 24.0 GB memory target, 32,768 context window, Ollama `0.40.25+` note) to the bundled RAM-aware onboarding model picker.
- **Two-Stage Streaming Idle Watchdog (PR #17)**: Added `tokio::time::timeout` around Ollama NDJSON and OpenAI-compatible SSE stream reads with a `240s` first-token timeout and a `60s` inter-chunk idle timeout, returning a distinct `ModelError::StreamTimeout` error.
- **Agent Index (PR #18)**: Added root `llms.txt` summarizing repository docs, crates, UI, starter bots, evals, and CI workflows for coding agents.

### Fixed
- **SQLite WAL Hardening (PR #16)**: Added `PRAGMA busy_timeout = 5000`, `PRAGMA journal_size_limit = 67108864` (64 MiB), and macOS-only `PRAGMA synchronous = FULL` + `PRAGMA checkpoint_fullfsync = 1` in `SqliteMemoryStore::init_schema`.

## [0.5.1] - 2026-12-19

### Added
- **RAM-Aware Onboarding Model Picker (PR #13)**: Detects physical RAM across Linux/macOS (`sysconf`) and Windows (`GlobalMemoryStatusEx`), serves `GET /api/onboarding/models` and `POST /api/onboarding/pull` from a curated bundled manifest of 6 Ollama models, respects `OLLAMA_HOST`, classifies unknown RAM as `Fit::Unknown` (`"RAM unknown"`), never auto-sets a bot's model, and embeds `OnboardingDrawer` at the top of the Models drawer with a provider-aware `In use` badge and validated custom tag escape hatch.

### Fixed
- **Pull Error Handling (PR #13)**: `POST /api/onboarding/pull` parses Ollama's JSON response body on HTTP `200` and fails with `502 Bad Gateway` when `error` is present or `status != "success"`. Tightened custom tag validation and added route integration tests.
- **CORS Hardening (PR #12)**: Narrowed `allow_methods` to `GET`, `POST`, `PATCH`, `DELETE` and `allow_headers` to `Authorization`, `Content-Type`.

### Changed
- **CI Hygiene (PR #12)**: Bumped `actions/checkout` and `actions/setup-node` from `v4` to `v5` in `ci.yml` and `release.yml`, clearing all Node.js 20 deprecation warnings.

## [0.5.0] - 2026-12-17

### Added
- **Opt-In Sandboxed Python Tool**: `python` tool for Worker bots that opt in via `bot.toml`, with mandatory script SHA-256 binding on the approval card, explicit interpreter allowlist, timeout/output caps, and no network. `argv_exec` still forbids interpreters.
- **Daemon Bearer-Token Auth**: `NIRMATA_DAEMON_TOKEN` requires a bearer token on every API route except `/api/health`; binding a non-loopback interface without a token is refused at startup. CLI and GUI send the token when configured.
- **SECURITY.md**: Threat model with every README security claim mapped to named tests/eval fixtures, plus honest limitations.
- **Current-Date Injection**: Local date with UTC offset injected into the semi-static prompt layer, preserving the byte-stable static prefix.

### Fixed
- **Handoff Loop**: In-flight handoff dedupe, approvals actionable from the delegating bot's view with auto-report-back, per-turn handoff budget (3) against paraphrased re-delegation, and verified-means-success: a worker whose tool failed without recovery no longer reports verified.
- **Interpreter Shim Rejection**: macOS `/usr/bin/python3` xcrun shim and other broken installs are rejected by a `--version` probe before approval, with plain-language failure instead of mid-run sandbox death.
- **Sandbox Path Canonicalization**: Relative paths canonicalized on all three sandbox backends; identical tool failures hard-stop after two attempts.
- **Transcript UX**: Plain-language activity rows with nested JSON disclosure and deduplicated handoff banners.

## [0.4.0] - 2026-12-16

### Added
- **Live Token Streaming (`034f367`)**: OpenAI/Ollama SSE streaming in `nirmata-model`, `DaemonEvent::TokenDelta` over `/api/ws`, and live streaming assistant replies in the Tauri UI.
- **Native Linux OS Sandbox (`73522a8`)**: `LinuxSandboxBackend` with unprivileged Landlock LSM filesystem containment (ABI v4 TCP port pinning for `LoopbackProxy`), `seccomp-bpf` IPv4/IPv6 network blocking, `setpgid`/`PR_SET_PDEATHSIG`/`killpg` process-tree teardown, and `FD_CLOEXEC` hygiene. Fail-closed if the kernel lacks Landlock. Eval fixtures `P06`-`P08` now run live on Linux, so the Phase-0 gate is 25/25 on Windows, macOS, and Linux.
- **3-Platform CI (`4031d6c`)**: GitHub Actions runs both `Rust & Sandbox Eval` (Clippy, workspace tests, 25/25 eval gate) and `Tauri v2 GUI Build` on `windows-latest`, `macos-latest`, and `ubuntu-latest` — 6/6 green.

### Fixed
- **Linux CDP Browser Launch (`717ed81`)**: Prefer native `/usr/bin/google-chrome` over Ubuntu's `/usr/bin/chromium` stub, pass `--disable-gpu --disable-dev-shm-usage`, and capture Chrome stderr diagnostics on early exit.

### Changed
- **Version Alignment**: Workspace `Cargo.toml` version aligned from `0.1.0` to `0.4.0` to match release tags.

## [0.3.2] - 2026-12-16

### Fixed
- **Schedule Persistence Across Restarts (`88be813`)**: Persist schedules atomically to `<bots_dir>/schedules.json` (schema v1, temp file + rename, corrupt-file recovery) and reload automatically in `DaemonState::set_bots_dir` for both the CLI daemon and Tauri desktop app.
- **Live Background Scheduler Ticker (`affcf76`)**: Wire a 1-second background `Scheduler::tick_due` loop into `serve_with_listener` (tied to server shutdown and respecting the global kill switch) so schedules fire unattended.
- **Read-Only Approval Friction With Lethal-Trifecta Guards (`d99dd7a`)**: Auto-allow structurally valid, pure-JSON `file_read` and `load_skill` calls inside allowed workspace paths when the session is clean, while strictly escalating all reads (`file_read`, `read_file`, `search_files`, `load_skill`) when `session_tainted == true` and denying reads outside workspace roots fail-closed.
- **Bare Handoff Object Recovery (`a363de3`)**: Recover bare `{"to_bot": ..., "assignment": ...}` objects emitted by local Lead models into repaired `handoff` tool calls (`is_repaired = true`, approval binding intact) only when `handoff` is registered.
- **Handoff Relative Path Normalization (`acd681a`)**: Normalize relative `allowed_paths` (`"workspace"`, `"./workspace"`, `"workspace/<subpath>"`) in 1-hop handoffs so they do not double-join `workspace/workspace`.
- **JSON String Newline Repair (`77a38c2`)**: Escape unescaped literal newlines and tabs inside double-quoted JSON string literals during tool-call repair.
- **Repeated Successful Tool-Call Loop-Breaker (`23b9f3f`)**: Extend `LoopBreaker` with canonical JSON argument fingerprinting to nudge once and then halt repeated identical successful tool calls before issuing redundant approval prompts.
- **Post-Approval Pre-Write Snapshot Timing (`5798101`)**: Move pre-write workspace snapshots to a `ToolContext::pre_execute_hook` invoked only after `PolicyDecision::Allow` immediately before execution, preventing snapshots for denied or waiting-approval writes.
- **Linux Compatibility & Clean Manifests (`f929d8f`, `b67e987`, `4d52b6e`, `a634153`)**: Mark live OS sandbox eval fixtures `P06`-`P08` as `[SKIP]` on unsupported OSes (keeping Windows and macOS strictly `25/25`), gate `wait_for_kill` to macOS/Windows, and remove unused `tracing`, `anyhow`, and `nirmata-core` dependencies.

### Changed
- **Documentation & Housekeeping**: Align README MCP `stdio` description with actual scrubbed-environment + `KillHandle` implementation (`9074861`), add standalone nested-crate `[workspace]` note to Forge's `rust-engineering` skill (`c9b46c4`), add root `LICENSE` (MIT) and `CHANGELOG.md`, and update CI eval step label to 25 fixtures.

## [0.3.1] - 2026-12-14

### Added
- **Persistent Chat Sessions (`17ee1f6`)**: Atomic per-bot session persistence at `<bot_dir>/memory/session.json` with secret redaction, 2 MiB screenshot cap, and full restoration of messages, tool cards, workbench state, loaded progressive skills, and fail-closed `TaintState` across restarts.
- **Tailored Progressive Engineering Skills (`17ee1f6`)**: Added `goal-decomposition.md` (Coordinator), `root-cause-verification.md` (Forge), `mistake-to-guardrail.md` (Loom), and `deep-explain.md` (Scout), mirrored in Tauri first-run scaffolding.

## [0.3.0] - 2026-12-14

### Added
- **Session Taint Tracking (`b770947`)**: Lethal-trifecta defense marking sessions tainted after external data ingestion, escalating subsequent actions to human approval, with `P11` eval fixture and UI taint indicator + Clear Taint action.
- **Progressive Skill Disclosure & Prefix-Cached Context (`3f93c2e`)**: On-demand `load_skill` tool, skill frontmatter indexing, 4-layer KV-cache-friendly system prompts, and Workbench cache/skill telemetry.
- **Local Hybrid Memory (`43205ed`)**: Bundled SQLite FTS5 (`memory.db`) per-bot store with Semantic/Episodic tiers, optional local embedding similarity, strict untrusted quarantine, and Memory workbench search/promote UI.
- **Workspace Snapshots & Trace-to-Eval Harvesting (`912933b`)**: Content-addressed SHA-256 workspace snapshots with two-step UI rollback and one-click Audit Tape export to `nirmata-cli replay` JSONL cases.
- **Hybrid Local + Cloud Model Routing (`4d189ad`)**: Multi-provider routing (`ollama`, `openai`, `anthropic`, `gemini`) backed by the OS Keychain vault, daily token/USD spend caps, and Models drawer UI.
- **Governed MCP Client Gateway (`6370aa5`)**: Pure-Rust JSON-RPC 2.0 MCP client (`stdio` and `http`), canonical SHA-256 tool schema-hash pinning, `P12` eval fixture, and MCP drawer UI.

## [0.2.0] - 2026-12-14

### Added
- **Multi-Specialist Roster & Management UI**: Added `scout` (research specialist) and `loom` (bot/skill architect) alongside `coordinator` and `forge`, plus in-app Create Agent and Schedules drawers.
- **Governed Outbound Public Internet & Chrome CDP Browser Control**: Added `web_search`, sanitized `web_fetch`, pure-Rust Chrome DevTools Protocol `browser_control` with live screenshot streaming, zero-TOCTOU DNS IP pinning, sliding-window rate limiting, outbound DLP scanner, and Tier-1/Tier-2 approval policy across all starter bots.

## [0.1.0] - 2026-12-13

### Added
- Initial 8-crate Rust workspace (`nirmata-core`, `nirmata-policy`, `nirmata-sandbox`, `nirmata-egress`, `nirmata-model`, `nirmata-tools`, `nirmata-daemon`, `nirmata-cli`) and Tauri v2 + React 19 Graphite Precision desktop client with embedded daemon auto-start.
- Live Windows AppContainer + Job Objects and macOS Seatbelt OS sandboxing, fail-closed argument-aware policy engine, single egress proxy with OS Keychain vault, hash-chained audit tape, 1-hop Lead-to-Worker handoffs, overnight mode, and 23-fixture Phase-0 evaluation suite.
