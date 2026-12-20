# Nirmata

[![CI](https://github.com/ericmaddox/nirmata/actions/workflows/ci.yml/badge.svg)](https://github.com/ericmaddox/nirmata/actions/workflows/ci.yml)
[![Release](https://img.shields.io/github/v/release/ericmaddox/nirmata)](https://github.com/ericmaddox/nirmata/releases)
[![Rust](https://img.shields.io/badge/Rust-1.85%2B-000000?logo=rust&logoColor=white)](https://www.rust-lang.org/)
[![Tauri](https://img.shields.io/badge/Tauri-v2-24C8DB?logo=tauri&logoColor=white)](https://v2.tauri.app/)
[![Platforms](https://img.shields.io/badge/Platforms-macOS%20%7C%20Windows%20%7C%20Linux-blue)](#cross-platform-os-sandboxing)
[![License: MIT](https://img.shields.io/badge/License-MIT-green.svg)](https://opensource.org/licenses/MIT)
[![Local-First](https://img.shields.io/badge/Runtime-Local--First%20%7C%20Offline-4B5563)](#architecture)

Nirmata is a local-first, offline-capable AI agent harness written in Rust for macOS, Windows, and Linux. It pairs a headless Rust daemon and a Tauri v2 desktop client with fail-closed, argument-aware policy enforcement, OS-level command sandboxing, and tamper-evident audit tapes.

## Key Capabilities

- **Bot-as-a-Folder Distribution**: Each bot is a self-contained directory (`bot.toml`, `SOUL.md`, `skills/`, `memory/`). Bot directories are read-only to the bot itself: a bot cannot modify its own persona, skills, or permission profile.
- **Fail-Closed, Argument-Aware Policy Engine & Approval Modes**: Risk is evaluated on exact `argv` and canonicalized, symlink-resolved paths rather than tool names alone. Approvals bind via SHA-256 to exact arguments and resolved paths; any mutation or JSON repair invalidates prior approval. Each bot defaults to `Ask` mode and can be toggled in the composer to `Turbo` mode, which auto-approves `PolicyDecision::Ask` actions inside the active OS sandbox (with scoped single-handoff Lead → Worker propagation and audit-tape attribution) while keeping all hard `PolicyDecision::Deny` boundaries enforced.
- **First-Class Cross-Platform OS Sandboxing**:
  - **Windows**: Per-run AppContainer isolation (zero network capabilities, scoped DACLs revoked on drop), `PROC_THREAD_ATTRIBUTE_HANDLE_LIST` handle hygiene, and Job Objects (`JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE`) for deterministic process-tree termination.
  - **macOS**: Per-invocation deny-by-default Seatbelt (`.sb`) profiles, inherited file descriptor scrubbing, loopback-only proxy networking, and process-group termination (`killpg`).
  - **Linux**: Unprivileged Landlock LSM filesystem containment (with ABI v4 TCP port pinning when available), `seccomp-bpf` IPv4/IPv6 network blocking, `PR_SET_PDEATHSIG(SIGKILL)`, inherited FD scrubbing, and process-group termination (`killpg`).
  - **Zero Fallback**: If sandbox setup or wrapper launch fails, command execution is refused.
- **Single Egress Proxy, Secret Vault & DLP**: Outbound HTTP and `CONNECT` traffic is gated through a local loopback proxy enforcing exact named-host allowlists (wildcards rejected), `Host` header parity, zero-TOCTOU DNS IP pinning, link-local/metadata IP blocking, sliding-window rate limiting, outbound DLP secret scanning, and OS Keychain host-scoped credential injection.
- **Session Taint Tracking ("Lethal Trifecta" Defense)**: Ingesting untrusted external data (`web_search`, `web_fetch`, `browser_control`) automatically marks the active session tainted and escalates subsequent external, write, and sensitive-read tool calls to mandatory human approval until explicitly cleared by the operator.
- **Progressive Skill Disclosure & Prefix-Cached Context Layering**: Prompts are structured into 4 deterministic layers (static policy + `SOUL.md`, tool/skill index, top-K promoted memory, dynamic turns) with on-demand `load_skill` loading to maximize local Ollama KV-cache reuse and minimize prompt bloat.
- **Local Hybrid Memory (SQLite FTS5 + Optional Embeddings)**: Per-bot SQLite (`memory.db`) storage with BM25 full-text search, optional local embedding similarity, and Semantic/Episodic tiers, strictly quarantining `untrusted` entries from automatic prompt injection until promoted.
- **Workspace Snapshots, Rollback & Trace-to-Eval Harvesting**: Content-addressed SHA-256 workspace snapshots are captured automatically before write/destructive turns and overnight runs with two-step UI rollback, and any tool event in the hash-chained Audit Tape can be exported in one click to a `nirmata-cli replay` JSONL eval case.
- **Hybrid Local + Cloud Model Routing**: Run locally on Ollama by default with optional OpenAI, Anthropic, and Gemini routing backed by the OS Keychain vault and fail-closed daily token and USD spend caps.
- **Governed MCP Client Gateway**: Pure-Rust JSON-RPC 2.0 MCP client (`stdio` with scrubbed environment and `KillHandle` teardown; `http` routed through `nirmata-egress`) gated by Tier-2 human approval, session taint tracking, and canonical SHA-256 tool schema-hash pinning to block silent tool-description mutations.
- **Local-Model Robustness**: Native Ollama `/api/chat` and OpenAI-compatible localhost client with `/api/show` `num_ctx` clamping, model manifest digest pinning, two-stage streaming idle watchdogs, streaming repetition-loop detection, malformed tool-call JSON repair, invented-tool rejection, 16 KiB head+tail tool-output truncation with `tape#seq` pointers, protected-head context compaction, and an automatic loop-breaker ("attack the premise" after two identical failures).
- **Overnight Mode, Scheduler & Golden Replay**: Reversible workspace work proceeds within configured budgets while destructive or external actions pause cleanly for human review with a structured morning report. Curated golden tape suites replay held actions and policy overrides to prevent regressions.
- **Governed Browser & VM-Isolated Computer Control**: Pure-Rust Chrome DevTools Protocol (`browser_control`) routes through the egress policy and streams live screenshots to the workbench, while OS-level screen/mouse/keyboard control is fail-closed on bare metal and requires a verified disposable VM boundary.

Security claims, their test evidence, and known limitations: [SECURITY.md](SECURITY.md).

## Architecture

```text
+-------------------------------+       +-------------------------------+
|  Tauri v2 GUI (React + TS)    |       |  nirmata-cli & Eval Runner    |
+---------------+---------------+       +---------------+---------------+
                | Local HTTP / WebSocket                |
                +-------------------+-------------------+
                                    v
                +---------------------------------------+
                |       nirmata-daemon (Headless)       |
                |  Agent Loop | Memory | Tape | Cron    |
                +---+---------------+---------------+---+
                    |               |               |
                    v               v               v
          +---------+-----+ +-------+-------+ +-----+-----------+
          | nirmata-model | | nirmata-policy| | nirmata-tools   |
          | Local + Cloud | | Fail-Closed   | | FS/Web/CDP/MCP  |
          +---------------+ +---------------+ +--+-----------+--+
                                                 |           |
                                                 v           v
                                    +------------+--+ +------+---------+
                                    |nirmata-sandbox| | nirmata-egress |
                                    |Win AC/Seatbelt| | DLP/Pin/Vault  |
                                    +---------------+ +----------------+
```

## Workspace Structure

| Crate / App | Responsibility |
| :--- | :--- |
| `crates/nirmata-core` | Domain types, `bot.toml` and `BotFolder` loader, 1-hop handoff schema, hash-chained tape log, session taint types, and SQLite FTS5 per-bot memory store (`untrusted` until promoted). |
| `crates/nirmata-policy` | Fail-closed policy engine, Tier-1/Tier-2 external approval policy, taint-aware escalation, canonical path/symlink containment, restricted `argv` classifier, exact-argument SHA-256 approval store. |
| `crates/nirmata-sandbox` | Cross-platform `SandboxBackend` trait, Windows AppContainer + Job Object backend, macOS Seatbelt backend, and Linux Landlock + seccomp-bpf backend. |
| `crates/nirmata-egress` | Loopback HTTP/`CONNECT` proxy, named-host allowlist, zero-TOCTOU DNS pinning, rate limiter, outbound DLP scanner, metadata IP blocking, OS Keychain `SecretVault`. |
| `crates/nirmata-model` | Hybrid local (Ollama) + cloud (OpenAI/Anthropic/Gemini) model client, daily token/USD `SpendTracker`, digest pinning, JSON tool-call repair, context budgeting/compaction, loop-breaker, offline mock server. |
| `crates/nirmata-tools` | Lazy `tool_search`, `load_skill`, governed `mcp_call` with SHA-256 schema-hash pinning, structured file tools with SHA-256 verification, restricted `argv_exec`, opt-in sandboxed `shell`/`python`, `web_search`/`web_fetch`, Chrome CDP `browser_control`, VM-isolated `computer_control`. |
| `crates/nirmata-daemon` | Headless daemon, Axum HTTP/WebSocket API, persistent chat sessions (`session.json`), kill switches, workspace snapshots/rollback, overnight mode, scheduler with auto-pause, advisory intent gate, golden tape replay and trace-to-eval harvesting. |
| `crates/nirmata-cli` | CLI client (`daemon`, `chat`, `eval`, `bench-context`, `replay`, `init-bot`, `export-bot`) and the 32-fixture Phase-0 evaluation harness. |
| `apps/nirmata-ui` | Tauri v2 + React + TypeScript desktop client with embedded daemon auto-start, Graphite Precision 3-column workbench (Diffs/Snapshots, Terminal, Browser, Memory, Audit Tape), composer `Ask \| Turbo` mode toggle, RAM-aware Onboarding/Models/MCP/Schedules/Create Agent drawers, taint badges, and global kill switch. |
| `bots/` | Starter bot folders (all with governed outbound public web): `bots/coordinator` (lead Chief of Staff), `bots/forge` (workspace writer engineer), `bots/scout` (research specialist), and `bots/loom` (agent and skill blueprint architect). |

## Prerequisites

- **Rust**: 1.85+ (tested on `rustc 1.93.1`)
- **Node.js**: 20+ and npm (for `apps/nirmata-ui`)
- **Local Model Runtime**: [Ollama](https://ollama.com/) or `llama.cpp` exposing an OpenAI-compatible localhost endpoint (default `http://127.0.0.1:11434/v1`)
- **OS**: Windows 10/11 (AppContainer + Job Objects), macOS (Seatbelt `sandbox-exec`), or Linux kernel 5.13+ (Landlock LSM + seccomp-bpf)

## Quick Start

### 1. Build and Run the Test Suite

```bash
cargo test --workspace
cargo clippy --workspace --all-targets -- -D warnings
```

### 2. Run the 32-Fixture Evaluation Gate

The evaluation suite verifies 13 functional fixtures (`B01`-`B13`) and 19 permission/sandbox/security/resilience fixtures (`P01`-`P19`), including live OS sandbox isolation, process-tree kill-switch tests, session taint escalation, MCP schema-hash pinning, and harness loop/compaction guards:

```bash
cargo run -p nirmata-cli -- eval
cargo run -p nirmata-cli -- eval --json
```

### 3. Start the Headless Daemon

```bash
cargo run -p nirmata-cli -- daemon --bots-dir ./bots --bind 127.0.0.1:7742
```

Verify daemon health and honest sandbox enforcement status:

```bash
curl http://127.0.0.1:7742/api/health
curl http://127.0.0.1:7742/api/bots
```

### 4. Launch the Desktop GUI (Tauri v2)

```bash
cd apps/nirmata-ui
npm install
npm run dev
```

To build the production web bundle and verify the Tauri wrapper:

```bash
cd apps/nirmata-ui
npm run build
cargo check --manifest-path src-tauri/Cargo.toml
```

## CLI Reference

| Command | Description |
| :--- | :--- |
| `nirmata eval [--json]` | Run the 32-fixture functional and security/sandbox evaluation suite (`B01`-`B13`, `P01`-`P19`). |
| `nirmata bench-context [--endpoint] [--model] [--sizes]` | Probe local model latency and throughput across context boundaries (32k, 64k, 128k, 256k). |
| `nirmata daemon --bots-dir <DIR> [--bind 127.0.0.1:7742]` | Start the headless daemon and load all bots in `<DIR>`. |
| `nirmata chat --daemon <URL> --bot <ID> [--message <MSG>]` | Interactive or single-turn CLI chat with inline `[y/N]` approval handling. |
| `nirmata replay --suite <PATH> [--json]` | Replay a curated golden tape suite against `PolicyEngine` (exits non-zero on regression). |
| `nirmata init-bot --dir <DIR> --id <ID> --name <NAME> [--role worker\|lead]` | Scaffold and validate a new bot folder. |
| `nirmata export-bot --bot-dir <DIR> --dest <DEST> [--include-state]` | Export a bot folder in config-only or scrubbed full-state mode. |

## Bot Folder Format

Each bot lives in its own directory:

```text
bots/forge/
  bot.toml           # Model routing, tools, permissions, network allowlist, budgets, MCP servers
  SOUL.md            # Persona and operating instructions
  skills/            # Markdown skill files (progressively disclosed via load_skill)
  memory/            # SQLite FTS5 memory (memory.db), hash-chained tape (tape.jsonl), persistent chat (session.json)
  snapshots/         # Content-addressed SHA-256 workspace snapshots (auto-captured before writes)
  evals/             # Harvested replay JSONL cases exported from the Audit Tape
  workspace/         # Default confined working directory
```

Example `bot.toml`:

```toml
[bot]
id = "forge"
name = "Forge"
role = "worker"
description = "Implements and verifies scoped workspace changes."

[model]
provider = "ollama"
endpoint = "http://127.0.0.1:11434/v1"
model = "qwen2.5-coder:3b"
windows_override = "qwen2.5-coder:3b"
max_context_tokens = 131072

[tools]
enabled = [
  "file_read", "file_edit", "file_write", "search_files",
  "argv_exec", "tool_search", "web_search", "web_fetch", "browser_control"
]
progressive_skills = true

[permissions]
profile = "workspace_writer"
allowed_paths = ["./workspace"]
allow_public_web = true
network_allowlist = ["docs.rs", "crates.io", "doc.rust-lang.org", "html.duckduckgo.com"]

[budgets]
max_steps_per_run = 40
max_refills = 2
daily_action_cap = 200
max_consecutive_failures = 3

# Optional: connect governed MCP servers with SHA-256 schema-hash pinning
# [[mcp_servers]]
# name = "docs"
# transport = "http"
# url = "https://mcp.example.com/rpc"
```

## Installing Desktop Releases & Verifying Integrity

Prebuilt installers for macOS (`.dmg`), Windows (`.msi`/`.exe`), and Linux (`.deb`/`.AppImage`) are published on the [GitHub Releases](https://github.com/ericmaddox/nirmata/releases) page alongside a combined `SHA256SUMS.txt` and GitHub Build Provenance Attestations:

```bash
sha256sum -c SHA256SUMS.txt --ignore-missing
gh attestation verify <installer-file> --repo ericmaddox/nirmata
```

Because release installers are currently unsigned:
- **macOS**: Right-click `Nirmata.app` → **Open** (or approve in *System Settings → Privacy & Security*).
- **Windows**: On SmartScreen, click **More info → Run anyway**.
- **Linux**: Run `chmod +x Nirmata_*.AppImage && ./Nirmata_*.AppImage` (or `sudo apt install ./Nirmata_*.deb`).

See [docs/api.md](docs/api.md) for the frozen `v1.0` daemon HTTP/WebSocket/CLI contract and [docs/releasing.md](docs/releasing.md) for release & signing instructions.

## Cross-Platform OS Sandboxing

- **Windows**: `WindowsSandboxBackend` creates an ephemeral AppContainer profile per command with `CapabilityCount = 0` (blocking outbound sockets at the kernel level), grants scoped DACLs only to allowed workspace paths (revoked via RAII on drop), restricts inherited handles with `PROC_THREAD_ATTRIBUTE_HANDLE_LIST`, and attaches a Job Object while `CREATE_SUSPENDED` for instant process-tree termination.
- **macOS**: `SeatbeltBackend` generates a `(version 1)` / `(deny default)` Seatbelt profile per invocation (including scoped `Python.framework` exec support for opt-in sandboxed Python), validates paths against injection characters, closes inherited file descriptors (`>= 3`), restricts network access to disabled or loopback-proxy-only, and terminates the full process group on cancel or timeout.
- **Linux**: `LinuxSandboxBackend` enforces unprivileged Landlock LSM filesystem containment (with ABI v4 TCP port pinning for `LoopbackProxy` when supported), `seccomp-bpf` IPv4/IPv6 network blocking, `PR_SET_PDEATHSIG(SIGKILL)`, inherited FD scrubbing, and process-group termination (`killpg`).

## License

MIT
