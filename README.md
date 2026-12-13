# Nirmata

[![CI](https://github.com/ericmaddox/nirmata/actions/workflows/ci.yml/badge.svg)](https://github.com/ericmaddox/nirmata/actions/workflows/ci.yml)
[![Rust](https://img.shields.io/badge/Rust-1.85%2B-000000?logo=rust&logoColor=white)](https://www.rust-lang.org/)
[![Tauri](https://img.shields.io/badge/Tauri-v2-24C8DB?logo=tauri&logoColor=white)](https://v2.tauri.app/)
[![Platforms](https://img.shields.io/badge/Platforms-macOS%20%7C%20Windows-blue)](#cross-platform-os-sandboxing)
[![License: MIT](https://img.shields.io/badge/License-MIT-green.svg)](https://opensource.org/licenses/MIT)
[![Local-First](https://img.shields.io/badge/Runtime-Local--First%20%7C%20Offline-4B5563)](#architecture)

Nirmata is a local-first, offline-capable AI agent harness written in Rust for macOS and Windows. It pairs a headless Rust daemon and a Tauri v2 desktop client with fail-closed, argument-aware policy enforcement, OS-level command sandboxing, and tamper-evident audit tapes.

## Key Capabilities

- **Bot-as-a-Folder Distribution**: Each bot is a self-contained directory (`bot.toml`, `SOUL.md`, `skills/`, `memory/`). Bot directories are read-only to the bot itself: a bot cannot modify its own persona, skills, or permission profile.
- **Fail-Closed, Argument-Aware Policy Engine**: Risk is evaluated on exact `argv` and canonicalized, symlink-resolved paths rather than tool names alone. Approvals bind via SHA-256 to exact arguments and resolved paths; any mutation or JSON repair invalidates prior approval.
- **First-Class Cross-Platform OS Sandboxing**:
  - **Windows**: Per-run AppContainer isolation (zero network capabilities, scoped DACLs revoked on drop), `PROC_THREAD_ATTRIBUTE_HANDLE_LIST` handle hygiene, and Job Objects (`JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE`) for deterministic process-tree termination.
  - **macOS**: Per-invocation deny-by-default Seatbelt (`.sb`) profiles, inherited file descriptor scrubbing, loopback-only proxy networking, and process-group termination (`killpg`).
  - **Zero Fallback**: If sandbox setup or wrapper launch fails, command execution is refused.
- **Single Egress Proxy & Secret Vault**: Outbound HTTP and `CONNECT` traffic is gated through a local loopback proxy enforcing exact named-host allowlists (wildcards rejected), `Host` header parity, link-local/metadata IP blocking, and host-scoped credential injection.
- **Local-Model Robustness**: OpenAI-compatible localhost client (Ollama / llama.cpp) with model manifest digest pinning, malformed tool-call JSON repair, invented-tool rejection, 128k default context budgeting (accounting for reasoning tokens), and an automatic loop-breaker ("attack the premise" after two identical failures).
- **Overnight Mode, Scheduler & Golden Replay**: Reversible workspace work proceeds within configured budgets while destructive or external actions pause cleanly for human review with a structured morning report. Curated golden tape suites replay held actions and policy overrides to prevent regressions.
- **VM-Isolated Computer Control**: Browser automation routes through the egress allowlist proxy, and OS-level screen/mouse/keyboard control is fail-closed on bare metal, requiring a verified disposable VM boundary.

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
          | Ollama/Local  | | Fail-Closed   | | FS/Argv/Browser |
          +---------------+ +---------------+ +--+-----------+--+
                                                 |           |
                                                 v           v
                                    +------------+--+ +------+---------+
                                    |nirmata-sandbox| | nirmata-egress |
                                    |Win AC/Seatbelt| | Allowlist/Vault|
                                    +---------------+ +----------------+
```

## Workspace Structure

| Crate / App | Responsibility |
| :--- | :--- |
| `crates/nirmata-core` | Domain types, `bot.toml` and `BotFolder` loader, 1-hop handoff schema, hash-chained tape log, per-bot private memory store (`untrusted` until promoted). |
| `crates/nirmata-policy` | Fail-closed policy engine, canonical path/symlink containment, restricted `argv` classifier, exact-argument SHA-256 approval store. |
| `crates/nirmata-sandbox` | Cross-platform `SandboxBackend` trait, Windows AppContainer + Job Object backend, macOS Seatbelt profile generator and backend. |
| `crates/nirmata-egress` | Loopback HTTP/`CONNECT` proxy, named-host allowlist, metadata IP blocking, host-scoped `SecretVault`. |
| `crates/nirmata-model` | Local OpenAI-compatible model client, digest pinning, JSON tool-call repair, context budgeting/compaction, loop-breaker, offline mock server. |
| `crates/nirmata-tools` | Lazy `tool_search`, structured file tools with SHA-256 verification, restricted `argv_exec`, opt-in sandboxed `shell`/`python`, `browser_control`, VM-isolated `computer_control`. |
| `crates/nirmata-daemon` | Headless daemon, Axum HTTP/WebSocket API, kill switches, overnight mode, scheduler with auto-pause, advisory intent gate, golden tape replay. |
| `crates/nirmata-cli` | CLI client (`daemon`, `chat`, `eval`, `bench-context`, `replay`, `init-bot`, `export-bot`) and the 23-fixture Phase-0 evaluation harness. |
| `apps/nirmata-ui` | Tauri v2 + React + TypeScript 3-column desktop client (flat roster + lead badge, streaming chat with inline tool/approval cards, live workbench, global kill switch). |
| `bots/` | Starter bot folders: `bots/coordinator` (lead Chief of Staff), `bots/forge` (workspace writer engineer), `bots/scout` (research specialist with named-host `web_fetch`), and `bots/loom` (agent and skill blueprint architect). |

## Prerequisites

- **Rust**: 1.85+ (tested on `rustc 1.93.1`)
- **Node.js**: 20+ and npm (for `apps/nirmata-ui`)
- **Local Model Runtime**: [Ollama](https://ollama.com/) or `llama.cpp` exposing an OpenAI-compatible localhost endpoint (default `http://127.0.0.1:11434/v1`)
- **OS**: Windows 10/11 (AppContainer + Job Objects) or macOS (Seatbelt `sandbox-exec`)

## Quick Start

### 1. Build and Run the Test Suite

```bash
cargo test --workspace
cargo clippy --workspace --all-targets -- -D warnings
```

### 2. Run the 23-Fixture Evaluation Gate

The Phase-0 evaluation suite verifies 13 functional fixtures (`B01`-`B13`) and 10 permission/sandbox deny fixtures (`P01`-`P10`), including live OS sandbox isolation and process-tree kill-switch tests:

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
| `nirmata eval [--json]` | Run the 23-fixture functional and security/sandbox evaluation suite. |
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
  bot.toml           # Model, tool allowlist, permission profile, network allowlist, budgets
  SOUL.md            # Persona and operating instructions
  skills/            # Markdown skill files (toggleable per session in GUI)
  memory/            # Private per-bot JSONL memory (tool outputs tagged untrusted)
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
model = "inkling-2-mini:26b-a5b-nvfp4"
windows_override = "inkling-2-mini:26b-q4_k_m"
max_context_tokens = 131072

[tools]
enabled = ["file_read", "file_edit", "file_write", "search_files", "argv_exec", "tool_search"]

[permissions]
profile = "workspace_writer"
allowed_paths = ["./workspace"]
network_allowlist = []

[budgets]
max_steps_per_run = 40
max_refills = 2
daily_action_cap = 200
max_consecutive_failures = 3
```

## Cross-Platform OS Sandboxing

- **Windows**: `WindowsSandboxBackend` creates an ephemeral AppContainer profile per command with `CapabilityCount = 0` (blocking outbound sockets at the kernel level), grants scoped DACLs only to allowed workspace paths (revoked via RAII on drop), restricts inherited handles with `PROC_THREAD_ATTRIBUTE_HANDLE_LIST`, and attaches a Job Object while `CREATE_SUSPENDED` for instant process-tree termination.
- **macOS**: `SeatbeltBackend` generates a `(version 1)` / `(deny default)` Seatbelt profile per invocation, validates paths against injection characters, closes inherited file descriptors (`>= 3`), restricts network access to disabled or loopback-proxy-only, and terminates the full process group on cancel or timeout.

## License

MIT
