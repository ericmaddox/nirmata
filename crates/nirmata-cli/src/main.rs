//! Nirmata CLI — Phase-0 eval harness, context-memory benchmark, daemon, chat, replay, and bot management.

pub mod bench;
pub mod eval;

use std::fs;
use std::io::{self, BufRead, Write};
use std::path::{Path, PathBuf};
use std::sync::Arc;

use anyhow::{anyhow, bail, Context, Result};
use clap::{Parser, Subcommand, ValueEnum};
use nirmata_core::BotFolder;
use nirmata_daemon::{
    export_bot_folder, serve, BotSessionResponse, DaemonState, GoldenTapeSuite, PendingApproval,
    ReplayReport, ToolCard, TurnResult,
};
use nirmata_model::OpenAiLocalClient;
use nirmata_policy::PolicyEngine;
use nirmata_sandbox::{default_backend, SandboxBackend, SandboxCapability};
use nirmata_tools::ToolRegistry;
use serde_json::json;

use crate::bench::DEFAULT_CONTEXT_SIZES;

/// Default daemon bind address.
const DEFAULT_DAEMON_BIND: &str = "127.0.0.1:7742";
/// Default daemon HTTP base URL for client subcommands.
const DEFAULT_DAEMON_URL: &str = "http://127.0.0.1:7742";
/// Default local OpenAI-compatible model endpoint.
const DEFAULT_MODEL_ENDPOINT: &str = "http://127.0.0.1:11434/v1";

/// Role selection for `nirmata init-bot`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
enum InitBotRole {
    /// Scoped workspace worker bot (`workspace_writer`).
    Worker,
    /// Coordinator lead bot (`lead_coordinator`).
    Lead,
}

/// Nirmata — local-first AI agent harness with fail-closed security.
#[derive(Debug, Parser)]
#[command(name = "nirmata", version, about)]
struct Cli {
    #[command(subcommand)]
    command: Commands,
}

#[derive(Debug, Subcommand)]
enum Commands {
    /// Run the Phase-0 28-fixture functional & security/sandbox eval suite.
    Eval {
        /// Output the full EvalRunReport as structured JSON.
        #[arg(long)]
        json: bool,
    },
    /// Probe an Ollama / OpenAI-compatible endpoint across context boundaries.
    BenchContext {
        /// OpenAI-compatible or Ollama server endpoint URL.
        #[arg(long, default_value = "http://127.0.0.1:11434")]
        endpoint: String,
        /// Model identifier to benchmark.
        #[arg(long, default_value = "qwen3-coder:30b")]
        model: String,
        /// Comma-separated target context sizes in tokens (default: 32768,65536,131072,262144).
        #[arg(long, value_delimiter = ',')]
        sizes: Option<Vec<usize>>,
    },
    /// Start the local headless Nirmata daemon serving all valid bot folders in `--bots-dir`.
    Daemon {
        /// Directory containing one or more Nirmata bot folders.
        #[arg(long)]
        bots_dir: PathBuf,
        /// Local socket address to bind the HTTP/WS API server.
        #[arg(long, default_value = DEFAULT_DAEMON_BIND)]
        bind: String,
        /// Local OpenAI-compatible model endpoint URL.
        #[arg(long, default_value = DEFAULT_MODEL_ENDPOINT)]
        endpoint: String,
    },
    /// Send a single message or open an interactive chat session with a bot on a running daemon.
    Chat {
        /// Base URL of the running Nirmata daemon.
        #[arg(long, default_value = DEFAULT_DAEMON_URL)]
        daemon: String,
        /// Target bot identifier.
        #[arg(long)]
        bot: String,
        /// Optional single message to send (starts an interactive stdin loop if omitted).
        #[arg(long)]
        message: Option<String>,
    },
    /// Replay a curated GoldenTapeSuite JSON/JSONL file against PolicyEngine for regression checks.
    Replay {
        /// Path to the golden tape suite file (`.json` or `.jsonl`).
        #[arg(long)]
        suite: PathBuf,
        /// Output the full ReplayReport as structured JSON.
        #[arg(long)]
        json: bool,
    },
    /// Scaffold a clean, validated Nirmata bot folder (`bot.toml`, `SOUL.md`, `skills/`, `memory/`, `workspace/`).
    InitBot {
        /// Target directory for the new bot folder.
        #[arg(long)]
        dir: PathBuf,
        /// Unique bot identifier (ASCII alphanumeric, `-`, `_`).
        #[arg(long)]
        id: String,
        /// Human-readable display name for the bot.
        #[arg(long)]
        name: String,
        /// Bot role (`worker` or `lead`).
        #[arg(long, value_enum, default_value_t = InitBotRole::Worker)]
        role: InitBotRole,
    },
    /// Export a bot folder in config-only mode or scrubbed full-state mode.
    ExportBot {
        /// Source bot folder directory.
        #[arg(long)]
        bot_dir: PathBuf,
        /// Destination directory for the exported bot folder.
        #[arg(long)]
        dest: PathBuf,
        /// Include secret-scrubbed `memory/` state in the export.
        #[arg(long)]
        include_state: bool,
    },
}

/// Metadata summary for a bot folder loaded into the daemon at startup.
#[derive(Debug, Clone)]
struct LoadedBotInfo {
    id: String,
    name: String,
    role: String,
    profile: String,
    model: String,
}

#[tokio::main]
async fn main() -> Result<()> {
    tracing_subscriber::fmt()
        .with_writer(std::io::stderr)
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env()
                .unwrap_or_else(|_| tracing_subscriber::EnvFilter::new("warn")),
        )
        .init();

    let cli = Cli::parse();

    match cli.command {
        Commands::Eval { json } => {
            let report = eval::run_phase0_suite().await;
            if json {
                println!("{}", serde_json::to_string_pretty(&report)?);
            } else {
                println!(
                    "Nirmata Phase-0 Eval Suite (v{}, os={})",
                    report.runtime_version, report.host_os
                );
                println!("------------------------------------------------------------");
                for r in &report.results {
                    let status = if r.passed {
                        "PASS"
                    } else if r.skipped {
                        "SKIP"
                    } else {
                        "FAIL"
                    };
                    println!(
                        "[{status}] {} ({:<10}) {:>4}ms  {}",
                        r.id, r.category, r.duration_ms, r.name
                    );
                    if !r.passed {
                        println!("       detail: {}", r.detail);
                    }
                }
                println!("------------------------------------------------------------");
                if report.skipped > 0 {
                    println!(
                        "Summary: {}/{} passed, {} skipped, {} failed",
                        report.passed, report.total, report.skipped, report.failed
                    );
                } else {
                    println!(
                        "Summary: {}/{} passed, {} failed",
                        report.passed, report.total, report.failed
                    );
                }
            }
            if report.failed > 0 {
                std::process::exit(1);
            }
        }
        Commands::BenchContext {
            endpoint,
            model,
            sizes,
        } => {
            let target_sizes = sizes.as_deref().unwrap_or(DEFAULT_CONTEXT_SIZES);
            let report = bench::bench_context(&endpoint, &model, target_sizes).await;
            println!("{}", serde_json::to_string_pretty(&report)?);
        }
        Commands::Daemon {
            bots_dir,
            bind,
            endpoint,
        } => {
            run_daemon(&bots_dir, &bind, &endpoint).await?;
        }
        Commands::Chat {
            daemon,
            bot,
            message,
        } => {
            run_chat(&daemon, &bot, message.as_deref()).await?;
        }
        Commands::Replay { suite, json } => {
            let report = run_replay(&suite)?;
            if json {
                println!("{}", serde_json::to_string_pretty(&report)?);
            } else {
                print_replay_report(&report);
            }
            if report.failed > 0 {
                std::process::exit(1);
            }
        }
        Commands::InitBot {
            dir,
            id,
            name,
            role,
        } => {
            let folder = init_bot_folder(&dir, &id, &name, role)?;
            println!(
                "Initialized bot '{}' ({}) at {}",
                folder.config.bot.id,
                folder.config.bot.name,
                folder.root.display()
            );
            println!(
                "  role: {:?}, profile: {:?}, skills: {}",
                folder.config.bot.role,
                folder.config.permissions.profile,
                folder.skills.len()
            );
        }
        Commands::ExportBot {
            bot_dir,
            dest,
            include_state,
        } => {
            export_bot_folder(&bot_dir, &dest, include_state)
                .with_context(|| format!("failed to export bot folder '{}'", bot_dir.display()))?;
            let mode = if include_state {
                "full-state (scrubbed)"
            } else {
                "config-only"
            };
            println!(
                "Exported bot '{}' -> '{}' (mode: {mode})",
                bot_dir.display(),
                dest.display()
            );
        }
    }

    Ok(())
}

/// Loads all valid bot folders directly under `bots_dir` into `state`.
fn load_bots_from_dir(bots_dir: &Path, state: &DaemonState) -> Result<Vec<LoadedBotInfo>> {
    if !bots_dir.exists() {
        bail!("bots directory '{}' does not exist", bots_dir.display());
    }
    if !bots_dir.is_dir() {
        bail!(
            "bots directory path '{}' is not a directory",
            bots_dir.display()
        );
    }

    let mut subdirs: Vec<PathBuf> = fs::read_dir(bots_dir)
        .with_context(|| format!("failed to read bots directory '{}'", bots_dir.display()))?
        .filter_map(Result::ok)
        .map(|entry| entry.path())
        .filter(|path| path.is_dir() && path.join("bot.toml").is_file())
        .collect();
    subdirs.sort();

    let mut loaded = Vec::new();
    for bot_dir in subdirs {
        let workspace_dir = bot_dir.join("workspace");
        let _ = fs::create_dir_all(&workspace_dir);
        let workspace_root = if workspace_dir.is_dir() {
            fs::canonicalize(&workspace_dir).unwrap_or(workspace_dir)
        } else {
            fs::canonicalize(&bot_dir).unwrap_or_else(|_| bot_dir.clone())
        };

        match state.load_bot_folder(&bot_dir, workspace_root) {
            Ok(bot_id) => {
                if let Ok(bot_arc) = state.get_bot(&bot_id) {
                    if let Ok(bot) = bot_arc.lock() {
                        loaded.push(LoadedBotInfo {
                            id: bot.folder.config.bot.id.clone(),
                            name: bot.folder.config.bot.name.clone(),
                            role: format!("{:?}", bot.folder.config.bot.role).to_ascii_lowercase(),
                            profile: format!("{:?}", bot.folder.config.permissions.profile),
                            model: bot.folder.config.effective_model().to_string(),
                        });
                    }
                }
            }
            Err(err) => {
                tracing::warn!(
                    path = %bot_dir.display(),
                    error = %err,
                    "skipping invalid bot folder"
                );
                eprintln!(
                    "Warning: skipped invalid bot folder '{}': {err}",
                    bot_dir.display()
                );
            }
        }
    }

    Ok(loaded)
}

/// Starts the headless Nirmata daemon and waits until Ctrl+C.
async fn run_daemon(bots_dir: &Path, bind: &str, endpoint: &str) -> Result<()> {
    let sandbox: Arc<dyn SandboxBackend> = Arc::from(default_backend());
    let capability = sandbox.capability();

    let model_client = Arc::new(
        OpenAiLocalClient::new(endpoint)
            .with_context(|| format!("invalid model endpoint '{endpoint}'"))?,
    );

    let state = Arc::new(DaemonState::new(
        Arc::new(PolicyEngine::new()),
        Arc::new(ToolRegistry::with_default_tools()),
        sandbox,
        model_client,
    ));
    state.set_bots_dir(bots_dir.to_path_buf());
    if let Ok(token) = std::env::var("NIRMATA_DAEMON_TOKEN") {
        state.set_auth_token(Some(token));
        if state.auth_token().is_some() {
            println!("Daemon API auth: bearer token required (NIRMATA_DAEMON_TOKEN)");
        }
    }

    let loaded_bots = load_bots_from_dir(bots_dir, &state)?;
    let (addr, server_handle) = serve(Arc::clone(&state), bind)
        .await
        .with_context(|| format!("failed to bind Nirmata daemon on '{bind}'"))?;

    println!("Nirmata daemon listening on http://{addr}");
    println!("Model endpoint: {endpoint}");
    match &capability {
        SandboxCapability::Enforced { backend } => {
            println!("Sandbox: enforced ({backend})");
        }
        SandboxCapability::Unavailable { reason } => {
            println!(
                "Sandbox: UNAVAILABLE ({reason}) [fail-closed: subprocess execution will be refused]"
            );
        }
    }
    println!("Loaded bots ({}):", loaded_bots.len());
    if loaded_bots.is_empty() {
        println!("  (none found in '{}')", bots_dir.display());
    } else {
        for bot in &loaded_bots {
            println!(
                "  - {} ({}) [role={}, profile={}, model={}]",
                bot.id, bot.name, bot.role, bot.profile, bot.model
            );
        }
    }
    println!("Press Ctrl+C to shut down.");

    wait_for_shutdown_signal().await?;

    println!("\nShutting down Nirmata daemon...");
    server_handle.abort();
    let _ = server_handle.await;
    drop(state);
    Ok(())
}

/// Waits for `SIGINT` (Ctrl+C) or, on Unix, `SIGTERM` so the daemon can drop
/// `DaemonState` cleanly (terminating any spawned headless Chrome process groups
/// and removing ephemeral temp profiles) instead of exiting abruptly.
async fn wait_for_shutdown_signal() -> Result<()> {
    #[cfg(unix)]
    {
        use tokio::signal::unix::{signal, SignalKind};
        let mut sigterm =
            signal(SignalKind::terminate()).context("failed to listen for SIGTERM signal")?;
        tokio::select! {
            res = tokio::signal::ctrl_c() => {
                res.context("failed to listen for Ctrl+C signal")?;
            }
            _ = sigterm.recv() => {}
        }
        Ok(())
    }
    #[cfg(not(unix))]
    {
        tokio::signal::ctrl_c()
            .await
            .context("failed to listen for Ctrl+C signal")?;
        Ok(())
    }
}

/// Runs a single chat message or an interactive stdin chat loop against a running daemon.
async fn run_chat(daemon: &str, bot_id: &str, message: Option<&str>) -> Result<()> {
    let base = daemon.trim().trim_end_matches('/');
    if base.is_empty() {
        bail!("daemon URL must not be empty");
    }
    if bot_id.trim().is_empty() {
        bail!("bot ID must not be empty");
    }

    let mut client_builder = reqwest::Client::builder();
    if let Ok(token) = std::env::var("NIRMATA_DAEMON_TOKEN") {
        let trimmed = token.trim();
        if !trimmed.is_empty() {
            let mut headers = reqwest::header::HeaderMap::new();
            let value = reqwest::header::HeaderValue::from_str(&format!("Bearer {trimmed}"))
                .map_err(|_| {
                    anyhow::anyhow!(
                        "NIRMATA_DAEMON_TOKEN contains invalid HTTP header characters (must be printable ASCII without control chars)"
                    )
                })?;
            headers.insert(reqwest::header::AUTHORIZATION, value);
            client_builder = client_builder.default_headers(headers);
        }
    }
    let client = client_builder.build()?;

    if let Some(msg) = message {
        send_turn_with_approvals(&client, base, bot_id, msg).await?;
        return Ok(());
    }

    println!("Connected to {base} (bot: {bot_id}). Type 'exit' or 'quit' to leave.");
    let stdin = io::stdin();
    let mut stdout = io::stdout();

    loop {
        print!("\n{bot_id}> ");
        stdout.flush()?;

        let mut line = String::new();
        let bytes_read = stdin.lock().read_line(&mut line)?;
        if bytes_read == 0 {
            break;
        }
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        if trimmed.eq_ignore_ascii_case("exit") || trimmed.eq_ignore_ascii_case("quit") {
            break;
        }

        if let Err(err) = send_turn_with_approvals(&client, base, bot_id, trimmed).await {
            eprintln!("Error: {err}");
        }
    }

    Ok(())
}

/// Sends a user message to `POST /api/bots/{bot}/chat` and interactively resolves any
/// `waiting_approval` pauses via `POST /api/approvals/{token}/approve|deny`.
async fn send_turn_with_approvals(
    client: &reqwest::Client,
    daemon_base: &str,
    bot_id: &str,
    message: &str,
) -> Result<()> {
    let mut seen_cards = fetch_session(client, daemon_base, bot_id)
        .await
        .map_or(0, |s| s.tool_cards.len());

    let chat_url = format!("{daemon_base}/api/bots/{bot_id}/chat");
    let resp = client
        .post(&chat_url)
        .json(&json!({ "message": message }))
        .send()
        .await
        .with_context(|| format!("failed to contact daemon at {chat_url}"))?;

    let mut turn_result = parse_turn_result(resp).await?;

    loop {
        let session = fetch_session(client, daemon_base, bot_id).await.ok();
        if let Some(ref sess) = session {
            if sess.tool_cards.len() > seen_cards {
                for card in &sess.tool_cards[seen_cards..] {
                    print_tool_card(card);
                }
                seen_cards = sess.tool_cards.len();
            }
        }

        match turn_result {
            TurnResult::Completed {
                reply,
                steps,
                changed_files,
            } => {
                println!("\n{reply}");
                if !changed_files.is_empty() {
                    println!("\nChanged files:");
                    for f in &changed_files {
                        println!("  - {} (sha256: {})", f.path, f.sha256);
                    }
                }
                println!("[completed in {steps} step(s)]");
                break;
            }
            TurnResult::Halted { reason, steps } => {
                println!("\n[halted after {steps} step(s): {reason}]");
                break;
            }
            TurnResult::WaitingApproval {
                token_id,
                tool_name,
                reason,
            } => {
                let pending = session.as_ref().and_then(|s| {
                    s.pending_approvals
                        .iter()
                        .find(|p| p.token_id == token_id)
                });
                print_approval_prompt(&token_id, &tool_name, &reason, pending);

                let approved = prompt_yes_no("Approve this exact action? [y/N]: ")?;
                let action = if approved { "approve" } else { "deny" };
                let resolve_url = format!("{daemon_base}/api/approvals/{token_id}/{action}");
                let resolve_resp = client
                    .post(&resolve_url)
                    .send()
                    .await
                    .with_context(|| format!("failed to submit approval decision to {resolve_url}"))?;
                turn_result = parse_turn_result(resolve_resp).await?;
            }
        }
    }

    Ok(())
}

async fn fetch_session(
    client: &reqwest::Client,
    daemon_base: &str,
    bot_id: &str,
) -> Result<BotSessionResponse> {
    let url = format!("{daemon_base}/api/bots/{bot_id}/session");
    let resp = client.get(&url).send().await?;
    if !resp.status().is_success() {
        let status = resp.status();
        let body = resp.text().await.unwrap_or_default();
        bail!("GET {url} returned {status}: {body}");
    }
    resp.json::<BotSessionResponse>()
        .await
        .context("failed to parse BotSessionResponse JSON")
}

async fn parse_turn_result(resp: reqwest::Response) -> Result<TurnResult> {
    let status = resp.status();
    if !status.is_success() {
        let body = resp.text().await.unwrap_or_default();
        bail!("daemon returned HTTP {status}: {body}");
    }
    resp.json::<TurnResult>()
        .await
        .context("failed to parse TurnResult JSON")
}

fn print_tool_card(card: &ToolCard) {
    println!(
        "\n[tool: {} | status: {} | risk: {:?}{}]",
        card.tool_name,
        card.status,
        card.risk_class,
        card.exit_code
            .map_or_else(String::new, |code| format!(" | exit: {code}"))
    );
    if let Some(ref output) = card.output {
        let trimmed = output.trim();
        if !trimmed.is_empty() {
            let preview: String = trimmed.chars().take(400).collect();
            if trimmed.chars().count() > 400 {
                println!("  output: {preview}...");
            } else {
                println!("  output: {preview}");
            }
        }
    }
}

fn print_approval_prompt(
    token_id: &str,
    tool_name: &str,
    reason: &str,
    pending: Option<&PendingApproval>,
) {
    println!("\n============================================================");
    println!("APPROVAL REQUIRED (single-use bound token)");
    println!("  Token ID : {token_id}");
    println!("  Tool     : {tool_name}");
    println!("  Reason   : {reason}");
    if let Some(p) = pending {
        if let Some(ref argv) = p.argv {
            println!("  Argv     : {argv:?}");
        }
        if !p.resolved_paths.is_empty() {
            println!("  Paths    :");
            for path in &p.resolved_paths {
                println!("    - {}", path.display());
            }
        }
        if let Ok(pretty_args) = serde_json::to_string_pretty(&p.raw_args) {
            println!("  Args     :\n{pretty_args}");
        }
        if p.is_repaired {
            println!("  Warning  : tool arguments were repaired from malformed JSON");
        }
    }
    println!("============================================================");
}

/// Fail-closed yes/no prompt: only explicit `y` or `yes` returns `Ok(true)`.
fn prompt_yes_no(prompt: &str) -> Result<bool> {
    print!("{prompt}");
    io::stdout().flush()?;
    let mut input = String::new();
    let bytes = io::stdin().lock().read_line(&mut input)?;
    if bytes == 0 {
        return Ok(false);
    }
    let answer = input.trim().to_ascii_lowercase();
    Ok(matches!(answer.as_str(), "y" | "yes"))
}

/// Loads a [`GoldenTapeSuite`] from disk and replays it against [`PolicyEngine`].
fn run_replay(suite_path: &Path) -> Result<ReplayReport> {
    let suite = GoldenTapeSuite::load_from_path(suite_path)
        .with_context(|| format!("failed to load golden tape suite '{}'", suite_path.display()))?;
    let bot_folder_root = std::env::temp_dir().join("nirmata-replay-bot-root");
    let _ = fs::create_dir_all(&bot_folder_root);
    let engine = PolicyEngine::new();
    Ok(suite.replay(&engine, &bot_folder_root))
}

fn print_replay_report(report: &ReplayReport) {
    println!(
        "Nirmata Golden Tape Replay (v{}, os={}, model_digest={})",
        report.runtime_version, report.host_os, report.model_digest
    );
    println!("------------------------------------------------------------");
    if report.regressions.is_empty() {
        println!("All {} golden case(s) matched expected policy decisions.", report.total);
    } else {
        for reg in &report.regressions {
            println!(
                "[FAIL] {} — {} (expected={}, actual={})",
                reg.case_id, reg.description, reg.expected_decision, reg.actual_decision
            );
            if let Some(ref reason) = reg.reason {
                println!("       reason: {reason}");
            }
        }
    }
    println!("------------------------------------------------------------");
    println!(
        "Summary: {}/{} passed, {} failed",
        report.passed, report.total, report.failed
    );
}

/// Scaffolds a clean, validated Nirmata bot folder and verifies it via `BotFolder::load`.
fn init_bot_folder(dir: &Path, id: &str, name: &str, role: InitBotRole) -> Result<BotFolder> {
    let id = id.trim();
    let name = name.trim();
    if id.is_empty() {
        bail!("bot id must not be empty");
    }
    if !id
        .chars()
        .all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_')
    {
        bail!("bot id '{id}' must contain only ASCII alphanumeric characters, '-' or '_'");
    }
    if name.is_empty() {
        bail!("bot name must not be empty");
    }

    fs::create_dir_all(dir.join("skills"))
        .with_context(|| format!("failed to create skills dir under '{}'", dir.display()))?;
    fs::create_dir_all(dir.join("memory"))
        .with_context(|| format!("failed to create memory dir under '{}'", dir.display()))?;
    fs::create_dir_all(dir.join("workspace"))
        .with_context(|| format!("failed to create workspace dir under '{}'", dir.display()))?;

    let (role_str, profile_str, enabled_tools, description, soul_body, skill_body) = match role {
        InitBotRole::Worker => (
            "worker",
            "workspace_writer",
            r#"["file_read", "file_edit", "file_write", "search_files", "argv_exec", "tool_search"]"#,
            "Scoped worker bot operating inside its authorized workspace.",
            format!(
                "# {name}\n\nYou are **{name}** (`{id}`), a local-first Nirmata worker bot.\n\n## Core Principles\n- Work strictly within your authorized workspace paths.\n- Make minimal, verifiable changes and report observed results honestly.\n- Respect all policy boundaries and wait for explicit human approval when prompted.\n"
            ),
            "# Default Worker Skill\n\n1. Inspect relevant files before editing.\n2. Keep edits small, clear, and well-tested.\n3. Never modify your own bot configuration or memory files directly.\n",
        ),
        InitBotRole::Lead => (
            "lead",
            "lead_coordinator",
            r#"["file_read", "search_files", "handoff", "tool_search"]"#,
            "Lead coordinator bot that plans and delegates scoped work to worker bots.",
            format!(
                "# {name}\n\nYou are **{name}** (`{id}`), a local-first Nirmata lead coordinator bot.\n\n## Core Principles\n- Plan, inspect, and decompose tasks into least-privilege 1-hop handoffs.\n- Never execute destructive local commands directly.\n- Verify worker evidence and audit tape references before reporting completion.\n"
            ),
            "# Default Coordination Skill\n\n1. Read workspace state before delegating tasks.\n2. Scope every handoff to the narrowest allowed paths and tools required.\n3. Verify returned file digests and summaries.\n",
        ),
    };

    let escaped_name =
        serde_json::to_string(name).map_err(|e| anyhow!("failed to escape bot name: {e}"))?;
    let bot_toml = format!(
        r#"[bot]
id = "{id}"
name = {escaped_name}
role = "{role_str}"
description = "{description}"

[model]
provider = "ollama"
endpoint = "{DEFAULT_MODEL_ENDPOINT}"
model = "qwen3-coder:30b"
windows_override = "qwen2.5-coder:14b"
max_context_tokens = 131072

[tools]
enabled = {enabled_tools}

[permissions]
profile = "{profile_str}"
allowed_paths = ["workspace"]
network_allowlist = []

[budgets]
max_steps_per_run = 40
max_refills = 2
daily_action_cap = 200
max_consecutive_failures = 3
"#
    );

    fs::write(dir.join("bot.toml"), bot_toml)
        .with_context(|| format!("failed to write bot.toml in '{}'", dir.display()))?;
    fs::write(dir.join("SOUL.md"), soul_body)
        .with_context(|| format!("failed to write SOUL.md in '{}'", dir.display()))?;
    fs::write(dir.join("skills").join("default.md"), skill_body)
        .with_context(|| format!("failed to write skills/default.md in '{}'", dir.display()))?;

    BotFolder::load(dir)
        .with_context(|| format!("newly scaffolded bot folder '{}' failed validation", dir.display()))
}

#[cfg(test)]
mod tests {
    use super::*;
    use nirmata_core::{
        BotConfig, BotMetadata, BotRole, BudgetsConfig, ModelConfig, PermissionProfile,
        PermissionsConfig, ToolsConfig,
    };
    use nirmata_daemon::GoldenCase;
    use nirmata_model::MockModelClient;
    use nirmata_policy::ToolProposal;
    use nirmata_sandbox::FailingTestBackend;
    use tempfile::TempDir;

    #[test]
    fn cli_parses_all_subcommands() {
        let eval_cli = Cli::try_parse_from(["nirmata", "eval", "--json"]).unwrap();
        assert!(matches!(eval_cli.command, Commands::Eval { json: true }));

        let bench_cli = Cli::try_parse_from([
            "nirmata",
            "bench-context",
            "--endpoint",
            "http://127.0.0.1:11434",
            "--model",
            "qwen3-coder:14b",
            "--sizes",
            "32768,65536",
        ])
        .unwrap();
        assert!(matches!(
            bench_cli.command,
            Commands::BenchContext {
                sizes: Some(_),
                ..
            }
        ));

        let daemon_cli = Cli::try_parse_from([
            "nirmata",
            "daemon",
            "--bots-dir",
            "./bots",
            "--bind",
            "127.0.0.1:7742",
            "--endpoint",
            "http://127.0.0.1:11434/v1",
        ])
        .unwrap();
        assert!(matches!(daemon_cli.command, Commands::Daemon { .. }));

        let chat_cli = Cli::try_parse_from([
            "nirmata",
            "chat",
            "--daemon",
            "http://127.0.0.1:7742",
            "--bot",
            "forge",
            "--message",
            "hello",
        ])
        .unwrap();
        assert!(matches!(
            chat_cli.command,
            Commands::Chat {
                message: Some(_),
                ..
            }
        ));

        let replay_cli =
            Cli::try_parse_from(["nirmata", "replay", "--suite", "golden.jsonl", "--json"])
                .unwrap();
        assert!(matches!(
            replay_cli.command,
            Commands::Replay { json: true, .. }
        ));

        let init_cli = Cli::try_parse_from([
            "nirmata",
            "init-bot",
            "--dir",
            "./bots/sample",
            "--id",
            "sample",
            "--name",
            "Sample Bot",
            "--role",
            "lead",
        ])
        .unwrap();
        assert!(matches!(
            init_cli.command,
            Commands::InitBot {
                role: InitBotRole::Lead,
                ..
            }
        ));

        let export_cli = Cli::try_parse_from([
            "nirmata",
            "export-bot",
            "--bot-dir",
            "./bots/forge",
            "--dest",
            "./export/forge",
            "--include-state",
        ])
        .unwrap();
        assert!(matches!(
            export_cli.command,
            Commands::ExportBot {
                include_state: true,
                ..
            }
        ));
    }

    #[test]
    fn starter_bots_all_four_load_cleanly() {
        let workspace_root = Path::new(env!("CARGO_MANIFEST_DIR"))
            .parent()
            .and_then(Path::parent)
            .expect("workspace root");
        let bots_dir = workspace_root.join("bots");

        let expected_allowlist = vec![
            "docs.rs",
            "crates.io",
            "doc.rust-lang.org",
            "html.duckduckgo.com",
        ];

        let forge = BotFolder::load(bots_dir.join("forge"))
            .expect("starter bot bots/forge must load cleanly");
        assert_eq!(forge.config.bot.id, "forge");
        assert_eq!(forge.config.bot.role, BotRole::Worker);
        assert_eq!(
            forge.config.permissions.profile,
            PermissionProfile::WorkspaceWriter
        );
        assert_eq!(
            forge.config.tools.enabled,
            vec![
                "file_read",
                "file_edit",
                "file_write",
                "search_files",
                "argv_exec",
                "python",
                "web_search",
                "web_fetch",
                "browser_control",
                "tool_search",
            ]
        );
        assert!(forge.config.permissions.allow_public_web);
        assert_eq!(
            forge.config.permissions.network_allowlist,
            expected_allowlist
        );
        assert!(forge
            .skills
            .iter()
            .any(|s| s.name == "rust-engineering" && s.enabled));
        assert!(bots_dir
            .join("forge")
            .join("workspace")
            .join("README.md")
            .is_file());

        let coordinator = BotFolder::load(bots_dir.join("coordinator"))
            .expect("starter bot bots/coordinator must load cleanly");
        assert_eq!(coordinator.config.bot.id, "coordinator");
        assert_eq!(coordinator.config.bot.role, BotRole::Lead);
        assert_eq!(
            coordinator.config.permissions.profile,
            PermissionProfile::LeadCoordinator
        );
        assert_eq!(
            coordinator.config.tools.enabled,
            vec![
                "file_read",
                "search_files",
                "handoff",
                "web_search",
                "web_fetch",
                "browser_control",
                "tool_search",
            ]
        );
        assert!(coordinator.config.permissions.allow_public_web);
        assert_eq!(
            coordinator.config.permissions.network_allowlist,
            expected_allowlist
        );
        assert!(coordinator
            .skills
            .iter()
            .any(|s| s.name == "coordination" && s.enabled));

        let scout = BotFolder::load(bots_dir.join("scout"))
            .expect("starter bot bots/scout must load cleanly");
        assert_eq!(scout.config.bot.id, "scout");
        assert_eq!(scout.config.bot.name, "Scout");
        assert_eq!(scout.config.bot.role, BotRole::Worker);
        assert_eq!(
            scout.config.permissions.profile,
            PermissionProfile::WorkspaceWriter
        );
        assert_eq!(
            scout.config.tools.enabled,
            vec![
                "file_read",
                "file_write",
                "file_edit",
                "search_files",
                "web_search",
                "web_fetch",
                "browser_control",
                "tool_search",
            ]
        );
        assert!(scout.config.permissions.allow_public_web);
        assert_eq!(
            scout.config.permissions.network_allowlist,
            expected_allowlist
        );
        assert!(scout
            .skills
            .iter()
            .any(|s| s.name == "research-verification" && s.enabled));
        assert!(bots_dir
            .join("scout")
            .join("workspace")
            .join("README.md")
            .is_file());

        let loom = BotFolder::load(bots_dir.join("loom"))
            .expect("starter bot bots/loom must load cleanly");
        assert_eq!(loom.config.bot.id, "loom");
        assert_eq!(loom.config.bot.name, "Loom");
        assert_eq!(loom.config.bot.role, BotRole::Worker);
        assert_eq!(
            loom.config.permissions.profile,
            PermissionProfile::WorkspaceWriter
        );
        assert_eq!(
            loom.config.tools.enabled,
            vec![
                "file_read",
                "file_write",
                "file_edit",
                "search_files",
                "web_search",
                "web_fetch",
                "browser_control",
                "tool_search",
            ]
        );
        assert!(loom.config.permissions.allow_public_web);
        assert_eq!(
            loom.config.permissions.network_allowlist,
            expected_allowlist
        );
        assert!(loom
            .skills
            .iter()
            .any(|s| s.name == "bot-design" && s.enabled));
        assert!(bots_dir
            .join("loom")
            .join("workspace")
            .join("README.md")
            .is_file());
    }

    #[test]
    fn init_bot_folder_scaffolds_valid_worker_and_lead_bots() {
        let tmp = TempDir::new().unwrap();

        let worker_dir = tmp.path().join("worker-bot");
        let worker =
            init_bot_folder(&worker_dir, "worker-1", "Worker One", InitBotRole::Worker).unwrap();
        assert_eq!(worker.config.bot.id, "worker-1");
        assert_eq!(worker.config.bot.role, BotRole::Worker);
        assert_eq!(
            worker.config.permissions.profile,
            PermissionProfile::WorkspaceWriter
        );
        assert!(worker_dir.join("memory").is_dir());
        assert!(worker_dir.join("workspace").is_dir());
        assert!(worker_dir.join("skills").join("default.md").is_file());

        let lead_dir = tmp.path().join("lead-bot");
        let lead = init_bot_folder(&lead_dir, "lead-1", "Lead One", InitBotRole::Lead).unwrap();
        assert_eq!(lead.config.bot.id, "lead-1");
        assert_eq!(lead.config.bot.role, BotRole::Lead);
        assert_eq!(
            lead.config.permissions.profile,
            PermissionProfile::LeadCoordinator
        );

        // Fail-closed validation on invalid bot ID.
        let bad_dir = tmp.path().join("bad-bot");
        assert!(init_bot_folder(&bad_dir, "../escape", "Bad", InitBotRole::Worker).is_err());
    }

    #[test]
    fn load_bots_from_dir_loads_valid_bots_and_rejects_missing_dir() {
        let tmp = TempDir::new().unwrap();
        init_bot_folder(&tmp.path().join("alpha"), "alpha", "Alpha", InitBotRole::Worker).unwrap();
        init_bot_folder(&tmp.path().join("beta"), "beta", "Beta", InitBotRole::Lead).unwrap();
        // Non-bot directory should be ignored.
        fs::create_dir_all(tmp.path().join("unrelated")).unwrap();

        let state = DaemonState::new(
            Arc::new(PolicyEngine::new()),
            Arc::new(ToolRegistry::with_default_tools()),
            Arc::new(FailingTestBackend::default()),
            Arc::new(MockModelClient::default()),
        );

        let loaded = load_bots_from_dir(tmp.path(), &state).unwrap();
        assert_eq!(loaded.len(), 2);
        assert_eq!(loaded[0].id, "alpha");
        assert_eq!(loaded[1].id, "beta");

        let missing = tmp.path().join("does-not-exist");
        assert!(load_bots_from_dir(&missing, &state).is_err());
    }

    #[test]
    fn export_bot_folder_round_trips_config_only_and_full_state() {
        let tmp = TempDir::new().unwrap();
        let src = tmp.path().join("src-bot");
        init_bot_folder(&src, "export-me", "Export Me", InitBotRole::Worker).unwrap();
        fs::write(
            src.join("memory").join("notes.jsonl"),
            "{\"secret\":\"sk-test-1234567890abcdef123456\"}\n",
        )
        .unwrap();

        let dest_cfg = tmp.path().join("out-config-only");
        export_bot_folder(&src, &dest_cfg, false).unwrap();
        assert!(BotFolder::load(&dest_cfg).is_ok());
        assert!(!dest_cfg.join("memory").exists());

        let dest_full = tmp.path().join("out-full-state");
        export_bot_folder(&src, &dest_full, true).unwrap();
        assert!(BotFolder::load(&dest_full).is_ok());
        assert!(dest_full.join("memory").join("notes.jsonl").is_file());
    }

    #[test]
    fn run_replay_executes_golden_suite_from_jsonl() {
        let tmp = TempDir::new().unwrap();
        let ws = tmp.path().join("ws");
        fs::create_dir_all(&ws).unwrap();
        let target = ws.join("lib.rs");
        fs::write(&target, "pub fn ok() {}\n").unwrap();

        let cfg = BotConfig {
            schema_version: nirmata_core::BOT_CONFIG_SCHEMA_VERSION,
            bot: BotMetadata {
                id: "replay-bot".to_string(),
                name: "Replay Bot".to_string(),
                role: BotRole::Worker,
                description: "Test".to_string(),
            },
            model: ModelConfig {
                provider: nirmata_core::ProviderKind::Ollama,
                endpoint: DEFAULT_MODEL_ENDPOINT.to_string(),
                model: "qwen3-coder:30b".to_string(),
                windows_override: None,
                pinned_digest: Some("sha256:abc123".to_string()),
                max_context_tokens: 32_768,
                budget: nirmata_core::ModelBudgetConfig::default(),
            },
            tools: ToolsConfig {
                enabled: vec!["file_read".to_string(), "shell".to_string()],
                progressive_skills: true,
            },
            permissions: PermissionsConfig {
                profile: PermissionProfile::WorkspaceWriter,
                allowed_paths: vec![ws],
                network_allowlist: Vec::new(),
                allow_public_web: false,
                allowed_interpreters: Vec::new(),
                allow_rules: Vec::new(),
                block_rules: Vec::new(),
            },
            budgets: BudgetsConfig::default(),
            mcp_servers: Vec::new(),
        };

        let suite = GoldenTapeSuite::new(vec![GoldenCase {
            id: "allow-read".to_string(),
            description: "In-workspace file_read is allowed".to_string(),
            bot_config: cfg,
            proposal: ToolProposal {
                tool_name: "file_read".to_string(),
                argv: None,
                resolved_paths: vec![target.clone()],
                raw_args: json!({ "path": target }),
                is_repaired: false,
            },
            sandbox_enforced: true,
            expected_decision: "allow".to_string(),
            pinned_model_digest: "sha256:abc123".to_string(),
        }]);

        let suite_path = tmp.path().join("suite.jsonl");
        suite.save_to_path(&suite_path).unwrap();

        let report = run_replay(&suite_path).unwrap();
        assert_eq!(report.total, 1);
        assert_eq!(report.passed, 1);
        assert_eq!(report.failed, 0);
    }
}
