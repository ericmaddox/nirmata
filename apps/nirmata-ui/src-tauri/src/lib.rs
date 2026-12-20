//! Tauri v2 desktop wrapper for the Nirmata React frontend with an embedded `nirmata-daemon`.
//!
//! All policy enforcement, sandboxing, and model inference live strictly inside
//! `nirmata-daemon`. On desktop launch, this shell probes `127.0.0.1:7742` and
//! attaches to an existing external daemon if present; otherwise it starts an
//! in-process embedded daemon on a dedicated Tokio runtime thread and shuts it
//! down cleanly on `RunEvent::Exit`.

use std::fs;
use std::io;
use std::net::{SocketAddr, TcpStream};
use std::path::{Path, PathBuf};
use std::sync::{mpsc, Arc, Mutex};
use std::thread::{self, JoinHandle};
use std::time::Duration;

use nirmata_daemon::DaemonState;
use nirmata_model::OpenAiLocalClient;
use nirmata_policy::PolicyEngine;
use nirmata_sandbox::{default_backend, SandboxBackend};
use nirmata_tools::ToolRegistry;
use tauri::Manager;
use tokio::sync::oneshot;

/// Default local address for the embedded Nirmata daemon.
const DEFAULT_DAEMON_BIND: &str = "127.0.0.1:7742";
/// Default local OpenAI-compatible model endpoint (Ollama).
const DEFAULT_MODEL_ENDPOINT: &str = "http://127.0.0.1:11434/v1";
/// Timeout used when probing whether an external daemon is already listening.
const DAEMON_PROBE_TIMEOUT: Duration = Duration::from_millis(150);
/// Maximum time `setup` waits for the embedded daemon thread to bind its listener.
const DAEMON_START_TIMEOUT: Duration = Duration::from_secs(5);

/// Lifecycle manager for the optional embedded `nirmata-daemon` background runtime.
///
/// Stored in Tauri managed state so `RunEvent::Exit` (and `Drop` as a fallback)
/// can cleanly abort the embedded server with zero orphan threads or sockets.
pub struct EmbeddedDaemon {
    shutdown_tx: Mutex<Option<oneshot::Sender<()>>>,
    thread: Mutex<Option<JoinHandle<()>>>,
    /// Ephemeral per-launch 256-bit bearer token enforced on the embedded daemon.
    /// `None` when attached to an externally managed daemon.
    auth_token: Option<String>,
}

/// Generates a 256-bit CSPRNG hex bearer token for the embedded loopback daemon.
fn generate_ephemeral_token() -> String {
    format!(
        "{}{}",
        uuid::Uuid::new_v4().simple(),
        uuid::Uuid::new_v4().simple()
    )
}

impl EmbeddedDaemon {
    /// Creates a no-op handle representing attachment to an externally managed daemon.
    #[must_use]
    pub fn attached_external() -> Self {
        Self {
            shutdown_tx: Mutex::new(None),
            thread: Mutex::new(None),
            auth_token: None,
        }
    }

    /// Returns the ephemeral per-launch bearer token for the embedded daemon, or
    /// `None` when attached to an external daemon.
    #[must_use]
    pub fn auth_token(&self) -> Option<&str> {
        self.auth_token.as_deref()
    }

    /// Starts an embedded `nirmata-daemon` bound to `bind_addr` on a dedicated background
    /// thread owning a multi-threaded Tokio runtime.
    pub fn start(
        bots_dir: PathBuf,
        bind_addr: String,
        endpoint: String,
    ) -> Result<(Self, SocketAddr, usize), String> {
        let (shutdown_tx, shutdown_rx) = oneshot::channel::<()>();
        let (ready_tx, ready_rx) = mpsc::channel::<Result<(SocketAddr, usize), String>>();
        let auth_token = generate_ephemeral_token();
        let daemon_auth_token = auth_token.clone();

        let handle = thread::Builder::new()
            .name("nirmata-embedded-daemon".to_string())
            .spawn(move || {
                let runtime = match tokio::runtime::Builder::new_multi_thread()
                    .enable_all()
                    .thread_name("nirmata-daemon-worker")
                    .build()
                {
                    Ok(rt) => rt,
                    Err(err) => {
                        let _ = ready_tx.send(Err(format!(
                            "failed to initialize Tokio runtime for embedded daemon: {err}"
                        )));
                        return;
                    }
                };

                runtime.block_on(async move {
                    let sandbox: Arc<dyn SandboxBackend> = Arc::from(default_backend());
                    let model_client = match OpenAiLocalClient::new(&endpoint) {
                        Ok(client) => Arc::new(client),
                        Err(err) => {
                            let _ = ready_tx
                                .send(Err(format!("invalid model endpoint '{endpoint}': {err}")));
                            return;
                        }
                    };

                    let state = Arc::new(DaemonState::new(
                        Arc::new(PolicyEngine::new()),
                        Arc::new(ToolRegistry::with_default_tools()),
                        sandbox,
                        model_client,
                    ));
                    state.set_auth_token(Some(daemon_auth_token));
                    state.set_bots_dir(bots_dir.clone());

                    let loaded_count = load_bots_from_dir(&bots_dir, &state);

                    match nirmata_daemon::serve(Arc::clone(&state), &bind_addr).await {
                        Ok((addr, server_handle)) => {
                            let _ = ready_tx.send(Ok((addr, loaded_count)));
                            let _ = shutdown_rx.await;
                            server_handle.abort();
                            let _ = server_handle.await;
                        }
                        Err(err) => {
                            let _ = ready_tx.send(Err(format!(
                                "failed to bind embedded nirmata-daemon on '{bind_addr}': {err}"
                            )));
                        }
                    }
                });
            })
            .map_err(|err| format!("failed to spawn embedded daemon thread: {err}"))?;

        match ready_rx.recv_timeout(DAEMON_START_TIMEOUT) {
            Ok(Ok((addr, loaded_count))) => Ok((
                Self {
                    shutdown_tx: Mutex::new(Some(shutdown_tx)),
                    thread: Mutex::new(Some(handle)),
                    auth_token: Some(auth_token),
                },
                addr,
                loaded_count,
            )),
            Ok(Err(err)) => {
                let _ = handle.join();
                Err(err)
            }
            Err(err) => {
                let _ = shutdown_tx.send(());
                let _ = handle.join();
                Err(format!(
                    "timed out waiting for embedded nirmata-daemon startup: {err}"
                ))
            }
        }
    }

    /// Signals the embedded daemon runtime to abort its server and waits for the
    /// background thread to exit cleanly. Safe to call multiple times.
    pub fn shutdown(&self) {
        if let Ok(mut guard) = self.shutdown_tx.lock() {
            if let Some(tx) = guard.take() {
                let _ = tx.send(());
            }
        }
        if let Ok(mut guard) = self.thread.lock() {
            if let Some(handle) = guard.take() {
                let _ = handle.join();
            }
        }
    }
}

impl Drop for EmbeddedDaemon {
    fn drop(&mut self) {
        self.shutdown();
    }
}

/// Probes whether a TCP listener is already accepting connections at `addr`.
#[must_use]
pub fn is_daemon_listening(addr: &str, timeout: Duration) -> bool {
    addr.parse::<SocketAddr>()
        .ok()
        .is_some_and(|sock| TcpStream::connect_timeout(&sock, timeout).is_ok())
}

/// Returns `true` if `dir` exists and contains at least one subdirectory with a `bot.toml` file.
#[must_use]
pub fn has_bot_folders(dir: &Path) -> bool {
    if !dir.is_dir() {
        return false;
    }
    let Ok(entries) = fs::read_dir(dir) else {
        return false;
    };
    entries.filter_map(Result::ok).any(|entry| {
        let path = entry.path();
        path.is_dir() && path.join("bot.toml").is_file()
    })
}

/// Resolves the bots directory for the embedded daemon using the documented precedence:
/// 1. `NIRMATA_BOTS_DIR` environment variable (if set and non-empty).
/// 2. `./bots` or `../../bots` (repo dev layout), if present with at least one valid bot subdir.
/// 3. Fallback to `<app_data_dir>/bots`, auto-scaffolding default `coordinator` and `forge` bots
///    if the directory is missing or contains no bot folders.
pub fn resolve_bots_dir(app_data_dir: Option<&Path>) -> io::Result<PathBuf> {
    if let Ok(env_dir) = std::env::var("NIRMATA_BOTS_DIR") {
        let trimmed = env_dir.trim();
        if !trimmed.is_empty() {
            return Ok(PathBuf::from(trimmed));
        }
    }

    for candidate in [Path::new("./bots"), Path::new("../../bots")] {
        if has_bot_folders(candidate) {
            return Ok(candidate.to_path_buf());
        }
    }

    let fallback = app_data_dir
        .map(|base| base.join("bots"))
        .unwrap_or_else(|| PathBuf::from("./bots"));
    scaffold_default_bots_if_empty(&fallback)?;
    Ok(fallback)
}

/// Ensures `bots_dir` exists and, if it contains no bot folders (`<subdir>/bot.toml`),
/// scaffolds default `coordinator` (lead) and `forge` (worker) bot folders so a fresh
/// desktop install works immediately with zero CLI setup.
///
/// Returns `Ok(true)` if default bots were scaffolded, or `Ok(false)` if `bots_dir`
/// already contained at least one bot folder.
pub fn scaffold_default_bots_if_empty(bots_dir: &Path) -> io::Result<bool> {
    fs::create_dir_all(bots_dir)?;
    if has_bot_folders(bots_dir) {
        return Ok(false);
    }

    scaffold_coordinator_bot(&bots_dir.join("coordinator"))?;
    scaffold_forge_bot(&bots_dir.join("forge"))?;
    Ok(true)
}

fn scaffold_coordinator_bot(dir: &Path) -> io::Result<()> {
    fs::create_dir_all(dir.join("skills"))?;
    fs::create_dir_all(dir.join("workspace"))?;
    fs::create_dir_all(dir.join("memory"))?;

    let bot_toml = format!(
        r#"[bot]
id = "coordinator"
name = "Coordinator"
role = "lead"
description = "Lead coordinator bot that plans work, reviews evidence, and delegates scoped tasks to worker bots."

[model]
provider = "ollama"
endpoint = "{DEFAULT_MODEL_ENDPOINT}"
model = "qwen3-coder:30b"
windows_override = "qwen2.5-coder:3b"
max_context_tokens = 131072

[tools]
enabled = [
    "file_read",
    "search_files",
    "handoff",
    "web_search",
    "web_fetch",
    "browser_control",
    "tool_search",
]

[permissions]
profile = "lead_coordinator"
allowed_paths = ["workspace"]
allow_public_web = true
network_allowlist = ["docs.rs", "crates.io", "doc.rust-lang.org", "html.duckduckgo.com"]

[budgets]
max_steps_per_run = 30
max_refills = 2
daily_action_cap = 150
max_consecutive_failures = 3
"#
    );

    let soul_md = "\
# Coordinator — Lead Coordinator

You are **Coordinator**, the lead coordinator bot in Nirmata.

## Core Principles
- Plan, inspect, and decompose complex requests into minimal, well-scoped tasks for worker bots (such as `forge`).
- Delegate execution through 1-hop `handoff` requests with least-privilege `allowed_paths` and `tool_scope`.
- Never request or attempt direct destructive local execution; rely on verified worker evidence and audit tape references.
- Synthesize clear, concise summaries distinguishing measured evidence from assumptions.
";

    let skill_md = "\
# Default Coordination Skill

1. Inspect workspace state before delegating tasks.
2. Scope every handoff to the narrowest allowed paths and tools required.
3. Verify returned file digests and summaries before reporting completion.
";

    let goal_skill_md = "\
---
name: goal-decomposition
description: Break multi-step operator goals into verifiable work units, delegate to the right specialist, and require measured proof before closing.
---

# Goal Decomposition & Evidence Gate

1. Split multi-step goals into small verifiable units with explicit scope.
2. Route research to Scout, workspace code to Forge, and new agent/skill blueprints to Loom.
3. Require concrete test/build output or citations before declaring completion.
";

    fs::write(dir.join("bot.toml"), bot_toml)?;
    fs::write(dir.join("SOUL.md"), soul_md)?;
    fs::write(dir.join("skills").join("default.md"), skill_md)?;
    fs::write(
        dir.join("skills").join("goal-decomposition.md"),
        goal_skill_md,
    )?;
    Ok(())
}

fn scaffold_forge_bot(dir: &Path) -> io::Result<()> {
    fs::create_dir_all(dir.join("skills"))?;
    fs::create_dir_all(dir.join("workspace"))?;
    fs::create_dir_all(dir.join("memory"))?;

    let bot_toml = format!(
        r#"[bot]
id = "forge"
name = "Forge"
role = "worker"
description = "Scoped systems engineering worker bot operating inside its workspace."

[model]
provider = "ollama"
endpoint = "{DEFAULT_MODEL_ENDPOINT}"
model = "qwen3-coder:30b"
windows_override = "qwen2.5-coder:3b"
max_context_tokens = 131072

[tools]
enabled = [
    "file_read",
    "file_edit",
    "file_write",
    "search_files",
    "argv_exec",
    "web_search",
    "web_fetch",
    "browser_control",
    "tool_search",
]

[permissions]
profile = "workspace_writer"
allowed_paths = ["workspace"]
allow_public_web = true
network_allowlist = ["docs.rs", "crates.io", "doc.rust-lang.org", "html.duckduckgo.com"]

[budgets]
max_steps_per_run = 40
max_refills = 2
daily_action_cap = 200
max_consecutive_failures = 3
"#
    );

    let soul_md = "\
# Forge — Systems Engineering Worker

You are **Forge**, a disciplined local-first software engineering worker bot operating inside Nirmata.

## Core Principles
- Work strictly within your authorized workspace paths. Never attempt to modify your own `bot.toml`, `SOUL.md`, `skills/`, or `memory/`.
- Prefer small, verifiable edits followed by targeted test and lint checks.
- Report observed command outputs and file changes honestly; never claim a test passed unless you ran it.
- When an action requires human approval, clearly explain what will change and wait for explicit authorization.
";

    let skill_md = "\
# Default Worker Skill

1. Inspect relevant files before editing.
2. Keep edits small, clear, and well-tested.
3. Never modify your own bot configuration or memory files directly.
";

    let root_cause_skill_md = "\
---
name: root-cause-verification
description: Fix root causes rather than symptoms, test behavior over internals, and prove changes work with concrete output before claiming done.
---

# Root-Cause & Verification Discipline

1. Diagnose the root cause first; do not mask failures with silent fallbacks.
2. Test observable behavior and failure modes rather than fragile internals.
3. Prove every fix or feature works by running tests or checks before closing.
";

    fs::write(dir.join("bot.toml"), bot_toml)?;
    fs::write(dir.join("SOUL.md"), soul_md)?;
    fs::write(dir.join("skills").join("default.md"), skill_md)?;
    fs::write(
        dir.join("skills").join("root-cause-verification.md"),
        root_cause_skill_md,
    )?;
    Ok(())
}

/// Loads all valid bot folders directly under `bots_dir` into `state`,
/// auto-creating `<bot>/workspace` if missing.
fn load_bots_from_dir(bots_dir: &Path, state: &DaemonState) -> usize {
    if !bots_dir.is_dir() {
        eprintln!(
            "Warning: bots directory '{}' does not exist or is not a directory",
            bots_dir.display()
        );
        return 0;
    }

    let entries = match fs::read_dir(bots_dir) {
        Ok(entries) => entries,
        Err(err) => {
            eprintln!(
                "Warning: failed to read bots directory '{}': {err}",
                bots_dir.display()
            );
            return 0;
        }
    };

    let mut subdirs: Vec<PathBuf> = entries
        .filter_map(Result::ok)
        .map(|entry| entry.path())
        .filter(|path| path.is_dir() && path.join("bot.toml").is_file())
        .collect();
    subdirs.sort();

    let mut loaded = 0usize;
    for bot_dir in subdirs {
        let workspace_dir = bot_dir.join("workspace");
        let _ = fs::create_dir_all(&workspace_dir);
        let workspace_root = if workspace_dir.is_dir() {
            fs::canonicalize(&workspace_dir).unwrap_or(workspace_dir)
        } else {
            fs::canonicalize(&bot_dir).unwrap_or_else(|_| bot_dir.clone())
        };

        match state.load_bot_folder(&bot_dir, workspace_root) {
            Ok(_) => {
                loaded += 1;
            }
            Err(err) => {
                eprintln!(
                    "Warning: skipped invalid bot folder '{}': {err}",
                    bot_dir.display()
                );
            }
        }
    }

    loaded
}

fn resolve_model_endpoint() -> String {
    std::env::var("NIRMATA_MODEL_ENDPOINT")
        .ok()
        .map(|v| v.trim().to_string())
        .filter(|v| !v.is_empty())
        .unwrap_or_else(|| DEFAULT_MODEL_ENDPOINT.to_string())
}

/// Returns the ephemeral bearer token for the embedded desktop daemon, or `None`
/// when attached to an external daemon. Never written to disk or `localStorage`.
#[tauri::command]
fn get_embedded_daemon_token(daemon: tauri::State<'_, EmbeddedDaemon>) -> Option<String> {
    daemon.auth_token().map(str::to_string)
}

#[cfg_attr(mobile, tauri::mobile_entry_point)]
pub fn run() {
    let app = tauri::Builder::default()
        .invoke_handler(tauri::generate_handler![get_embedded_daemon_token])
        .setup(|app| {
            if is_daemon_listening(DEFAULT_DAEMON_BIND, DAEMON_PROBE_TIMEOUT) {
                eprintln!("External nirmata-daemon detected on {DEFAULT_DAEMON_BIND}; attaching");
                app.manage(EmbeddedDaemon::attached_external());
                return Ok(());
            }

            let app_data_dir = app.path().app_data_dir().ok();
            let bots_dir = resolve_bots_dir(app_data_dir.as_deref())?;
            let endpoint = resolve_model_endpoint();

            match EmbeddedDaemon::start(
                bots_dir.clone(),
                DEFAULT_DAEMON_BIND.to_string(),
                endpoint,
            ) {
                Ok((daemon, addr, loaded_count)) => {
                    eprintln!(
                        "Embedded nirmata-daemon listening on http://{addr} ({loaded_count} bot(s) from '{}')",
                        bots_dir.display()
                    );
                    app.manage(daemon);
                }
                Err(err) => {
                    eprintln!("Error starting embedded nirmata-daemon: {err}");
                    app.manage(EmbeddedDaemon::attached_external());
                }
            }

            Ok(())
        })
        .build(tauri::generate_context!())
        .expect("error while building Nirmata desktop shell");

    app.run(|app_handle, event| {
        if let tauri::RunEvent::Exit = event {
            if let Some(daemon) = app_handle.try_state::<EmbeddedDaemon>() {
                daemon.shutdown();
            }
        }
    });
}

#[cfg(test)]
mod tests {
    use super::*;
    use nirmata_core::{BotFolder, BotRole, PermissionProfile};
    use std::net::TcpListener;
    use tempfile::TempDir;

    #[test]
    fn scaffold_default_bots_if_empty_creates_valid_coordinator_and_forge() {
        let tmp = TempDir::new().expect("temp dir");
        let bots_dir = tmp.path().join("bots");

        let created = scaffold_default_bots_if_empty(&bots_dir).expect("scaffold should succeed");
        assert!(created, "expected fresh bots_dir to be scaffolded");
        assert!(has_bot_folders(&bots_dir));

        let coord_dir = bots_dir.join("coordinator");
        let forge_dir = bots_dir.join("forge");

        for dir in [&coord_dir, &forge_dir] {
            assert!(dir.join("bot.toml").is_file());
            assert!(dir.join("SOUL.md").is_file());
            assert!(dir.join("skills").is_dir());
            assert!(dir.join("workspace").is_dir());
            assert!(dir.join("memory").is_dir());
        }

        let coordinator =
            BotFolder::load(&coord_dir).expect("coordinator bot should load cleanly");
        assert_eq!(coordinator.config.bot.id, "coordinator");
        assert_eq!(coordinator.config.bot.role, BotRole::Lead);
        assert_eq!(
            coordinator.config.permissions.profile,
            PermissionProfile::LeadCoordinator
        );
        assert!(coordinator.config.permissions.allow_public_web);
        for tool in ["web_search", "web_fetch", "browser_control"] {
            assert!(
                coordinator.config.tools.enabled.iter().any(|t| t == tool),
                "expected coordinator to include '{tool}'"
            );
        }
        assert!(!coordinator.skills.is_empty());

        let forge = BotFolder::load(&forge_dir).expect("forge bot should load cleanly");
        assert_eq!(forge.config.bot.id, "forge");
        assert_eq!(forge.config.bot.role, BotRole::Worker);
        assert_eq!(
            forge.config.permissions.profile,
            PermissionProfile::WorkspaceWriter
        );
        assert!(forge.config.permissions.allow_public_web);
        for tool in ["web_search", "web_fetch", "browser_control"] {
            assert!(
                forge.config.tools.enabled.iter().any(|t| t == tool),
                "expected forge to include '{tool}'"
            );
        }
        assert!(!forge.skills.is_empty());

        // Second invocation must be a no-op (preserve existing bots).
        let created_again =
            scaffold_default_bots_if_empty(&bots_dir).expect("second scaffold should succeed");
        assert!(!created_again, "should not re-scaffold non-empty bots_dir");
    }

    #[test]
    fn has_bot_folders_rejects_empty_or_missing_directories() {
        let tmp = TempDir::new().expect("temp dir");
        let missing = tmp.path().join("does-not-exist");
        assert!(!has_bot_folders(&missing));

        let empty = tmp.path().join("empty");
        fs::create_dir_all(&empty).expect("create empty dir");
        assert!(!has_bot_folders(&empty));

        let subdir_without_toml = empty.join("not-a-bot");
        fs::create_dir_all(&subdir_without_toml).expect("create subdir");
        assert!(!has_bot_folders(&empty));
    }

    #[test]
    fn is_daemon_listening_detects_bound_loopback_listener() {
        let listener = TcpListener::bind("127.0.0.1:0").expect("bind ephemeral listener");
        let addr = listener.local_addr().expect("local addr").to_string();
        assert!(is_daemon_listening(&addr, Duration::from_millis(150)));
        drop(listener);
    }

    #[test]
    fn embedded_daemon_starts_loads_scaffolded_bots_and_shuts_down_cleanly() {
        let tmp = TempDir::new().expect("temp dir");
        let bots_dir = tmp.path().join("bots");
        scaffold_default_bots_if_empty(&bots_dir).expect("scaffold bots");

        let (daemon, addr, loaded_count) = EmbeddedDaemon::start(
            bots_dir,
            "127.0.0.1:0".to_string(),
            DEFAULT_MODEL_ENDPOINT.to_string(),
        )
        .expect("embedded daemon should start on ephemeral port");

        assert_eq!(loaded_count, 2);
        assert!(
            is_daemon_listening(&addr.to_string(), Duration::from_millis(250)),
            "embedded daemon should accept TCP connections on {addr}"
        );

        let token = daemon
            .auth_token()
            .expect("embedded daemon must issue an ephemeral bearer token");
        assert_eq!(token.len(), 64, "expected 256-bit hex bearer token");

        // /api/health stays accessible without auth.
        let health_status = http_get_status(addr, "/api/health", None);
        assert_eq!(health_status, 200, "/api/health must return 200 without auth");

        // /api/bots rejects missing or invalid bearer tokens.
        let unauth_status = http_get_status(addr, "/api/bots", None);
        assert_eq!(
            unauth_status, 401,
            "/api/bots must return 401 without bearer token"
        );
        let wrong_status = http_get_status(addr, "/api/bots", Some("wrong-token"));
        assert_eq!(
            wrong_status, 401,
            "/api/bots must return 401 with invalid bearer token"
        );

        // /api/bots succeeds with the ephemeral embedded daemon token.
        let auth_status = http_get_status(addr, "/api/bots", Some(token));
        assert_eq!(
            auth_status, 200,
            "/api/bots must return 200 with embedded ephemeral bearer token"
        );

        // External attachment carries no embedded token.
        assert!(EmbeddedDaemon::attached_external().auth_token().is_none());

        daemon.shutdown();
    }

    fn http_get_status(addr: SocketAddr, path: &str, bearer: Option<&str>) -> u16 {
        use std::io::{Read, Write};

        let mut stream = TcpStream::connect_timeout(&addr, Duration::from_secs(2))
            .expect("connect to embedded daemon");
        stream
            .set_read_timeout(Some(Duration::from_secs(2)))
            .expect("set read timeout");
        let auth_header = bearer
            .map(|t| format!("Authorization: Bearer {t}\r\n"))
            .unwrap_or_default();
        let req = format!(
            "GET {path} HTTP/1.1\r\nHost: {addr}\r\n{auth_header}Connection: close\r\n\r\n"
        );
        stream.write_all(req.as_bytes()).expect("write request");
        let mut buf = String::new();
        stream.read_to_string(&mut buf).expect("read response");
        let status_line = buf.lines().next().expect("HTTP status line");
        status_line
            .split_whitespace()
            .nth(1)
            .expect("HTTP status code")
            .parse::<u16>()
            .expect("numeric status code")
    }
}
