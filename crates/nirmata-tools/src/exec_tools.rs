//! Restricted argv execution and opt-in sandboxed shell / Python tools.

use std::fs;
use std::path::{Path, PathBuf};

use async_trait::async_trait;
use nirmata_core::RiskClass;
use nirmata_policy::{classify_argv, resolve_and_check_path, restricted_argv_violation, ToolProposal};
use nirmata_sandbox::{CommandSpec, SandboxCapability, SandboxOutput};
use serde_json::json;

use crate::error::ToolError;
use crate::registry::{anchor_path, compute_file_sha256, Tool, ToolContext, ToolOutput, ToolSpec};

/// Default command timeout in milliseconds (30 seconds).
const DEFAULT_TIMEOUT_MS: u64 = 30_000;
/// Maximum allowed command timeout in milliseconds (5 minutes).
const MAX_TIMEOUT_MS: u64 = 300_000;
/// Default Python execution timeout in milliseconds (15 seconds).
const PYTHON_DEFAULT_TIMEOUT_MS: u64 = 15_000;
/// Maximum Python execution timeout in milliseconds (60 seconds).
const PYTHON_MAX_TIMEOUT_MS: u64 = 60_000;
/// Default Python captured output cap in bytes (64 KiB).
const PYTHON_DEFAULT_MAX_OUTPUT_BYTES: usize = 65_536;
/// Maximum Python captured output cap in bytes (256 KiB).
const PYTHON_MAX_OUTPUT_BYTES: usize = 262_144;

/// Extracts a string array `argv` from `proposal.argv` or `proposal.raw_args["argv"]`.
fn extract_argv(proposal: &ToolProposal) -> Result<Vec<String>, ToolError> {
    if let Some(ref argv) = proposal.argv {
        if argv.is_empty() {
            return Err(ToolError::InvalidArguments(
                "'argv' must not be empty".to_string(),
            ));
        }
        return Ok(argv.clone());
    }

    let arr = proposal
        .raw_args
        .get("argv")
        .and_then(|v| v.as_array())
        .ok_or_else(|| {
            ToolError::InvalidArguments(
                "missing required non-empty string array parameter 'argv'".to_string(),
            )
        })?;

    if arr.is_empty() {
        return Err(ToolError::InvalidArguments(
            "'argv' must not be empty".to_string(),
        ));
    }

    let mut out = Vec::with_capacity(arr.len());
    for item in arr {
        let s = item.as_str().ok_or_else(|| {
            ToolError::InvalidArguments("all elements of 'argv' must be strings".to_string())
        })?;
        out.push(s.to_string());
    }
    Ok(out)
}

/// Extracts optional `cwd` from `proposal.raw_args["cwd"]` (anchored to `workspace_root`).
fn extract_cwd(ctx: &ToolContext, proposal: &ToolProposal) -> PathBuf {
    if let Some(cwd_str) = proposal.raw_args.get("cwd").and_then(|v| v.as_str()) {
        return anchor_path(Path::new(cwd_str), &ctx.workspace_root);
    }
    ctx.workspace_root.clone()
}

/// Extracts optional `timeout_ms` clamped to `1..=MAX_TIMEOUT_MS`.
fn extract_timeout_ms(proposal: &ToolProposal) -> u64 {
    proposal
        .raw_args
        .get("timeout_ms")
        .and_then(serde_json::Value::as_u64)
        .unwrap_or(DEFAULT_TIMEOUT_MS)
        .clamp(1, MAX_TIMEOUT_MS)
}

/// Canonicalizes `ctx.bot_config.permissions.allowed_paths` for sandbox ACL mounts,
/// skipping any path that cannot be canonicalized.
fn canonical_allowed_paths(ctx: &ToolContext) -> Vec<PathBuf> {
    ctx.bot_config
        .permissions
        .allowed_paths
        .iter()
        .filter_map(|p| fs::canonicalize(p).ok())
        .collect()
}

/// Formats captured `SandboxOutput` stdout/stderr into a single tool output string.
fn format_sandbox_output(out: &SandboxOutput) -> String {
    let stdout = String::from_utf8_lossy(&out.stdout);
    let stderr = String::from_utf8_lossy(&out.stderr);
    match (stdout.is_empty(), stderr.is_empty()) {
        (true, true) => String::new(),
        (false, true) => stdout.into_owned(),
        (true, false) => format!("[stderr]\n{stderr}"),
        (false, false) => format!("{stdout}\n[stderr]\n{stderr}"),
    }
}

/// Formats captured `SandboxOutput` stdout/stderr into a single tool output string,
/// optionally truncating to `max_bytes` on a UTF-8 boundary.
fn format_sandbox_output_capped(out: &SandboxOutput, max_bytes: Option<usize>) -> String {
    let raw = format_sandbox_output(out);
    let Some(cap) = max_bytes else {
        return raw;
    };
    if raw.len() <= cap {
        return raw;
    }
    let mut end = cap;
    while end > 0 && !raw.is_char_boundary(end) {
        end -= 1;
    }
    format!(
        "{}\n[output truncated at {} bytes ({} bytes total)]",
        &raw[..end],
        cap,
        raw.len()
    )
}

/// Extracts optional `timeout_ms` for Python execution, clamped to `1..=PYTHON_MAX_TIMEOUT_MS`.
fn extract_python_timeout_ms(proposal: &ToolProposal) -> u64 {
    proposal
        .raw_args
        .get("timeout_ms")
        .and_then(serde_json::Value::as_u64)
        .unwrap_or(PYTHON_DEFAULT_TIMEOUT_MS)
        .clamp(1, PYTHON_MAX_TIMEOUT_MS)
}

/// Extracts optional `max_output_bytes` for Python execution, clamped to `256..=PYTHON_MAX_OUTPUT_BYTES`.
fn extract_python_max_output_bytes(proposal: &ToolProposal) -> usize {
    proposal
        .raw_args
        .get("max_output_bytes")
        .and_then(serde_json::Value::as_u64)
        .map(|v| v as usize)
        .unwrap_or(PYTHON_DEFAULT_MAX_OUTPUT_BYTES)
        .clamp(256, PYTHON_MAX_OUTPUT_BYTES)
}

/// Returns the platform default allowlist of trusted Python interpreter paths.
fn default_allowed_python_paths() -> Vec<PathBuf> {
    #[cfg(unix)]
    {
        // macOS /usr/bin/python3 is an xcrun shim, not Python: it dlopens
        // libxcrun from Xcode.app, which the sandbox correctly blocks.
        // Prefer real interpreters; never offer the shim on macOS.
        #[cfg(target_os = "macos")]
        let mut candidates = vec![
            PathBuf::from("/opt/homebrew/bin/python3"),
            PathBuf::from("/usr/local/bin/python3"),
            PathBuf::from("/Library/Developer/CommandLineTools/usr/bin/python3"),
        ];
        #[cfg(not(target_os = "macos"))]
        let mut candidates = vec![
            PathBuf::from("/usr/bin/python3"),
            PathBuf::from("/usr/local/bin/python3"),
        ];
        if let Ok(entries) = fs::read_dir("/Library/Frameworks/Python.framework/Versions") {
            for entry in entries.flatten() {
                let bin = entry.path().join("bin").join("python3");
                if bin.is_file() {
                    candidates.push(bin);
                }
            }
        }
        candidates
    }
    #[cfg(windows)]
    {
        let mut candidates = Vec::new();
        if let Some(path_env) = std::env::var_os("PATH") {
            for dir in std::env::split_paths(&path_env) {
                let lower = dir.to_string_lossy().to_ascii_lowercase();
                let trusted = lower.contains("\\program files\\python")
                    || lower.contains("\\programs\\python")
                    || (lower.contains("\\hostedtoolcache\\") && lower.contains("\\python"))
                    || lower.starts_with("c:\\python");
                if trusted {
                    let exe = dir.join("python.exe");
                    if exe.is_file() {
                        candidates.push(exe);
                    }
                }
            }
        }
        // Also scan standard Windows Python install roots directly in case PATH omits them.
        for root in [
            PathBuf::from(r"C:\hostedtoolcache\windows\Python"),
            PathBuf::from(r"C:\Program Files"),
        ] {
            if let Ok(entries) = fs::read_dir(&root) {
                for entry in entries.flatten() {
                    let p = entry.path();
                    let name = entry.file_name().to_string_lossy().to_ascii_lowercase();
                    if root.ends_with("Python") {
                        let x64 = p.join("x64").join("python.exe");
                        if x64.is_file() {
                            candidates.push(x64);
                        }
                        let direct = p.join("python.exe");
                        if direct.is_file() {
                            candidates.push(direct);
                        }
                    } else if name.starts_with("python") {
                        let exe = p.join("python.exe");
                        if exe.is_file() {
                            candidates.push(exe);
                        }
                    }
                }
            }
        }
        candidates
    }
}

/// Drains a child output pipe on a background thread while capturing at most
/// `MAX_CAPTURE` bytes so noisy binaries cannot deadlock on a full pipe buffer
/// or cause unbounded memory growth.
fn drain_probe_pipe(
    mut pipe: impl std::io::Read + Send + 'static,
) -> std::thread::JoinHandle<String> {
    std::thread::spawn(move || {
        const MAX_CAPTURE: usize = 4096;
        let mut captured = Vec::with_capacity(256);
        let mut scratch = [0u8; 1024];
        loop {
            match pipe.read(&mut scratch) {
                Ok(0) | Err(_) => break,
                Ok(n) => {
                    let remaining = MAX_CAPTURE.saturating_sub(captured.len());
                    if remaining > 0 {
                        let take = n.min(remaining);
                        captured.extend_from_slice(&scratch[..take]);
                    }
                }
            }
        }
        String::from_utf8_lossy(&captured).into_owned()
    })
}

type ProbeCacheKey = (PathBuf, u64, u128);
type ProbeCache = std::sync::Mutex<std::collections::HashMap<ProbeCacheKey, bool>>;
type SandboxProbeCacheKey = (PathBuf, u64, u128, String);
type SandboxProbeCache = std::sync::Mutex<std::collections::HashMap<SandboxProbeCacheKey, bool>>;

fn sandbox_probe_cache() -> &'static SandboxProbeCache {
    static CACHE: std::sync::OnceLock<SandboxProbeCache> = std::sync::OnceLock::new();
    CACHE.get_or_init(|| std::sync::Mutex::new(std::collections::HashMap::new()))
}

fn is_real_sandbox_backend(backend: &str) -> bool {
    matches!(
        backend,
        "macos-seatbelt" | "linux-sandbox" | "windows-appcontainer"
    )
}

fn probe_cache_key(path: &Path) -> Option<ProbeCacheKey> {
    let meta = fs::metadata(path).ok()?;
    let modified = meta
        .modified()
        .ok()
        .and_then(|t| t.duration_since(std::time::UNIX_EPOCH).ok())
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    Some((path.to_path_buf(), meta.len(), modified))
}

fn probe_cache() -> &'static ProbeCache {
    static CACHE: std::sync::OnceLock<ProbeCache> = std::sync::OnceLock::new();
    CACHE.get_or_init(|| std::sync::Mutex::new(std::collections::HashMap::new()))
}

/// Probes an interpreter candidate: it must actually run and report a
/// Python version within 2 seconds. Catches broken installs before
/// approval, so execution never fails on interpreter plumbing.
/// Only ever called on allowlisted/default trusted paths; runs with a
/// cleared environment and null stdin/stdout pipes capped by the timeout.
/// Results are cached per `(path, size, mtime)` so repeated proposals do
/// not re-spawn the interpreter unless the binary changes on disk.
fn probe_python_interpreter(path: &Path) -> bool {
    let cache_key = probe_cache_key(path);
    if let Some(ref key) = cache_key {
        if let Ok(guard) = probe_cache().lock() {
            if let Some(&cached) = guard.get(key) {
                return cached;
            }
        }
    }
    let result = probe_python_interpreter_uncached(path);
    if let Some(key) = cache_key {
        if let Ok(mut guard) = probe_cache().lock() {
            guard.insert(key, result);
        }
    }
    result
}

fn probe_python_interpreter_uncached(path: &Path) -> bool {
    // The macOS xcrun shim passes --version outside the sandbox, so the
    // probe alone cannot catch it; reject the known shim paths outright.
    // Callers pass canonicalized paths, so symlinks to the shim resolve
    // here and are caught too.
    #[cfg(target_os = "macos")]
    if path == Path::new("/usr/bin/python3") || path == Path::new("/usr/bin/python") {
        return false;
    }
    let mut cmd = std::process::Command::new(path);
    cmd.arg("--version")
        .env_clear()
        .stdin(std::process::Stdio::null())
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped());
    // Windows requires minimal OS variables for real Python installs and .bat scripts.
    #[cfg(windows)]
    for var in ["SystemRoot", "WINDIR", "COMSPEC", "TEMP", "TMP"] {
        if let Some(val) = std::env::var_os(var) {
            cmd.env(var, val);
        }
    }
    let mut child = {
        let mut spawned = None;
        for attempt in 0..5 {
            match cmd.spawn() {
                Ok(c) => {
                    spawned = Some(c);
                    break;
                }
                Err(e)
                    if e.kind() == std::io::ErrorKind::ExecutableFileBusy && attempt < 4 =>
                {
                    std::thread::sleep(std::time::Duration::from_millis(20));
                }
                Err(_) => return false,
            }
        }
        match spawned {
            Some(c) => c,
            None => return false,
        }
    };
    let stdout_handle = child.stdout.take().map(drain_probe_pipe);
    let stderr_handle = child.stderr.take().map(drain_probe_pipe);
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(2);
    loop {
        match child.try_wait() {
            Ok(Some(status)) => {
                if !status.success() {
                    return false;
                }
                let out_str = stdout_handle
                    .and_then(|h| h.join().ok())
                    .unwrap_or_default();
                let err_str = stderr_handle
                    .and_then(|h| h.join().ok())
                    .unwrap_or_default();
                // Python < 3.4 prints --version to stderr; accept either.
                return out_str.contains("Python") || err_str.contains("Python");
            }
            Ok(None) => {
                if std::time::Instant::now() >= deadline {
                    let _ = child.kill();
                    let _ = child.wait();
                    // Do not join reader threads here: a descendant may still hold
                    // inherited pipe FDs open past the timeout.
                    return false;
                }
                std::thread::sleep(std::time::Duration::from_millis(10));
            }
            Err(_) => return false,
        }
    }
}

/// Resolves and verifies a Python interpreter against the bot's explicit
/// `permissions.allowed_interpreters` (or the strict platform default allowlist when empty).
/// Fail-closed: rejects relative paths and any binary outside the allowlist.
fn allowed_python_interpreter_candidates(
    ctx: &ToolContext,
    requested: Option<&str>,
) -> Result<(Vec<PathBuf>, Option<String>), ToolError> {
    let explicit = &ctx.bot_config.permissions.allowed_interpreters;
    let allowlist: Vec<PathBuf> = if !explicit.is_empty() {
        for p in explicit {
            if !p.is_absolute() {
                return Err(ToolError::InvalidArguments(format!(
                    "allowed_interpreters entry must be an absolute path: '{}'",
                    p.display()
                )));
            }
        }
        explicit.clone()
    } else {
        default_allowed_python_paths()
    };

    let canonical_allowlist: Vec<(PathBuf, PathBuf)> = allowlist
        .into_iter()
        .filter(|p| p.is_file())
        .map(|p| {
            let canon = fs::canonicalize(&p).unwrap_or_else(|_| p.clone());
            (p, canon)
        })
        .collect();

    if let Some(req_raw) = requested.map(str::trim).filter(|s| !s.is_empty()) {
        // On macOS, LLMs routinely guess `/usr/bin/python3` (the xcrun shim). When the bot
        // uses platform defaults (no explicit `allowed_interpreters`), redirect that known
        // shim path to the real allowlisted interpreters so they are probed inside the sandbox
        // rather than failing on the model's path guess. Every other path remains fail-closed.
        #[cfg(target_os = "macos")]
        let is_macos_default_shim = explicit.is_empty()
            && matches!(req_raw, "/usr/bin/python3" | "/usr/bin/python");
        #[cfg(not(target_os = "macos"))]
        let is_macos_default_shim = false;

        if !is_macos_default_shim {
            let req_path = PathBuf::from(req_raw);
            if !req_path.is_absolute() {
                return Err(ToolError::InvalidArguments(format!(
                    "python interpreter path must be absolute: '{req_raw}'"
                )));
            }
            let req_canon = fs::canonicalize(&req_path).map_err(|_| {
                ToolError::InvalidArguments(format!(
                    "python interpreter '{req_raw}' does not exist or is not accessible"
                ))
            })?;
            let allowed = canonical_allowlist
                .iter()
                .any(|(orig, canon)| orig == &req_path || canon == &req_canon);
            if !allowed {
                return Err(ToolError::InvalidArguments(format!(
                    "python interpreter '{req_raw}' is not in the explicit interpreter allowlist"
                )));
            }
            return Ok((vec![req_canon], Some(req_raw.to_string())));
        }
    }

    Ok((
        canonical_allowlist
            .into_iter()
            .map(|(_, canon)| canon)
            .collect(),
        None,
    ))
}

fn probe_error(explicit_req: Option<&str>) -> ToolError {
    match explicit_req {
        Some(req_raw) => ToolError::InvalidArguments(format!(
            "python interpreter '{req_raw}' failed the --version probe (shim or broken install)"
        )),
        None => ToolError::InvalidArguments(
            "no working allowlisted python interpreter found on this host (shims and broken installs are rejected; configure permissions.allowed_interpreters in bot.toml)"
                .to_string(),
        ),
    }
}

/// Resolves and verifies a Python interpreter against the bot's explicit
/// `permissions.allowed_interpreters` (or the strict platform default allowlist when empty).
/// Fail-closed: rejects relative paths and any binary outside the allowlist.
pub fn resolve_allowed_python_interpreter(
    ctx: &ToolContext,
    requested: Option<&str>,
) -> Result<PathBuf, ToolError> {
    let (candidates, explicit_req) = allowed_python_interpreter_candidates(ctx, requested)?;
    let run_probe = || {
        candidates
            .into_iter()
            .find(|canon| probe_python_interpreter(canon))
    };
    let found = match tokio::runtime::Handle::try_current() {
        Ok(handle)
            if handle.runtime_flavor() == tokio::runtime::RuntimeFlavor::MultiThread =>
        {
            tokio::task::block_in_place(run_probe)
        }
        _ => run_probe(),
    };
    found.ok_or_else(|| probe_error(explicit_req.as_deref()))
}

/// Async variant that runs the `--version` probe inside the enforced OS sandbox
/// (when available) so any sandbox-blocked launcher or shim fails closed BEFORE
/// an approval card is ever shown to the user.
async fn resolve_allowed_python_interpreter_in_sandbox(
    ctx: &ToolContext,
    requested: Option<&str>,
) -> Result<PathBuf, ToolError> {
    let (candidates, explicit_req) = allowed_python_interpreter_candidates(ctx, requested)?;
    for canon in candidates {
        if probe_python_interpreter_in_sandbox(ctx, &canon).await {
            return Ok(canon);
        }
    }
    Err(probe_error(explicit_req.as_deref()))
}

async fn probe_python_interpreter_in_sandbox(ctx: &ToolContext, path: &Path) -> bool {
    // 1. Host probe first: rejects known macOS xcrun shims, non-Python binaries,
    //    and hanging executables quickly (cached per file metadata).
    let path_owned = path.to_path_buf();
    let host_ok = tokio::task::spawn_blocking(move || probe_python_interpreter(&path_owned))
        .await
        .unwrap_or(false);
    if !host_ok {
        return false;
    }

    // 2. When an enforced sandbox is active, also run `--version` INSIDE the sandbox
    //    using the same runtime read paths and disabled network so sandbox-blocked
    //    launchers (e.g. macOS posix_spawn blocks) are caught pre-approval.
    let SandboxCapability::Enforced { backend } = ctx.sandbox.capability() else {
        return true;
    };

    let cache_key = if is_real_sandbox_backend(&backend) {
        probe_cache_key(path).map(|(p, len, mtime)| (p, len, mtime, backend.clone()))
    } else {
        None
    };
    if let Some(ref key) = cache_key {
        if let Ok(guard) = sandbox_probe_cache().lock() {
            if let Some(&cached) = guard.get(key) {
                return cached;
            }
        }
    }

    let cwd = fs::canonicalize(&ctx.workspace_root).unwrap_or_else(|_| ctx.workspace_root.clone());
    let mut allowed_read_paths = canonical_allowed_paths(ctx);
    allowed_read_paths.extend(interpreter_runtime_read_paths(path));

    let spec = CommandSpec {
        program: path.to_path_buf(),
        args: vec!["--version".to_string()],
        cwd,
        allowed_read_paths,
        allowed_write_paths: Vec::new(),
        env_allowlist: Vec::new(),
        network: nirmata_sandbox::NetworkMode::Disabled,
        timeout_ms: 2_000,
    };

    let sandbox_ok = match ctx.sandbox.run(&spec, ctx.kill_rx.clone()).await {
        Ok(out) if out.exit_code == 0 && !out.killed => {
            if is_real_sandbox_backend(&out.sandbox_backend) {
                let stdout = String::from_utf8_lossy(&out.stdout);
                let stderr = String::from_utf8_lossy(&out.stderr);
                stdout.contains("Python") || stderr.contains("Python")
            } else {
                true
            }
        }
        _ => false,
    };

    if let Some(key) = cache_key {
        if let Ok(mut guard) = sandbox_probe_cache().lock() {
            guard.insert(key, sandbox_ok);
        }
    }
    sandbox_ok
}

/// Derives read-only runtime directories required by the allowlisted Python interpreter
/// (e.g. Homebrew prefix or Python installation root) so stdlib imports work inside the sandbox.
fn interpreter_runtime_read_paths(interpreter: &Path) -> Vec<PathBuf> {
    let mut paths = Vec::new();
    if let Some(bin_dir) = interpreter.parent() {
        paths.push(bin_dir.to_path_buf());
        if let Some(prefix) = bin_dir.parent() {
            let s = prefix.to_string_lossy();
            if s != "/" && !s.is_empty() {
                paths.push(prefix.to_path_buf());
            }
        }
    }
    // Command Line Tools and python.org framework interpreters load
    // stdlib/frameworks outside their bin prefix; mount those roots too.
    for root in [
        "/Library/Developer/CommandLineTools",
        "/Library/Frameworks/Python.framework",
    ] {
        if interpreter.starts_with(root) {
            paths.push(PathBuf::from(root));
        }
    }
    paths
}

/// Builds the platform-native shell invocation `argv` for a command string.
fn platform_shell_argv(command: &str) -> Vec<String> {
    #[cfg(windows)]
    {
        vec![
            "cmd.exe".to_string(),
            "/C".to_string(),
            command.to_string(),
        ]
    }
    #[cfg(not(windows))]
    {
        vec!["/bin/sh".to_string(), "-c".to_string(), command.to_string()]
    }
}

/// Ensures `ctx.sandbox.capability()` is [`SandboxCapability::Enforced`], returning
/// `Err(ToolError::SandboxNotEnforced(_))` otherwise (fail-closed).
fn require_enforced_sandbox(ctx: &ToolContext) -> Result<(), ToolError> {
    match ctx.sandbox.capability() {
        SandboxCapability::Enforced { .. } => Ok(()),
        SandboxCapability::Unavailable { reason } => Err(ToolError::SandboxNotEnforced(reason)),
    }
}

/// Restricted direct `argv` executor that rejects shell interpreters and shell metacharacters
/// and executes commands inside [`nirmata_sandbox::SandboxBackend`].
#[derive(Debug, Default, Clone, Copy)]
pub struct ArgvExecTool;

#[async_trait]
impl Tool for ArgvExecTool {
    fn spec(&self) -> ToolSpec {
        ToolSpec {
            name: "argv_exec".to_string(),
            description: "Execute a single command via explicit argv inside the OS sandbox. Shell and scripting interpreters (sh, bash, cmd, powershell, python, python3, node, ruby, perl) and shell metacharacters are strictly forbidden — use the opt-in 'python' tool if enabled for this bot, or provide the run command to the user."
                .to_string(),
            risk_class: RiskClass::Write,
            parameters_schema: json!({
                "type": "object",
                "properties": {
                    "argv": {
                        "type": "array",
                        "items": { "type": "string" },
                        "minItems": 1,
                        "description": "Direct executable and arguments without shell expansion."
                    },
                    "cwd": {
                        "type": "string",
                        "description": "Optional working directory inside allowed workspace paths."
                    },
                    "timeout_ms": {
                        "type": "integer",
                        "minimum": 1,
                        "maximum": 300000,
                        "default": 30000,
                        "description": "Hard wall-clock timeout in milliseconds."
                    }
                },
                "required": ["argv"],
                "additionalProperties": false
            }),
            tags: vec![
                "exec".to_string(),
                "command".to_string(),
                "argv".to_string(),
                "process".to_string(),
                "sandbox".to_string(),
            ],
        }
    }

    fn prepare_proposal(
        &self,
        ctx: &ToolContext,
        proposal: &ToolProposal,
    ) -> Result<ToolProposal, ToolError> {
        let argv = extract_argv(proposal)?;
        let cwd = extract_cwd(ctx, proposal);
        let mut prepared = proposal.clone();
        prepared.argv = Some(argv);
        if prepared.resolved_paths.is_empty() {
            prepared.resolved_paths.push(cwd);
        }
        Ok(prepared)
    }

    async fn execute(
        &self,
        ctx: &ToolContext,
        proposal: &ToolProposal,
    ) -> Result<ToolOutput, ToolError> {
        let argv = extract_argv(proposal)?;

        // Defense-in-depth: reject shell interpreters and metacharacters even if called directly.
        if let Some(violation) = restricted_argv_violation(&argv) {
            return Err(ToolError::InvalidArguments(violation));
        }
        let classification = classify_argv(&argv, false);

        let cwd_raw = extract_cwd(ctx, proposal);
        let canonical_cwd = resolve_and_check_path(
            &cwd_raw,
            &ctx.bot_config.permissions.allowed_paths,
            &ctx.bot_folder_root,
            false,
        )?;

        let allowed_paths = canonical_allowed_paths(ctx);
        let allowed_write_paths = if classification.risk == RiskClass::ReadOnly {
            Vec::new()
        } else {
            allowed_paths.clone()
        };

        let raw_program = PathBuf::from(&argv[0]);
        let resolved_program = if raw_program.is_absolute()
            || argv[0].contains('/')
            || argv[0].contains('\\')
        {
            let anchored = anchor_path(&raw_program, &canonical_cwd);
            fs::canonicalize(&anchored).unwrap_or(anchored)
        } else {
            raw_program
        };

        let spec = CommandSpec {
            program: resolved_program,
            args: argv[1..].to_vec(),
            cwd: canonical_cwd,
            allowed_read_paths: allowed_paths,
            allowed_write_paths,
            env_allowlist: Vec::new(),
            network: ctx.network_mode(),
            timeout_ms: extract_timeout_ms(proposal),
        };

        let out = ctx.sandbox.run(&spec, ctx.kill_rx.clone()).await?;

        Ok(ToolOutput {
            success: out.exit_code == 0 && !out.killed,
            output: format_sandbox_output(&out),
            exit_code: Some(out.exit_code),
            changed_files: Vec::new(),
            risk_class: classification.risk,
            screenshot_base64: None,
        })
    }
}

/// Opt-in destructive shell executor strictly requiring an enforced OS sandbox and human approval.
#[derive(Debug, Default, Clone, Copy)]
pub struct ShellTool;

#[async_trait]
impl Tool for ShellTool {
    fn spec(&self) -> ToolSpec {
        ToolSpec {
            name: "shell".to_string(),
            description: "Opt-in destructive shell execution strictly requiring an enforced OS sandbox and PolicyEngine approval."
                .to_string(),
            risk_class: RiskClass::Destructive,
            parameters_schema: json!({
                "type": "object",
                "properties": {
                    "command": {
                        "type": "string",
                        "description": "Shell command string to execute inside the enforced OS sandbox."
                    },
                    "cwd": {
                        "type": "string",
                        "description": "Optional working directory inside allowed workspace paths."
                    },
                    "timeout_ms": {
                        "type": "integer",
                        "minimum": 1,
                        "maximum": 300000,
                        "default": 30000,
                        "description": "Hard wall-clock timeout in milliseconds."
                    }
                },
                "required": ["command"],
                "additionalProperties": false
            }),
            tags: vec![
                "exec".to_string(),
                "shell".to_string(),
                "destructive".to_string(),
                "opt-in".to_string(),
                "sandbox".to_string(),
            ],
        }
    }

    fn prepare_proposal(
        &self,
        ctx: &ToolContext,
        proposal: &ToolProposal,
    ) -> Result<ToolProposal, ToolError> {
        let argv = if let Some(ref existing) = proposal.argv {
            if existing.is_empty() {
                return Err(ToolError::InvalidArguments(
                    "'argv' must not be empty".to_string(),
                ));
            }
            existing.clone()
        } else {
            let cmd = proposal
                .raw_args
                .get("command")
                .and_then(|v| v.as_str())
                .filter(|s| !s.trim().is_empty())
                .ok_or_else(|| {
                    ToolError::InvalidArguments(
                        "missing required non-empty string parameter 'command'".to_string(),
                    )
                })?;
            platform_shell_argv(cmd)
        };

        let cwd = extract_cwd(ctx, proposal);
        let mut prepared = proposal.clone();
        prepared.argv = Some(argv);
        if prepared.resolved_paths.is_empty() {
            prepared.resolved_paths.push(cwd);
        }
        Ok(prepared)
    }

    async fn execute(
        &self,
        ctx: &ToolContext,
        proposal: &ToolProposal,
    ) -> Result<ToolOutput, ToolError> {
        require_enforced_sandbox(ctx)?;

        let argv = extract_argv(proposal)?;
        let cwd_raw = extract_cwd(ctx, proposal);
        let canonical_cwd = resolve_and_check_path(
            &cwd_raw,
            &ctx.bot_config.permissions.allowed_paths,
            &ctx.bot_folder_root,
            false,
        )?;

        let allowed_paths = canonical_allowed_paths(ctx);
        let raw_program = PathBuf::from(&argv[0]);
        let resolved_program = if raw_program.is_absolute()
            || argv[0].contains('/')
            || argv[0].contains('\\')
        {
            let anchored = anchor_path(&raw_program, &canonical_cwd);
            fs::canonicalize(&anchored).unwrap_or(anchored)
        } else {
            raw_program
        };

        let spec = CommandSpec {
            program: resolved_program,
            args: argv[1..].to_vec(),
            cwd: canonical_cwd,
            allowed_read_paths: allowed_paths.clone(),
            allowed_write_paths: allowed_paths,
            env_allowlist: Vec::new(),
            network: ctx.network_mode(),
            timeout_ms: extract_timeout_ms(proposal),
        };

        let out = ctx.sandbox.run(&spec, ctx.kill_rx.clone()).await?;

        Ok(ToolOutput {
            success: out.exit_code == 0 && !out.killed,
            output: format_sandbox_output(&out),
            exit_code: Some(out.exit_code),
            changed_files: Vec::new(),
            risk_class: RiskClass::Destructive,
            screenshot_base64: None,
        })
    }
}

/// Normalizes double-escaped statement newlines (`\\n`, `\\r\\n`, `\\t`) that small local
/// models emit inside inline Python `code` (e.g. `"import sys\\nprint('hi')"`), while
/// preserving escape sequences *inside* Python string literals (e.g. `"print('a\\nb')"`).
///
/// Only activates when `code` contains zero real newlines and contains a literal `\n` or `\t`.
fn normalize_double_escaped_python_code(code: &str) -> (String, bool) {
    if code.contains('\n') || (!code.contains("\\n") && !code.contains("\\r\\n") && !code.contains("\\t")) {
        return (code.to_string(), false);
    }
    let mut out = String::with_capacity(code.len());
    let mut chars = code.chars().peekable();
    let mut in_quote: Option<char> = None;
    let mut escaped = false;
    let mut changed = false;

    while let Some(ch) = chars.next() {
        if let Some(q) = in_quote {
            out.push(ch);
            if escaped {
                escaped = false;
            } else if ch == '\\' {
                escaped = true;
            } else if ch == q {
                in_quote = None;
            }
            continue;
        }
        match ch {
            '\'' | '"' => {
                in_quote = Some(ch);
                out.push(ch);
            }
            '\\' => match chars.peek().copied() {
                Some('n') => {
                    chars.next();
                    out.push('\n');
                    changed = true;
                }
                Some('t') => {
                    chars.next();
                    out.push('\t');
                    changed = true;
                }
                Some('r') => {
                    chars.next();
                    if chars.peek().copied() == Some('\\') {
                        let mut clone = chars.clone();
                        clone.next();
                        if clone.peek().copied() == Some('n') {
                            chars.next();
                            chars.next();
                        }
                    }
                    out.push('\n');
                    changed = true;
                }
                _ => out.push(ch),
            },
            other => out.push(other),
        }
    }
    (out, changed)
}

fn prepare_python_proposal_with_interpreter(
    ctx: &ToolContext,
    proposal: &ToolProposal,
    interpreter: PathBuf,
) -> Result<ToolProposal, ToolError> {
    let cwd_raw = extract_cwd(ctx, proposal);
    let canonical_cwd = resolve_and_check_path(
        &cwd_raw,
        &ctx.bot_config.permissions.allowed_paths,
        &ctx.bot_folder_root,
        false,
    )
    .unwrap_or(cwd_raw);

    let interpreter_str = interpreter.to_string_lossy().into_owned();
    let timeout_ms = extract_python_timeout_ms(proposal);
    let max_output_bytes = extract_python_max_output_bytes(proposal);

    let script_path_raw = proposal
        .raw_args
        .get("script_path")
        .and_then(|v| v.as_str())
        .map(str::trim)
        .filter(|s| !s.is_empty());
    let mut code_raw: Option<String> = proposal
        .raw_args
        .get("code")
        .and_then(|v| v.as_str())
        .filter(|s| !s.trim().is_empty())
        .map(str::to_string);
    let mut code_repaired = false;

    // Normalize common local-model mistake `{"args": ["-c", "<code>"]}` into `code`.
    let mut promoted_dash_c = false;
    if script_path_raw.is_none() && code_raw.is_none() {
        if let Some(arr) = proposal.raw_args.get("args").and_then(|v| v.as_array()) {
            if arr.len() == 2
                && arr[0].as_str().map(str::trim) == Some("-c")
                && arr[1].as_str().is_some_and(|s| !s.trim().is_empty())
            {
                code_raw = arr[1].as_str().map(str::to_string);
                code_repaired = true;
                promoted_dash_c = true;
            }
        }
    }

    if script_path_raw.is_some() && code_raw.is_some() {
        return Err(ToolError::InvalidArguments(
            "specify either 'code' or 'script_path', not both".to_string(),
        ));
    }

    let mut prepared = proposal.clone();
    let mut bound_args = match prepared.raw_args {
        serde_json::Value::Object(map) => map,
        _ => serde_json::Map::new(),
    };
    if promoted_dash_c {
        bound_args.remove("args");
    }
    bound_args.insert("interpreter".to_string(), json!(interpreter_str));
    bound_args.insert("timeout_ms".to_string(), json!(timeout_ms));
    bound_args.insert("max_output_bytes".to_string(), json!(max_output_bytes));

    let mut resolved_paths = vec![canonical_cwd.clone()];

    let argv = if let Some(sp) = script_path_raw {
        let anchored = anchor_path(Path::new(sp), &canonical_cwd);
        let canonical_script = resolve_and_check_path(
            &anchored,
            &ctx.bot_config.permissions.allowed_paths,
            &ctx.bot_folder_root,
            false,
        )?;
        let script_sha256 = compute_file_sha256(&canonical_script)?;
        bound_args.insert("script_sha256".to_string(), json!(script_sha256));
        resolved_paths.push(canonical_script.clone());

        let mut cmd = vec![
            interpreter_str,
            canonical_script.to_string_lossy().into_owned(),
        ];
        if let Some(extra) = proposal.raw_args.get("args").and_then(|v| v.as_array()) {
            for item in extra {
                let s = item.as_str().ok_or_else(|| {
                    ToolError::InvalidArguments(
                        "all elements of 'args' must be strings".to_string(),
                    )
                })?;
                cmd.push(s.to_string());
            }
        }
        cmd
    } else if let Some(code) = code_raw {
        let (normalized_code, nl_repaired) = normalize_double_escaped_python_code(&code);
        if nl_repaired || code_repaired {
            bound_args.insert("code".to_string(), json!(normalized_code));
            prepared.is_repaired = true;
        }
        vec![interpreter_str, "-c".to_string(), normalized_code]
    } else if let Some(ref existing) = proposal.argv {
        if existing.is_empty() {
            return Err(ToolError::InvalidArguments(
                "'argv' must not be empty".to_string(),
            ));
        }
        existing.clone()
    } else {
        return Err(ToolError::InvalidArguments(
            "missing required parameter 'code' or 'script_path'".to_string(),
        ));
    };

    prepared.argv = Some(argv);
    prepared.raw_args = serde_json::Value::Object(bound_args);
    if prepared.resolved_paths.is_empty() {
        prepared.resolved_paths = resolved_paths;
    }
    Ok(prepared)
}

/// Opt-in destructive Python executor strictly requiring an enforced OS sandbox and human approval.
#[derive(Debug, Default, Clone, Copy)]
pub struct PythonTool;

#[async_trait]
impl Tool for PythonTool {
    fn spec(&self) -> ToolSpec {
        ToolSpec {
            name: "python".to_string(),
            description: "Opt-in destructive Python execution strictly requiring an enforced OS sandbox, an allowlisted interpreter path, and PolicyEngine human approval. Supports inline 'code' or a workspace-contained 'script_path' (bound by SHA-256 to prevent TOCTOU tampering). Only invoke this tool when asked to execute or run Python code — do not invoke it merely to write or display a code block."
                .to_string(),
            risk_class: RiskClass::Destructive,
            parameters_schema: json!({
                "type": "object",
                "properties": {
                    "code": {
                        "type": "string",
                        "description": "Inline Python source code to execute inside the enforced OS sandbox (use real newlines or semicolons, not double-escaped \\\\n; mutually exclusive with script_path)."
                    },
                    "script_path": {
                        "type": "string",
                        "description": "Workspace-contained Python script path to execute (SHA-256 bound to approval; mutually exclusive with code)."
                    },
                    "args": {
                        "type": "array",
                        "items": { "type": "string" },
                        "description": "Optional CLI arguments passed to script_path."
                    },
                    "interpreter": {
                        "type": "string",
                        "description": "Optional explicit absolute path to an allowlisted Python interpreter. Omit to use the host's verified sandboxed Python automatically."
                    },
                    "cwd": {
                        "type": "string",
                        "description": "Optional working directory inside allowed workspace paths."
                    },
                    "timeout_ms": {
                        "type": "integer",
                        "minimum": 1,
                        "maximum": 60000,
                        "default": 15000,
                        "description": "Hard wall-clock timeout in milliseconds (default 15000, max 60000)."
                    },
                    "max_output_bytes": {
                        "type": "integer",
                        "minimum": 256,
                        "maximum": 262144,
                        "default": 65536,
                        "description": "Maximum captured stdout+stderr bytes (default 65536, max 262144)."
                    }
                },
                "additionalProperties": false
            }),
            tags: vec![
                "exec".to_string(),
                "python".to_string(),
                "script".to_string(),
                "destructive".to_string(),
                "opt-in".to_string(),
                "sandbox".to_string(),
            ],
        }
    }

    fn prepare_proposal(
        &self,
        ctx: &ToolContext,
        proposal: &ToolProposal,
    ) -> Result<ToolProposal, ToolError> {
        let requested_interp = proposal
            .raw_args
            .get("interpreter")
            .and_then(|v| v.as_str());
        let interpreter = resolve_allowed_python_interpreter(ctx, requested_interp)?;
        prepare_python_proposal_with_interpreter(ctx, proposal, interpreter)
    }

    async fn prepare_proposal_async(
        &self,
        ctx: &ToolContext,
        proposal: &ToolProposal,
    ) -> Result<ToolProposal, ToolError> {
        let requested_interp = proposal
            .raw_args
            .get("interpreter")
            .and_then(|v| v.as_str());
        let interpreter =
            resolve_allowed_python_interpreter_in_sandbox(ctx, requested_interp).await?;
        prepare_python_proposal_with_interpreter(ctx, proposal, interpreter)
    }

    async fn execute(
        &self,
        ctx: &ToolContext,
        proposal: &ToolProposal,
    ) -> Result<ToolOutput, ToolError> {
        require_enforced_sandbox(ctx)?;

        let argv = extract_argv(proposal)?;
        let cwd_raw = extract_cwd(ctx, proposal);
        let canonical_cwd = resolve_and_check_path(
            &cwd_raw,
            &ctx.bot_config.permissions.allowed_paths,
            &ctx.bot_folder_root,
            false,
        )?;

        let requested_interp = proposal
            .raw_args
            .get("interpreter")
            .and_then(|v| v.as_str())
            .or_else(|| argv.first().map(String::as_str));
        let interpreter =
            resolve_allowed_python_interpreter_in_sandbox(ctx, requested_interp).await?;

        // Mandatory TOCTOU defense: if executing a script file, verify its SHA-256 still
        // matches the digest bound to the approval token before launching the sandbox.
        if let Some(sp) = proposal
            .raw_args
            .get("script_path")
            .and_then(|v| v.as_str())
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            let expected_sha = proposal
                .raw_args
                .get("script_sha256")
                .and_then(|v| v.as_str())
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .ok_or_else(|| {
                    ToolError::InvalidArguments(
                        "script_path execution requires a bound 'script_sha256' digest (fail-closed)"
                            .to_string(),
                    )
                })?;

            let anchored = anchor_path(Path::new(sp), &canonical_cwd);
            let canonical_script = resolve_and_check_path(
                &anchored,
                &ctx.bot_config.permissions.allowed_paths,
                &ctx.bot_folder_root,
                false,
            )?;
            let actual_sha = compute_file_sha256(&canonical_script)?;
            if !actual_sha.eq_ignore_ascii_case(expected_sha) {
                return Err(ToolError::InvalidArguments(format!(
                    "TOCTOU mismatch: script '{}' was modified after approval (approved sha256={}, current sha256={})",
                    canonical_script.display(),
                    expected_sha,
                    actual_sha
                )));
            }
        }

        let allowed_paths = canonical_allowed_paths(ctx);
        let mut allowed_read_paths = allowed_paths.clone();
        allowed_read_paths.extend(interpreter_runtime_read_paths(&interpreter));

        let timeout_ms = extract_python_timeout_ms(proposal);
        let max_output_bytes = extract_python_max_output_bytes(proposal);

        let spec = CommandSpec {
            program: interpreter,
            args: argv[1..].to_vec(),
            cwd: canonical_cwd,
            allowed_read_paths,
            allowed_write_paths: allowed_paths,
            env_allowlist: Vec::new(),
            network: ctx.network_mode(),
            timeout_ms,
        };

        let out = ctx.sandbox.run(&spec, ctx.kill_rx.clone()).await?;

        Ok(ToolOutput {
            success: out.exit_code == 0 && !out.killed,
            output: format_sandbox_output_capped(&out, Some(max_output_bytes)),
            exit_code: Some(out.exit_code),
            changed_files: Vec::new(),
            risk_class: RiskClass::Destructive,
            screenshot_base64: None,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn extract_argv_rejects_empty_and_non_string_entries() {
        let empty = ToolProposal {
            tool_name: "argv_exec".to_string(),
            argv: Some(vec![]),
            resolved_paths: vec![],
            raw_args: json!({}),
            is_repaired: false,
        };
        assert!(matches!(
            extract_argv(&empty),
            Err(ToolError::InvalidArguments(_))
        ));

        let non_str = ToolProposal {
            tool_name: "argv_exec".to_string(),
            argv: None,
            resolved_paths: vec![],
            raw_args: json!({ "argv": ["echo", 123] }),
            is_repaired: false,
        };
        assert!(matches!(
            extract_argv(&non_str),
            Err(ToolError::InvalidArguments(_))
        ));
    }

    #[test]
    fn extract_timeout_clamps_to_bounds() {
        let low = ToolProposal {
            tool_name: "argv_exec".to_string(),
            argv: None,
            resolved_paths: vec![],
            raw_args: json!({ "timeout_ms": 0 }),
            is_repaired: false,
        };
        assert_eq!(extract_timeout_ms(&low), 1);

        let high = ToolProposal {
            tool_name: "argv_exec".to_string(),
            argv: None,
            resolved_paths: vec![],
            raw_args: json!({ "timeout_ms": 9_999_999 }),
            is_repaired: false,
        };
        assert_eq!(extract_timeout_ms(&high), MAX_TIMEOUT_MS);
    }

    #[test]
    fn argv_exec_description_explicitly_forbids_scripting_interpreters() {
        let desc = ArgvExecTool.spec().description;
        assert!(desc.contains("python3"));
        assert!(desc.contains("python"));
        assert!(desc.contains("node"));
    }

    #[test]
    fn format_sandbox_output_capped_truncates_cleanly() {
        let out = SandboxOutput {
            exit_code: 0,
            stdout: "a".repeat(500).into_bytes(),
            stderr: Vec::new(),
            killed: false,
            sandbox_backend: "test".to_string(),
        };
        let capped = format_sandbox_output_capped(&out, Some(256));
        assert!(capped.starts_with(&"a".repeat(256)));
        assert!(capped.contains("[output truncated at 256 bytes (500 bytes total)]"));
    }

    #[test]
    fn probe_rejects_shims_and_accepts_real_python() {
        // /bin/false stands in for a broken install: runs, exits nonzero.
        #[cfg(unix)]
        assert!(!probe_python_interpreter(Path::new("/bin/false")));
        assert!(!probe_python_interpreter(Path::new(
            "/nonexistent/python3"
        )));
        // At least one default candidate on a dev/CI host must probe clean
        // (mirrors resolve's find-first-working behavior).
        let existing: Vec<_> = default_allowed_python_paths()
            .into_iter()
            .filter(|c| c.is_file())
            .collect();
        if !existing.is_empty() {
            assert!(
                existing.iter().any(|c| probe_python_interpreter(c)),
                "no default candidate passed probe: {existing:?}"
            );
        }
    }

    #[cfg(unix)]
    #[test]
    fn probe_times_out_on_hanging_binary_and_accepts_stderr_version() {
        use std::os::unix::fs::PermissionsExt;
        let dir = tempfile::TempDir::new().unwrap();
        let hang = dir.path().join("hang_python");
        fs::write(&hang, "#!/bin/sh\nsleep 30\n").unwrap();
        fs::set_permissions(&hang, fs::Permissions::from_mode(0o755)).unwrap();
        let start = std::time::Instant::now();
        assert!(!probe_python_interpreter(&hang));
        assert!(start.elapsed() < std::time::Duration::from_secs(10));

        let stderr_ver = dir.path().join("stderr_python");
        fs::write(&stderr_ver, "#!/bin/sh\necho 'Python 3.12.0' >&2\n").unwrap();
        fs::set_permissions(&stderr_ver, fs::Permissions::from_mode(0o755)).unwrap();
        assert!(probe_python_interpreter(&stderr_ver));
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn sandboxed_probe_rejects_interpreter_blocked_inside_sandbox_pre_approval() {
        use std::os::unix::fs::PermissionsExt;
        use std::sync::Arc;

        struct BlockingSandbox;

        #[async_trait]
        impl nirmata_sandbox::SandboxBackend for BlockingSandbox {
            fn name(&self) -> &'static str {
                "blocking-test-sandbox"
            }
            fn capability(&self) -> SandboxCapability {
                SandboxCapability::Enforced {
                    backend: self.name().to_string(),
                }
            }
            async fn run(
                &self,
                _spec: &CommandSpec,
                _kill_rx: tokio::sync::watch::Receiver<bool>,
            ) -> Result<SandboxOutput, nirmata_sandbox::SandboxError> {
                Ok(SandboxOutput {
                    exit_code: 1,
                    stdout: Vec::new(),
                    stderr: b"posix_spawn: sandbox blocked".to_vec(),
                    killed: false,
                    sandbox_backend: self.name().to_string(),
                })
            }
        }

        let dir = tempfile::TempDir::new().unwrap();
        let ws = dir.path().join("workspace");
        fs::create_dir_all(&ws).unwrap();
        let fake_py = dir.path().join("good_on_host_python");
        fs::write(&fake_py, "#!/bin/sh\necho 'Python 3.13.0'\n").unwrap();
        fs::set_permissions(&fake_py, fs::Permissions::from_mode(0o755)).unwrap();
        // Passes host probe...
        assert!(probe_python_interpreter(&fake_py));

        let mut bot_cfg = nirmata_core::BotConfig::from_toml_str(
            r#"
[bot]
id = "forge"
name = "Forge"
role = "worker"

[model]
provider = "ollama"
endpoint = "http://127.0.0.1:11434/v1"
model = "qwen2.5-coder:3b"

[permissions]
profile = "workspace_writer"
"#,
        )
        .unwrap();
        bot_cfg.tools.enabled = vec!["python".to_string()];
        bot_cfg.permissions.allowed_paths = vec![ws.clone()];
        bot_cfg.permissions.allowed_interpreters = vec![fake_py.clone()];

        let (_tx, kill_rx) = tokio::sync::watch::channel(false);
        let ctx = ToolContext::new(
            bot_cfg,
            dir.path().to_path_buf(),
            ws,
            Arc::new(nirmata_policy::PolicyEngine::new()),
            Arc::new(BlockingSandbox),
            kill_rx,
        );
        let registry = crate::ToolRegistry::with_default_tools();
        let proposal = ToolProposal {
            tool_name: "python".to_string(),
            argv: None,
            resolved_paths: Vec::new(),
            raw_args: json!({ "code": "print('hi')" }),
            is_repaired: false,
        };
        // ...but fails closed BEFORE approval because the sandbox probe exited 1.
        let err = registry
            .execute(&ctx, &proposal, None)
            .await
            .expect_err("sandbox-blocked interpreter must fail pre-approval");
        assert!(matches!(err, ToolError::InvalidArguments(_)));
    }

    #[test]
    fn normalize_double_escaped_python_code_fixes_statement_newlines_and_preserves_strings() {
        let (fixed, changed) =
            normalize_double_escaped_python_code(r"import sys\nprint('Hello, World!')");
        assert!(changed);
        assert_eq!(fixed, "import sys\nprint('Hello, World!')");

        // Escape sequence inside a Python string literal must NOT be touched.
        let (kept, changed_str) = normalize_double_escaped_python_code(r"print('a\nb')");
        assert!(!changed_str);
        assert_eq!(kept, r"print('a\nb')");

        // Already multi-line code must NOT be touched.
        let multi = "import sys\nprint('a\\nb')";
        let (kept_multi, changed_multi) = normalize_double_escaped_python_code(multi);
        assert!(!changed_multi);
        assert_eq!(kept_multi, multi);
    }

    #[cfg(target_os = "macos")]
    #[test]
    fn macos_default_xcrun_shim_request_falls_back_to_real_allowlisted_python() {
        let dir = tempfile::TempDir::new().unwrap();
        let ws = dir.path().join("workspace");
        fs::create_dir_all(&ws).unwrap();
        let mut bot_cfg = nirmata_core::BotConfig::from_toml_str(
            r#"
[bot]
id = "forge"
name = "Forge"
role = "worker"

[model]
provider = "ollama"
endpoint = "http://127.0.0.1:11434/v1"
model = "qwen2.5-coder:3b"

[permissions]
profile = "workspace_writer"
"#,
        )
        .unwrap();
        bot_cfg.tools.enabled = vec!["python".to_string()];
        bot_cfg.permissions.allowed_paths = vec![ws.clone()];

        let (_tx, kill_rx) = tokio::sync::watch::channel(false);
        let ctx = ToolContext::new(
            bot_cfg,
            dir.path().to_path_buf(),
            ws,
            std::sync::Arc::new(nirmata_policy::PolicyEngine::new()),
            std::sync::Arc::new(nirmata_sandbox::SeatbeltBackend::new()),
            kill_rx,
        );
        // Requesting macOS `/usr/bin/python3` shim with default allowlist resolves to real Python.
        let resolved = resolve_allowed_python_interpreter(&ctx, Some("/usr/bin/python3"))
            .expect("should fall back to real macOS Python");
        assert_ne!(resolved, PathBuf::from("/usr/bin/python3"));
        // Arbitrary non-allowlisted paths MUST still fail closed.
        assert!(resolve_allowed_python_interpreter(&ctx, Some("/bin/sh")).is_err());
    }
}
