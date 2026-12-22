//! Core types, errors, kill handles, and the fail-closed `SandboxBackend` trait.

use std::path::{Component, Path, PathBuf};
use std::sync::Arc;

use async_trait::async_trait;
use serde::{Deserialize, Serialize};
use thiserror::Error;
use tokio::sync::watch;

/// Capability status reported by a sandbox backend.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum SandboxCapability {
    /// OS-level sandbox enforcement is active via the named backend.
    Enforced { backend: String },
    /// OS-level sandboxing is unavailable; execution MUST be refused (fail-closed).
    Unavailable { reason: String },
}

/// Network access policy for a sandboxed command.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum NetworkMode {
    /// All network access (outbound and inbound) is blocked.
    Disabled,
    /// Only outbound connections to `localhost:<port>` are permitted.
    LoopbackProxy { port: u16 },
}

/// Complete specification of a command to run inside an OS sandbox.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CommandSpec {
    /// Path to the executable to run.
    pub program: PathBuf,
    /// Command-line arguments (excluding `argv[0]`).
    pub args: Vec<String>,
    /// Working directory for the sandboxed process.
    pub cwd: PathBuf,
    /// Paths granted read access inside the sandbox.
    pub allowed_read_paths: Vec<PathBuf>,
    /// Paths granted write (and read) access inside the sandbox.
    pub allowed_write_paths: Vec<PathBuf>,
    /// Explicit environment variable allowlist (`KEY`, `VALUE`). No host env is inherited.
    pub env_allowlist: Vec<(String, String)>,
    /// Network isolation mode.
    pub network: NetworkMode,
    /// Hard wall-clock timeout in milliseconds (0 disables timeout, though callers should set a finite bound).
    pub timeout_ms: u64,
}

impl CommandSpec {
    /// Resolves and canonicalizes `cwd`, `program`, `allowed_read_paths`, and
    /// `allowed_write_paths` before OS sandbox setup on all backends (macOS Seatbelt,
    /// Linux Landlock, Windows AppContainer).
    ///
    /// Relative `program` paths (such as `./hello_world.py`) and relative allowed paths
    /// are resolved against `cwd` first, then canonicalized. Bare executable names
    /// without path separators (such as `echo` or `git`) are searched on `PATH` before
    /// falling back to `cwd`.
    pub fn canonicalized(&self) -> Result<Self, SandboxError> {
        if self.program.as_os_str().is_empty() {
            return Err(SandboxError::SetupFailed(
                "sandbox program path must not be empty".to_string(),
            ));
        }
        if self.cwd.as_os_str().is_empty() {
            return Err(SandboxError::SetupFailed(
                "sandbox cwd must not be empty".to_string(),
            ));
        }

        let base_dir = std::env::current_dir().unwrap_or_else(|_| PathBuf::from("/"));
        let canonical_cwd = canonicalize_against(&self.cwd, &base_dir);
        let canonical_program = resolve_program_path(&self.program, &canonical_cwd);

        let allowed_read_paths = self
            .allowed_read_paths
            .iter()
            .map(|p| canonicalize_against(p, &canonical_cwd))
            .collect();
        let allowed_write_paths = self
            .allowed_write_paths
            .iter()
            .map(|p| canonicalize_against(p, &canonical_cwd))
            .collect();

        Ok(Self {
            program: canonical_program,
            args: self.args.clone(),
            cwd: canonical_cwd,
            allowed_read_paths,
            allowed_write_paths,
            env_allowlist: self.env_allowlist.clone(),
            network: self.network,
            timeout_ms: self.timeout_ms,
        })
    }
}

fn strip_windows_verbatim_prefix(path: PathBuf) -> PathBuf {
    #[cfg(windows)]
    {
        if let Some(s) = path.to_str() {
            if let Some(rest) = s.strip_prefix(r"\\?\UNC\") {
                return PathBuf::from(format!(r"\\{rest}"));
            }
            if let Some(rest) = s.strip_prefix(r"\\?\") {
                return PathBuf::from(rest);
            }
        }
    }
    path
}

fn normalize_lexical(path: &Path) -> PathBuf {
    let mut out = PathBuf::new();
    for comp in path.components() {
        match comp {
            Component::CurDir => {}
            Component::ParentDir => {
                out.pop();
            }
            other => out.push(other.as_os_str()),
        }
    }
    out
}

fn canonicalize_against(path: &Path, base: &Path) -> PathBuf {
    let joined = if path.is_absolute() {
        path.to_path_buf()
    } else {
        base.join(path)
    };
    if let Ok(canon) = std::fs::canonicalize(&joined) {
        strip_windows_verbatim_prefix(canon)
    } else {
        strip_windows_verbatim_prefix(normalize_lexical(&joined))
    }
}

fn has_path_separator(path: &Path) -> bool {
    let s = path.to_string_lossy();
    s.contains('/') || s.contains('\\') || path.components().count() > 1
}

fn resolve_program_path(program: &Path, canonical_cwd: &Path) -> PathBuf {
    if program.is_absolute() || has_path_separator(program) {
        return canonicalize_against(program, canonical_cwd);
    }

    // Bare executable name: search PATH first, then fall back to cwd.
    if let Some(path_env) = std::env::var_os("PATH") {
        for dir in std::env::split_paths(&path_env) {
            let candidate = dir.join(program);
            if candidate.is_file() {
                return canonicalize_against(&candidate, canonical_cwd);
            }
            #[cfg(windows)]
            {
                if program.extension().is_none() {
                    let pathext = std::env::var("PATHEXT")
                        .unwrap_or_else(|_| ".COM;.EXE;.BAT;.CMD".to_string());
                    for ext in pathext.split(';').filter(|e| !e.is_empty()) {
                        let with_ext = dir.join(format!("{}{}", program.to_string_lossy(), ext));
                        if with_ext.is_file() {
                            return canonicalize_against(&with_ext, canonical_cwd);
                        }
                    }
                }
            }
        }
    }

    canonicalize_against(program, canonical_cwd)
}

/// Result captured from a completed sandboxed process.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SandboxOutput {
    /// Process exit code.
    pub exit_code: i32,
    /// Captured standard output bytes.
    pub stdout: Vec<u8>,
    /// Captured standard error bytes.
    pub stderr: Vec<u8>,
    /// Whether the process was forcibly terminated.
    pub killed: bool,
    /// Name of the sandbox backend that enforced isolation.
    pub sandbox_backend: String,
}

/// Fail-closed errors returned by sandbox backends.
#[derive(Debug, Error)]
pub enum SandboxError {
    /// No supported OS sandbox backend exists for this platform.
    #[error("sandbox is unsupported on this platform")]
    UnsupportedPlatform,
    /// Sandbox profile, container, ACL, or job setup failed; command was NOT executed.
    #[error("sandbox setup failed: {0}")]
    SetupFailed(String),
    /// Sandbox wrapper or sandboxed process launch failed; command was NOT executed unsandboxed.
    #[error("sandbox launch failed: {0}")]
    LaunchFailed(String),
    /// Sandboxed process exceeded `CommandSpec::timeout_ms` and its process tree was terminated.
    #[error("sandboxed process timed out")]
    Timeout,
    /// Sandboxed process was terminated via `KillHandle`.
    #[error("sandboxed process was killed")]
    Killed,
    /// Underlying I/O error during sandbox execution.
    #[error("sandbox I/O error: {0}")]
    Io(#[from] std::io::Error),
}

/// Thread-safe kill switch handle that can terminate an active sandboxed process
/// and its entire child process tree on demand (global or per-bot kill switch).
#[derive(Debug, Clone)]
pub struct KillHandle {
    tx: Arc<watch::Sender<bool>>,
}

impl KillHandle {
    /// Creates a new untriggered kill handle.
    pub fn new() -> Self {
        let (tx, _rx) = watch::channel(false);
        Self { tx: Arc::new(tx) }
    }

    /// Subscribes a new receiver that observes kill notifications from this handle.
    pub fn subscribe(&self) -> watch::Receiver<bool> {
        self.tx.subscribe()
    }

    /// Triggers the kill switch, signaling all subscribed sandboxed processes to terminate.
    pub fn kill(&self) {
        let _ = self.tx.send(true);
    }

    /// Returns `true` if the kill switch has already been triggered.
    pub fn is_killed(&self) -> bool {
        *self.tx.borrow()
    }
}

impl Default for KillHandle {
    fn default() -> Self {
        Self::new()
    }
}

/// Fail-closed OS sandbox backend trait.
///
/// Implementations MUST enforce OS-level isolation before executing user commands.
/// If sandbox setup or launch fails, implementations MUST return
/// `Err(SandboxError::SetupFailed(_))` or `Err(SandboxError::LaunchFailed(_))` and
/// NEVER fall back to unsandboxed process execution.
#[async_trait]
pub trait SandboxBackend: Send + Sync {
    /// Static identifier for this backend (e.g. `"macos-seatbelt"`, `"windows-appcontainer"`).
    fn name(&self) -> &'static str;

    /// Reports whether this backend can enforce OS-level sandboxing on the current host.
    fn capability(&self) -> SandboxCapability;

    /// Executes `spec` inside the OS sandbox, terminating the entire process tree if
    /// `kill_rx` transitions to `true` or `spec.timeout_ms` expires.
    async fn run(
        &self,
        spec: &CommandSpec,
        kill_rx: watch::Receiver<bool>,
    ) -> Result<SandboxOutput, SandboxError>;
}

/// Deterministic test backend that simulates a sandbox wrapper launch failure.
///
/// Used to verify the fail-closed invariant (Phase-0 P10): wrapper failure refuses
/// execution with no unsandboxed fallback.
#[derive(Debug, Clone)]
pub struct FailingTestBackend {
    reason: String,
}

impl FailingTestBackend {
    /// Creates a `FailingTestBackend` that always returns `SandboxError::LaunchFailed(reason)`.
    pub fn new(reason: impl Into<String>) -> Self {
        Self {
            reason: reason.into(),
        }
    }
}

impl Default for FailingTestBackend {
    fn default() -> Self {
        Self::new("simulated sandbox wrapper launch failure")
    }
}

#[async_trait]
impl SandboxBackend for FailingTestBackend {
    fn name(&self) -> &'static str {
        "failing-test"
    }

    fn capability(&self) -> SandboxCapability {
        SandboxCapability::Enforced {
            backend: self.name().to_string(),
        }
    }

    async fn run(
        &self,
        _spec: &CommandSpec,
        _kill_rx: watch::Receiver<bool>,
    ) -> Result<SandboxOutput, SandboxError> {
        Err(SandboxError::LaunchFailed(self.reason.clone()))
    }
}

/// Fail-closed backend used on platforms without a supported OS sandbox.
#[derive(Debug, Clone)]
pub struct UnavailableBackend {
    reason: String,
}

impl UnavailableBackend {
    /// Creates an `UnavailableBackend` with the given human-readable reason.
    pub fn new(reason: impl Into<String>) -> Self {
        Self {
            reason: reason.into(),
        }
    }
}

impl Default for UnavailableBackend {
    fn default() -> Self {
        Self::new("no supported OS sandbox backend available on this platform")
    }
}

#[async_trait]
impl SandboxBackend for UnavailableBackend {
    fn name(&self) -> &'static str {
        "unavailable"
    }

    fn capability(&self) -> SandboxCapability {
        SandboxCapability::Unavailable {
            reason: self.reason.clone(),
        }
    }

    async fn run(
        &self,
        _spec: &CommandSpec,
        _kill_rx: watch::Receiver<bool>,
    ) -> Result<SandboxOutput, SandboxError> {
        Err(SandboxError::UnsupportedPlatform)
    }
}

/// Helper to wait for a `watch::Receiver<bool>` to observe `true`.
/// Returns immediately if the current value is already `true`.
/// If the sender is dropped without sending `true`, pends forever (does not spuriously kill).
#[cfg(any(target_os = "macos", target_os = "linux", windows))]
pub(crate) async fn wait_for_kill(mut rx: watch::Receiver<bool>) {
    if *rx.borrow() {
        return;
    }
    loop {
        if rx.changed().await.is_err() {
            // Sender dropped without triggering kill; pend forever so we don't falsely kill.
            std::future::pending::<()>().await;
        }
        if *rx.borrow() {
            return;
        }
    }
}


/// Maximum stdout or stderr bytes captured per sandboxed command execution (4 MiB).
/// Excess bytes are drained to sink concurrently so the child never blocks on a full pipe.
pub const MAX_SANDBOX_OUTPUT_BYTES: usize = 4 * 1024 * 1024;

/// Maximum time to wait for stdout/stderr drain tasks after killing a sandboxed process tree.
/// Prevents hanging forever when a detached grandchild inherits an open pipe FD.
pub const POST_KILL_DRAIN_TIMEOUT: std::time::Duration = std::time::Duration::from_millis(500);

fn append_truncation_notice(
    buf: &mut Vec<u8>,
    stream_name: &str,
    max_bytes: usize,
    discarded_bytes: u64,
) {
    let notice = format!(
        "\n[nirmata-sandbox: {stream_name} truncated at {max_bytes} bytes; {discarded_bytes} additional bytes discarded]\n"
    );
    buf.extend_from_slice(notice.as_bytes());
}

/// Reads up to `max_bytes` from an async pipe and concurrently drains any remaining bytes
/// to avoid pipe-buffer deadlock. If truncated, appends a visible notice to the returned buffer.
pub async fn read_pipe_bounded<R>(mut pipe: R, stream_name: &str, max_bytes: usize) -> Vec<u8>
where
    R: tokio::io::AsyncRead + Unpin,
{
    use tokio::io::AsyncReadExt;
    let mut buf = Vec::new();
    let mut chunk = [0u8; 8192];
    let mut discarded: u64 = 0;

    loop {
        match pipe.read(&mut chunk).await {
            Ok(0) | Err(_) => break,
            Ok(n) => {
                let remaining = max_bytes.saturating_sub(buf.len());
                if remaining > 0 {
                    let take = n.min(remaining);
                    buf.extend_from_slice(&chunk[..take]);
                    if n > take {
                        discarded = discarded.saturating_add((n - take) as u64);
                    }
                } else {
                    discarded = discarded.saturating_add(n as u64);
                }
            }
        }
    }

    if discarded > 0 {
        append_truncation_notice(&mut buf, stream_name, max_bytes, discarded);
    }
    buf
}

/// Synchronous equivalent of [`read_pipe_bounded`] for blocking pipe readers (e.g. Windows).
pub fn read_std_bounded<R>(mut reader: R, stream_name: &str, max_bytes: usize) -> Vec<u8>
where
    R: std::io::Read,
{
    let mut buf = Vec::new();
    let mut chunk = [0u8; 8192];
    let mut discarded: u64 = 0;

    loop {
        match reader.read(&mut chunk) {
            Ok(0) | Err(_) => break,
            Ok(n) => {
                let remaining = max_bytes.saturating_sub(buf.len());
                if remaining > 0 {
                    let take = n.min(remaining);
                    buf.extend_from_slice(&chunk[..take]);
                    if n > take {
                        discarded = discarded.saturating_add((n - take) as u64);
                    }
                } else {
                    discarded = discarded.saturating_add(n as u64);
                }
            }
        }
    }

    if discarded > 0 {
        append_truncation_notice(&mut buf, stream_name, max_bytes, discarded);
    }
    buf
}

/// Awaits an output-draining task for up to [`POST_KILL_DRAIN_TIMEOUT`], aborting it if a
/// detached grandchild still holds the pipe open.
pub async fn reap_output_task(mut handle: tokio::task::JoinHandle<Vec<u8>>) {
    if tokio::time::timeout(POST_KILL_DRAIN_TIMEOUT, &mut handle)
        .await
        .is_err()
    {
        handle.abort();
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn kill_handle_signals_all_subscribers() {
        let handle = KillHandle::new();
        assert!(!handle.is_killed());

        let mut rx1 = handle.subscribe();
        let mut rx2 = handle.subscribe();
        assert!(!*rx1.borrow());
        assert!(!*rx2.borrow());

        handle.kill();
        assert!(handle.is_killed());

        rx1.changed().await.unwrap();
        rx2.changed().await.unwrap();
        assert!(*rx1.borrow());
        assert!(*rx2.borrow());
    }

    #[tokio::test]
    async fn failing_test_backend_refuses_execution_fail_closed() {
        let backend = FailingTestBackend::new("sandbox-exec missing");
        let kill = KillHandle::new();
        let spec = CommandSpec {
            program: PathBuf::from("/bin/echo"),
            args: vec!["should-never-run".into()],
            cwd: PathBuf::from("/tmp"),
            allowed_read_paths: vec![],
            allowed_write_paths: vec![],
            env_allowlist: vec![],
            network: NetworkMode::Disabled,
            timeout_ms: 5_000,
        };

        let err = backend.run(&spec, kill.subscribe()).await.unwrap_err();
        match err {
            SandboxError::LaunchFailed(msg) => assert!(msg.contains("sandbox-exec missing")),
            other => panic!("expected LaunchFailed, got {other:?}"),
        }
    }

    #[tokio::test]
    async fn unavailable_backend_returns_unsupported_platform() {
        let backend = UnavailableBackend::default();
        assert!(matches!(
            backend.capability(),
            SandboxCapability::Unavailable { .. }
        ));
        let kill = KillHandle::new();
        let spec = CommandSpec {
            program: PathBuf::from("/bin/echo"),
            args: vec![],
            cwd: PathBuf::from("/tmp"),
            allowed_read_paths: vec![],
            allowed_write_paths: vec![],
            env_allowlist: vec![],
            network: NetworkMode::Disabled,
            timeout_ms: 5_000,
        };
        let err = backend.run(&spec, kill.subscribe()).await.unwrap_err();
        assert!(matches!(err, SandboxError::UnsupportedPlatform));
    }

    #[tokio::test]
    async fn read_pipe_bounded_drains_remainder_and_marks_truncation() {
        let cap = 1024;
        let payload = vec![b'A'; cap + 5000];
        let out = read_pipe_bounded(std::io::Cursor::new(payload), "stdout", cap).await;
        let text = String::from_utf8_lossy(&out);
        assert!(text.contains("truncated at 1024 bytes"), "got: {text}");
        assert!(text.contains("5000 additional bytes discarded"), "got: {text}");
    }

    #[tokio::test]
    async fn reap_output_task_times_out_when_grandchild_holds_pipe_open() {
        #[cfg(unix)]
        {
            use std::process::Stdio;
            let mut cmd = tokio::process::Command::new("/bin/sh");
            cmd.args(["-c", "sleep 10 &"])
                .stdout(Stdio::piped())
                .kill_on_drop(true);
            let mut child = cmd.spawn().unwrap();
            let stdout = child.stdout.take().unwrap();
            let task = tokio::spawn(read_pipe_bounded(stdout, "stdout", MAX_SANDBOX_OUTPUT_BYTES));
            let _ = child.wait().await;
            let start = std::time::Instant::now();
            reap_output_task(task).await;
            let elapsed = start.elapsed();
            assert!(
                elapsed < std::time::Duration::from_secs(3),
                "reap_output_task hung waiting for detached grandchild: {elapsed:?}"
            );
        }
    }
}