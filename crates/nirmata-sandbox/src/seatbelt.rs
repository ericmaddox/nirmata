//! macOS Seatbelt (`.sb`) profile generator (compiled on all platforms) and
//! `SeatbeltBackend` execution wrapper (compiled on `target_os = "macos"`).

use std::collections::BTreeSet;
use std::path::Path;

use crate::types::{CommandSpec, NetworkMode, SandboxError};

/// Validates a path for safe embedding inside a Seatbelt `.sb` string literal.
///
/// Rejects empty paths, non-UTF-8 paths, quotes, backslashes, NUL bytes, newlines,
/// and any ASCII/Unicode control characters to prevent Seatbelt profile injection.
pub fn validate_seatbelt_path(path: &Path) -> Result<String, SandboxError> {
    let s = path.to_str().ok_or_else(|| {
        SandboxError::SetupFailed("seatbelt path is not valid UTF-8".to_string())
    })?;
    if s.is_empty() {
        return Err(SandboxError::SetupFailed(
            "seatbelt path must not be empty".to_string(),
        ));
    }
    if s.chars()
        .any(|c| matches!(c, '"' | '\\' | '\0' | '\n' | '\r') || c.is_control())
    {
        return Err(SandboxError::SetupFailed(format!(
            "seatbelt path contains forbidden characters: {s:?}"
        )));
    }
    if !s.starts_with('/') {
        return Err(SandboxError::SetupFailed(format!(
            "seatbelt path must be absolute: {s:?}"
        )));
    }
    let normalized = if s.len() > 1 {
        s.trim_end_matches('/')
    } else {
        s
    };
    Ok(normalized.to_string())
}

/// If `program` is a validated POSIX macOS Python framework launcher path
/// (`.../Python*.framework/Versions/<ver>/bin/python*`), returns the sibling
/// inner Mach-O executable (`.../Versions/<ver>/Resources/Python.app/Contents/MacOS/Python`)
/// that the launcher `posix_spawn`s on macOS (python.org, Homebrew, and Command Line Tools).
fn python_framework_exec_target(program: &str) -> Option<String> {
    let (bin_dir, _exe) = program.rsplit_once('/')?;
    let (version_dir, bin_name) = bin_dir.rsplit_once('/')?;
    if bin_name != "bin" {
        return None;
    }
    let (versions_dir, _ver) = version_dir.rsplit_once('/')?;
    let (framework_dir, versions_name) = versions_dir.rsplit_once('/')?;
    if versions_name != "Versions" {
        return None;
    }
    let fw_name = framework_dir.rsplit('/').next()?;
    if !fw_name.starts_with("Python") || !fw_name.ends_with(".framework") {
        return None;
    }
    Some(format!(
        "{version_dir}/Resources/Python.app/Contents/MacOS/Python"
    ))
}

/// Generates a fail-closed macOS Seatbelt (`.sb`) sandbox profile for `spec`.
///
/// Always compiled on all platforms so profile generation invariants are tested
/// everywhere.
pub fn generate_seatbelt_profile(spec: &CommandSpec) -> Result<String, SandboxError> {
    let cwd = validate_seatbelt_path(&spec.cwd)?;
    let program = validate_seatbelt_path(&spec.program)?;
    let framework_exec = python_framework_exec_target(&program);

    let mut read_paths = BTreeSet::new();
    read_paths.insert(cwd);
    for path in &spec.allowed_read_paths {
        read_paths.insert(validate_seatbelt_path(path)?);
    }

    let mut write_paths = BTreeSet::new();
    for path in &spec.allowed_write_paths {
        let validated = validate_seatbelt_path(path)?;
        // Write access implies read access to the same path.
        read_paths.insert(validated.clone());
        write_paths.insert(validated);
    }

    if let NetworkMode::LoopbackProxy { port } = spec.network {
        if port == 0 {
            return Err(SandboxError::SetupFailed(
                "loopback proxy port must be non-zero".to_string(),
            ));
        }
    }

    let mut profile = String::new();
    profile.push_str("(version 1)\n");
    profile.push_str("(deny default)\n");
    profile.push('\n');

    // Minimal process lifecycle & runtime primitives.
    profile.push_str("(allow process-fork)\n");
    profile.push_str("(allow process-info* (target same-sandbox))\n");
    profile.push_str("(allow signal (target same-sandbox))\n");
    profile.push_str("(allow sysctl-read)\n");
    profile.push_str("(allow file-read-metadata)\n");
    profile.push_str("(allow file-map-executable)\n");
    profile.push_str("(allow mach-lookup\n");
    profile.push_str("  (global-name \"com.apple.system.logger\")\n");
    profile.push_str("  (global-name \"com.apple.system.opendirectoryd.libinfo\"))\n");
    profile.push('\n');

    // Minimal system read/exec paths required to launch standard macOS binaries
    // (including dyld shared cache under Cryptexes on macOS Sonoma/Sequoia).
    profile.push_str("(allow file-read* process-exec*\n");
    profile.push_str("  (literal \"/\")\n");
    profile.push_str("  (subpath \"/usr/lib\")\n");
    profile.push_str("  (subpath \"/usr/share\")\n");
    profile.push_str("  (subpath \"/System/Library\")\n");
    profile.push_str("  (subpath \"/System/Cryptexes\")\n");
    profile.push_str("  (subpath \"/System/Volumes/Preboot/Cryptexes\")\n");
    profile.push_str("  (subpath \"/private/var/db/dyld\")\n");
    profile.push_str("  (subpath \"/private/etc\")\n");
    profile.push_str("  (subpath \"/Library/Preferences\")\n");
    profile.push_str("  (subpath \"/bin\")\n");
    profile.push_str("  (subpath \"/usr/bin\")\n");
    profile.push_str("  (literal \"/dev/null\")\n");
    profile.push_str("  (literal \"/dev/urandom\")\n");
    profile.push_str("  (literal \"/dev/random\")\n");
    profile.push_str("  (literal \"/dev/zero\")\n");
    profile.push_str("  (literal \"/dev/dtracehelper\")\n");
    if let Some(ref fw_exec) = framework_exec {
        profile.push_str(&format!("  (literal \"{program}\")\n"));
        profile.push_str(&format!("  (literal \"{fw_exec}\"))\n"));
    } else {
        profile.push_str(&format!("  (literal \"{program}\"))\n"));
    }
    profile.push_str("(allow file-write* (literal \"/dev/null\"))\n");
    profile.push('\n');

    // Explicit read allowlist (allowed_read_paths + cwd + allowed_write_paths).
    if !read_paths.is_empty() {
        profile.push_str("(allow file-read*\n");
        for p in &read_paths {
            profile.push_str(&format!("  (subpath \"{p}\")\n"));
        }
        profile.push_str(")\n\n");
    }

    // Explicit write allowlist (allowed_write_paths ONLY).
    if !write_paths.is_empty() {
        profile.push_str("(allow file-write*\n");
        for p in &write_paths {
            profile.push_str(&format!("  (subpath \"{p}\")\n"));
        }
        profile.push_str(")\n\n");
    }

    // Network policy: deny all by default; optionally allow ONLY the loopback egress proxy.
    profile.push_str("(deny network*)\n");
    if let NetworkMode::LoopbackProxy { port } = spec.network {
        profile.push_str(&format!(
            "(allow network-outbound (remote ip \"localhost:{port}\"))\n"
        ));
    }

    Ok(profile)
}

#[cfg(target_os = "macos")]
mod macos_impl {
    use std::fs::OpenOptions;
    use std::io::Write;
    use std::os::unix::fs::OpenOptionsExt;
    use std::os::unix::process::ExitStatusExt;
    use std::path::{Path, PathBuf};
    use std::process::Stdio;
    use std::time::Duration;

    use async_trait::async_trait;
    use tokio::process::Command;
    use tokio::sync::watch;
    use uuid::Uuid;

    use super::generate_seatbelt_profile;
    use crate::types::{
        wait_for_kill, CommandSpec, SandboxBackend, SandboxCapability, SandboxError, SandboxOutput,
    };

    const SANDBOX_EXEC_PATH: &str = "/usr/bin/sandbox-exec";

    struct TempProfileGuard {
        path: PathBuf,
    }

    impl Drop for TempProfileGuard {
        fn drop(&mut self) {
            let _ = std::fs::remove_file(&self.path);
        }
    }

    /// macOS Seatbelt sandbox backend backed by `/usr/bin/sandbox-exec`.
    #[derive(Debug, Default, Clone)]
    pub struct SeatbeltBackend;

    impl SeatbeltBackend {
        pub fn new() -> Self {
            Self
        }

        fn write_temp_profile(contents: &str) -> Result<TempProfileGuard, SandboxError> {
            let path = std::env::temp_dir()
                .join(format!("nirmata-seatbelt-{}.sb", Uuid::new_v4().simple()));
            let mut file = OpenOptions::new()
                .write(true)
                .create_new(true)
                .mode(0o600)
                .open(&path)
                .map_err(|e| {
                    SandboxError::SetupFailed(format!(
                        "failed to create seatbelt profile file {}: {e}",
                        path.display()
                    ))
                })?;
            file.write_all(contents.as_bytes()).map_err(|e| {
                let _ = std::fs::remove_file(&path);
                SandboxError::SetupFailed(format!(
                    "failed to write seatbelt profile file {}: {e}",
                    path.display()
                ))
            })?;
            Ok(TempProfileGuard { path })
        }

        fn kill_process_group(pid: u32) {
            // Negative PID targets the entire process group created via setpgid(0, 0).
            unsafe {
                let _ = libc::kill(-(pid as libc::pid_t), libc::SIGKILL);
            }
        }
    }

    #[async_trait]
    impl SandboxBackend for SeatbeltBackend {
        fn name(&self) -> &'static str {
            "macos-seatbelt"
        }

        fn capability(&self) -> SandboxCapability {
            if Path::new(SANDBOX_EXEC_PATH).exists() {
                SandboxCapability::Enforced {
                    backend: self.name().to_string(),
                }
            } else {
                SandboxCapability::Unavailable {
                    reason: format!("{SANDBOX_EXEC_PATH} not found"),
                }
            }
        }

        async fn run(
            &self,
            spec: &CommandSpec,
            kill_rx: watch::Receiver<bool>,
        ) -> Result<SandboxOutput, SandboxError> {
            if *kill_rx.borrow() {
                return Err(SandboxError::Killed);
            }

            if !Path::new(SANDBOX_EXEC_PATH).exists() {
                return Err(SandboxError::LaunchFailed(format!(
                    "{SANDBOX_EXEC_PATH} not found; refusing unsandboxed execution"
                )));
            }

            // Resolve relative paths against cwd and canonicalize symlinks (e.g. `/var` ->
            // `/private/var`) so Seatbelt kernel path evaluation always receives absolute paths.
            let canonical_spec = spec.canonicalized()?;

            let profile = generate_seatbelt_profile(&canonical_spec)?;
            let profile_guard = Self::write_temp_profile(&profile)?;

            let mut cmd = Command::new(SANDBOX_EXEC_PATH);
            cmd.arg("-f")
                .arg(&profile_guard.path)
                .arg("--")
                .arg(&canonical_spec.program)
                .args(&canonical_spec.args)
                .current_dir(&canonical_spec.cwd)
                .env_clear()
                .envs(
                    canonical_spec
                        .env_allowlist
                        .iter()
                        .map(|(k, v)| (k.as_str(), v.as_str())),
                )
                .stdin(Stdio::null())
                .stdout(Stdio::piped())
                .stderr(Stdio::piped());

            // SAFETY: pre_exec runs in the forked child before execve. We only call
            // async-signal-safe syscalls: setpgid, getrlimit, and close.
            unsafe {
                cmd.pre_exec(|| {
                    if libc::setpgid(0, 0) != 0 {
                        return Err(std::io::Error::last_os_error());
                    }
                    let mut limit = libc::rlimit {
                        rlim_cur: 0,
                        rlim_max: 0,
                    };
                    let max_fd = if libc::getrlimit(libc::RLIMIT_NOFILE, &mut limit) == 0 {
                        limit.rlim_cur.min(4096) as i32
                    } else {
                        1024
                    };
                    // Mark all non-stdio FDs close-on-exec instead of calling `close()`
                    // directly: macOS kqueue/libdispatch guarded FDs raise EXC_GUARD
                    // (SIGKILL) on raw `close()`, whereas F_SETFD(FD_CLOEXEC) is safe
                    // and atomically closes every fd >= 3 at execve time.
                    for fd in 3..max_fd {
                        let _ = libc::fcntl(fd, libc::F_SETFD, libc::FD_CLOEXEC);
                    }
                    Ok(())
                });
            }

            let mut child = cmd.spawn().map_err(|e| {
                SandboxError::LaunchFailed(format!("failed to spawn {SANDBOX_EXEC_PATH}: {e}"))
            })?;

            let pid = child.id().ok_or_else(|| {
                SandboxError::LaunchFailed("spawned seatbelt process missing PID".to_string())
            })?;

            let stdout_pipe = child.stdout.take();
            let stderr_pipe = child.stderr.take();

            let stdout_task = tokio::spawn(async move {
                if let Some(pipe) = stdout_pipe {
                    crate::types::read_pipe_bounded(
                        pipe,
                        "stdout",
                        crate::types::MAX_SANDBOX_OUTPUT_BYTES,
                    )
                    .await
                } else {
                    Vec::new()
                }
            });

            let stderr_task = tokio::spawn(async move {
                if let Some(pipe) = stderr_pipe {
                    crate::types::read_pipe_bounded(
                        pipe,
                        "stderr",
                        crate::types::MAX_SANDBOX_OUTPUT_BYTES,
                    )
                    .await
                } else {
                    Vec::new()
                }
            });

            let timeout_fut = async {
                if spec.timeout_ms > 0 {
                    tokio::time::sleep(Duration::from_millis(spec.timeout_ms)).await;
                } else {
                    std::future::pending::<()>().await;
                }
            };

            let status = tokio::select! {
                res = child.wait() => {
                    res.map_err(SandboxError::Io)?
                }
                _ = wait_for_kill(kill_rx) => {
                    Self::kill_process_group(pid);
                    let _ = child.wait().await;
                    crate::types::reap_output_task(stdout_task).await;
                    crate::types::reap_output_task(stderr_task).await;
                    return Err(SandboxError::Killed);
                }
                _ = timeout_fut => {
                    Self::kill_process_group(pid);
                    let _ = child.wait().await;
                    crate::types::reap_output_task(stdout_task).await;
                    crate::types::reap_output_task(stderr_task).await;
                    return Err(SandboxError::Timeout);
                }
            };

            let stdout = stdout_task.await.unwrap_or_default();
            let mut stderr = stderr_task.await.unwrap_or_default();
            if status.code().is_none() {
                if let Some(sig) = status.signal() {
                    if stderr.is_empty() {
                        stderr = format!("terminated by signal {sig}").into_bytes();
                    }
                }
            }

            Ok(SandboxOutput {
                exit_code: status.code().unwrap_or(-1),
                stdout,
                stderr,
                killed: false,
                sandbox_backend: self.name().to_string(),
            })
        }
    }
}

#[cfg(target_os = "macos")]
pub use macos_impl::SeatbeltBackend;

#[cfg(test)]
mod tests {
    use std::path::PathBuf;

    use super::*;

    fn sample_spec() -> CommandSpec {
        CommandSpec {
            program: PathBuf::from("/usr/bin/env"),
            args: vec![],
            cwd: PathBuf::from("/tmp/workspace"),
            allowed_read_paths: vec![PathBuf::from("/tmp/data")],
            allowed_write_paths: vec![PathBuf::from("/tmp/workspace/out")],
            env_allowlist: vec![],
            network: NetworkMode::Disabled,
            timeout_ms: 5_000,
        }
    }

    #[test]
    fn seatbelt_profile_starts_with_version_and_deny_default() {
        let profile = generate_seatbelt_profile(&sample_spec()).unwrap();
        let mut lines = profile.lines();
        assert_eq!(lines.next(), Some("(version 1)"));
        assert_eq!(lines.next(), Some("(deny default)"));
    }

    #[test]
    fn seatbelt_profile_includes_minimal_system_and_scoped_paths() {
        let profile = generate_seatbelt_profile(&sample_spec()).unwrap();

        for sys_path in ["/usr/lib", "/System/Library", "/bin", "/usr/bin"] {
            assert!(
                profile.contains(&format!("(subpath \"{sys_path}\")")),
                "missing system path {sys_path}"
            );
        }

        // Read paths include allowed_read_paths, cwd, and allowed_write_paths.
        assert!(profile.contains("(allow file-read*\n"));
        assert!(profile.contains("(subpath \"/tmp/workspace\")"));
        assert!(profile.contains("(subpath \"/tmp/data\")"));
        assert!(profile.contains("(subpath \"/tmp/workspace/out\")"));

        // Write paths include ONLY allowed_write_paths, NOT allowed_read_paths or cwd.
        let write_section = profile
            .split("(allow file-write*\n")
            .nth(1)
            .expect("write section missing")
            .split("\n)\n")
            .next()
            .unwrap();
        assert!(write_section.contains("(subpath \"/tmp/workspace/out\")"));
        assert!(!write_section.contains("\"/tmp/data\""));
        assert!(!write_section.contains("\"/tmp/workspace\")"));
    }

    #[test]
    fn seatbelt_profile_network_disabled_denies_all() {
        let profile = generate_seatbelt_profile(&sample_spec()).unwrap();
        assert!(profile.contains("(deny network*)"));
        assert!(!profile.contains("allow network-outbound"));
    }

    #[test]
    fn seatbelt_profile_network_loopback_proxy_allows_only_configured_port() {
        let mut spec = sample_spec();
        spec.network = NetworkMode::LoopbackProxy { port: 18080 };
        let profile = generate_seatbelt_profile(&spec).unwrap();
        assert!(profile.contains("(deny network*)"));
        assert!(profile.contains("(allow network-outbound (remote ip \"localhost:18080\"))"));
    }

    #[test]
    fn seatbelt_profile_rejects_zero_proxy_port() {
        let mut spec = sample_spec();
        spec.network = NetworkMode::LoopbackProxy { port: 0 };
        let err = generate_seatbelt_profile(&spec).unwrap_err();
        assert!(matches!(err, SandboxError::SetupFailed(_)));
    }

    #[test]
    fn seatbelt_profile_rejects_injection_characters() {
        for bad in [
            "/tmp/evil\"(allow default)",
            "/tmp/line\nbreak",
            "/tmp/carriage\rreturn",
            "/tmp/nul\0byte",
            "/tmp/back\\slash",
            "",
        ] {
            let mut spec = sample_spec();
            spec.allowed_read_paths.push(PathBuf::from(bad));
            let err = generate_seatbelt_profile(&spec).unwrap_err();
            assert!(
                matches!(err, SandboxError::SetupFailed(_)),
                "expected SetupFailed for path {bad:?}, got {err:?}"
            );
        }
    }

    #[test]
    fn seatbelt_profile_grants_inner_python_app_for_macos_framework_launchers() {
        let mut spec = sample_spec();
        spec.program =
            PathBuf::from("/Library/Frameworks/Python.framework/Versions/3.13/bin/python3.13");
        let profile = generate_seatbelt_profile(&spec).unwrap();
        assert!(profile.contains(
            "(literal \"/Library/Frameworks/Python.framework/Versions/3.13/bin/python3.13\")"
        ));
        assert!(profile.contains(
            "(literal \"/Library/Frameworks/Python.framework/Versions/3.13/Resources/Python.app/Contents/MacOS/Python\")"
        ));

        // Non-Python frameworks or normal binaries do NOT get any extra exec literal.
        let mut normal = sample_spec();
        normal.program = PathBuf::from("/usr/local/bin/other");
        let normal_profile = generate_seatbelt_profile(&normal).unwrap();
        assert!(!normal_profile.contains("Python.app"));
    }

    #[cfg(target_os = "macos")]
    #[tokio::test]
    async fn live_seatbelt_executes_macos_python_framework_cleanly() {
        use crate::types::SandboxBackend;
        let framework_bin =
            PathBuf::from("/Library/Frameworks/Python.framework/Versions/3.13/bin/python3.13");
        if !framework_bin.is_file() {
            return;
        }
        let dir = tempfile::TempDir::new().unwrap();
        let spec = CommandSpec {
            program: framework_bin,
            args: vec!["-c".to_string(), "print('hello seatbelt')".to_string()],
            cwd: dir.path().to_path_buf(),
            allowed_read_paths: vec![
                dir.path().to_path_buf(),
                PathBuf::from("/Library/Frameworks/Python.framework"),
            ],
            allowed_write_paths: vec![dir.path().to_path_buf()],
            env_allowlist: Vec::new(),
            network: NetworkMode::Disabled,
            timeout_ms: 5_000,
        };
        let (_tx, rx) = tokio::sync::watch::channel(false);
        let out = SeatbeltBackend::new().run(&spec, rx).await.unwrap();
        assert_eq!(
            out.exit_code,
            0,
            "stderr: {}",
            String::from_utf8_lossy(&out.stderr)
        );
        assert_eq!(String::from_utf8_lossy(&out.stdout).trim(), "hello seatbelt");
    }
}
