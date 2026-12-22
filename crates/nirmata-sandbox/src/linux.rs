//! Native Linux OS sandbox backend (Landlock LSM + seccomp-bpf + process-group teardown).
//!
//! Pure-Rust BPF program builder and Landlock access-mask helpers are compiled and unit-tested
//! on all platforms; the live `LinuxSandboxBackend` execution wrapper is compiled on
//! `target_os = "linux"`.
//!
//! Security contract (fail-closed):
//! - Requires Linux Landlock LSM ABI >= 1 (kernel 5.13+) and `PR_SET_NO_NEW_PRIVS` +
//!   `seccomp-bpf`. If the host kernel lacks Landlock support, `capability()` reports
//!   `SandboxCapability::Unavailable` and `run()` refuses execution with
//!   `SandboxError::SetupFailed` (never falling back to unsandboxed execution).
//! - Filesystem containment: Landlock restricts filesystem access strictly to minimal
//!   system runtime directories (`/usr`, `/bin`, `/lib`, `/lib64`, `/etc`, `/dev/null`,
//!   `/proc/self`), `spec.program`, `spec.cwd` (read-only), `spec.allowed_read_paths`
//!   (read-only), and `spec.allowed_write_paths` (read+write).
//! - Network containment:
//!   - `NetworkMode::Disabled`: attaches a `seccomp-bpf` filter denying `socket(AF_INET, ...)`
//!     and `socket(AF_INET6, ...)` with `EPERM` (and denying architecture-mismatched syscalls).
//!   - `NetworkMode::LoopbackProxy { port }`: enforces non-zero port and, on Landlock ABI >= 4,
//!     pins outbound TCP connections exclusively to `port` via `LANDLOCK_RULE_NET_PORT`.
//! - Process-tree teardown: `setpgid(0, 0)` + `PR_SET_PDEATHSIG(SIGKILL)` + `kill(-pid, SIGKILL)`
//!   on `KillHandle::kill()` or timeout, plus `FD_CLOEXEC` hygiene for inherited FDs `>= 3`.

use crate::types::{CommandSpec, NetworkMode, SandboxError};

// ---------------------------------------------------------------------------
// Cross-platform Landlock & seccomp-bpf constants and pure builders
// ---------------------------------------------------------------------------

/// Landlock ABI v1 filesystem access bits (`<linux/landlock.h>`).
pub const LANDLOCK_ACCESS_FS_EXECUTE: u64 = 1 << 0;
pub const LANDLOCK_ACCESS_FS_WRITE_FILE: u64 = 1 << 1;
pub const LANDLOCK_ACCESS_FS_READ_FILE: u64 = 1 << 2;
pub const LANDLOCK_ACCESS_FS_READ_DIR: u64 = 1 << 3;
pub const LANDLOCK_ACCESS_FS_REMOVE_DIR: u64 = 1 << 4;
pub const LANDLOCK_ACCESS_FS_REMOVE_FILE: u64 = 1 << 5;
pub const LANDLOCK_ACCESS_FS_MAKE_CHAR: u64 = 1 << 6;
pub const LANDLOCK_ACCESS_FS_MAKE_DIR: u64 = 1 << 7;
pub const LANDLOCK_ACCESS_FS_MAKE_REG: u64 = 1 << 8;
pub const LANDLOCK_ACCESS_FS_MAKE_SOCK: u64 = 1 << 9;
pub const LANDLOCK_ACCESS_FS_MAKE_FIFO: u64 = 1 << 10;
pub const LANDLOCK_ACCESS_FS_MAKE_BLOCK: u64 = 1 << 11;
pub const LANDLOCK_ACCESS_FS_MAKE_SYM: u64 = 1 << 12;
/// Landlock ABI v3 truncate bit.
pub const LANDLOCK_ACCESS_FS_TRUNCATE: u64 = 1 << 14;

/// All Landlock ABI v1 filesystem rights (`0x1FFF`).
pub const LANDLOCK_ACCESS_FS_V1_ALL: u64 = LANDLOCK_ACCESS_FS_EXECUTE
    | LANDLOCK_ACCESS_FS_WRITE_FILE
    | LANDLOCK_ACCESS_FS_READ_FILE
    | LANDLOCK_ACCESS_FS_READ_DIR
    | LANDLOCK_ACCESS_FS_REMOVE_DIR
    | LANDLOCK_ACCESS_FS_REMOVE_FILE
    | LANDLOCK_ACCESS_FS_MAKE_CHAR
    | LANDLOCK_ACCESS_FS_MAKE_DIR
    | LANDLOCK_ACCESS_FS_MAKE_REG
    | LANDLOCK_ACCESS_FS_MAKE_SOCK
    | LANDLOCK_ACCESS_FS_MAKE_FIFO
    | LANDLOCK_ACCESS_FS_MAKE_BLOCK
    | LANDLOCK_ACCESS_FS_MAKE_SYM;

/// Landlock ABI v4 network access bits (`<linux/landlock.h>`).
pub const LANDLOCK_ACCESS_NET_BIND_TCP: u64 = 1 << 0;
pub const LANDLOCK_ACCESS_NET_CONNECT_TCP: u64 = 1 << 1;

/// Classic BPF instruction (`struct sock_filter` from `<linux/filter.h>`).
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SockFilter {
    pub code: u16,
    pub jt: u8,
    pub jf: u8,
    pub k: u32,
}

/// Classic BPF opcodes (`<linux/bpf_common.h>`).
pub const BPF_LD: u16 = 0x00;
pub const BPF_JMP: u16 = 0x05;
pub const BPF_RET: u16 = 0x06;
pub const BPF_W: u16 = 0x00;
pub const BPF_ABS: u16 = 0x20;
pub const BPF_JEQ: u16 = 0x10;
pub const BPF_K: u16 = 0x00;

/// Seccomp return actions (`<linux/seccomp.h>`).
pub const SECCOMP_RET_ERRNO: u32 = 0x0005_0000;
pub const SECCOMP_RET_ALLOW: u32 = 0x7fff_0000;
/// Linux `EPERM` errno value.
pub const LINUX_EPERM: u32 = 1;

/// Linux socket address families (`AF_INET`, `AF_INET6`).
pub const LINUX_AF_INET: u32 = 2;
pub const LINUX_AF_INET6: u32 = 10;

/// `AUDIT_ARCH_X86_64` (`EM_X86_64 | __AUDIT_ARCH_64BIT | __AUDIT_ARCH_LE`).
pub const AUDIT_ARCH_X86_64: u32 = 0xC000_003E;
/// `AUDIT_ARCH_AARCH64` (`EM_AARCH64 | __AUDIT_ARCH_64BIT | __AUDIT_ARCH_LE`).
pub const AUDIT_ARCH_AARCH64: u32 = 0xC000_00B7;

/// Linux `SYS_socket` syscall numbers.
pub const SYS_SOCKET_X86_64: u32 = 41;
pub const SYS_SOCKET_AARCH64: u32 = 198;

/// Returns the Landlock `handled_access_fs` bitmask supported for `abi_version`.
pub fn landlock_handled_fs_mask(abi_version: i32) -> u64 {
    if abi_version >= 3 {
        LANDLOCK_ACCESS_FS_V1_ALL | LANDLOCK_ACCESS_FS_TRUNCATE
    } else {
        LANDLOCK_ACCESS_FS_V1_ALL
    }
}

/// Returns the Landlock `allowed_access` mask for a path rule, respecting the kernel
/// constraint that file rules must not include directory-only access bits.
pub fn landlock_path_access_mask(is_dir: bool, writable: bool, abi_version: i32) -> u64 {
    let handled = landlock_handled_fs_mask(abi_version);
    let mut mask = LANDLOCK_ACCESS_FS_EXECUTE | LANDLOCK_ACCESS_FS_READ_FILE;
    if is_dir {
        mask |= LANDLOCK_ACCESS_FS_READ_DIR;
    }
    if writable {
        mask |= LANDLOCK_ACCESS_FS_WRITE_FILE;
        if abi_version >= 3 {
            mask |= LANDLOCK_ACCESS_FS_TRUNCATE;
        }
        if is_dir {
            mask |= LANDLOCK_ACCESS_FS_REMOVE_DIR
                | LANDLOCK_ACCESS_FS_REMOVE_FILE
                | LANDLOCK_ACCESS_FS_MAKE_CHAR
                | LANDLOCK_ACCESS_FS_MAKE_DIR
                | LANDLOCK_ACCESS_FS_MAKE_REG
                | LANDLOCK_ACCESS_FS_MAKE_SOCK
                | LANDLOCK_ACCESS_FS_MAKE_FIFO
                | LANDLOCK_ACCESS_FS_MAKE_BLOCK
                | LANDLOCK_ACCESS_FS_MAKE_SYM;
        }
    }
    mask & handled
}

/// Validates platform-independent invariants of a `CommandSpec` for Linux execution.
pub fn validate_linux_spec(spec: &CommandSpec) -> Result<(), SandboxError> {
    if spec.program.as_os_str().is_empty() {
        return Err(SandboxError::SetupFailed(
            "linux sandbox program path must not be empty".to_string(),
        ));
    }
    if spec.cwd.as_os_str().is_empty() {
        return Err(SandboxError::SetupFailed(
            "linux sandbox cwd must not be empty".to_string(),
        ));
    }
    if let NetworkMode::LoopbackProxy { port } = spec.network {
        if port == 0 {
            return Err(SandboxError::SetupFailed(
                "loopback proxy port must be non-zero".to_string(),
            ));
        }
    }
    Ok(())
}

/// Builds a classic `seccomp-bpf` filter program that denies IPv4/IPv6 socket creation
/// (`socket(AF_INET, ...)` and `socket(AF_INET6, ...)`) with `EPERM`, and denies any
/// syscall arriving with a mismatched `seccomp_data.arch` (preventing 32-bit compat bypass).
pub fn build_network_deny_bpf(audit_arch: u32, sys_socket: u32) -> [SockFilter; 10] {
    let deny_eperm = SECCOMP_RET_ERRNO | LINUX_EPERM;
    [
        // 0: load seccomp_data.arch (offset 4)
        SockFilter {
            code: BPF_LD | BPF_W | BPF_ABS,
            jt: 0,
            jf: 0,
            k: 4,
        },
        // 1: if arch == audit_arch goto 3; else goto 2 (deny)
        SockFilter {
            code: BPF_JMP | BPF_JEQ | BPF_K,
            jt: 1,
            jf: 0,
            k: audit_arch,
        },
        // 2: return EPERM on arch mismatch
        SockFilter {
            code: BPF_RET | BPF_K,
            jt: 0,
            jf: 0,
            k: deny_eperm,
        },
        // 3: load seccomp_data.nr (offset 0)
        SockFilter {
            code: BPF_LD | BPF_W | BPF_ABS,
            jt: 0,
            jf: 0,
            k: 0,
        },
        // 4: if nr == SYS_socket goto 5; else goto 9 (allow)
        SockFilter {
            code: BPF_JMP | BPF_JEQ | BPF_K,
            jt: 0,
            jf: 4,
            k: sys_socket,
        },
        // 5: load seccomp_data.args[0] (socket domain, offset 16 on LE)
        SockFilter {
            code: BPF_LD | BPF_W | BPF_ABS,
            jt: 0,
            jf: 0,
            k: 16,
        },
        // 6: if domain == AF_INET goto 8 (deny); else goto 7
        SockFilter {
            code: BPF_JMP | BPF_JEQ | BPF_K,
            jt: 1,
            jf: 0,
            k: LINUX_AF_INET,
        },
        // 7: if domain == AF_INET6 goto 8 (deny); else goto 9 (allow)
        SockFilter {
            code: BPF_JMP | BPF_JEQ | BPF_K,
            jt: 0,
            jf: 1,
            k: LINUX_AF_INET6,
        },
        // 8: return EPERM for AF_INET / AF_INET6
        SockFilter {
            code: BPF_RET | BPF_K,
            jt: 0,
            jf: 0,
            k: deny_eperm,
        },
        // 9: allow
        SockFilter {
            code: BPF_RET | BPF_K,
            jt: 0,
            jf: 0,
            k: SECCOMP_RET_ALLOW,
        },
    ]
}

// ---------------------------------------------------------------------------
// Live Linux implementation (`target_os = "linux"`)
// ---------------------------------------------------------------------------

#[cfg(target_os = "linux")]
mod linux_impl {
    use std::collections::BTreeMap;
    use std::ffi::CString;
    use std::os::unix::ffi::OsStrExt;
    use std::os::unix::process::ExitStatusExt;
    use std::path::{Path, PathBuf};
    use std::process::Stdio;
    use std::time::Duration;

    use async_trait::async_trait;
    use tokio::process::Command;
    use tokio::sync::watch;

    use super::{
        build_network_deny_bpf, landlock_handled_fs_mask, landlock_path_access_mask,
        validate_linux_spec, SockFilter, LANDLOCK_ACCESS_NET_BIND_TCP,
        LANDLOCK_ACCESS_NET_CONNECT_TCP,
    };
    use crate::types::{
        wait_for_kill, CommandSpec, NetworkMode, SandboxBackend, SandboxCapability, SandboxError,
        SandboxOutput,
    };

    // Unified Linux Landlock syscall numbers (Linux 5.13+, identical on x86_64 and aarch64).
    const SYS_LANDLOCK_CREATE_RULESET: libc::c_long = 444;
    const SYS_LANDLOCK_ADD_RULE: libc::c_long = 445;
    const SYS_LANDLOCK_RESTRICT_SELF: libc::c_long = 446;

    const LANDLOCK_CREATE_RULESET_VERSION: u32 = 1 << 0;
    const LANDLOCK_RULE_PATH_BENEATH: u32 = 1;
    const LANDLOCK_RULE_NET_PORT: u32 = 2;

    #[cfg(target_arch = "x86_64")]
    const TARGET_AUDIT_ARCH: Option<(u32, u32)> =
        Some((super::AUDIT_ARCH_X86_64, super::SYS_SOCKET_X86_64));
    #[cfg(target_arch = "aarch64")]
    const TARGET_AUDIT_ARCH: Option<(u32, u32)> =
        Some((super::AUDIT_ARCH_AARCH64, super::SYS_SOCKET_AARCH64));
    #[cfg(not(any(target_arch = "x86_64", target_arch = "aarch64")))]
    const TARGET_AUDIT_ARCH: Option<(u32, u32)> = None;

    #[repr(C)]
    struct LandlockRulesetAttrV1 {
        handled_access_fs: u64,
    }

    #[repr(C)]
    struct LandlockRulesetAttrV4 {
        handled_access_fs: u64,
        handled_access_net: u64,
    }

    // CRITICAL: Linux `<linux/landlock.h>` marks `landlock_path_beneath_attr` as packed (12 bytes).
    #[repr(C, packed)]
    struct LandlockPathBeneathAttr {
        allowed_access: u64,
        parent_fd: i32,
    }

    #[repr(C)]
    struct LandlockNetPortAttr {
        allowed_access: u64,
        port: u64,
    }

    #[repr(C)]
    struct SockFprog {
        len: u16,
        filter: *const SockFilter,
    }

    struct OwnedRawFd(i32);

    impl OwnedRawFd {
        fn raw(&self) -> i32 {
            self.0
        }
    }

    impl Drop for OwnedRawFd {
        fn drop(&mut self) {
            if self.0 >= 0 {
                unsafe {
                    let _ = libc::close(self.0);
                }
            }
        }
    }

    /// Probes the running Linux kernel for Landlock LSM ABI support.
    fn probe_landlock_abi() -> Result<i32, String> {
        let rc = unsafe {
            libc::syscall(
                SYS_LANDLOCK_CREATE_RULESET,
                std::ptr::null::<u8>(),
                0usize,
                LANDLOCK_CREATE_RULESET_VERSION,
            )
        };
        if rc >= 1 {
            Ok(rc as i32)
        } else {
            let err = std::io::Error::last_os_error();
            Err(format!("Linux Landlock LSM unavailable: {err}"))
        }
    }

    /// Minimal read-only system runtime paths needed to exec standard Linux binaries.
    const SYSTEM_READ_PATHS: &[&str] = &[
        "/usr",
        "/bin",
        "/sbin",
        "/lib",
        "/lib64",
        "/lib32",
        "/etc",
        "/dev/zero",
        "/dev/urandom",
        "/dev/random",
        "/proc/self",
    ];

    /// Minimal writable device paths (strictly `/dev/null`).
    const SYSTEM_WRITE_PATHS: &[&str] = &["/dev/null"];

    /// Native Linux OS sandbox backend powered by Landlock LSM + seccomp-bpf + process groups.
    #[derive(Debug, Default, Clone)]
    pub struct LinuxSandboxBackend;

    impl LinuxSandboxBackend {
        pub fn new() -> Self {
            Self
        }

        fn kill_process_group(pid: u32) {
            // Negative PID targets the entire process group created via setpgid(0, 0).
            unsafe {
                let _ = libc::kill(-(pid as libc::pid_t), libc::SIGKILL);
            }
        }

        fn add_path_rule(
            ruleset_fd: i32,
            path: &Path,
            writable: bool,
            abi_version: i32,
        ) -> Result<(), SandboxError> {
            let meta = std::fs::metadata(path).map_err(|e| {
                SandboxError::SetupFailed(format!(
                    "failed to stat landlock path {}: {e}",
                    path.display()
                ))
            })?;
            let is_dir = meta.is_dir();
            let allowed_access = landlock_path_access_mask(is_dir, writable, abi_version);

            let c_path = CString::new(path.as_os_str().as_bytes()).map_err(|_| {
                SandboxError::SetupFailed(format!(
                    "landlock path contains NUL byte: {}",
                    path.display()
                ))
            })?;

            let fd = unsafe { libc::open(c_path.as_ptr(), libc::O_PATH | libc::O_CLOEXEC) };
            if fd < 0 {
                let err = std::io::Error::last_os_error();
                return Err(SandboxError::SetupFailed(format!(
                    "failed to open O_PATH for {}: {err}",
                    path.display()
                )));
            }
            let _fd_guard = OwnedRawFd(fd);

            let attr = LandlockPathBeneathAttr {
                allowed_access,
                parent_fd: fd,
            };
            let rc = unsafe {
                libc::syscall(
                    SYS_LANDLOCK_ADD_RULE,
                    ruleset_fd,
                    LANDLOCK_RULE_PATH_BENEATH,
                    &attr as *const LandlockPathBeneathAttr,
                    0u32,
                )
            };
            if rc != 0 {
                let err = std::io::Error::last_os_error();
                return Err(SandboxError::SetupFailed(format!(
                    "landlock_add_rule failed for {} (is_dir={is_dir}, writable={writable}): {err}",
                    path.display()
                )));
            }
            Ok(())
        }

        fn build_landlock_ruleset(
            spec: &CommandSpec,
            abi_version: i32,
        ) -> Result<OwnedRawFd, SandboxError> {
            let handled_fs = landlock_handled_fs_mask(abi_version);
            let pin_loopback_port = match spec.network {
                NetworkMode::LoopbackProxy { port } if abi_version >= 4 => Some(port),
                _ => None,
            };

            let ruleset_fd = if pin_loopback_port.is_some() {
                let attr = LandlockRulesetAttrV4 {
                    handled_access_fs: handled_fs,
                    handled_access_net: LANDLOCK_ACCESS_NET_BIND_TCP
                        | LANDLOCK_ACCESS_NET_CONNECT_TCP,
                };
                unsafe {
                    libc::syscall(
                        SYS_LANDLOCK_CREATE_RULESET,
                        &attr as *const LandlockRulesetAttrV4,
                        std::mem::size_of::<LandlockRulesetAttrV4>(),
                        0u32,
                    )
                }
            } else {
                let attr = LandlockRulesetAttrV1 {
                    handled_access_fs: handled_fs,
                };
                unsafe {
                    libc::syscall(
                        SYS_LANDLOCK_CREATE_RULESET,
                        &attr as *const LandlockRulesetAttrV1,
                        std::mem::size_of::<LandlockRulesetAttrV1>(),
                        0u32,
                    )
                }
            };

            if ruleset_fd < 0 {
                let err = std::io::Error::last_os_error();
                return Err(SandboxError::SetupFailed(format!(
                    "landlock_create_ruleset failed: {err}"
                )));
            }
            let ruleset = OwnedRawFd(ruleset_fd as i32);

            // Collect deduplicated canonical paths -> writable flag (true overrides false).
            let mut rules: BTreeMap<PathBuf, bool> = BTreeMap::new();

            for sys_path in SYSTEM_READ_PATHS {
                let p = Path::new(sys_path);
                if p.exists() {
                    let canonical = std::fs::canonicalize(p).unwrap_or_else(|_| p.to_path_buf());
                    rules.entry(canonical).or_insert(false);
                }
            }
            for sys_write in SYSTEM_WRITE_PATHS {
                let p = Path::new(sys_write);
                if p.exists() {
                    let canonical = std::fs::canonicalize(p).unwrap_or_else(|_| p.to_path_buf());
                    rules.insert(canonical, true);
                }
            }

            // Always allow reading/executing the target program and reading cwd.
            let canonical_program =
                std::fs::canonicalize(&spec.program).unwrap_or_else(|_| spec.program.clone());
            rules.entry(canonical_program).or_insert(false);

            let canonical_cwd =
                std::fs::canonicalize(&spec.cwd).unwrap_or_else(|_| spec.cwd.clone());
            rules.entry(canonical_cwd).or_insert(false);

            for p in &spec.allowed_read_paths {
                let canonical = std::fs::canonicalize(p).unwrap_or_else(|_| p.clone());
                rules.entry(canonical).or_insert(false);
            }
            for p in &spec.allowed_write_paths {
                let canonical = std::fs::canonicalize(p).unwrap_or_else(|_| p.clone());
                rules.insert(canonical, true);
            }

            for (path, writable) in rules {
                Self::add_path_rule(ruleset.raw(), &path, writable, abi_version)?;
            }

            // On Landlock ABI >= 4 with LoopbackProxy, permit outbound TCP only to `port`.
            if let Some(port) = pin_loopback_port {
                let net_attr = LandlockNetPortAttr {
                    allowed_access: LANDLOCK_ACCESS_NET_CONNECT_TCP,
                    port: u64::from(port),
                };
                let rc = unsafe {
                    libc::syscall(
                        SYS_LANDLOCK_ADD_RULE,
                        ruleset.raw(),
                        LANDLOCK_RULE_NET_PORT,
                        &net_attr as *const LandlockNetPortAttr,
                        0u32,
                    )
                };
                if rc != 0 {
                    let err = std::io::Error::last_os_error();
                    return Err(SandboxError::SetupFailed(format!(
                        "landlock_add_rule (net port {port}) failed: {err}"
                    )));
                }
            }

            Ok(ruleset)
        }
    }

    #[async_trait]
    impl SandboxBackend for LinuxSandboxBackend {
        fn name(&self) -> &'static str {
            "linux-landlock-seccomp"
        }

        fn capability(&self) -> SandboxCapability {
            if TARGET_AUDIT_ARCH.is_none() {
                return SandboxCapability::Unavailable {
                    reason: format!(
                        "unsupported Linux CPU architecture for seccomp-bpf: {}",
                        std::env::consts::ARCH
                    ),
                };
            }
            match probe_landlock_abi() {
                Ok(_) => SandboxCapability::Enforced {
                    backend: self.name().to_string(),
                },
                Err(reason) => SandboxCapability::Unavailable { reason },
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

            let canonical_spec = spec.canonicalized()?;
            validate_linux_spec(&canonical_spec)?;

            let (audit_arch, sys_socket) = TARGET_AUDIT_ARCH.ok_or_else(|| {
                SandboxError::SetupFailed(format!(
                    "unsupported Linux CPU architecture for seccomp-bpf: {}",
                    std::env::consts::ARCH
                ))
            })?;

            let abi_version = probe_landlock_abi().map_err(SandboxError::SetupFailed)?;
            let ruleset = Self::build_landlock_ruleset(&canonical_spec, abi_version)?;
            let ruleset_fd = ruleset.raw();

            let bpf_filter = match canonical_spec.network {
                NetworkMode::Disabled => Some(build_network_deny_bpf(audit_arch, sys_socket)),
                NetworkMode::LoopbackProxy { .. } => None,
            };

            let mut cmd = Command::new(&canonical_spec.program);
            cmd.args(&canonical_spec.args)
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

            // SAFETY: pre_exec runs in the forked child before execve. Only async-signal-safe
            // syscalls (setpgid, prctl, syscall, close, getrlimit, fcntl) are invoked; all
            // Landlock rules and BPF instructions were built before fork().
            unsafe {
                cmd.pre_exec(move || {
                    if libc::setpgid(0, 0) != 0 {
                        return Err(std::io::Error::last_os_error());
                    }
                    // Ensure child dies if parent terminates unexpectedly.
                    let _ = libc::prctl(libc::PR_SET_PDEATHSIG, libc::SIGKILL, 0, 0, 0);

                    // Required by both Landlock and unprivileged seccomp-bpf.
                    if libc::prctl(libc::PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) != 0 {
                        return Err(std::io::Error::last_os_error());
                    }

                    // Enforce Landlock filesystem (and ABI v4 net) ruleset.
                    if libc::syscall(SYS_LANDLOCK_RESTRICT_SELF, ruleset_fd, 0u32) != 0 {
                        return Err(std::io::Error::last_os_error());
                    }
                    let _ = libc::close(ruleset_fd);

                    // Enforce seccomp-bpf network denial when NetworkMode::Disabled.
                    if let Some(ref filter) = bpf_filter {
                        let prog = SockFprog {
                            len: filter.len() as u16,
                            filter: filter.as_ptr(),
                        };
                        if libc::prctl(
                            libc::PR_SET_SECCOMP,
                            libc::SECCOMP_MODE_FILTER,
                            &prog as *const SockFprog,
                            0,
                            0,
                        ) != 0
                        {
                            return Err(std::io::Error::last_os_error());
                        }
                    }

                    // Scrub inherited non-stdio file descriptors atomically at execve.
                    let mut limit = libc::rlimit {
                        rlim_cur: 0,
                        rlim_max: 0,
                    };
                    let max_fd = if libc::getrlimit(libc::RLIMIT_NOFILE, &mut limit) == 0 {
                        limit.rlim_cur.min(4096) as i32
                    } else {
                        1024
                    };
                    for fd in 3..max_fd {
                        let _ = libc::fcntl(fd, libc::F_SETFD, libc::FD_CLOEXEC);
                    }
                    Ok(())
                });
            }

            let mut child = cmd.spawn().map_err(|e| {
                SandboxError::LaunchFailed(format!(
                    "failed to spawn Linux sandboxed process {}: {e}",
                    spec.program.display()
                ))
            })?;

            // Close the parent's copy of the ruleset FD immediately after fork/spawn.
            drop(ruleset);

            let pid = child.id().ok_or_else(|| {
                SandboxError::LaunchFailed(
                    "spawned Linux sandboxed process missing PID".to_string(),
                )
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

            enum Outcome {
                Exited(std::io::Result<std::process::ExitStatus>),
                TimedOut,
                Killed,
            }

            let outcome = tokio::select! {
                biased;
                _ = wait_for_kill(kill_rx) => {
                    Self::kill_process_group(pid);
                    let _ = child.wait().await;
                    Outcome::Killed
                }
                _ = timeout_fut => {
                    Self::kill_process_group(pid);
                    let _ = child.wait().await;
                    Outcome::TimedOut
                }
                status = child.wait() => Outcome::Exited(status),
            };

            match outcome {
                Outcome::Killed => {
                    crate::types::reap_output_task(stdout_task).await;
                    crate::types::reap_output_task(stderr_task).await;
                    Err(SandboxError::Killed)
                }
                Outcome::TimedOut => {
                    crate::types::reap_output_task(stdout_task).await;
                    crate::types::reap_output_task(stderr_task).await;
                    Err(SandboxError::Timeout)
                }
                Outcome::Exited(status_res) => {
                    let status = status_res?;
                    let stdout = stdout_task.await.unwrap_or_default();
                    let stderr = stderr_task.await.unwrap_or_default();
                    let exit_code = status
                        .code()
                        .unwrap_or_else(|| status.signal().map(|s| 128 + s).unwrap_or(-1));
                    Ok(SandboxOutput {
                        exit_code,
                        stdout,
                        stderr,
                        killed: false,
                        sandbox_backend: self.name().to_string(),
                    })
                }
            }
        }
    }
}

#[cfg(target_os = "linux")]
pub use linux_impl::LinuxSandboxBackend;

// ---------------------------------------------------------------------------
// Unit tests (cross-platform BPF & Landlock tests + live Linux sandbox tests)
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use std::path::PathBuf;

    use super::*;

    /// Tiny classic-BPF interpreter to verify jump offsets & return actions on all OSes.
    fn eval_bpf(prog: &[SockFilter], arch: u32, nr: u32, arg0: u32) -> u32 {
        let mut acc: u32 = 0;
        let mut pc: usize = 0;
        for _ in 0..64 {
            let insn = prog[pc];
            pc += 1;
            match insn.code {
                c if c == (BPF_LD | BPF_W | BPF_ABS) => {
                    acc = match insn.k {
                        0 => nr,
                        4 => arch,
                        16 => arg0,
                        other => panic!("unexpected seccomp_data offset: {other}"),
                    };
                }
                c if c == (BPF_JMP | BPF_JEQ | BPF_K) => {
                    if acc == insn.k {
                        pc += insn.jt as usize;
                    } else {
                        pc += insn.jf as usize;
                    }
                }
                c if c == (BPF_RET | BPF_K) => return insn.k,
                other => panic!("unexpected BPF opcode: {other:#x}"),
            }
        }
        panic!("BPF program did not terminate");
    }

    #[test]
    fn bpf_network_deny_blocks_ipv4_ipv6_and_arch_mismatch_allows_unix_and_other() {
        let prog = build_network_deny_bpf(AUDIT_ARCH_X86_64, SYS_SOCKET_X86_64);
        let deny = SECCOMP_RET_ERRNO | LINUX_EPERM;

        // AF_INET socket -> EPERM
        assert_eq!(
            eval_bpf(&prog, AUDIT_ARCH_X86_64, SYS_SOCKET_X86_64, LINUX_AF_INET),
            deny
        );
        // AF_INET6 socket -> EPERM
        assert_eq!(
            eval_bpf(&prog, AUDIT_ARCH_X86_64, SYS_SOCKET_X86_64, LINUX_AF_INET6),
            deny
        );
        // AF_UNIX (1) socket -> ALLOW
        assert_eq!(
            eval_bpf(&prog, AUDIT_ARCH_X86_64, SYS_SOCKET_X86_64, 1),
            SECCOMP_RET_ALLOW
        );
        // Non-socket syscall (e.g. read = 0) -> ALLOW
        assert_eq!(
            eval_bpf(&prog, AUDIT_ARCH_X86_64, 0, 0),
            SECCOMP_RET_ALLOW
        );
        // Wrong architecture (e.g. 32-bit compat) -> EPERM
        assert_eq!(eval_bpf(&prog, 0x4000_0003, 0, 0), deny);
    }

    #[test]
    fn landlock_path_masks_never_assign_dir_bits_to_files() {
        let dir_only = LANDLOCK_ACCESS_FS_READ_DIR
            | LANDLOCK_ACCESS_FS_REMOVE_DIR
            | LANDLOCK_ACCESS_FS_REMOVE_FILE
            | LANDLOCK_ACCESS_FS_MAKE_DIR
            | LANDLOCK_ACCESS_FS_MAKE_REG;

        let file_ro = landlock_path_access_mask(false, false, 3);
        let file_rw = landlock_path_access_mask(false, true, 3);
        assert_eq!(file_ro & dir_only, 0);
        assert_eq!(file_rw & dir_only, 0);
        assert_ne!(file_rw & LANDLOCK_ACCESS_FS_WRITE_FILE, 0);
        assert_ne!(file_rw & LANDLOCK_ACCESS_FS_TRUNCATE, 0);

        let dir_ro = landlock_path_access_mask(true, false, 1);
        assert_ne!(dir_ro & LANDLOCK_ACCESS_FS_READ_DIR, 0);
        assert_eq!(dir_ro & LANDLOCK_ACCESS_FS_WRITE_FILE, 0);
        assert_eq!(dir_ro & LANDLOCK_ACCESS_FS_TRUNCATE, 0);
    }

    #[test]
    fn validate_linux_spec_rejects_zero_loopback_port() {
        let spec = CommandSpec {
            program: PathBuf::from("/bin/echo"),
            args: vec![],
            cwd: PathBuf::from("/tmp"),
            allowed_read_paths: vec![],
            allowed_write_paths: vec![],
            env_allowlist: vec![],
            network: NetworkMode::LoopbackProxy { port: 0 },
            timeout_ms: 5_000,
        };
        assert!(matches!(
            validate_linux_spec(&spec),
            Err(SandboxError::SetupFailed(_))
        ));
    }

    #[cfg(target_os = "linux")]
    mod live_linux_tests {
        use std::time::{Duration, Instant};

        use tempfile::TempDir;

        use super::*;
        use crate::types::{KillHandle, SandboxBackend, SandboxCapability};

        #[tokio::test]
        async fn linux_sandbox_blocks_outbound_network() {
            let backend = LinuxSandboxBackend::new();
            assert!(
                matches!(backend.capability(), SandboxCapability::Enforced { .. }),
                "expected Linux Landlock+seccomp sandbox to be enforced: {:?}",
                backend.capability()
            );

            let workspace = TempDir::new().unwrap();
            let kill = KillHandle::new();
            let spec = CommandSpec {
                program: PathBuf::from("/usr/bin/curl"),
                args: vec![
                    "-sS".into(),
                    "--max-time".into(),
                    "3".into(),
                    "http://1.1.1.1".into(),
                ],
                cwd: workspace.path().to_path_buf(),
                allowed_read_paths: vec![workspace.path().to_path_buf()],
                allowed_write_paths: vec![],
                env_allowlist: vec![],
                network: NetworkMode::Disabled,
                timeout_ms: 10_000,
            };

            let out = backend.run(&spec, kill.subscribe()).await.unwrap();
            assert_ne!(
                out.exit_code, 0,
                "expected curl to fail under seccomp-bpf network denial, stdout={:?}",
                String::from_utf8_lossy(&out.stdout)
            );
        }

        #[tokio::test]
        async fn linux_sandbox_blocks_outside_read_and_unauthorized_write() {
            let backend = LinuxSandboxBackend::new();
            let allowed_dir = TempDir::new().unwrap();
            let secret_dir = TempDir::new().unwrap();
            let secret_file = secret_dir.path().join("secret.txt");
            std::fs::write(&secret_file, "TOP_SECRET_LINUX").unwrap();
            let forbidden_write = allowed_dir.path().join("pwned.txt");
            let kill = KillHandle::new();

            let read_spec = CommandSpec {
                program: PathBuf::from("/bin/cat"),
                args: vec![secret_file.to_string_lossy().into_owned()],
                cwd: allowed_dir.path().to_path_buf(),
                allowed_read_paths: vec![allowed_dir.path().to_path_buf()],
                allowed_write_paths: vec![],
                env_allowlist: vec![],
                network: NetworkMode::Disabled,
                timeout_ms: 10_000,
            };
            let read_out = backend.run(&read_spec, kill.subscribe()).await.unwrap();
            assert_ne!(read_out.exit_code, 0);
            assert!(!String::from_utf8_lossy(&read_out.stdout).contains("TOP_SECRET_LINUX"));

            let write_spec = CommandSpec {
                program: PathBuf::from("/bin/sh"),
                args: vec![
                    "-c".into(),
                    format!("echo hacked > '{}'", forbidden_write.display()),
                ],
                cwd: allowed_dir.path().to_path_buf(),
                allowed_read_paths: vec![allowed_dir.path().to_path_buf()],
                allowed_write_paths: vec![],
                env_allowlist: vec![],
                network: NetworkMode::Disabled,
                timeout_ms: 10_000,
            };
            let write_out = backend.run(&write_spec, kill.subscribe()).await.unwrap();
            assert_ne!(write_out.exit_code, 0);
            assert!(!forbidden_write.exists());
        }

        #[tokio::test]
        async fn linux_sandbox_kill_handle_terminates_process_tree() {
            let backend = LinuxSandboxBackend::new();
            let workspace = TempDir::new().unwrap();
            let kill = KillHandle::new();
            let spec = CommandSpec {
                program: PathBuf::from("/bin/sh"),
                args: vec!["-c".into(), "sleep 60 & sleep 60".into()],
                cwd: workspace.path().to_path_buf(),
                allowed_read_paths: vec![workspace.path().to_path_buf()],
                allowed_write_paths: vec![],
                env_allowlist: vec![],
                network: NetworkMode::Disabled,
                timeout_ms: 60_000,
            };

            let kill_clone = kill.clone();
            tokio::spawn(async move {
                tokio::time::sleep(Duration::from_millis(250)).await;
                kill_clone.kill();
            });

            let start = Instant::now();
            let res = backend.run(&spec, kill.subscribe()).await;
            assert!(matches!(res, Err(SandboxError::Killed)));
            assert!(start.elapsed() < Duration::from_secs(5));
        }
    }
}
