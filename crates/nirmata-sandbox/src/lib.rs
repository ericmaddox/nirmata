//! First-class cross-platform OS sandbox backends (macOS Seatbelt, Windows AppContainer + Job Objects, and Linux Landlock + seccomp-bpf).
//!
//! All backends enforce a fail-closed contract: if OS sandbox setup or wrapper launch fails,
//! execution is refused with `SandboxError::SetupFailed` or `SandboxError::LaunchFailed`
//! and NEVER falls back to unsandboxed `std::process::Command`.

pub mod linux;
pub mod seatbelt;
pub mod types;
pub mod windows;

#[cfg(target_os = "linux")]
pub use linux::LinuxSandboxBackend;
pub use linux::{
    build_network_deny_bpf, landlock_handled_fs_mask, landlock_path_access_mask,
    validate_linux_spec, SockFilter,
};
pub use seatbelt::{generate_seatbelt_profile, validate_seatbelt_path};
#[cfg(target_os = "macos")]
pub use seatbelt::SeatbeltBackend;
pub use types::{
    CommandSpec, FailingTestBackend, KillHandle, NetworkMode, SandboxBackend, SandboxCapability,
    SandboxError, SandboxOutput, UnavailableBackend,
};
#[cfg(windows)]
pub use windows::WindowsSandboxBackend;

/// Returns the default OS sandbox backend for the current target platform.
///
/// - macOS: [`SeatbeltBackend`] (`/usr/bin/sandbox-exec`)
/// - Windows: [`WindowsSandboxBackend`] (AppContainer + Job Objects + handle hygiene)
/// - Linux: [`LinuxSandboxBackend`] (Landlock LSM + seccomp-bpf + process groups)
/// - Other platforms: [`UnavailableBackend`] (fail-closed, refuses execution)
pub fn default_backend() -> Box<dyn SandboxBackend> {
    #[cfg(target_os = "macos")]
    {
        Box::new(SeatbeltBackend::new())
    }
    #[cfg(windows)]
    {
        Box::new(WindowsSandboxBackend::new())
    }
    #[cfg(target_os = "linux")]
    {
        Box::new(LinuxSandboxBackend::new())
    }
    #[cfg(not(any(target_os = "macos", target_os = "linux", windows)))]
    {
        Box::new(UnavailableBackend::default())
    }
}
