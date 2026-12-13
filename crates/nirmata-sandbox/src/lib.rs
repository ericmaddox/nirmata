//! First-class cross-platform OS sandbox backends (macOS Seatbelt & Windows AppContainer + Job Objects).
//!
//! All backends enforce a fail-closed contract: if OS sandbox setup or wrapper launch fails,
//! execution is refused with `SandboxError::SetupFailed` or `SandboxError::LaunchFailed`
//! and NEVER falls back to unsandboxed `std::process::Command`.

pub mod seatbelt;
pub mod types;
pub mod windows;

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
    #[cfg(not(any(target_os = "macos", windows)))]
    {
        Box::new(UnavailableBackend::default())
    }
}
