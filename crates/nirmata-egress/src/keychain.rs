//! OS keychain persistence for [`crate::SecretVault`] so bots never touch secret material.
//!
//! - **macOS**: stores generic passwords via `/usr/bin/security` under service `"nirmata-egress-vault"`.
//! - **Windows**: stores generic credentials via `CredWriteW` / `CredReadW` / `CredDeleteW`
//!   under target name `"nirmata-egress-vault:<key>"`.
//! - **Offline / CI**: [`InMemoryKeychain`] provides an in-memory [`KeychainStore`] with
//!   redacted `Debug` output and zeroize-on-drop semantics.

use std::collections::HashMap;
use std::fmt;
use std::sync::atomic::{compiler_fence, Ordering};
use std::sync::RwLock;

use crate::error::EgressError;

/// Service / target prefix used by [`OsKeychain`] when storing credentials in the OS keychain.
pub const KEYCHAIN_SERVICE: &str = "nirmata-egress-vault";

/// Zeroizes a UTF-8 string slice's buffer in place before deallocation.
fn zeroize_string(secret: &mut str) {
    // SAFETY: Writing 0x00 bytes to a UTF-8 `str` buffer produces valid UTF-8 (NUL bytes).
    let bytes = unsafe { secret.as_bytes_mut() };
    for byte in bytes.iter_mut() {
        unsafe {
            std::ptr::write_volatile(byte, 0);
        }
    }
    compiler_fence(Ordering::SeqCst);
}

/// Validates a keychain secret key (fail-closed against empty, whitespace-only, or NUL bytes).
fn validate_key(key: &str) -> Result<&str, EgressError> {
    let trimmed = key.trim();
    if trimmed.is_empty() {
        return Err(EgressError::Keychain(
            "keychain secret key must not be empty".to_string(),
        ));
    }
    if key.bytes().any(|b| b == 0) {
        return Err(EgressError::Keychain(
            "keychain secret key must not contain NUL bytes".to_string(),
        ));
    }
    Ok(trimmed)
}

/// Abstract secret store backing [`crate::SecretVault::load_from_keychain`].
///
/// Implementations must be thread-safe (`Send + Sync`) and must never log secret values.
pub trait KeychainStore: Send + Sync {
    /// Persists `value` under `key`, replacing any existing entry.
    fn set_secret(&self, key: &str, value: &str) -> Result<(), EgressError>;

    /// Retrieves the secret stored under `key`, returning `Ok(None)` if no entry exists.
    fn get_secret(&self, key: &str) -> Result<Option<String>, EgressError>;

    /// Deletes the secret stored under `key` (idempotent if the entry does not exist).
    fn delete_secret(&self, key: &str) -> Result<(), EgressError>;
}

/// In-memory [`KeychainStore`] for offline and headless CI tests.
///
/// Secret values are never printed in `Debug` output and are zeroized on removal or drop.
#[derive(Default)]
pub struct InMemoryKeychain {
    entries: RwLock<HashMap<String, String>>,
}

impl InMemoryKeychain {
    /// Creates an empty [`InMemoryKeychain`].
    #[must_use]
    pub fn new() -> Self {
        Self {
            entries: RwLock::new(HashMap::new()),
        }
    }
}

impl fmt::Debug for InMemoryKeychain {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let mut keys: Vec<String> = self
            .entries
            .read()
            .map(|guard| guard.keys().cloned().collect())
            .unwrap_or_default();
        keys.sort();
        f.debug_struct("InMemoryKeychain")
            .field("secret_count", &keys.len())
            .field("keys", &keys)
            .finish()
    }
}

impl Drop for InMemoryKeychain {
    fn drop(&mut self) {
        if let Ok(entries) = self.entries.get_mut() {
            for value in entries.values_mut() {
                zeroize_string(value);
            }
            entries.clear();
        }
    }
}

impl KeychainStore for InMemoryKeychain {
    fn set_secret(&self, key: &str, value: &str) -> Result<(), EgressError> {
        let key = validate_key(key)?;
        if value.is_empty() {
            return Err(EgressError::Keychain(
                "keychain secret value must not be empty".to_string(),
            ));
        }
        let mut guard = self
            .entries
            .write()
            .map_err(|_| EgressError::Keychain("in-memory keychain lock poisoned".to_string()))?;
        if let Some(mut previous) = guard.insert(key.to_string(), value.to_string()) {
            zeroize_string(&mut previous);
        }
        Ok(())
    }

    fn get_secret(&self, key: &str) -> Result<Option<String>, EgressError> {
        let key = validate_key(key)?;
        let guard = self
            .entries
            .read()
            .map_err(|_| EgressError::Keychain("in-memory keychain lock poisoned".to_string()))?;
        Ok(guard.get(key).cloned())
    }

    fn delete_secret(&self, key: &str) -> Result<(), EgressError> {
        let key = validate_key(key)?;
        let mut guard = self
            .entries
            .write()
            .map_err(|_| EgressError::Keychain("in-memory keychain lock poisoned".to_string()))?;
        if let Some(mut previous) = guard.remove(key) {
            zeroize_string(&mut previous);
        }
        Ok(())
    }
}

/// Platform-native OS keychain store backed by macOS Keychain (`/usr/bin/security`) or
/// Windows Credential Manager (`CredWriteW` / `CredReadW` / `CredDeleteW`).
#[derive(Debug, Default, Clone, Copy)]
pub struct OsKeychain;

impl OsKeychain {
    /// Creates a new [`OsKeychain`] handle.
    #[must_use]
    pub const fn new() -> Self {
        Self
    }

    /// Formats the Windows Credential Manager target name (`nirmata-egress-vault:<key>`).
    #[must_use]
    pub fn windows_target_name(key: &str) -> String {
        format!("{KEYCHAIN_SERVICE}:{key}")
    }
}

#[cfg(target_os = "macos")]
impl KeychainStore for OsKeychain {
    fn set_secret(&self, key: &str, value: &str) -> Result<(), EgressError> {
        use std::process::{Command, Stdio};

        let key = validate_key(key)?;
        if value.is_empty() {
            return Err(EgressError::Keychain(
                "keychain secret value must not be empty".to_string(),
            ));
        }

        let output = Command::new("/usr/bin/security")
            .args([
                "add-generic-password",
                "-U",
                "-s",
                KEYCHAIN_SERVICE,
                "-a",
                key,
                "-w",
                value,
            ])
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::piped())
            .output()
            .map_err(|err| {
                EgressError::Keychain(format!("failed to invoke /usr/bin/security: {err}"))
            })?;

        if !output.status.success() {
            let code = output.status.code().unwrap_or(-1);
            return Err(EgressError::Keychain(format!(
                "macOS keychain add-generic-password failed with exit code {code}"
            )));
        }

        Ok(())
    }

    fn get_secret(&self, key: &str) -> Result<Option<String>, EgressError> {
        use std::process::{Command, Stdio};

        let key = validate_key(key)?;
        let output = Command::new("/usr/bin/security")
            .args([
                "find-generic-password",
                "-s",
                KEYCHAIN_SERVICE,
                "-a",
                key,
                "-w",
            ])
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .output()
            .map_err(|err| {
                EgressError::Keychain(format!("failed to invoke /usr/bin/security: {err}"))
            })?;

        if !output.status.success() {
            // 44 == errSecItemNotFound on macOS Security framework.
            if output.status.code() == Some(44) {
                return Ok(None);
            }
            let code = output.status.code().unwrap_or(-1);
            return Err(EgressError::Keychain(format!(
                "macOS keychain find-generic-password failed with exit code {code}"
            )));
        }

        let mut raw = String::from_utf8(output.stdout).map_err(|_| {
            EgressError::Keychain("macOS keychain returned non-UTF-8 secret".to_string())
        })?;
        while raw.ends_with('\n') || raw.ends_with('\r') {
            raw.pop();
        }
        Ok(Some(raw))
    }

    fn delete_secret(&self, key: &str) -> Result<(), EgressError> {
        use std::process::{Command, Stdio};

        let key = validate_key(key)?;
        let output = Command::new("/usr/bin/security")
            .args([
                "delete-generic-password",
                "-s",
                KEYCHAIN_SERVICE,
                "-a",
                key,
            ])
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::piped())
            .output()
            .map_err(|err| {
                EgressError::Keychain(format!("failed to invoke /usr/bin/security: {err}"))
            })?;

        if !output.status.success() {
            if output.status.code() == Some(44) {
                return Ok(());
            }
            let code = output.status.code().unwrap_or(-1);
            return Err(EgressError::Keychain(format!(
                "macOS keychain delete-generic-password failed with exit code {code}"
            )));
        }

        Ok(())
    }
}

#[cfg(windows)]
mod win_cred {
    use std::ffi::c_void;
    use std::ptr;
    use std::sync::atomic::{compiler_fence, Ordering};

    use windows_sys::Win32::Foundation::{GetLastError, ERROR_NOT_FOUND, FILETIME};
    use windows_sys::Win32::Security::Credentials::{
        CredDeleteW, CredFree, CredReadW, CredWriteW, CREDENTIALW, CRED_PERSIST_LOCAL_MACHINE,
        CRED_TYPE_GENERIC,
    };

    use super::{validate_key, KeychainStore, OsKeychain};
    use crate::error::EgressError;

    /// Encodes a Rust string as a NUL-terminated UTF-16 buffer for Win32 wide-string APIs.
    fn to_wide_null(s: &str) -> Vec<u16> {
        s.encode_utf16().chain(std::iter::once(0)).collect()
    }

    /// RAII guard ensuring `CredFree` is always invoked on pointers returned by `CredReadW`.
    struct CredGuard(*mut CREDENTIALW);

    impl Drop for CredGuard {
        fn drop(&mut self) {
            if !self.0.is_null() {
                unsafe {
                    CredFree(self.0 as *const c_void);
                }
            }
        }
    }

    impl KeychainStore for OsKeychain {
        fn set_secret(&self, key: &str, value: &str) -> Result<(), EgressError> {
            let key = validate_key(key)?;
            if value.is_empty() {
                return Err(EgressError::Keychain(
                    "keychain secret value must not be empty".to_string(),
                ));
            }

            let target = Self::windows_target_name(key);
            let mut target_wide = to_wide_null(&target);
            let mut blob = value.as_bytes().to_vec();
            let blob_len = u32::try_from(blob.len()).map_err(|_| {
                EgressError::Keychain("keychain secret exceeds maximum blob size".to_string())
            })?;

            let cred = CREDENTIALW {
                Flags: 0,
                Type: CRED_TYPE_GENERIC,
                TargetName: target_wide.as_mut_ptr(),
                Comment: ptr::null_mut(),
                LastWritten: FILETIME {
                    dwLowDateTime: 0,
                    dwHighDateTime: 0,
                },
                CredentialBlobSize: blob_len,
                CredentialBlob: blob.as_mut_ptr(),
                Persist: CRED_PERSIST_LOCAL_MACHINE,
                AttributeCount: 0,
                Attributes: ptr::null_mut(),
                TargetAlias: ptr::null_mut(),
                UserName: ptr::null_mut(),
            };

            let ok = unsafe { CredWriteW(&cred, 0) };

            // Zeroize temporary secret copy before returning.
            for byte in &mut blob {
                unsafe {
                    std::ptr::write_volatile(byte, 0);
                }
            }
            compiler_fence(Ordering::SeqCst);

            if ok == 0 {
                let err = unsafe { GetLastError() };
                return Err(EgressError::Keychain(format!(
                    "Windows CredWriteW failed with Win32 error {err}"
                )));
            }

            Ok(())
        }

        fn get_secret(&self, key: &str) -> Result<Option<String>, EgressError> {
            let key = validate_key(key)?;
            let target = Self::windows_target_name(key);
            let target_wide = to_wide_null(&target);

            let mut cred_ptr: *mut CREDENTIALW = ptr::null_mut();
            let ok = unsafe { CredReadW(target_wide.as_ptr(), CRED_TYPE_GENERIC, 0, &mut cred_ptr) };

            if ok == 0 {
                let err = unsafe { GetLastError() };
                if err == ERROR_NOT_FOUND {
                    return Ok(None);
                }
                return Err(EgressError::Keychain(format!(
                    "Windows CredReadW failed with Win32 error {err}"
                )));
            }

            let _guard = CredGuard(cred_ptr);
            let cred = unsafe { &*cred_ptr };
            if cred.CredentialBlob.is_null() || cred.CredentialBlobSize == 0 {
                return Ok(Some(String::new()));
            }

            let slice = unsafe {
                std::slice::from_raw_parts(cred.CredentialBlob, cred.CredentialBlobSize as usize)
            };
            let secret = String::from_utf8(slice.to_vec()).map_err(|_| {
                EgressError::Keychain("Windows credential blob is not valid UTF-8".to_string())
            })?;
            Ok(Some(secret))
        }

        fn delete_secret(&self, key: &str) -> Result<(), EgressError> {
            let key = validate_key(key)?;
            let target = Self::windows_target_name(key);
            let target_wide = to_wide_null(&target);

            let ok = unsafe { CredDeleteW(target_wide.as_ptr(), CRED_TYPE_GENERIC, 0) };
            if ok == 0 {
                let err = unsafe { GetLastError() };
                if err == ERROR_NOT_FOUND {
                    return Ok(());
                }
                return Err(EgressError::Keychain(format!(
                    "Windows CredDeleteW failed with Win32 error {err}"
                )));
            }

            Ok(())
        }
    }
}

#[cfg(not(any(target_os = "macos", windows)))]
impl KeychainStore for OsKeychain {
    fn set_secret(&self, _key: &str, _value: &str) -> Result<(), EgressError> {
        Err(EgressError::Keychain(
            "OS keychain is unsupported on this platform".to_string(),
        ))
    }

    fn get_secret(&self, _key: &str) -> Result<Option<String>, EgressError> {
        Err(EgressError::Keychain(
            "OS keychain is unsupported on this platform".to_string(),
        ))
    }

    fn delete_secret(&self, _key: &str) -> Result<(), EgressError> {
        Err(EgressError::Keychain(
            "OS keychain is unsupported on this platform".to_string(),
        ))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn in_memory_keychain_crud_and_overwrite() {
        let store = InMemoryKeychain::new();

        assert_eq!(store.get_secret("github_token").unwrap(), None);

        store.set_secret("github_token", "ghp_initial_123").unwrap();
        assert_eq!(
            store.get_secret("github_token").unwrap().as_deref(),
            Some("ghp_initial_123")
        );

        // Overwrite existing secret
        store.set_secret("github_token", "ghp_rotated_456").unwrap();
        assert_eq!(
            store.get_secret("github_token").unwrap().as_deref(),
            Some("ghp_rotated_456")
        );

        // Delete is idempotent
        store.delete_secret("github_token").unwrap();
        assert_eq!(store.get_secret("github_token").unwrap(), None);
        store.delete_secret("github_token").unwrap();
    }

    #[test]
    fn in_memory_keychain_rejects_empty_or_nul_keys_and_empty_values() {
        let store = InMemoryKeychain::new();

        assert!(store.set_secret("", "val").is_err());
        assert!(store.set_secret("   ", "val").is_err());
        assert!(store.set_secret("bad\0key", "val").is_err());
        assert!(store.set_secret("valid_key", "").is_err());
        assert!(store.get_secret("").is_err());
        assert!(store.delete_secret("bad\0key").is_err());
    }

    #[test]
    fn in_memory_keychain_debug_never_leaks_secrets() {
        let store = InMemoryKeychain::new();
        let secret_val = "sk-keychain-never-leak-99999";
        store.set_secret("openai_key", secret_val).unwrap();

        let debug = format!("{store:?}");
        assert!(!debug.contains(secret_val));
        assert!(debug.contains("openai_key"));
        assert!(debug.contains("secret_count: 1"));
    }

    #[test]
    fn os_keychain_formats_windows_target_name() {
        assert_eq!(
            OsKeychain::windows_target_name("github_token"),
            "nirmata-egress-vault:github_token"
        );
    }
}
