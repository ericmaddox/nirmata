//! Host-scoped secret vault with redacted debug output and zeroize-on-drop.
//!
//! Bots never receive direct read access to [`SecretVault`]. Only the local egress proxy
//! (or [`crate::EgressClient`]) queries [`SecretVault::headers_for_host`] when forwarding
//! an already-allowlisted outbound request.

use std::collections::HashMap;
use std::fmt;
use std::sync::atomic::{compiler_fence, Ordering};

use reqwest::header::{HeaderName, HeaderValue};

use crate::allowlist::{normalize_host, validate_host_only};
use crate::error::EgressError;
use crate::keychain::KeychainStore;

/// Redaction placeholder used in `Debug` output so secret values are never leaked to logs.
const REDACTED_DEBUG: &str = "[REDACTED]";

/// A single host-scoped secret injection rule.
#[derive(Clone, PartialEq, Eq)]
pub struct SecretRule {
    /// HTTP header name to inject (e.g., `Authorization`, `X-API-Key`).
    pub header_name: String,
    /// Secret header value (zeroized on drop and hidden in `Debug`).
    pub value: String,
    /// Exact hosts permitted to receive this secret header (case-insensitive, no wildcards).
    pub allowed_hosts: Vec<String>,
}

impl SecretRule {
    /// Constructs a new `SecretRule`.
    #[must_use]
    pub fn new(
        header_name: impl Into<String>,
        value: impl Into<String>,
        allowed_hosts: Vec<String>,
    ) -> Self {
        Self {
            header_name: header_name.into(),
            value: value.into(),
            allowed_hosts,
        }
    }
}

impl fmt::Debug for SecretRule {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SecretRule")
            .field("header_name", &self.header_name)
            .field("value", &REDACTED_DEBUG)
            .field("allowed_hosts", &self.allowed_hosts)
            .finish()
    }
}

impl Drop for SecretRule {
    fn drop(&mut self) {
        // Zeroize the backing memory of the secret string before deallocation.
        // SAFETY: Writing 0x00 bytes to a UTF-8 `String`'s buffer produces valid UTF-8 (NUL bytes),
        // and the string is immediately dropped afterwards.
        let bytes = unsafe { self.value.as_bytes_mut() };
        for byte in bytes.iter_mut() {
            unsafe {
                std::ptr::write_volatile(byte, 0);
            }
        }
        compiler_fence(Ordering::SeqCst);
    }
}

/// Vault storing named, host-scoped secrets for outbound egress header injection.
///
/// Secret values are never printed in `Debug` output and are zeroized when dropped.
#[derive(Clone, Default)]
pub struct SecretVault {
    secrets: HashMap<String, SecretRule>,
}

impl fmt::Debug for SecretVault {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let mut names: Vec<&String> = self.secrets.keys().collect();
        names.sort();
        f.debug_struct("SecretVault")
            .field("secret_count", &self.secrets.len())
            .field("secret_names", &names)
            .finish()
    }
}

impl SecretVault {
    /// Creates an empty `SecretVault`.
    #[must_use]
    pub fn new() -> Self {
        Self {
            secrets: HashMap::new(),
        }
    }

    /// Inserts a validated named secret rule into the vault.
    ///
    /// Rejects empty secret names, invalid HTTP header names/values, empty `allowed_hosts`,
    /// or malformed/wildcard host entries.
    pub fn insert(
        &mut self,
        name: impl Into<String>,
        mut rule: SecretRule,
    ) -> Result<(), EgressError> {
        let name = name.into();
        if name.trim().is_empty() {
            return Err(EgressError::InvalidSecretRule(
                "secret name must not be empty".to_string(),
            ));
        }

        if rule.header_name.trim().is_empty()
            || HeaderName::from_bytes(rule.header_name.as_bytes()).is_err()
        {
            return Err(EgressError::InvalidSecretRule(format!(
                "secret '{name}' has invalid HTTP header name '{}'",
                rule.header_name
            )));
        }

        if rule.value.is_empty() || HeaderValue::from_str(&rule.value).is_err() {
            return Err(EgressError::InvalidSecretRule(format!(
                "secret '{name}' has empty or invalid HTTP header value"
            )));
        }

        if rule.allowed_hosts.is_empty() {
            return Err(EgressError::InvalidSecretRule(format!(
                "secret '{name}' must specify at least one allowed host"
            )));
        }

        let mut normalized_hosts = Vec::with_capacity(rule.allowed_hosts.len());
        for raw_host in &rule.allowed_hosts {
            let normalized = validate_host_only(raw_host).map_err(|err| {
                EgressError::InvalidSecretRule(format!(
                    "secret '{name}' has invalid allowed host '{raw_host}': {err}"
                ))
            })?;
            normalized_hosts.push(normalized);
        }
        rule.allowed_hosts = normalized_hosts;

        self.secrets.insert(name, rule);
        Ok(())
    }

    /// Removes a named secret from the vault, returning it if present.
    pub fn remove(&mut self, name: &str) -> Option<SecretRule> {
        self.secrets.remove(name)
    }

    /// Returns the number of secrets stored in the vault.
    #[must_use]
    pub fn len(&self) -> usize {
        self.secrets.len()
    }

    /// Returns `true` if the vault contains no secrets.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.secrets.is_empty()
    }

    /// Returns all `(header_name, value)` pairs authorized for exact `host`.
    ///
    /// Performs exact case-insensitive host matching. Never injects a secret on a
    /// subdomain, parent domain, or unrelated host.
    #[must_use]
    pub fn headers_for_host(&self, host: &str) -> Vec<(String, String)> {
        let Some(normalized) = normalize_host(host) else {
            return Vec::new();
        };

        let mut matched: Vec<(&String, &SecretRule)> = self
            .secrets
            .iter()
            .filter(|(_, rule)| rule.allowed_hosts.iter().any(|h| h == &normalized))
            .collect();

        // Deterministic ordering by secret name.
        matched.sort_by_key(|(a, _)| *a);

        matched
            .into_iter()
            .map(|(_, rule)| (rule.header_name.clone(), rule.value.clone()))
            .collect()
    }

    /// Returns references to all secret values stored in the vault so the daemon and tape
    /// can redact any accidentally echoed secrets.
    #[must_use]
    pub fn all_secret_values(&self) -> Vec<&str> {
        let mut entries: Vec<(&String, &str)> = self
            .secrets
            .iter()
            .map(|(name, rule)| (name, rule.value.as_str()))
            .collect();
        entries.sort_by_key(|(a, _)| *a);
        entries.into_iter().map(|(_, val)| val).collect()
    }

    /// Loads a secret stored under `name` from `store` into this vault with the given
    /// `header_name` and exact `allowed_hosts`, without exposing secret material to bots.
    ///
    /// Returns `Ok(true)` if the secret was found in `store` and inserted into the vault,
    /// or `Ok(false)` if no secret was stored under `name`.
    pub fn load_from_keychain(
        &mut self,
        store: &dyn KeychainStore,
        name: &str,
        header_name: &str,
        allowed_hosts: Vec<String>,
    ) -> Result<bool, EgressError> {
        let Some(value) = store.get_secret(name)? else {
            return Ok(false);
        };
        let rule = SecretRule::new(header_name, value, allowed_hosts);
        self.insert(name, rule)?;
        Ok(true)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn headers_for_host_matches_exact_host_only() {
        let mut vault = SecretVault::new();
        vault
            .insert(
                "github_token",
                SecretRule::new(
                    "Authorization",
                    "Bearer ghp_supersecret123",
                    vec!["API.GitHub.com".to_string()],
                ),
            )
            .unwrap();

        let matched = vault.headers_for_host("api.github.com");
        assert_eq!(
            matched,
            vec![(
                "Authorization".to_string(),
                "Bearer ghp_supersecret123".to_string()
            )]
        );

        let matched_upper = vault.headers_for_host("API.GITHUB.COM");
        assert_eq!(matched_upper.len(), 1);

        // Must NEVER match other hosts, subdomains, or parent domains
        assert!(vault.headers_for_host("github.com").is_empty());
        assert!(vault.headers_for_host("evil.api.github.com").is_empty());
        assert!(vault.headers_for_host("example.com").is_empty());
        assert!(vault.headers_for_host("").is_empty());
    }

    #[test]
    fn debug_impls_never_leak_secret_values() {
        let secret_val = "sk-live-do-not-leak-987654321";
        let rule = SecretRule::new(
            "X-Api-Key",
            secret_val,
            vec!["api.example.com".to_string()],
        );
        let rule_debug = format!("{rule:?}");
        assert!(!rule_debug.contains(secret_val));
        assert!(rule_debug.contains("[REDACTED]"));

        let mut vault = SecretVault::new();
        vault.insert("example_key", rule).unwrap();
        let vault_debug = format!("{vault:?}");
        assert!(!vault_debug.contains(secret_val));
        assert!(vault_debug.contains("example_key"));
    }

    #[test]
    fn all_secret_values_returns_all_values_for_redaction() {
        let mut vault = SecretVault::new();
        vault
            .insert(
                "b_secret",
                SecretRule::new("X-B", "val-b-secret", vec!["b.example.com".to_string()]),
            )
            .unwrap();
        vault
            .insert(
                "a_secret",
                SecretRule::new("X-A", "val-a-secret", vec!["a.example.com".to_string()]),
            )
            .unwrap();

        let vals = vault.all_secret_values();
        assert_eq!(vals, vec!["val-a-secret", "val-b-secret"]);

        // Works seamlessly with nirmata_core::redact_secrets
        let (redacted_val, redacted_fields) = nirmata_core::redact_secrets(
            serde_json::json!({"output": "leaked val-a-secret and val-b-secret"}),
            &vals,
        );
        let serialized = redacted_val.to_string();
        assert!(!serialized.contains("val-a-secret"));
        assert!(!serialized.contains("val-b-secret"));
        assert!(!redacted_fields.is_empty());
    }

    #[test]
    fn rejects_invalid_secret_rules() {
        let mut vault = SecretVault::new();

        // Empty name
        assert!(vault
            .insert(
                " ",
                SecretRule::new("X-Key", "val", vec!["example.com".to_string()])
            )
            .is_err());

        // Wildcard allowed host
        assert!(vault
            .insert(
                "k1",
                SecretRule::new("X-Key", "val", vec!["*.example.com".to_string()])
            )
            .is_err());

        // Empty allowed_hosts
        assert!(vault
            .insert("k2", SecretRule::new("X-Key", "val", vec![]))
            .is_err());

        // CRLF injection in header value
        assert!(vault
            .insert(
                "k3",
                SecretRule::new(
                    "X-Key",
                    "val\r\nX-Injected: evil",
                    vec!["example.com".to_string()]
                )
            )
            .is_err());

        // Invalid header name
        assert!(vault
            .insert(
                "k4",
                SecretRule::new("Bad Header", "val", vec!["example.com".to_string()])
            )
            .is_err());
    }

    #[test]
    fn load_from_keychain_populates_vault_and_never_leaks_in_debug() {
        use crate::keychain::InMemoryKeychain;

        let keychain = InMemoryKeychain::new();
        let secret_val = "Bearer ghp_keychain_secret_do_not_leak";
        keychain.set_secret("github_pat", secret_val).unwrap();

        let mut vault = SecretVault::new();

        // Missing key returns Ok(false)
        let loaded_missing = vault
            .load_from_keychain(
                &keychain,
                "nonexistent",
                "Authorization",
                vec!["api.github.com".to_string()],
            )
            .unwrap();
        assert!(!loaded_missing);
        assert!(vault.is_empty());

        // Present key returns Ok(true) and injects only for exact allowed host
        let loaded = vault
            .load_from_keychain(
                &keychain,
                "github_pat",
                "Authorization",
                vec!["API.GitHub.com".to_string()],
            )
            .unwrap();
        assert!(loaded);
        assert_eq!(vault.len(), 1);
        assert_eq!(
            vault.headers_for_host("api.github.com"),
            vec![("Authorization".to_string(), secret_val.to_string())]
        );
        assert!(vault.headers_for_host("evil.github.com").is_empty());

        // Debug on both keychain and vault must never leak secret material
        let vault_dbg = format!("{vault:?}");
        let kc_dbg = format!("{keychain:?}");
        assert!(!vault_dbg.contains(secret_val));
        assert!(!kc_dbg.contains(secret_val));
        assert!(vault_dbg.contains("github_pat"));

        // Invalid allowed_hosts (wildcard) still fails closed
        let mut bad_vault = SecretVault::new();
        assert!(bad_vault
            .load_from_keychain(
                &keychain,
                "github_pat",
                "Authorization",
                vec!["*.github.com".to_string()],
            )
            .is_err());
    }
}
