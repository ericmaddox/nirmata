//! Fail-closed named-host allowlist enforcement with link-local / cloud-metadata IP blocking.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::str::FromStr;

use crate::error::EgressError;

/// A single validated allowlist entry.
#[derive(Debug, Clone, PartialEq, Eq)]
struct AllowlistEntry {
    /// Canonical lowercase hostname or canonical IP string (without brackets).
    host: String,
    /// Optional exact port requirement. `None` matches any port.
    port: Option<u16>,
    /// Whether this entry was specified as an explicit IP literal.
    is_explicit_ip: bool,
}

/// Fail-closed named-host allowlist for outbound egress traffic.
///
/// Only hosts explicitly listed in this allowlist are permitted. Wildcards, URL schemes,
/// paths, whitespace, and empty entries are rejected at construction time.
///
/// Link-local and cloud-metadata IPs (`169.254.0.0/16`, `fd00::/8`, `fe80::/10`, and
/// IPv4-mapped `::ffff:169.254.0.0/112`) are blocked unless explicitly allowlisted by IP.
#[derive(Debug, Clone, Default)]
pub struct HostAllowlist {
    entries: Vec<AllowlistEntry>,
}

impl HostAllowlist {
    /// Constructs a validated `HostAllowlist` from raw host entries.
    ///
    /// Each entry may be:
    /// - A named host (e.g., `docs.rs`, `api.github.com`)
    /// - A named host with exact port (e.g., `crates.io:443`)
    /// - An explicit IPv4 literal with optional port (e.g., `127.0.0.1`, `127.0.0.1:8080`)
    /// - An explicit IPv6 literal (e.g., `::1`, `[::1]`, `[::1]:8080`)
    ///
    /// Rejects `*`, wildcards, empty entries, schemes (`://`), paths (`/`), queries (`?`),
    /// fragments (`#`), userinfo (`@`), backslashes (`\`), port `0`, or any whitespace.
    pub fn new(hosts: &[String]) -> Result<Self, EgressError> {
        let mut entries = Vec::with_capacity(hosts.len());
        for raw in hosts {
            entries.push(parse_allowlist_entry(raw)?);
        }
        Ok(Self { entries })
    }

    /// Returns `true` if the allowlist has no entries (denies all egress).
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    /// Returns the number of configured allowlist entries.
    #[must_use]
    pub fn len(&self) -> usize {
        self.entries.len()
    }

    /// Checks whether outbound egress to `(host, port)` is permitted.
    ///
    /// Performs exact case-insensitive host matching (and exact port matching when the
    /// allowlist entry specifies a port). Link-local and cloud-metadata IP addresses
    /// (`169.254.x.x`, `fd00::/8`, `fe80::/10`, and IPv4-mapped `::ffff:169.254.x.x`) are
    /// denied unless explicitly allowlisted by IP.
    #[must_use]
    pub fn is_allowed(&self, host: &str, port: Option<u16>) -> bool {
        let Some(normalized) = normalize_host(host) else {
            return false;
        };

        if let Ok(ip) = normalized.parse::<IpAddr>() {
            if is_blocked_link_local_or_metadata_ip(ip) {
                return self.is_ip_explicitly_allowlisted(ip, port);
            }
        }

        self.entries.iter().any(|entry| {
            entry.host == normalized
                && match entry.port {
                    None => true,
                    Some(required_port) => port == Some(required_port),
                }
        })
    }

    /// Checks whether a resolved IP address is permitted as a connection target.
    ///
    /// Non-link-local/non-metadata IPs are allowed (assuming the hostname itself passed
    /// [`Self::is_allowed`]). Link-local and cloud-metadata IPs are blocked unless
    /// explicitly allowlisted by IP.
    #[must_use]
    pub fn is_resolved_ip_allowed(&self, ip: IpAddr, port: Option<u16>) -> bool {
        if !is_blocked_link_local_or_metadata_ip(ip) {
            return true;
        }
        self.is_ip_explicitly_allowlisted(ip, port)
    }

    fn is_ip_explicitly_allowlisted(&self, ip: IpAddr, port: Option<u16>) -> bool {
        let canonical = ip.to_string();
        self.entries.iter().any(|entry| {
            entry.is_explicit_ip
                && entry.host == canonical
                && match entry.port {
                    None => true,
                    Some(required_port) => port == Some(required_port),
                }
        })
    }
}

/// Returns `true` if `ip` is a link-local or cloud-metadata address that must be blocked
/// by default (`169.254.0.0/16`, `fd00::/8`, `fe80::/10`, or IPv4-mapped `::ffff:169.254.0.0/112`).
#[must_use]
pub fn is_blocked_link_local_or_metadata_ip(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => v4.is_link_local(),
        IpAddr::V6(v6) => {
            let first_segment = v6.segments()[0];
            // fd00::/8 (Unique Local IPv6, used by cloud metadata & internal services)
            let is_fd00 = (first_segment & 0xff00) == 0xfd00;
            // fe80::/10 (IPv6 link-local)
            let is_fe80 = (first_segment & 0xffc0) == 0xfe80;
            // IPv4-mapped IPv6 (e.g., ::ffff:169.254.169.254)
            let is_mapped_link_local = v6
                .to_ipv4_mapped()
                .is_some_and(|v4| v4.is_link_local());
            is_fd00 || is_fe80 || is_mapped_link_local
        }
    }
}

/// Normalizes a raw host string (stripping IPv6 brackets and lowercasing ASCII hostnames,
/// or canonicalizing IP literals). Returns `None` if empty or containing forbidden characters.
pub(crate) fn normalize_host(raw: &str) -> Option<String> {
    if raw.is_empty()
        || raw.chars().any(|c| c.is_whitespace() || c.is_control())
        || raw.contains('/')
        || raw.contains('\\')
        || raw.contains('?')
        || raw.contains('#')
        || raw.contains('@')
        || raw.contains('*')
    {
        return None;
    }

    let unbracketed = if raw.starts_with('[') && raw.ends_with(']') {
        let inner = &raw[1..raw.len() - 1];
        // Bracketed host must be a valid IPv6 literal.
        let v6 = Ipv6Addr::from_str(inner).ok()?;
        return Some(v6.to_string());
    } else {
        raw
    };

    if let Ok(ip) = IpAddr::from_str(unbracketed) {
        return Some(ip.to_string());
    }

    // Must not contain a port or stray colons.
    if unbracketed.contains(':') || unbracketed.contains('[') || unbracketed.contains(']') {
        return None;
    }

    Some(unbracketed.to_ascii_lowercase())
}

/// Validates a host-only string (no port) for use in secret rules or allowlists.
pub(crate) fn validate_host_only(entry: &str) -> Result<String, EgressError> {
    reject_forbidden_chars(entry)?;

    if entry.starts_with('[') {
        if !entry.ends_with(']') {
            return Err(EgressError::InvalidAllowlistEntry(format!(
                "malformed IPv6 literal '{entry}'"
            )));
        }
        let inner = &entry[1..entry.len() - 1];
        let v6 = Ipv6Addr::from_str(inner).map_err(|_| {
            EgressError::InvalidAllowlistEntry(format!("invalid IPv6 address '{entry}'"))
        })?;
        return Ok(v6.to_string());
    }

    if let Ok(ip) = IpAddr::from_str(entry) {
        return Ok(ip.to_string());
    }

    if entry.contains(':') || entry.contains('[') || entry.contains(']') {
        return Err(EgressError::InvalidAllowlistEntry(format!(
            "host entry '{entry}' must not include a port or malformed brackets"
        )));
    }

    validate_dns_hostname(entry)?;
    Ok(entry.to_ascii_lowercase())
}

fn reject_forbidden_chars(entry: &str) -> Result<(), EgressError> {
    if entry.is_empty() {
        return Err(EgressError::InvalidAllowlistEntry(
            "allowlist entry must not be empty".to_string(),
        ));
    }
    if entry.chars().any(|c| c.is_whitespace() || c.is_control()) {
        return Err(EgressError::InvalidAllowlistEntry(format!(
            "allowlist entry '{entry}' must not contain whitespace or control characters"
        )));
    }
    if entry.contains('*') || entry.contains('?') {
        return Err(EgressError::InvalidAllowlistEntry(format!(
            "allowlist entry '{entry}' must not contain wildcards"
        )));
    }
    if entry.contains("://") {
        return Err(EgressError::InvalidAllowlistEntry(format!(
            "allowlist entry '{entry}' must not include a URL scheme"
        )));
    }
    if entry.contains('/') || entry.contains('\\') || entry.contains('#') || entry.contains('@') {
        return Err(EgressError::InvalidAllowlistEntry(format!(
            "allowlist entry '{entry}' must be a host with optional :port only"
        )));
    }
    Ok(())
}

fn parse_allowlist_entry(entry: &str) -> Result<AllowlistEntry, EgressError> {
    reject_forbidden_chars(entry)?;

    // Case 1: Bracketed IPv6 literal, with optional `:port`
    if entry.starts_with('[') {
        let Some(close_idx) = entry.find(']') else {
            return Err(EgressError::InvalidAllowlistEntry(format!(
                "allowlist entry '{entry}' has unclosed IPv6 bracket"
            )));
        };
        let ip_str = &entry[1..close_idx];
        let v6 = Ipv6Addr::from_str(ip_str).map_err(|_| {
            EgressError::InvalidAllowlistEntry(format!(
                "allowlist entry '{entry}' has invalid IPv6 address"
            ))
        })?;
        let rest = &entry[close_idx + 1..];
        let port = if rest.is_empty() {
            None
        } else if let Some(port_str) = rest.strip_prefix(':') {
            Some(parse_port(entry, port_str)?)
        } else {
            return Err(EgressError::InvalidAllowlistEntry(format!(
                "allowlist entry '{entry}' has invalid trailing characters after ']'"
            )));
        };
        return Ok(AllowlistEntry {
            host: v6.to_string(),
            port,
            is_explicit_ip: true,
        });
    }

    // Case 2: Unbracketed IP literal (IPv4 or IPv6) without port
    if let Ok(ip) = IpAddr::from_str(entry) {
        return Ok(AllowlistEntry {
            host: ip.to_string(),
            port: None,
            is_explicit_ip: true,
        });
    }

    // Case 3: Host (or IPv4) with optional `:port`
    let (host_part, port_opt) = match entry.rsplit_once(':') {
        Some((h, p)) => (h, Some(parse_port(entry, p)?)),
        None => (entry, None),
    };

    if host_part.is_empty()
        || host_part.contains(':')
        || host_part.contains('[')
        || host_part.contains(']')
    {
        return Err(EgressError::InvalidAllowlistEntry(format!(
            "allowlist entry '{entry}' has invalid host '{host_part}'"
        )));
    }

    if let Ok(v4) = Ipv4Addr::from_str(host_part) {
        return Ok(AllowlistEntry {
            host: v4.to_string(),
            port: port_opt,
            is_explicit_ip: true,
        });
    }

    validate_dns_hostname(host_part)?;

    Ok(AllowlistEntry {
        host: host_part.to_ascii_lowercase(),
        port: port_opt,
        is_explicit_ip: false,
    })
}

fn parse_port(entry: &str, port_str: &str) -> Result<u16, EgressError> {
    if port_str.is_empty() || !port_str.chars().all(|c| c.is_ascii_digit()) {
        return Err(EgressError::InvalidAllowlistEntry(format!(
            "allowlist entry '{entry}' has invalid port '{port_str}'"
        )));
    }
    let port: u16 = port_str.parse().map_err(|_| {
        EgressError::InvalidAllowlistEntry(format!(
            "allowlist entry '{entry}' has out-of-range port '{port_str}'"
        ))
    })?;
    if port == 0 {
        return Err(EgressError::InvalidAllowlistEntry(format!(
            "allowlist entry '{entry}' port must be > 0"
        )));
    }
    Ok(port)
}

fn validate_dns_hostname(host: &str) -> Result<(), EgressError> {
    if host.is_empty() || host.len() > 253 {
        return Err(EgressError::InvalidAllowlistEntry(format!(
            "hostname '{host}' length is invalid"
        )));
    }
    if host.starts_with('.') || host.ends_with('.') || host.contains("..") {
        return Err(EgressError::InvalidAllowlistEntry(format!(
            "hostname '{host}' has empty or malformed labels"
        )));
    }
    for label in host.split('.') {
        if label.is_empty()
            || label.len() > 63
            || label.starts_with('-')
            || label.ends_with('-')
            || !label
                .chars()
                .all(|c| c.is_ascii_alphanumeric() || c == '-')
        {
            return Err(EgressError::InvalidAllowlistEntry(format!(
                "hostname '{host}' contains invalid label '{label}'"
            )));
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rejects_wildcards_schemes_paths_whitespace_and_empty() {
        let invalid = [
            "",
            "*",
            "*.example.com",
            "api.*.com",
            "example.c?m",
            "http://docs.rs",
            "https://docs.rs",
            "docs.rs/path",
            "docs.rs?query=1",
            "docs.rs#frag",
            "user@docs.rs",
            "docs.rs ",
            " docs.rs",
            "docs\trs",
            "docs.rs:0",
            "docs.rs:70000",
            "docs.rs:abc",
            "docs..rs",
            ".docs.rs",
            "docs.rs.",
            "-bad.com",
            "bad-.com",
            "[::1",
            "[::1]foo",
            "::1:8080:extra",
        ];

        for entry in invalid {
            let result = HostAllowlist::new(&[entry.to_string()]);
            assert!(
                matches!(result, Err(EgressError::InvalidAllowlistEntry(_))),
                "expected InvalidAllowlistEntry for '{entry}', got {result:?}"
            );
        }
    }

    #[test]
    fn exact_case_insensitive_host_and_optional_port_matching() {
        let allowlist = HostAllowlist::new(&[
            "Docs.RS".to_string(),
            "crates.io:443".to_string(),
            "127.0.0.1:8080".to_string(),
            "[::1]:9000".to_string(),
        ])
        .unwrap();

        // Any port allowed when entry omits port
        assert!(allowlist.is_allowed("docs.rs", None));
        assert!(allowlist.is_allowed("DOCS.RS", Some(443)));
        assert!(allowlist.is_allowed("docs.rs", Some(80)));
        // Subdomains and superdomains rejected
        assert!(!allowlist.is_allowed("sub.docs.rs", Some(443)));
        assert!(!allowlist.is_allowed("rs", Some(443)));

        // Exact port required when entry specifies port
        assert!(allowlist.is_allowed("crates.io", Some(443)));
        assert!(allowlist.is_allowed("CRATES.IO", Some(443)));
        assert!(!allowlist.is_allowed("crates.io", Some(80)));
        assert!(!allowlist.is_allowed("crates.io", None));

        // IPv4 and IPv6
        assert!(allowlist.is_allowed("127.0.0.1", Some(8080)));
        assert!(!allowlist.is_allowed("127.0.0.1", Some(8081)));
        assert!(allowlist.is_allowed("::1", Some(9000)));
        assert!(allowlist.is_allowed("[::1]", Some(9000)));
        assert!(!allowlist.is_allowed("::1", Some(9001)));
    }

    #[test]
    fn empty_allowlist_denies_everything() {
        let allowlist = HostAllowlist::new(&[]).unwrap();
        assert!(allowlist.is_empty());
        assert!(!allowlist.is_allowed("docs.rs", Some(443)));
        assert!(!allowlist.is_allowed("127.0.0.1", Some(80)));
    }

    #[test]
    fn blocks_link_local_and_cloud_metadata_ips_unless_explicitly_allowlisted() {
        let allowlist = HostAllowlist::new(&["docs.rs".to_string()]).unwrap();

        let metadata_v4: IpAddr = "169.254.169.254".parse().unwrap();
        let link_local_v4: IpAddr = "169.254.1.2".parse().unwrap();
        let ula_v6: IpAddr = "fd00::1".parse().unwrap();
        let link_local_v6: IpAddr = "fe80::1".parse().unwrap();
        let mapped_metadata: IpAddr = "::ffff:169.254.169.254".parse().unwrap();

        for ip in [
            metadata_v4,
            link_local_v4,
            ula_v6,
            link_local_v6,
            mapped_metadata,
        ] {
            assert!(is_blocked_link_local_or_metadata_ip(ip));
            assert!(!allowlist.is_allowed(&ip.to_string(), Some(80)));
            assert!(!allowlist.is_resolved_ip_allowed(ip, Some(80)));
        }

        // Explicitly allowlisting the IP permits it
        let explicit = HostAllowlist::new(&[
            "169.254.169.254:80".to_string(),
            "[fd00::1]:443".to_string(),
        ])
        .unwrap();
        assert!(explicit.is_allowed("169.254.169.254", Some(80)));
        assert!(!explicit.is_allowed("169.254.169.254", Some(443)));
        assert!(explicit.is_resolved_ip_allowed(metadata_v4, Some(80)));
        assert!(explicit.is_allowed("fd00::1", Some(443)));
        assert!(explicit.is_resolved_ip_allowed(ula_v6, Some(443)));
        // Still blocks other link-local IPs
        assert!(!explicit.is_allowed("169.254.1.2", Some(80)));
        assert!(!explicit.is_resolved_ip_allowed(link_local_v4, Some(80)));
    }
}
