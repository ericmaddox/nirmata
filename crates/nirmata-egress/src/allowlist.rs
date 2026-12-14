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
    allow_public_web: bool,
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
        Ok(Self {
            entries,
            allow_public_web: false,
        })
    }

    /// Constructs a `HostAllowlist` that permits arbitrary public web hosts while strictly
    /// blocking private, loopback, link-local, cloud-metadata, and reserved IP ranges as well
    /// as local/internal hostnames (`localhost`, `*.localhost`, `*.local`, `*.internal`),
    /// unless explicitly listed in `extra_hosts`.
    ///
    /// `extra_hosts` is strictly validated (wildcards `*`, schemes, paths, and whitespace
    /// are rejected).
    pub fn public_web_with_extra(extra_hosts: &[String]) -> Result<Self, EgressError> {
        let mut entries = Vec::with_capacity(extra_hosts.len());
        for raw in extra_hosts {
            entries.push(parse_allowlist_entry(raw)?);
        }
        Ok(Self {
            entries,
            allow_public_web: true,
        })
    }

    /// Returns `true` if public web mode is enabled on this allowlist.
    #[must_use]
    pub fn allows_public_web(&self) -> bool {
        self.allow_public_web
    }

    /// Returns `true` if the allowlist denies all egress (no entries and public web disabled).
    #[must_use]
    pub fn is_empty(&self) -> bool {
        !self.allow_public_web && self.entries.is_empty()
    }

    /// Returns the number of configured allowlist entries.
    #[must_use]
    pub fn len(&self) -> usize {
        self.entries.len()
    }

    /// Checks whether outbound egress to `(host, port)` is permitted.
    ///
    /// Performs exact case-insensitive host matching (and exact port matching when the
    /// allowlist entry specifies a port).
    ///
    /// When `allow_public_web` is enabled, public domain names and public IP literals are
    /// permitted, while `localhost`, `*.localhost`, `*.local`, `*.internal`, and any literal
    /// IP matching [`is_private_or_reserved_ip`] are rejected unless explicitly listed in
    /// `extra_hosts`.
    ///
    /// Link-local and cloud-metadata IP addresses (`169.254.x.x`, `fd00::/8`, `fe80::/10`,
    /// and IPv4-mapped `::ffff:169.254.x.x`) are always denied unless explicitly allowlisted
    /// by IP.
    #[must_use]
    pub fn is_allowed(&self, host: &str, port: Option<u16>) -> bool {
        let Some(normalized) = normalize_host(host) else {
            return false;
        };

        if let Ok(ip) = normalized.parse::<IpAddr>() {
            if self.allow_public_web {
                if is_private_or_reserved_ip(ip) {
                    return self.is_ip_explicitly_allowlisted(ip, port);
                }
                return true;
            }
            if is_blocked_link_local_or_metadata_ip(ip) {
                return self.is_ip_explicitly_allowlisted(ip, port);
            }
            return self.is_normalized_host_explicitly_allowlisted(&normalized, port);
        }

        if self.is_normalized_host_explicitly_allowlisted(&normalized, port) {
            return true;
        }

        if self.allow_public_web {
            if is_blocked_local_hostname(&normalized) {
                return false;
            }
            return validate_dns_hostname(&normalized).is_ok();
        }

        false
    }

    /// Checks whether a resolved IP address is permitted as a connection target.
    ///
    /// In strict mode, link-local and cloud-metadata IPs are blocked unless explicitly
    /// allowlisted by IP. In public-web mode, all private/loopback/reserved IPs are blocked
    /// unless explicitly allowlisted by IP.
    #[must_use]
    pub fn is_resolved_ip_allowed(&self, ip: IpAddr, port: Option<u16>) -> bool {
        if self.allow_public_web {
            if is_private_or_reserved_ip(ip) {
                return self.is_ip_explicitly_allowlisted(ip, port);
            }
            return true;
        }
        if !is_blocked_link_local_or_metadata_ip(ip) {
            return true;
        }
        self.is_ip_explicitly_allowlisted(ip, port)
    }

    /// Checks whether a resolved IP address for a given `host` is permitted as a connection target.
    ///
    /// Prevents DNS rebinding SSRF: when `allow_public_web` is `true` and `host` is NOT
    /// explicitly in `extra_hosts`, any resolved IP matching [`is_private_or_reserved_ip`]
    /// is rejected. Link-local and cloud-metadata IPs always require explicit IP allowlisting.
    #[must_use]
    pub fn is_resolved_ip_allowed_for_host(
        &self,
        host: &str,
        ip: IpAddr,
        port: Option<u16>,
    ) -> bool {
        if is_blocked_link_local_or_metadata_ip(ip) {
            return self.is_ip_explicitly_allowlisted(ip, port);
        }

        if self.allow_public_web && is_private_or_reserved_ip(ip) {
            let host_explicit = normalize_host(host)
                .is_some_and(|norm| self.is_normalized_host_explicitly_allowlisted(&norm, port));
            return self.is_ip_explicitly_allowlisted(ip, port) || host_explicit;
        }

        true
    }

    fn is_normalized_host_explicitly_allowlisted(
        &self,
        normalized: &str,
        port: Option<u16>,
    ) -> bool {
        self.entries.iter().any(|entry| {
            entry.host == normalized
                && match entry.port {
                    None => true,
                    Some(required_port) => port == Some(required_port),
                }
        })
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

/// Returns `true` if `normalized` (already lowercased) is a local/internal hostname
/// (`localhost`, `*.localhost`, `*.local`, or `*.internal`).
fn is_blocked_local_hostname(normalized: &str) -> bool {
    let trimmed = normalized.trim_end_matches('.');
    trimmed == "localhost"
        || trimmed.ends_with(".localhost")
        || trimmed.ends_with(".local")
        || trimmed.ends_with(".internal")
}

/// Returns `true` if `ip` belongs to a private, loopback, link-local, cloud-metadata,
/// unspecified, CGNAT, or ULA range that must be blocked for public-web anti-SSRF defense:
///
/// - IPv4: `127.0.0.0/8`, `10.0.0.0/8`, `172.16.0.0/12`, `192.168.0.0/16`,
///   `169.254.0.0/16`, `0.0.0.0/8`, `100.64.0.0/10`
/// - IPv6: `::1`, `::`, `fc00::/7`, `fe80::/10`, and IPv4-mapped `::ffff:0:0/96`
///   delegating to the IPv4 check.
#[must_use]
pub fn is_private_or_reserved_ip(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => {
            let [a, b, _, _] = v4.octets();
            let is_this_network = a == 0;
            let is_cgnat = a == 100 && (b & 0xc0) == 64;
            v4.is_loopback()
                || v4.is_private()
                || v4.is_link_local()
                || is_this_network
                || is_cgnat
        }
        IpAddr::V6(v6) => {
            let first_segment = v6.segments()[0];
            // fc00::/7 (Unique Local Address)
            let is_ula = (first_segment & 0xfe00) == 0xfc00;
            // fe80::/10 (IPv6 link-local)
            let is_link_local = (first_segment & 0xffc0) == 0xfe80;
            // IPv4-mapped IPv6 ::ffff:0:0/96
            let is_mapped_private = v6
                .to_ipv4_mapped()
                .is_some_and(|v4| is_private_or_reserved_ip(IpAddr::V4(v4)));
            v6.is_loopback() || v6.is_unspecified() || is_ula || is_link_local || is_mapped_private
        }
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

    #[test]
    fn public_web_allows_public_hosts_and_blocks_private_loopback_metadata_and_local_hosts() {
        let allowlist = HostAllowlist::public_web_with_extra(&[]).unwrap();
        assert!(allowlist.allows_public_web());
        assert!(!allowlist.is_empty());

        // Public hosts allowed
        for host in ["docs.rs", "example.com", "html.duckduckgo.com", "1.1.1.1"] {
            assert!(
                allowlist.is_allowed(host, Some(443)),
                "expected public host '{host}' to be allowed"
            );
        }

        // Local/internal hostnames blocked
        for local_host in [
            "localhost",
            "LOCALHOST",
            "api.localhost",
            "printer.local",
            "metadata.google.internal",
        ] {
            assert!(
                !allowlist.is_allowed(local_host, Some(80)),
                "expected local/internal host '{local_host}' to be blocked"
            );
        }

        // Private, loopback, link-local, metadata, unspecified, CGNAT, ULA IPs blocked
        let blocked_ips = [
            "127.0.0.1",
            "127.0.0.2",
            "10.0.0.1",
            "172.16.0.1",
            "172.31.255.254",
            "192.168.1.1",
            "169.254.169.254",
            "0.0.0.0",
            "0.1.2.3",
            "100.64.0.1",
            "100.127.255.254",
            "::1",
            "::",
            "fc00::1",
            "fd12:3456::1",
            "fe80::1",
            "::ffff:127.0.0.1",
            "::ffff:10.0.0.1",
            "::ffff:169.254.169.254",
        ];

        for ip_str in blocked_ips {
            let ip: IpAddr = ip_str.parse().unwrap();
            assert!(
                is_private_or_reserved_ip(ip),
                "expected is_private_or_reserved_ip({ip_str}) == true"
            );
            assert!(
                !allowlist.is_allowed(ip_str, Some(80)),
                "expected literal IP '{ip_str}' to be blocked in public_web mode"
            );
            assert!(
                !allowlist.is_resolved_ip_allowed(ip, Some(80)),
                "expected resolved IP '{ip_str}' to be blocked in public_web mode"
            );
            assert!(
                !allowlist.is_resolved_ip_allowed_for_host("evil-rebind.example.com", ip, Some(80)),
                "expected DNS-rebound IP '{ip_str}' for public host to be blocked"
            );
        }

        // Public IPs pass is_private_or_reserved_ip == false and resolved IP checks
        for public_ip_str in ["1.1.1.1", "8.8.8.8", "93.184.216.34", "2606:2800:220:1:248:1893:25c8:1946"] {
            let ip: IpAddr = public_ip_str.parse().unwrap();
            assert!(!is_private_or_reserved_ip(ip));
            assert!(allowlist.is_resolved_ip_allowed(ip, Some(443)));
            assert!(allowlist.is_resolved_ip_allowed_for_host("example.com", ip, Some(443)));
        }
    }

    #[test]
    fn public_web_with_extra_validates_entries_and_permits_explicit_extra_hosts() {
        // Wildcards strictly rejected even in public_web_with_extra
        assert!(HostAllowlist::public_web_with_extra(&["*".to_string()]).is_err());
        assert!(HostAllowlist::public_web_with_extra(&["*.local".to_string()]).is_err());

        // Explicit extra host (e.g. local Ollama on 127.0.0.1:11434) is permitted
        let allowlist = HostAllowlist::public_web_with_extra(&[
            "127.0.0.1:11434".to_string(),
            "localhost:8080".to_string(),
        ])
        .unwrap();

        assert!(allowlist.is_allowed("127.0.0.1", Some(11434)));
        assert!(!allowlist.is_allowed("127.0.0.1", Some(80)));
        assert!(allowlist.is_allowed("localhost", Some(8080)));
        assert!(!allowlist.is_allowed("localhost", Some(9090)));
        assert!(allowlist.is_resolved_ip_allowed_for_host(
            "localhost",
            "127.0.0.1".parse().unwrap(),
            Some(8080)
        ));
        assert!(!allowlist.is_resolved_ip_allowed_for_host(
            "rebind.example.com",
            "127.0.0.1".parse().unwrap(),
            Some(8080)
        ));
    }
}
