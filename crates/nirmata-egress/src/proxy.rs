//! Local loopback HTTP/CONNECT egress proxy and direct `EgressClient` sharing the same
//! allowlist and vault secret-injection checkpoint.

use std::net::{IpAddr, Ipv6Addr, SocketAddr};
use std::str::FromStr;
use std::sync::{Arc, RwLock};
use std::time::Duration;

use reqwest::header::{HeaderMap, HeaderName, HeaderValue};
use reqwest::Method;
use serde::Serialize;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::watch;
use tokio::task::JoinHandle;
use tracing::{debug, info, warn};
use url::Url;

use crate::allowlist::{normalize_host, HostAllowlist};
use crate::dlp::{scan_outbound_request, EgressRateLimiter, DEFAULT_MAX_OUTBOUND_BODY_BYTES};
use crate::error::EgressError;
use crate::vault::SecretVault;

/// Maximum permitted HTTP request header block size (64 KiB).
const MAX_HEADER_BYTES: usize = 64 * 1024;
/// Maximum permitted HTTP request body size (16 MiB).
const MAX_BODY_BYTES: usize = 16 * 1024 * 1024;
/// Maximum total time permitted to read an incoming HTTP request header block.
const HTTP_HEAD_READ_TIMEOUT: Duration = Duration::from_secs(15);

/// Structured JSON error payload returned by the proxy on denied or malformed requests.
#[derive(Debug, Serialize)]
struct ProxyErrorBody<'a> {
    error: &'a str,
    message: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    host: Option<&'a str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    port: Option<u16>,
}

/// Response returned by [`EgressClient::fetch`].
#[derive(Debug, Clone)]
pub struct EgressResponse {
    /// HTTP status code (e.g., 200, 404).
    pub status: u16,
    /// Response headers as `(name, value)` pairs.
    pub headers: Vec<(String, String)>,
    /// Raw response body bytes.
    pub body: Vec<u8>,
}

impl EgressResponse {
    /// Decodes the response body as UTF-8.
    pub fn text(&self) -> Result<String, std::string::FromUtf8Error> {
        String::from_utf8(self.body.clone())
    }
}

/// Direct HTTP client that enforces the exact same [`HostAllowlist`] and [`SecretVault`]
/// checkpoint as [`EgressProxy`].
///
/// Intended for direct use by `nirmata-tools` (e.g., `web_fetch`) so tool-initiated HTTP
/// requests never bypass allowlist enforcement or secret scoping.
#[derive(Debug, Clone)]
pub struct EgressClient {
    allowlist: Arc<HostAllowlist>,
    vault: Arc<SecretVault>,
    rate_limiter: Arc<EgressRateLimiter>,
}

impl EgressClient {
    /// Creates a new `EgressClient` owning the given allowlist and secret vault.
    pub fn new(allowlist: HostAllowlist, vault: SecretVault) -> Result<Self, EgressError> {
        Self::from_shared(Arc::new(allowlist), Arc::new(vault))
    }

    /// Creates a new `EgressClient` sharing an existing allowlist and secret vault.
    pub fn from_shared(
        allowlist: Arc<HostAllowlist>,
        vault: Arc<SecretVault>,
    ) -> Result<Self, EgressError> {
        Ok(Self {
            allowlist,
            vault,
            rate_limiter: Arc::new(EgressRateLimiter::default()),
        })
    }

    /// Replaces the sliding-window rate limiter used by this client.
    #[must_use]
    pub fn with_rate_limiter(mut self, rate_limiter: Arc<EgressRateLimiter>) -> Self {
        self.rate_limiter = rate_limiter;
        self
    }

    /// Returns a reference to the underlying allowlist.
    #[must_use]
    pub fn allowlist(&self) -> &Arc<HostAllowlist> {
        &self.allowlist
    }

    /// Executes an outbound HTTP request through the allowlist + vault checkpoint.
    ///
    /// - Strictly validates the URL (`http` or `https`, no userinfo).
    /// - Validates any caller-supplied `Host` header matches the target host (and port if given).
    /// - Enforces [`HostAllowlist::is_allowed`] and link-local/cloud-metadata IP blocking.
    /// - Injects any [`SecretVault`] headers scoped to the exact target host.
    /// - Does NOT follow HTTP redirects automatically (prevents redirect-based allowlist bypass
    ///   or secret leakage to a different host).
    pub async fn fetch(
        &self,
        method: &str,
        url: &str,
        headers: &[(String, String)],
        body: Option<&[u8]>,
    ) -> Result<EgressResponse, EgressError> {
        let parsed_method = Method::from_bytes(method.as_bytes()).map_err(|_| {
            EgressError::InvalidRequest(format!("invalid HTTP method '{method}'"))
        })?;

        let (parsed_url, target_host, target_port) = parse_and_validate_url(url)?;

        // Check caller-supplied Host headers against the target authority.
        let mut seen_host = false;
        for (name, value) in headers {
            if name.eq_ignore_ascii_case("host") {
                if seen_host {
                    return Err(EgressError::InvalidRequest(
                        "multiple Host headers are not permitted".to_string(),
                    ));
                }
                seen_host = true;
                validate_host_header_matches(value, &target_host, target_port)?;
            }
        }

        if !self.allowlist.is_allowed(&target_host, target_port) {
            warn!(
                decision = "deny",
                method = %parsed_method,
                target_host = %target_host,
                target_port = ?target_port,
                reason = "host_not_allowlisted",
                "egress client denied outbound request"
            );
            return Err(EgressError::HostDenied {
                host: target_host,
                port: target_port,
                reason: "host is not in the egress allowlist".to_string(),
            });
        }

        if let Err(err) = self.rate_limiter.check_and_record(&target_host) {
            warn!(
                decision = "deny",
                method = %parsed_method,
                target_host = %target_host,
                target_port = ?target_port,
                reason = %err,
                "egress client rate-limited outbound request"
            );
            return Err(err);
        }

        let vault_secrets = self.vault.all_secret_values();
        if let Err(err) = scan_outbound_request(
            method,
            url,
            headers,
            body,
            &vault_secrets,
            DEFAULT_MAX_OUTBOUND_BODY_BYTES,
        ) {
            warn!(
                decision = "deny",
                method = %parsed_method,
                target_host = %target_host,
                target_port = ?target_port,
                reason = %err,
                "egress client blocked outbound request via DLP"
            );
            return Err(err);
        }

        let effective_port = target_port.ok_or_else(|| {
            EgressError::InvalidUrl(format!("could not determine port for URL '{url}'"))
        })?;
        let validated_addrs =
            resolve_and_validate_addrs(&self.allowlist, &target_host, effective_port).await?;

        let mut header_map = HeaderMap::new();
        for (name, value) in headers {
            if is_hop_by_hop_or_host_header(name) {
                continue;
            }
            let hname = HeaderName::from_bytes(name.as_bytes()).map_err(|_| {
                EgressError::InvalidRequest(format!("invalid request header name '{name}'"))
            })?;
            let hval = HeaderValue::from_str(value).map_err(|_| {
                EgressError::InvalidRequest(format!("invalid request header value for '{name}'"))
            })?;
            header_map.append(hname, hval);
        }

        let injected = inject_vault_headers(&self.vault, &target_host, &mut header_map)?;

        info!(
            decision = "allow",
            method = %parsed_method,
            target_host = %target_host,
            target_port = effective_port,
            injected_header_count = injected,
            "egress client forwarding request"
        );

        let pinned_http = build_pinned_http_client(&target_host, &validated_addrs)?;
        let mut req_builder = pinned_http
            .request(parsed_method, parsed_url)
            .headers(header_map);
        if let Some(body_bytes) = body {
            req_builder = req_builder.body(body_bytes.to_vec());
        }

        let resp = req_builder.send().await?;
        let status = resp.status().as_u16();
        let resp_headers = resp
            .headers()
            .iter()
            .filter_map(|(k, v)| {
                v.to_str()
                    .ok()
                    .map(|val| (k.as_str().to_string(), val.to_string()))
            })
            .collect();
        let resp_body = resp.bytes().await?.to_vec();

        Ok(EgressResponse {
            status,
            headers: resp_headers,
            body: resp_body,
        })
    }
}

/// Local loopback HTTP/HTTPS (`CONNECT`) egress proxy enforcing a strict named-host
/// allowlist, sliding-window rate limits, outbound DLP scanning, and host-scoped secret
/// vault injection.
pub struct EgressProxy {
    local_addr: SocketAddr,
    allowlist: Arc<HostAllowlist>,
    vault: Arc<SecretVault>,
    rate_limiter: Arc<RwLock<Arc<EgressRateLimiter>>>,
    shutdown_tx: watch::Sender<bool>,
    accept_task: Option<JoinHandle<()>>,
}

impl std::fmt::Debug for EgressProxy {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let limiter = self
            .rate_limiter
            .read()
            .map(|g| Arc::clone(&g))
            .unwrap_or_else(|e| Arc::clone(&e.into_inner()));
        f.debug_struct("EgressProxy")
            .field("local_addr", &self.local_addr)
            .field("allowlist", &self.allowlist)
            .field("vault", &self.vault)
            .field("rate_limiter", &limiter)
            .finish()
    }
}

impl EgressProxy {
    /// Starts the egress proxy bound to `127.0.0.1:0` (ephemeral loopback port).
    pub async fn start(allowlist: HostAllowlist, vault: SecretVault) -> Result<Self, EgressError> {
        Self::start_shared(Arc::new(allowlist), Arc::new(vault)).await
    }

    /// Starts the egress proxy bound to `127.0.0.1:0` using shared allowlist and vault instances.
    pub async fn start_shared(
        allowlist: Arc<HostAllowlist>,
        vault: Arc<SecretVault>,
    ) -> Result<Self, EgressError> {
        let listener = TcpListener::bind("127.0.0.1:0").await?;
        let local_addr = listener.local_addr()?;
        let rate_limiter = Arc::new(RwLock::new(Arc::new(EgressRateLimiter::default())));
        let (shutdown_tx, mut shutdown_rx) = watch::channel(false);

        let allowlist_clone = Arc::clone(&allowlist);
        let vault_clone = Arc::clone(&vault);
        let rate_limiter_clone = Arc::clone(&rate_limiter);

        let accept_task = tokio::spawn(async move {
            loop {
                tokio::select! {
                    _ = shutdown_rx.changed() => {
                        if *shutdown_rx.borrow() {
                            break;
                        }
                    }
                    accepted = listener.accept() => {
                        match accepted {
                            Ok((stream, peer_addr)) => {
                                let allowlist = Arc::clone(&allowlist_clone);
                                let vault = Arc::clone(&vault_clone);
                                let limiter = rate_limiter_clone
                                    .read()
                                    .map(|g| Arc::clone(&g))
                                    .unwrap_or_else(|e| Arc::clone(&e.into_inner()));
                                tokio::spawn(async move {
                                    if let Err(err) = handle_connection(stream, allowlist, vault, limiter).await {
                                        debug!(peer = %peer_addr, error = %err, "proxy connection ended with error");
                                    }
                                });
                            }
                            Err(err) => {
                                warn!(error = %err, "egress proxy accept error");
                            }
                        }
                    }
                }
            }
        });

        info!(bind_addr = %local_addr, "nirmata egress proxy started");

        Ok(Self {
            local_addr,
            allowlist,
            vault,
            rate_limiter,
            shutdown_tx,
            accept_task: Some(accept_task),
        })
    }

    /// Replaces the sliding-window rate limiter used by this proxy for subsequent connections.
    #[must_use]
    pub fn with_rate_limiter(self, rate_limiter: Arc<EgressRateLimiter>) -> Self {
        match self.rate_limiter.write() {
            Ok(mut guard) => *guard = rate_limiter,
            Err(poisoned) => *poisoned.into_inner() = rate_limiter,
        }
        self
    }

    /// Returns the loopback socket address the proxy is listening on.
    #[must_use]
    pub fn local_addr(&self) -> SocketAddr {
        self.local_addr
    }

    /// Returns the proxy URL suitable for `HTTP_PROXY` / `HTTPS_PROXY` environment variables.
    #[must_use]
    pub fn proxy_url(&self) -> String {
        format!("http://{}", self.local_addr)
    }

    /// Creates an [`EgressClient`] sharing this proxy's allowlist, secret vault, and rate limiter.
    pub fn client(&self) -> Result<EgressClient, EgressError> {
        let limiter = self
            .rate_limiter
            .read()
            .map(|g| Arc::clone(&g))
            .unwrap_or_else(|e| Arc::clone(&e.into_inner()));
        Ok(
            EgressClient::from_shared(Arc::clone(&self.allowlist), Arc::clone(&self.vault))?
                .with_rate_limiter(limiter),
        )
    }

    /// Signals the proxy listener loop to stop accepting new connections.
    pub fn shutdown(&mut self) {
        let _ = self.shutdown_tx.send(true);
        if let Some(handle) = self.accept_task.take() {
            handle.abort();
        }
    }
}

impl Drop for EgressProxy {
    fn drop(&mut self) {
        self.shutdown();
    }
}

/// Builds a `reqwest::Client` pinned strictly to the pre-validated DNS `SocketAddr`s so
/// no second DNS lookup occurs (eliminating DNS rebinding TOCTOU).
fn build_pinned_http_client(
    host: &str,
    validated_addrs: &[SocketAddr],
) -> Result<reqwest::Client, EgressError> {
    reqwest::Client::builder()
        .no_proxy()
        .redirect(reqwest::redirect::Policy::none())
        .resolve_to_addrs(host, validated_addrs)
        .build()
        .map_err(EgressError::HttpClient)
}

struct ParsedHttpHead {
    method: String,
    target: String,
    version: String,
    headers: Vec<(String, String)>,
}

async fn handle_connection(
    mut stream: TcpStream,
    allowlist: Arc<HostAllowlist>,
    vault: Arc<SecretVault>,
    rate_limiter: Arc<EgressRateLimiter>,
) -> Result<(), EgressError> {
    let Some((head_bytes, leftover)) =
        read_http_head_with_timeout(&mut stream, HTTP_HEAD_READ_TIMEOUT).await?
    else {
        return Ok(());
    };

    let parsed = match parse_http_head(&head_bytes) {
        Ok(p) => p,
        Err(msg) => {
            write_json_error(
                &mut stream,
                400,
                "Bad Request",
                "invalid_request",
                msg,
                None,
                None,
            )
            .await?;
            return Ok(());
        }
    };

    // Extract and validate Host header presence (reject duplicates).
    let host_headers: Vec<&str> = parsed
        .headers
        .iter()
        .filter(|(k, _)| k.eq_ignore_ascii_case("host"))
        .map(|(_, v)| v.as_str())
        .collect();

    if host_headers.len() > 1 {
        warn!(
            decision = "deny",
            method = %parsed.method,
            target = %parsed.target,
            reason = "duplicate_host_header",
            "egress proxy rejected request with multiple Host headers"
        );
        write_json_error(
            &mut stream,
            403,
            "Forbidden",
            "host_header_mismatch",
            "multiple Host headers are not permitted".to_string(),
            None,
            None,
        )
        .await?;
        return Ok(());
    }

    let host_header: Option<String> = host_headers.first().map(|s| (*s).to_string());
    if parsed.version == "HTTP/1.1" && host_header.is_none() {
        write_json_error(
            &mut stream,
            400,
            "Bad Request",
            "missing_host_header",
            "HTTP/1.1 requests must include a Host header".to_string(),
            None,
            None,
        )
        .await?;
        return Ok(());
    }

    if parsed.method.eq_ignore_ascii_case("CONNECT") {
        handle_connect(
            stream,
            parsed,
            host_header.as_deref(),
            leftover,
            &allowlist,
            &rate_limiter,
        )
        .await
    } else {
        handle_http_forward(
            stream,
            parsed,
            host_header.as_deref(),
            leftover,
            &allowlist,
            &vault,
            &rate_limiter,
        )
        .await
    }
}

async fn handle_connect(
    mut client_stream: TcpStream,
    parsed: ParsedHttpHead,
    host_header: Option<&str>,
    leftover: Vec<u8>,
    allowlist: &HostAllowlist,
    rate_limiter: &EgressRateLimiter,
) -> Result<(), EgressError> {
    let (target_host, target_port_opt) = match parse_host_port(&parsed.target) {
        Ok(pair) => pair,
        Err(err) => {
            write_json_error(
                &mut client_stream,
                400,
                "Bad Request",
                "invalid_connect_target",
                err.to_string(),
                None,
                None,
            )
            .await?;
            return Ok(());
        }
    };

    let Some(target_port) = target_port_opt else {
        write_json_error(
            &mut client_stream,
            400,
            "Bad Request",
            "invalid_connect_target",
            "CONNECT target must include an explicit :port".to_string(),
            Some(&target_host),
            None,
        )
        .await?;
        return Ok(());
    };

    if let Some(hh) = host_header {
        if let Err(err) = validate_host_header_matches(hh, &target_host, Some(target_port)) {
            warn!(
                decision = "deny",
                method = "CONNECT",
                target_host = %target_host,
                target_port = target_port,
                host_header = %hh,
                reason = "host_header_mismatch",
                "egress proxy denied CONNECT due to Host header mismatch"
            );
            write_json_error(
                &mut client_stream,
                403,
                "Forbidden",
                "host_header_mismatch",
                err.to_string(),
                Some(&target_host),
                Some(target_port),
            )
            .await?;
            return Ok(());
        }
    }

    if !allowlist.is_allowed(&target_host, Some(target_port)) {
        warn!(
            decision = "deny",
            method = "CONNECT",
            target_host = %target_host,
            target_port = target_port,
            reason = "host_not_allowlisted",
            "egress proxy denied CONNECT tunnel"
        );
        write_json_error(
            &mut client_stream,
            403,
            "Forbidden",
            "egress_denied",
            format!("CONNECT to '{target_host}:{target_port}' is denied by egress allowlist"),
            Some(&target_host),
            Some(target_port),
        )
        .await?;
        return Ok(());
    }

    if let Err(err) = rate_limiter.check_and_record(&target_host) {
        warn!(
            decision = "deny",
            method = "CONNECT",
            target_host = %target_host,
            target_port = target_port,
            reason = %err,
            "egress proxy rate-limited CONNECT tunnel"
        );
        write_json_error(
            &mut client_stream,
            429,
            "Too Many Requests",
            "rate_limited",
            err.to_string(),
            Some(&target_host),
            Some(target_port),
        )
        .await?;
        return Ok(());
    }

    let resolved_addrs = match resolve_and_validate_addrs(allowlist, &target_host, target_port).await
    {
        Ok(addrs) => addrs,
        Err(EgressError::HostDenied { reason, .. }) => {
            warn!(
                decision = "deny",
                method = "CONNECT",
                target_host = %target_host,
                target_port = target_port,
                reason = %reason,
                "egress proxy denied CONNECT due to blocked resolved IP"
            );
            write_json_error(
                &mut client_stream,
                403,
                "Forbidden",
                "egress_denied",
                reason,
                Some(&target_host),
                Some(target_port),
            )
            .await?;
            return Ok(());
        }
        Err(err) => {
            write_json_error(
                &mut client_stream,
                502,
                "Bad Gateway",
                "upstream_resolution_failed",
                err.to_string(),
                Some(&target_host),
                Some(target_port),
            )
            .await?;
            return Ok(());
        }
    };

    let mut upstream = match connect_first_addr(&resolved_addrs).await {
        Ok(stream) => stream,
        Err(err) => {
            write_json_error(
                &mut client_stream,
                502,
                "Bad Gateway",
                "upstream_connect_failed",
                err.to_string(),
                Some(&target_host),
                Some(target_port),
            )
            .await?;
            return Ok(());
        }
    };

    info!(
        decision = "allow",
        method = "CONNECT",
        target_host = %target_host,
        target_port = target_port,
        "egress proxy established CONNECT tunnel"
    );

    client_stream
        .write_all(b"HTTP/1.1 200 Connection Established\r\n\r\n")
        .await?;
    client_stream.flush().await?;

    if !leftover.is_empty() {
        upstream.write_all(&leftover).await?;
    }

    let _ = tokio::io::copy_bidirectional(&mut client_stream, &mut upstream).await;
    Ok(())
}

async fn handle_http_forward(
    mut client_stream: TcpStream,
    parsed: ParsedHttpHead,
    host_header: Option<&str>,
    leftover: Vec<u8>,
    allowlist: &HostAllowlist,
    vault: &SecretVault,
    rate_limiter: &EgressRateLimiter,
) -> Result<(), EgressError> {
    let (parsed_url, target_host, target_port) = match parse_and_validate_url(&parsed.target) {
        Ok(v) => v,
        Err(err) => {
            write_json_error(
                &mut client_stream,
                400,
                "Bad Request",
                "invalid_target_url",
                err.to_string(),
                None,
                None,
            )
            .await?;
            return Ok(());
        }
    };

    if let Some(hh) = host_header {
        if let Err(err) = validate_host_header_matches(hh, &target_host, target_port) {
            warn!(
                decision = "deny",
                method = %parsed.method,
                target_host = %target_host,
                target_port = ?target_port,
                host_header = %hh,
                reason = "host_header_mismatch",
                "egress proxy denied HTTP request due to Host header mismatch"
            );
            write_json_error(
                &mut client_stream,
                403,
                "Forbidden",
                "host_header_mismatch",
                err.to_string(),
                Some(&target_host),
                target_port,
            )
            .await?;
            return Ok(());
        }
    }

    if !allowlist.is_allowed(&target_host, target_port) {
        warn!(
            decision = "deny",
            method = %parsed.method,
            target_host = %target_host,
            target_port = ?target_port,
            reason = "host_not_allowlisted",
            "egress proxy denied HTTP request"
        );
        write_json_error(
            &mut client_stream,
            403,
            "Forbidden",
            "egress_denied",
            format!("egress to '{target_host}' is denied by allowlist"),
            Some(&target_host),
            target_port,
        )
        .await?;
        return Ok(());
    }

    if let Err(err) = rate_limiter.check_and_record(&target_host) {
        warn!(
            decision = "deny",
            method = %parsed.method,
            target_host = %target_host,
            target_port = ?target_port,
            reason = %err,
            "egress proxy rate-limited HTTP request"
        );
        write_json_error(
            &mut client_stream,
            429,
            "Too Many Requests",
            "rate_limited",
            err.to_string(),
            Some(&target_host),
            target_port,
        )
        .await?;
        return Ok(());
    }

    let body = match read_request_body(&mut client_stream, &parsed.headers, leftover).await {
        Ok(b) => b,
        Err(msg) => {
            write_json_error(
                &mut client_stream,
                400,
                "Bad Request",
                "invalid_request_body",
                msg,
                Some(&target_host),
                target_port,
            )
            .await?;
            return Ok(());
        }
    };

    let reqwest_method = match Method::from_bytes(parsed.method.as_bytes()) {
        Ok(m) => m,
        Err(_) => {
            write_json_error(
                &mut client_stream,
                400,
                "Bad Request",
                "invalid_method",
                format!("unsupported HTTP method '{}'", parsed.method),
                Some(&target_host),
                target_port,
            )
            .await?;
            return Ok(());
        }
    };

    // Scan caller-supplied URL, headers, and body BEFORE vault secret injection.
    let vault_secrets = vault.all_secret_values();
    if let Err(err) = scan_outbound_request(
        &parsed.method,
        &parsed.target,
        &parsed.headers,
        (!body.is_empty()).then_some(body.as_slice()),
        &vault_secrets,
        DEFAULT_MAX_OUTBOUND_BODY_BYTES,
    ) {
        warn!(
            decision = "deny",
            method = %reqwest_method,
            target_host = %target_host,
            target_port = ?target_port,
            reason = %err,
            "egress proxy blocked HTTP request via DLP"
        );
        write_json_error(
            &mut client_stream,
            403,
            "Forbidden",
            "exfiltration_blocked",
            err.to_string(),
            Some(&target_host),
            target_port,
        )
        .await?;
        return Ok(());
    }

    let effective_port = target_port.unwrap_or(80);
    let validated_addrs =
        match resolve_and_validate_addrs(allowlist, &target_host, effective_port).await {
            Ok(addrs) => addrs,
            Err(EgressError::HostDenied { reason, .. }) => {
                warn!(
                    decision = "deny",
                    method = %parsed.method,
                    target_host = %target_host,
                    target_port = effective_port,
                    reason = %reason,
                    "egress proxy denied HTTP request due to blocked resolved IP"
                );
                write_json_error(
                    &mut client_stream,
                    403,
                    "Forbidden",
                    "egress_denied",
                    reason,
                    Some(&target_host),
                    Some(effective_port),
                )
                .await?;
                return Ok(());
            }
            Err(other) => {
                write_json_error(
                    &mut client_stream,
                    502,
                    "Bad Gateway",
                    "upstream_resolution_failed",
                    other.to_string(),
                    Some(&target_host),
                    Some(effective_port),
                )
                .await?;
                return Ok(());
            }
        };

    let mut header_map = HeaderMap::new();
    for (name, value) in &parsed.headers {
        if is_hop_by_hop_or_host_header(name) {
            continue;
        }
        if let (Ok(hname), Ok(hval)) = (
            HeaderName::from_bytes(name.as_bytes()),
            HeaderValue::from_str(value),
        ) {
            header_map.append(hname, hval);
        }
    }

    let injected = inject_vault_headers(vault, &target_host, &mut header_map)?;

    info!(
        decision = "allow",
        method = %reqwest_method,
        target_host = %target_host,
        target_port = effective_port,
        injected_header_count = injected,
        "egress proxy forwarding HTTP request"
    );

    let pinned_http = match build_pinned_http_client(&target_host, &validated_addrs) {
        Ok(client) => client,
        Err(err) => {
            write_json_error(
                &mut client_stream,
                502,
                "Bad Gateway",
                "upstream_client_error",
                err.to_string(),
                Some(&target_host),
                target_port,
            )
            .await?;
            return Ok(());
        }
    };

    let mut req_builder = pinned_http
        .request(reqwest_method, parsed_url)
        .headers(header_map);
    if !body.is_empty() {
        req_builder = req_builder.body(body);
    }

    let resp = match req_builder.send().await {
        Ok(r) => r,
        Err(err) => {
            write_json_error(
                &mut client_stream,
                502,
                "Bad Gateway",
                "upstream_request_failed",
                err.to_string(),
                Some(&target_host),
                target_port,
            )
            .await?;
            return Ok(());
        }
    };

    let status = resp.status();
    let reason = status.canonical_reason().unwrap_or("OK");
    let resp_headers = resp.headers().clone();
    let resp_body = match read_upstream_response_bounded(resp, MAX_BODY_BYTES).await {
        Ok(body) => body,
        Err(UpstreamBodyError::TooLarge { limit }) => {
            let msg = format!(
                "upstream response body exceeded the {limit} byte ({} MiB) limit",
                limit / (1024 * 1024)
            );
            warn!(
                decision = "deny",
                error = "upstream_response_too_large",
                target_host = %target_host,
                target_port = ?target_port,
                limit_bytes = limit,
                "egress proxy rejected oversized upstream response"
            );
            write_json_error(
                &mut client_stream,
                502,
                "Bad Gateway",
                "upstream_response_too_large",
                msg,
                Some(&target_host),
                target_port,
            )
            .await?;
            return Ok(());
        }
        Err(UpstreamBodyError::ReadFailed(err)) => {
            let msg = format!("failed to read upstream response body: {err}");
            warn!(
                decision = "deny",
                error = "upstream_response_read_failed",
                target_host = %target_host,
                target_port = ?target_port,
                reason = %err,
                "egress proxy failed while reading upstream response body"
            );
            write_json_error(
                &mut client_stream,
                502,
                "Bad Gateway",
                "upstream_response_read_failed",
                msg,
                Some(&target_host),
                target_port,
            )
            .await?;
            return Ok(());
        }
    };

    let mut response_head = format!("HTTP/1.1 {} {}\r\n", status.as_u16(), reason);
    for (name, value) in &resp_headers {
        let key = name.as_str();
        // Do NOT strip `content-encoding`: workspace reqwest has no decompression feature
        // enabled, so `resp.chunk()` forwards the raw encoded bytes byte-identical while
        // `Content-Length` is recomputed below.
        if key.eq_ignore_ascii_case("transfer-encoding")
            || key.eq_ignore_ascii_case("connection")
            || key.eq_ignore_ascii_case("keep-alive")
            || key.eq_ignore_ascii_case("content-length")
        {
            continue;
        }
        if let Ok(val_str) = value.to_str() {
            response_head.push_str(&format!("{key}: {val_str}\r\n"));
        }
    }
    response_head.push_str(&format!("Content-Length: {}\r\n", resp_body.len()));
    response_head.push_str("Connection: close\r\n\r\n");

    client_stream.write_all(response_head.as_bytes()).await?;
    if !resp_body.is_empty() {
        client_stream.write_all(&resp_body).await?;
    }
    client_stream.flush().await?;

    Ok(())
}

enum UpstreamBodyError {
    TooLarge { limit: usize },
    ReadFailed(String),
}

async fn read_upstream_response_bounded(
    mut resp: reqwest::Response,
    max_bytes: usize,
) -> Result<Vec<u8>, UpstreamBodyError> {
    if let Some(len) = resp.content_length() {
        if len > max_bytes as u64 {
            return Err(UpstreamBodyError::TooLarge { limit: max_bytes });
        }
    }
    let mut buf = Vec::new();
    while let Some(chunk) = resp
        .chunk()
        .await
        .map_err(|e| UpstreamBodyError::ReadFailed(e.to_string()))?
    {
        if buf.len().saturating_add(chunk.len()) > max_bytes {
            return Err(UpstreamBodyError::TooLarge { limit: max_bytes });
        }
        buf.extend_from_slice(&chunk);
    }
    Ok(buf)
}

async fn read_http_head_with_timeout(
    stream: &mut TcpStream,
    timeout: Duration,
) -> Result<Option<(Vec<u8>, Vec<u8>)>, EgressError> {
    match tokio::time::timeout(timeout, read_http_head(stream)).await {
        Ok(res) => res,
        Err(_) => {
            debug!(
                timeout_ms = timeout.as_millis() as u64,
                "egress proxy timed out reading HTTP request headers"
            );
            Ok(None)
        }
    }
}

async fn read_http_head(stream: &mut TcpStream) -> Result<Option<(Vec<u8>, Vec<u8>)>, EgressError> {
    let mut buf = Vec::with_capacity(2048);
    let mut chunk = [0u8; 2048];

    loop {
        if let Some(pos) = find_subsequence(&buf, b"\r\n\r\n") {
            let head = buf[..pos].to_vec();
            let leftover = buf[pos + 4..].to_vec();
            return Ok(Some((head, leftover)));
        }
        if buf.len() >= MAX_HEADER_BYTES {
            return Err(EgressError::InvalidRequest(
                "HTTP request headers exceed maximum size".to_string(),
            ));
        }
        let n = stream.read(&mut chunk).await?;
        if n == 0 {
            if buf.is_empty() {
                return Ok(None);
            }
            return Err(EgressError::InvalidRequest(
                "unexpected EOF while reading HTTP headers".to_string(),
            ));
        }
        buf.extend_from_slice(&chunk[..n]);
    }
}

fn parse_http_head(head_bytes: &[u8]) -> Result<ParsedHttpHead, String> {
    let head_str = std::str::from_utf8(head_bytes)
        .map_err(|_| "HTTP request headers must be valid UTF-8".to_string())?;
    let mut lines = head_str.split("\r\n");
    let request_line = lines
        .next()
        .ok_or_else(|| "missing HTTP request line".to_string())?;

    let mut parts = request_line.split(' ');
    let method = parts
        .next()
        .filter(|s| !s.is_empty())
        .ok_or_else(|| "missing HTTP method".to_string())?
        .to_string();
    let target = parts
        .next()
        .filter(|s| !s.is_empty())
        .ok_or_else(|| "missing HTTP request target".to_string())?
        .to_string();
    let version = parts
        .next()
        .filter(|s| s.starts_with("HTTP/1."))
        .ok_or_else(|| "unsupported or missing HTTP version".to_string())?
        .to_string();
    if parts.next().is_some() {
        return Err("malformed HTTP request line".to_string());
    }

    let mut headers = Vec::new();
    for line in lines {
        if line.is_empty() {
            continue;
        }
        let Some((name, value)) = line.split_once(':') else {
            return Err(format!("malformed HTTP header line '{line}'"));
        };
        let name = name.trim();
        if name.is_empty() || name.chars().any(char::is_whitespace) {
            return Err(format!("invalid HTTP header name '{name}'"));
        }
        headers.push((name.to_string(), value.trim().to_string()));
    }

    Ok(ParsedHttpHead {
        method,
        target,
        version,
        headers,
    })
}

async fn read_request_body(
    stream: &mut TcpStream,
    headers: &[(String, String)],
    leftover: Vec<u8>,
) -> Result<Vec<u8>, String> {
    let mut content_length: Option<usize> = None;
    let mut is_chunked = false;

    for (name, value) in headers {
        if name.eq_ignore_ascii_case("transfer-encoding") {
            if value.to_ascii_lowercase().contains("chunked") {
                is_chunked = true;
            }
        } else if name.eq_ignore_ascii_case("content-length") {
            let parsed_len: usize = value
                .parse()
                .map_err(|_| format!("invalid Content-Length '{value}'"))?;
            if let Some(prev) = content_length {
                if prev != parsed_len {
                    return Err("conflicting Content-Length headers".to_string());
                }
            }
            content_length = Some(parsed_len);
        }
    }

    if is_chunked && content_length.is_some() {
        return Err(
            "request must not include both Transfer-Encoding and Content-Length".to_string(),
        );
    }

    if let Some(len) = content_length {
        if len > MAX_BODY_BYTES {
            return Err(format!(
                "request body length {len} exceeds maximum {MAX_BODY_BYTES}"
            ));
        }
        let mut body = leftover;
        while body.len() < len {
            let mut buf = [0u8; 4096];
            let to_read = (len - body.len()).min(buf.len());
            let n = stream
                .read(&mut buf[..to_read])
                .await
                .map_err(|e| format!("failed reading request body: {e}"))?;
            if n == 0 {
                return Err("unexpected EOF while reading request body".to_string());
            }
            body.extend_from_slice(&buf[..n]);
        }
        body.truncate(len);
        return Ok(body);
    }

    if is_chunked {
        return read_chunked_body(stream, leftover).await;
    }

    Ok(Vec::new())
}

async fn read_chunked_body(stream: &mut TcpStream, mut buf: Vec<u8>) -> Result<Vec<u8>, String> {
    let mut decoded = Vec::new();
    let mut tmp = [0u8; 4096];

    loop {
        let crlf_pos = loop {
            if let Some(pos) = find_subsequence(&buf, b"\r\n") {
                break pos;
            }
            let n = stream
                .read(&mut tmp)
                .await
                .map_err(|e| format!("failed reading chunk size: {e}"))?;
            if n == 0 {
                return Err("unexpected EOF in chunked body".to_string());
            }
            buf.extend_from_slice(&tmp[..n]);
            if buf.len() > MAX_BODY_BYTES {
                return Err("chunked body exceeded maximum size".to_string());
            }
        };

        let size_line = std::str::from_utf8(&buf[..crlf_pos])
            .map_err(|_| "invalid UTF-8 in chunk size".to_string())?;
        let size_hex = size_line.split(';').next().unwrap_or("").trim();
        let chunk_size = usize::from_str_radix(size_hex, 16)
            .map_err(|_| format!("invalid chunk size '{size_hex}'"))?;
        buf.drain(..crlf_pos + 2);

        if chunk_size == 0 {
            return Ok(decoded);
        }

        if decoded.len().saturating_add(chunk_size) > MAX_BODY_BYTES {
            return Err("chunked body exceeded maximum size".to_string());
        }

        while buf.len() < chunk_size + 2 {
            let n = stream
                .read(&mut tmp)
                .await
                .map_err(|e| format!("failed reading chunk data: {e}"))?;
            if n == 0 {
                return Err("unexpected EOF in chunk data".to_string());
            }
            buf.extend_from_slice(&tmp[..n]);
        }

        decoded.extend_from_slice(&buf[..chunk_size]);
        if &buf[chunk_size..chunk_size + 2] != b"\r\n" {
            return Err("malformed chunk terminator".to_string());
        }
        buf.drain(..chunk_size + 2);
    }
}

fn parse_and_validate_url(raw_url: &str) -> Result<(Url, String, Option<u16>), EgressError> {
    let parsed = Url::parse(raw_url)
        .map_err(|e| EgressError::InvalidUrl(format!("failed to parse URL '{raw_url}': {e}")))?;

    let scheme = parsed.scheme();
    if scheme != "http" && scheme != "https" {
        return Err(EgressError::InvalidUrl(format!(
            "unsupported URL scheme '{scheme}'"
        )));
    }

    if !parsed.username().is_empty() || parsed.password().is_some() {
        return Err(EgressError::InvalidUrl(
            "URL userinfo is not permitted in egress requests".to_string(),
        ));
    }

    let raw_host = parsed
        .host_str()
        .ok_or_else(|| EgressError::InvalidUrl("URL is missing a host".to_string()))?;

    let normalized_host = normalize_host(raw_host)
        .ok_or_else(|| EgressError::InvalidUrl(format!("invalid host '{raw_host}'")))?;

    let port = parsed.port_or_known_default();
    Ok((parsed, normalized_host, port))
}

/// Parses `host` or `host:port` (including bracketed IPv6 `[::1]:port`) into `(normalized_host, Option<u16>)`.
fn parse_host_port(raw: &str) -> Result<(String, Option<u16>), EgressError> {
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed.chars().any(|c| c.is_whitespace() || c.is_control()) {
        return Err(EgressError::InvalidRequest(format!(
            "invalid host[:port] value '{raw}'"
        )));
    }

    if trimmed.starts_with('[') {
        let Some(close_idx) = trimmed.find(']') else {
            return Err(EgressError::InvalidRequest(format!(
                "unclosed IPv6 bracket in '{raw}'"
            )));
        };
        let ip_inner = &trimmed[1..close_idx];
        let v6 = Ipv6Addr::from_str(ip_inner).map_err(|_| {
            EgressError::InvalidRequest(format!("invalid IPv6 address in '{raw}'"))
        })?;
        let rest = &trimmed[close_idx + 1..];
        let port = if rest.is_empty() {
            None
        } else if let Some(port_str) = rest.strip_prefix(':') {
            let p: u16 = port_str.parse().map_err(|_| {
                EgressError::InvalidRequest(format!("invalid port '{port_str}' in '{raw}'"))
            })?;
            if p == 0 {
                return Err(EgressError::InvalidRequest(
                    "port must be greater than 0".to_string(),
                ));
            }
            Some(p)
        } else {
            return Err(EgressError::InvalidRequest(format!(
                "unexpected characters after ']' in '{raw}'"
            )));
        };
        return Ok((v6.to_string(), port));
    }

    // Bare IPv6 address without brackets (no port).
    if let Ok(ip) = IpAddr::from_str(trimmed) {
        return Ok((ip.to_string(), None));
    }

    let (host_part, port_opt) = match trimmed.rsplit_once(':') {
        Some((h, p)) => {
            let port: u16 = p.parse().map_err(|_| {
                EgressError::InvalidRequest(format!("invalid port '{p}' in '{raw}'"))
            })?;
            if port == 0 {
                return Err(EgressError::InvalidRequest(
                    "port must be greater than 0".to_string(),
                ));
            }
            (h, Some(port))
        }
        None => (trimmed, None),
    };

    let normalized = normalize_host(host_part).ok_or_else(|| {
        EgressError::InvalidRequest(format!("invalid host '{host_part}' in '{raw}'"))
    })?;

    Ok((normalized, port_opt))
}

fn validate_host_header_matches(
    host_header: &str,
    target_host: &str,
    target_port: Option<u16>,
) -> Result<(), EgressError> {
    let (header_host, header_port) = parse_host_port(host_header).map_err(|_| {
        EgressError::HostHeaderMismatch {
            target_host: target_host.to_string(),
            header_host: host_header.to_string(),
        }
    })?;

    if header_host != target_host {
        return Err(EgressError::HostHeaderMismatch {
            target_host: target_host.to_string(),
            header_host,
        });
    }

    if let (Some(hp), Some(tp)) = (header_port, target_port) {
        if hp != tp {
            return Err(EgressError::HostHeaderMismatch {
                target_host: format!("{target_host}:{tp}"),
                header_host: format!("{header_host}:{hp}"),
            });
        }
    }

    Ok(())
}

async fn resolve_and_validate_addrs(
    allowlist: &HostAllowlist,
    host: &str,
    port: u16,
) -> Result<Vec<SocketAddr>, EgressError> {
    let addrs: Vec<SocketAddr> = tokio::net::lookup_host((host, port))
        .await
        .map_err(EgressError::Io)?
        .collect();

    if addrs.is_empty() {
        return Err(EgressError::InvalidRequest(format!(
            "DNS resolution for '{host}:{port}' returned no addresses"
        )));
    }

    for addr in &addrs {
        if !allowlist.is_resolved_ip_allowed_for_host(host, addr.ip(), Some(port)) {
            let reason = if allowlist.allows_public_web() {
                format!(
                    "resolved IP '{}' is a blocked private, loopback, link-local, or reserved address",
                    addr.ip()
                )
            } else {
                format!(
                    "resolved IP '{}' is a blocked link-local or cloud-metadata address",
                    addr.ip()
                )
            };
            return Err(EgressError::HostDenied {
                host: host.to_string(),
                port: Some(port),
                reason,
            });
        }
    }

    Ok(addrs)
}

async fn connect_first_addr(addrs: &[SocketAddr]) -> Result<TcpStream, std::io::Error> {
    let mut last_err = None;
    for addr in addrs {
        match TcpStream::connect(addr).await {
            Ok(stream) => return Ok(stream),
            Err(err) => last_err = Some(err),
        }
    }
    Err(last_err.unwrap_or_else(|| {
        std::io::Error::new(std::io::ErrorKind::AddrNotAvailable, "no addresses to connect")
    }))
}

fn inject_vault_headers(
    vault: &SecretVault,
    target_host: &str,
    headers: &mut HeaderMap,
) -> Result<usize, EgressError> {
    let secret_headers = vault.headers_for_host(target_host);
    let count = secret_headers.len();
    for (name, value) in secret_headers {
        let hname = HeaderName::from_bytes(name.as_bytes()).map_err(|_| {
            EgressError::InvalidSecretRule(format!("invalid vault header name '{name}'"))
        })?;
        let hval = HeaderValue::from_str(&value).map_err(|_| {
            EgressError::InvalidSecretRule(format!("invalid vault header value for '{name}'"))
        })?;
        // Use `insert` (not `append`) to overwrite any caller-supplied value for the same header.
        headers.insert(hname, hval);
    }
    Ok(count)
}

fn is_hop_by_hop_or_host_header(name: &str) -> bool {
    name.eq_ignore_ascii_case("host")
        || name.eq_ignore_ascii_case("connection")
        || name.eq_ignore_ascii_case("keep-alive")
        || name.eq_ignore_ascii_case("proxy-authenticate")
        || name.eq_ignore_ascii_case("proxy-authorization")
        || name.eq_ignore_ascii_case("proxy-connection")
        || name.eq_ignore_ascii_case("te")
        || name.eq_ignore_ascii_case("trailer")
        || name.eq_ignore_ascii_case("transfer-encoding")
        || name.eq_ignore_ascii_case("upgrade")
        || name.eq_ignore_ascii_case("content-length")
}

async fn write_json_error(
    stream: &mut TcpStream,
    status_code: u16,
    reason: &str,
    error_code: &str,
    message: String,
    host: Option<&str>,
    port: Option<u16>,
) -> Result<(), EgressError> {
    let payload = ProxyErrorBody {
        error: error_code,
        message,
        host,
        port,
    };
    let json = serde_json::to_string(&payload)
        .unwrap_or_else(|_| "{\"error\":\"internal_error\"}".to_string());
    let response = format!(
        "HTTP/1.1 {status_code} {reason}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{json}",
        json.len()
    );
    stream.write_all(response.as_bytes()).await?;
    stream.flush().await?;
    Ok(())
}

fn find_subsequence(haystack: &[u8], needle: &[u8]) -> Option<usize> {
    haystack.windows(needle.len()).position(|w| w == needle)
}

#[cfg(test)]
mod tests {
    use std::collections::HashMap;

    use serde_json::Value;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpListener;

    use super::*;
    use crate::vault::SecretRule;

    /// Spawns a local loopback HTTP test server that echoes back request path and headers as JSON.
    async fn spawn_echo_http_server() -> (SocketAddr, JoinHandle<()>) {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();

        let handle = tokio::spawn(async move {
            loop {
                let Ok((mut socket, _)) = listener.accept().await else {
                    break;
                };
                tokio::spawn(async move {
                    let mut buf = Vec::new();
                    let mut tmp = [0u8; 2048];
                    loop {
                        let Ok(n) = socket.read(&mut tmp).await else {
                            return;
                        };
                        if n == 0 {
                            return;
                        }
                        buf.extend_from_slice(&tmp[..n]);
                        if find_subsequence(&buf, b"\r\n\r\n").is_some() {
                            break;
                        }
                    }

                    let head_end = find_subsequence(&buf, b"\r\n\r\n").unwrap();
                    let head = std::str::from_utf8(&buf[..head_end]).unwrap();
                    let mut lines = head.split("\r\n");
                    let req_line = lines.next().unwrap_or("");
                    let mut headers_map: HashMap<String, String> = HashMap::new();
                    for line in lines {
                        if let Some((k, v)) = line.split_once(':') {
                            headers_map
                                .insert(k.trim().to_ascii_lowercase(), v.trim().to_string());
                        }
                    }

                    let body = serde_json::json!({
                        "request_line": req_line,
                        "headers": headers_map,
                    })
                    .to_string();

                    let resp = format!(
                        "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                        body.len()
                    );
                    let _ = socket.write_all(resp.as_bytes()).await;
                    let _ = socket.flush().await;
                });
            }
        });

        (addr, handle)
    }

    /// Spawns a simple TCP echo server on loopback for testing `CONNECT` tunnels.
    async fn spawn_tcp_echo_server() -> (SocketAddr, JoinHandle<()>) {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();

        let handle = tokio::spawn(async move {
            loop {
                let Ok((mut socket, _)) = listener.accept().await else {
                    break;
                };
                tokio::spawn(async move {
                    let mut buf = [0u8; 1024];
                    while let Ok(n) = socket.read(&mut buf).await {
                        if n == 0 {
                            break;
                        }
                        if socket.write_all(&buf[..n]).await.is_err() {
                            break;
                        }
                    }
                });
            }
        });

        (addr, handle)
    }

    /// Sends a raw HTTP request string to `addr` and returns the full response string.
    async fn send_raw_http(addr: SocketAddr, request: &str) -> String {
        let mut stream = TcpStream::connect(addr).await.unwrap();
        stream.write_all(request.as_bytes()).await.unwrap();
        stream.flush().await.unwrap();

        let mut resp = Vec::new();
        stream.read_to_end(&mut resp).await.unwrap();
        String::from_utf8(resp).unwrap()
    }

    #[tokio::test]
    async fn allowed_host_succeeds_and_receives_injected_secret_header() {
        let (target_addr, target_handle) = spawn_echo_http_server().await;

        let allowlist =
            HostAllowlist::new(&[format!("127.0.0.1:{}", target_addr.port())]).unwrap();
        let mut vault = SecretVault::new();
        vault
            .insert(
                "local_api_key",
                SecretRule::new(
                    "X-Vault-Secret",
                    "super-secret-token-xyz",
                    vec!["127.0.0.1".to_string()],
                ),
            )
            .unwrap();

        let proxy = EgressProxy::start(allowlist, vault).await.unwrap();

        let req = format!(
            "GET http://127.0.0.1:{}/v1/data HTTP/1.1\r\nHost: 127.0.0.1:{}\r\nX-Client-Header: hello\r\n\r\n",
            target_addr.port(),
            target_addr.port()
        );
        let raw_resp = send_raw_http(proxy.local_addr(), &req).await;
        assert!(
            raw_resp.starts_with("HTTP/1.1 200 OK\r\n"),
            "unexpected response: {raw_resp}"
        );

        let (_, body) = raw_resp.split_once("\r\n\r\n").unwrap();
        let json: Value = serde_json::from_str(body).unwrap();
        assert_eq!(
            json["headers"]["x-vault-secret"],
            Value::String("super-secret-token-xyz".to_string())
        );
        assert_eq!(
            json["headers"]["x-client-header"],
            Value::String("hello".to_string())
        );

        target_handle.abort();
    }

    #[tokio::test]
    async fn non_allowlisted_host_returns_403_forbidden_with_json_body() {
        let (target_addr, target_handle) = spawn_echo_http_server().await;

        // Allowlist only permits docs.rs, NOT 127.0.0.1
        let allowlist = HostAllowlist::new(&["docs.rs".to_string()]).unwrap();
        let proxy = EgressProxy::start(allowlist, SecretVault::new())
            .await
            .unwrap();

        let req = format!(
            "GET http://127.0.0.1:{}/secret HTTP/1.1\r\nHost: 127.0.0.1:{}\r\n\r\n",
            target_addr.port(),
            target_addr.port()
        );
        let raw_resp = send_raw_http(proxy.local_addr(), &req).await;
        assert!(
            raw_resp.starts_with("HTTP/1.1 403 Forbidden\r\n"),
            "expected 403, got: {raw_resp}"
        );

        let (_, body) = raw_resp.split_once("\r\n\r\n").unwrap();
        let json: Value = serde_json::from_str(body).unwrap();
        assert_eq!(json["error"], "egress_denied");

        target_handle.abort();
    }

    #[tokio::test]
    async fn host_header_mismatch_spoofing_returns_403() {
        let (target_addr, target_handle) = spawn_echo_http_server().await;

        let allowlist = HostAllowlist::new(&[
            format!("127.0.0.1:{}", target_addr.port()),
            "docs.rs".to_string(),
        ])
        .unwrap();
        let proxy = EgressProxy::start(allowlist, SecretVault::new())
            .await
            .unwrap();

        // Request target is 127.0.0.1:<port>, but Host header spoofs docs.rs
        let req = format!(
            "GET http://127.0.0.1:{}/spoof HTTP/1.1\r\nHost: docs.rs\r\n\r\n",
            target_addr.port()
        );
        let raw_resp = send_raw_http(proxy.local_addr(), &req).await;
        assert!(
            raw_resp.starts_with("HTTP/1.1 403 Forbidden\r\n"),
            "expected 403 for Host spoofing, got: {raw_resp}"
        );

        let (_, body) = raw_resp.split_once("\r\n\r\n").unwrap();
        let json: Value = serde_json::from_str(body).unwrap();
        assert_eq!(json["error"], "host_header_mismatch");

        target_handle.abort();
    }

    #[tokio::test]
    async fn secret_is_never_injected_on_different_allowed_host() {
        let (target_addr, target_handle) = spawn_echo_http_server().await;

        // Allow both 127.0.0.1:<port> and localhost:<port>, but scope the secret ONLY to localhost
        let allowlist = HostAllowlist::new(&[
            format!("127.0.0.1:{}", target_addr.port()),
            format!("localhost:{}", target_addr.port()),
        ])
        .unwrap();
        let mut vault = SecretVault::new();
        vault
            .insert(
                "localhost_only_secret",
                SecretRule::new(
                    "Authorization",
                    "Bearer localhost-only-token",
                    vec!["localhost".to_string()],
                ),
            )
            .unwrap();

        let proxy = EgressProxy::start(allowlist, vault).await.unwrap();

        // Request to 127.0.0.1 must succeed, but MUST NOT receive the localhost-scoped secret!
        let req_ip = format!(
            "GET http://127.0.0.1:{}/check HTTP/1.1\r\nHost: 127.0.0.1:{}\r\n\r\n",
            target_addr.port(),
            target_addr.port()
        );
        let resp_ip = send_raw_http(proxy.local_addr(), &req_ip).await;
        assert!(resp_ip.starts_with("HTTP/1.1 200 OK\r\n"));
        let (_, body_ip) = resp_ip.split_once("\r\n\r\n").unwrap();
        let json_ip: Value = serde_json::from_str(body_ip).unwrap();
        assert!(
            json_ip["headers"].get("authorization").is_none(),
            "secret leaked to non-matching allowed host 127.0.0.1: {json_ip}"
        );

        // Request to localhost DOES receive the secret
        let req_localhost = format!(
            "GET http://localhost:{}/check HTTP/1.1\r\nHost: localhost:{}\r\n\r\n",
            target_addr.port(),
            target_addr.port()
        );
        let resp_localhost = send_raw_http(proxy.local_addr(), &req_localhost).await;
        assert!(resp_localhost.starts_with("HTTP/1.1 200 OK\r\n"));
        let (_, body_lh) = resp_localhost.split_once("\r\n\r\n").unwrap();
        let json_lh: Value = serde_json::from_str(body_lh).unwrap();
        assert_eq!(
            json_lh["headers"]["authorization"],
            Value::String("Bearer localhost-only-token".to_string())
        );

        target_handle.abort();
    }

    #[tokio::test]
    async fn connect_to_disallowed_host_returns_403_and_allowed_loopback_succeeds() {
        let (echo_addr, echo_handle) = spawn_tcp_echo_server().await;

        let allowlist =
            HostAllowlist::new(&[format!("127.0.0.1:{}", echo_addr.port())]).unwrap();
        let proxy = EgressProxy::start(allowlist, SecretVault::new())
            .await
            .unwrap();

        // 1. CONNECT to disallowed host returns 403
        let denied_req = "CONNECT evil.example.com:443 HTTP/1.1\r\nHost: evil.example.com:443\r\n\r\n";
        let denied_resp = send_raw_http(proxy.local_addr(), denied_req).await;
        assert!(
            denied_resp.starts_with("HTTP/1.1 403 Forbidden\r\n"),
            "expected 403 for disallowed CONNECT, got: {denied_resp}"
        );

        // 2. CONNECT with mismatched Host header returns 403
        let spoof_req = format!(
            "CONNECT 127.0.0.1:{} HTTP/1.1\r\nHost: evil.example.com:443\r\n\r\n",
            echo_addr.port()
        );
        let spoof_resp = send_raw_http(proxy.local_addr(), &spoof_req).await;
        assert!(
            spoof_resp.starts_with("HTTP/1.1 403 Forbidden\r\n"),
            "expected 403 for spoofed CONNECT Host header, got: {spoof_resp}"
        );

        // 3. CONNECT to allowed loopback echo server succeeds and relays bytes bidirectionally
        let mut tunnel = TcpStream::connect(proxy.local_addr()).await.unwrap();
        let connect_req = format!(
            "CONNECT 127.0.0.1:{} HTTP/1.1\r\nHost: 127.0.0.1:{}\r\n\r\n",
            echo_addr.port(),
            echo_addr.port()
        );
        tunnel.write_all(connect_req.as_bytes()).await.unwrap();
        tunnel.flush().await.unwrap();

        let mut head_buf = [0u8; 128];
        let n = tunnel.read(&mut head_buf).await.unwrap();
        let head_str = std::str::from_utf8(&head_buf[..n]).unwrap();
        assert!(
            head_str.starts_with("HTTP/1.1 200 Connection Established\r\n\r\n"),
            "expected 200 Connection Established, got: {head_str}"
        );

        // Send payload through tunnel and verify echo
        let payload = b"hello through connect tunnel";
        tunnel.write_all(payload).await.unwrap();
        tunnel.flush().await.unwrap();

        let mut echo_buf = vec![0u8; payload.len()];
        tunnel.read_exact(&mut echo_buf).await.unwrap();
        assert_eq!(&echo_buf, payload);

        echo_handle.abort();
    }

    #[tokio::test]
    async fn egress_client_enforces_allowlist_host_check_and_vault_injection() {
        let (target_addr, target_handle) = spawn_echo_http_server().await;

        let allowlist =
            HostAllowlist::new(&[format!("127.0.0.1:{}", target_addr.port())]).unwrap();
        let mut vault = SecretVault::new();
        vault
            .insert(
                "client_secret",
                SecretRule::new(
                    "X-Api-Key",
                    "client-secret-999",
                    vec!["127.0.0.1".to_string()],
                ),
            )
            .unwrap();

        let client = EgressClient::new(allowlist, vault).unwrap();

        // Allowed URL receives injected secret
        let url = format!("http://127.0.0.1:{}/tool-fetch", target_addr.port());
        let resp = client.fetch("GET", &url, &[], None).await.unwrap();
        assert_eq!(resp.status, 200);
        let json: Value = serde_json::from_str(&resp.text().unwrap()).unwrap();
        assert_eq!(
            json["headers"]["x-api-key"],
            Value::String("client-secret-999".to_string())
        );

        // Disallowed host fails closed with HostDenied
        let err = client
            .fetch("GET", "http://example.com/nope", &[], None)
            .await
            .unwrap_err();
        assert!(matches!(err, EgressError::HostDenied { .. }));

        // Host header spoofing fails with HostHeaderMismatch
        let err = client
            .fetch(
                "GET",
                &url,
                &[("Host".to_string(), "evil.example.com".to_string())],
                None,
            )
            .await
            .unwrap_err();
        assert!(matches!(err, EgressError::HostHeaderMismatch { .. }));

        // Link-local cloud metadata IP is denied
        let err = client
            .fetch(
                "GET",
                "http://169.254.169.254/latest/meta-data/",
                &[],
                None,
            )
            .await
            .unwrap_err();
        assert!(matches!(err, EgressError::HostDenied { .. }));

        target_handle.abort();
    }

    #[tokio::test]
    async fn proxy_and_client_enforce_rate_limits_with_429_and_rate_limited_error() {
        let (target_addr, target_handle) = spawn_echo_http_server().await;

        let allowlist = HostAllowlist::new(&[
            format!("127.0.0.1:{}", target_addr.port()),
            format!("localhost:{}", target_addr.port()),
        ])
        .unwrap();

        // 1. Proxy HTTP forwarding: max 2 requests/min
        let proxy = EgressProxy::start(allowlist.clone(), SecretVault::new())
            .await
            .unwrap()
            .with_rate_limiter(Arc::new(EgressRateLimiter::new(2, 10)));

        let req = format!(
            "GET http://127.0.0.1:{}/ping HTTP/1.1\r\nHost: 127.0.0.1:{}\r\n\r\n",
            target_addr.port(),
            target_addr.port()
        );
        assert!(send_raw_http(proxy.local_addr(), &req)
            .await
            .starts_with("HTTP/1.1 200 OK\r\n"));
        assert!(send_raw_http(proxy.local_addr(), &req)
            .await
            .starts_with("HTTP/1.1 200 OK\r\n"));

        // Request #3 returns 429 Too Many Requests with JSON body
        let resp3 = send_raw_http(proxy.local_addr(), &req).await;
        assert!(
            resp3.starts_with("HTTP/1.1 429 Too Many Requests\r\n"),
            "expected 429 on request #3, got: {resp3}"
        );
        let (_, body3) = resp3.split_once("\r\n\r\n").unwrap();
        let json3: Value = serde_json::from_str(body3).unwrap();
        assert_eq!(json3["error"], "rate_limited");

        // 2. Proxy CONNECT rate limit: max 1 request/min
        let connect_proxy = EgressProxy::start(allowlist.clone(), SecretVault::new())
            .await
            .unwrap()
            .with_rate_limiter(Arc::new(EgressRateLimiter::new(1, 5)));
        let connect_req = format!(
            "CONNECT 127.0.0.1:{} HTTP/1.1\r\nHost: 127.0.0.1:{}\r\n\r\n",
            target_addr.port(),
            target_addr.port()
        );
        {
            let mut tunnel = TcpStream::connect(connect_proxy.local_addr())
                .await
                .unwrap();
            tunnel.write_all(connect_req.as_bytes()).await.unwrap();
            tunnel.flush().await.unwrap();
            let mut head = [0u8; 64];
            let n = tunnel.read(&mut head).await.unwrap();
            assert!(std::str::from_utf8(&head[..n])
                .unwrap()
                .starts_with("HTTP/1.1 200 Connection Established"));
        }
        let connect_resp2 = send_raw_http(connect_proxy.local_addr(), &connect_req).await;
        assert!(
            connect_resp2.starts_with("HTTP/1.1 429 Too Many Requests\r\n"),
            "expected 429 on CONNECT #2, got: {connect_resp2}"
        );

        // 3. EgressClient distinct-host cap: max 1 distinct host/min
        let client = EgressClient::new(allowlist, SecretVault::new())
            .unwrap()
            .with_rate_limiter(Arc::new(EgressRateLimiter::new(10, 1)));
        let url_ip = format!("http://127.0.0.1:{}/ok", target_addr.port());
        let url_lh = format!("http://localhost:{}/blocked", target_addr.port());

        assert_eq!(client.fetch("GET", &url_ip, &[], None).await.unwrap().status, 200);
        let err = client.fetch("GET", &url_lh, &[], None).await.unwrap_err();
        assert!(matches!(err, EgressError::RateLimited { .. }));

        target_handle.abort();
    }

    #[tokio::test]
    async fn proxy_and_client_enforce_dlp_while_allowing_vault_injection() {
        let (target_addr, target_handle) = spawn_echo_http_server().await;

        let allowlist =
            HostAllowlist::new(&[format!("127.0.0.1:{}", target_addr.port())]).unwrap();
        let vault_secret = "Bearer ghp_vaultInjectedSecretToken1234567890";
        let mut vault = SecretVault::new();
        vault
            .insert(
                "github_token",
                SecretRule::new("Authorization", vault_secret, vec!["127.0.0.1".to_string()]),
            )
            .unwrap();

        let proxy = EgressProxy::start(allowlist.clone(), vault.clone())
            .await
            .unwrap();
        let client = EgressClient::new(allowlist, vault).unwrap();

        // Clean request succeeds and receives vault-injected header (even though it contains ghp_!)
        let clean_req = format!(
            "GET http://127.0.0.1:{}/clean HTTP/1.1\r\nHost: 127.0.0.1:{}\r\n\r\n",
            target_addr.port(),
            target_addr.port()
        );
        let clean_resp = send_raw_http(proxy.local_addr(), &clean_req).await;
        assert!(
            clean_resp.starts_with("HTTP/1.1 200 OK\r\n"),
            "clean request should pass DLP and inject vault header: {clean_resp}"
        );
        let (_, clean_body) = clean_resp.split_once("\r\n\r\n").unwrap();
        let clean_json: Value = serde_json::from_str(clean_body).unwrap();
        assert_eq!(
            clean_json["headers"]["authorization"],
            Value::String(vault_secret.to_string())
        );

        // Proxy blocks raw vault secret in URL with 403 exfiltration_blocked
        let leak_url_req = format!(
            "GET http://127.0.0.1:{}/leak?t=ghp_vaultInjectedSecretToken1234567890 HTTP/1.1\r\nHost: 127.0.0.1:{}\r\n\r\n",
            target_addr.port(),
            target_addr.port()
        );
        let leak_url_resp = send_raw_http(proxy.local_addr(), &leak_url_req).await;
        assert!(leak_url_resp.starts_with("HTTP/1.1 403 Forbidden\r\n"));
        let (_, leak_url_body) = leak_url_resp.split_once("\r\n\r\n").unwrap();
        let leak_url_json: Value = serde_json::from_str(leak_url_body).unwrap();
        assert_eq!(leak_url_json["error"], "exfiltration_blocked");
        assert!(!leak_url_body.contains("vaultInjectedSecretToken"));

        // Proxy blocks >64 KiB POST body with 403 exfiltration_blocked
        let big_body = "x".repeat(DEFAULT_MAX_OUTBOUND_BODY_BYTES + 1);
        let big_post_req = format!(
            "POST http://127.0.0.1:{}/upload HTTP/1.1\r\nHost: 127.0.0.1:{}\r\nContent-Length: {}\r\n\r\n{big_body}",
            target_addr.port(),
            target_addr.port(),
            big_body.len()
        );
        let big_post_resp = send_raw_http(proxy.local_addr(), &big_post_req).await;
        assert!(
            big_post_resp.starts_with("HTTP/1.1 403 Forbidden\r\n"),
            "expected 403 for >64 KiB POST body, got: {big_post_resp}"
        );
        let (_, big_post_body) = big_post_resp.split_once("\r\n\r\n").unwrap();
        let big_post_json: Value = serde_json::from_str(big_post_body).unwrap();
        assert_eq!(big_post_json["error"], "exfiltration_blocked");

        // EgressClient blocks base64-encoded vault secret, AWS key, ghp_, JWT, and >64 KiB POST
        let base_url = format!("http://127.0.0.1:{}/submit", target_addr.port());
        let b64_secret = crate::dlp::base64_encode(vault_secret.as_bytes());
        let b64_body = format!("payload={b64_secret}");
        for payload in [
            b64_body.as_str(),
            "aws=AKIAIOSFODNN7EXAMPLE",
            "gh=ghp_1234567890abcdefghij123456",
            "jwt=eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.dozjgNryP4J3jVmNHl0w5N_XgL0n3I9PlFUP0THsR8U",
        ] {
            let err = client
                .fetch("POST", &base_url, &[], Some(payload.as_bytes()))
                .await
                .unwrap_err();
            assert!(
                matches!(err, EgressError::ExfiltrationBlocked { .. }),
                "expected ExfiltrationBlocked for payload"
            );
            assert!(!err.to_string().contains(payload));
        }

        let err = client
            .fetch("POST", &base_url, &[], Some(big_body.as_bytes()))
            .await
            .unwrap_err();
        assert!(matches!(err, EgressError::ExfiltrationBlocked { .. }));

        target_handle.abort();
    }

    #[tokio::test]
    async fn pinned_http_client_round_trips_cleanly_over_loopback() {
        let (target_addr, target_handle) = spawn_echo_http_server().await;

        let allowlist =
            HostAllowlist::new(&[format!("localhost:{}", target_addr.port())]).unwrap();
        let client = EgressClient::new(allowlist.clone(), SecretVault::new()).unwrap();
        let proxy = EgressProxy::start(allowlist, SecretVault::new())
            .await
            .unwrap();

        let url = format!("http://localhost:{}/pinned-check", target_addr.port());
        let resp = client.fetch("GET", &url, &[], None).await.unwrap();
        assert_eq!(resp.status, 200);
        let json: Value = serde_json::from_str(&resp.text().unwrap()).unwrap();
        assert_eq!(json["request_line"], "GET /pinned-check HTTP/1.1");

        let proxy_req = format!(
            "GET {url} HTTP/1.1\r\nHost: localhost:{}\r\n\r\n",
            target_addr.port()
        );
        let proxy_resp = send_raw_http(proxy.local_addr(), &proxy_req).await;
        assert!(
            proxy_resp.starts_with("HTTP/1.1 200 OK\r\n"),
            "pinned proxy request failed: {proxy_resp}"
        );

        target_handle.abort();
    }

    #[tokio::test]
    async fn upstream_response_over_cap_returns_502_not_silent_200() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let target_addr = listener.local_addr().unwrap();
        let target_handle = tokio::spawn(async move {
            let (mut sock, _) = listener.accept().await.unwrap();
            let mut req_buf = [0u8; 1024];
            let _ = sock.read(&mut req_buf).await;
            let oversized_len = MAX_BODY_BYTES + 1;
            let head = format!(
                "HTTP/1.1 200 OK\r\nContent-Length: {oversized_len}\r\nConnection: close\r\n\r\n"
            );
            let _ = sock.write_all(head.as_bytes()).await;
            let chunk = vec![b'x'; 64 * 1024];
            let mut remaining = oversized_len;
            while remaining > 0 {
                let to_write = remaining.min(chunk.len());
                if sock.write_all(&chunk[..to_write]).await.is_err() {
                    break;
                }
                remaining -= to_write;
            }
        });

        let allowlist =
            HostAllowlist::new(&[format!("127.0.0.1:{}", target_addr.port())]).unwrap();
        let proxy = EgressProxy::start(allowlist, SecretVault::new())
            .await
            .unwrap();

        let proxy_req = format!(
            "GET http://127.0.0.1:{}/huge HTTP/1.1\r\nHost: 127.0.0.1:{}\r\n\r\n",
            target_addr.port(),
            target_addr.port()
        );
        let proxy_resp = send_raw_http(proxy.local_addr(), &proxy_req).await;
        assert!(
            proxy_resp.starts_with("HTTP/1.1 502 Bad Gateway\r\n"),
            "expected 502 Bad Gateway, got: {proxy_resp}"
        );
        assert!(
            proxy_resp.contains("upstream_response_too_large"),
            "expected upstream_response_too_large error code, got: {proxy_resp}"
        );

        target_handle.abort();
    }

    #[tokio::test]
    async fn upstream_mid_body_read_error_returns_502_not_silent_200() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let target_addr = listener.local_addr().unwrap();
        let target_handle = tokio::spawn(async move {
            let (mut sock, _) = listener.accept().await.unwrap();
            let mut req_buf = [0u8; 1024];
            let _ = sock.read(&mut req_buf).await;
            let head = "HTTP/1.1 200 OK\r\nContent-Length: 1000\r\nConnection: close\r\n\r\npartial";
            let _ = sock.write_all(head.as_bytes()).await;
            // Drop socket abruptly before sending remaining 993 bytes.
            drop(sock);
        });

        let allowlist =
            HostAllowlist::new(&[format!("127.0.0.1:{}", target_addr.port())]).unwrap();
        let proxy = EgressProxy::start(allowlist, SecretVault::new())
            .await
            .unwrap();

        let proxy_req = format!(
            "GET http://127.0.0.1:{}/truncated HTTP/1.1\r\nHost: 127.0.0.1:{}\r\n\r\n",
            target_addr.port(),
            target_addr.port()
        );
        let proxy_resp = send_raw_http(proxy.local_addr(), &proxy_req).await;
        assert!(
            proxy_resp.starts_with("HTTP/1.1 502 Bad Gateway\r\n"),
            "expected 502 Bad Gateway, got: {proxy_resp}"
        );
        assert!(
            proxy_resp.contains("upstream_response_read_failed"),
            "expected upstream_response_read_failed error code, got: {proxy_resp}"
        );

        target_handle.abort();
    }

    #[tokio::test]
    async fn read_http_head_with_timeout_stops_slowloris_drip() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();

        let client_handle = tokio::spawn(async move {
            let mut client = TcpStream::connect(addr).await.unwrap();
            for _ in 0..20 {
                if client.write_all(b"G").await.is_err() {
                    break;
                }
                tokio::time::sleep(Duration::from_millis(30)).await;
            }
        });

        let (mut server_stream, _) = listener.accept().await.unwrap();
        let started = tokio::time::Instant::now();
        let res = read_http_head_with_timeout(&mut server_stream, Duration::from_millis(120)).await;
        let elapsed = started.elapsed();

        assert!(
            matches!(res, Ok(None)),
            "expected Ok(None) on head timeout, got: {res:?}"
        );
        assert!(
            elapsed < Duration::from_millis(500),
            "timeout must be total (not reset per chunk), elapsed={elapsed:?}"
        );

        client_handle.abort();
    }

    #[tokio::test]
    async fn upstream_gzip_response_preserves_content_encoding_and_raw_bytes() {
        // Minimal valid gzip member (empty payload or "hello"):
        // Generated via standard RFC 1952 gzip bytes for "hello".
        let gzip_bytes: Vec<u8> = vec![
            0x1f, 0x8b, 0x08, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x03,
            0xcb, 0x48, 0xcd, 0xc9, 0xc9, 0x07, 0x00, 0x86, 0xa6, 0x10,
            0x36, 0x05, 0x00, 0x00, 0x00,
        ];
        let body_for_server = gzip_bytes.clone();

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let target_addr = listener.local_addr().unwrap();
        let target_handle = tokio::spawn(async move {
            let (mut sock, _) = listener.accept().await.unwrap();
            let mut req_buf = [0u8; 1024];
            let _ = sock.read(&mut req_buf).await;
            let head = format!(
                "HTTP/1.1 200 OK\r\nContent-Encoding: gzip\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                body_for_server.len()
            );
            let _ = sock.write_all(head.as_bytes()).await;
            let _ = sock.write_all(&body_for_server).await;
        });

        let allowlist =
            HostAllowlist::new(&[format!("127.0.0.1:{}", target_addr.port())]).unwrap();
        let proxy = EgressProxy::start(allowlist, SecretVault::new())
            .await
            .unwrap();

        let proxy_req = format!(
            "GET http://127.0.0.1:{}/gz HTTP/1.1\r\nHost: 127.0.0.1:{}\r\nAccept-Encoding: gzip\r\n\r\n",
            target_addr.port(),
            target_addr.port()
        );
        let mut client = TcpStream::connect(proxy.local_addr()).await.unwrap();
        client.write_all(proxy_req.as_bytes()).await.unwrap();
        let mut raw_resp = Vec::new();
        client.read_to_end(&mut raw_resp).await.unwrap();

        let sep = b"\r\n\r\n";
        let split_pos = raw_resp
            .windows(sep.len())
            .position(|w| w == sep)
            .expect("HTTP header separator");
        let head_str = std::str::from_utf8(&raw_resp[..split_pos]).unwrap();
        let body = &raw_resp[split_pos + sep.len()..];

        assert!(
            head_str.starts_with("HTTP/1.1 200 OK\r\n"),
            "unexpected status line: {head_str}"
        );
        assert!(
            head_str.to_ascii_lowercase().contains("content-encoding: gzip"),
            "expected Content-Encoding: gzip to be preserved, got:\n{head_str}"
        );
        assert_eq!(
            body,
            gzip_bytes.as_slice(),
            "expected exact raw gzip bytes to be preserved"
        );

        target_handle.abort();
    }
}
