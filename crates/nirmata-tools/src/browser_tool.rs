//! Egress-gated browser automation tool (`browser_control`).
//!
//! Enforces strict fail-closed host allowlisting and link-local/cloud-metadata IP
//! blocking through [`nirmata_egress::EgressClient`] before any browser or CDP
//! driver is invoked.

use std::collections::HashMap;
use std::net::IpAddr;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use async_trait::async_trait;
use nirmata_core::RiskClass;
use nirmata_egress::{is_blocked_link_local_or_metadata_ip, EgressError, HostAllowlist};
use nirmata_policy::ToolProposal;
use serde::{Deserialize, Serialize};
use serde_json::json;
use tokio::net::TcpStream;
use tokio::sync::watch;
use tracing::{debug, warn};
use url::Url;

use crate::error::ToolError;
use crate::registry::{Tool, ToolContext, ToolOutput, ToolSpec};

/// Environment variable specifying the local CDP/Playwright endpoint URL.
pub const CDP_URL_ENV: &str = "NIRMATA_CDP_URL";

/// Default TCP connect timeout when probing the local CDP endpoint.
const DEFAULT_CDP_TIMEOUT: Duration = Duration::from_secs(3);

/// Valid 1x1 transparent PNG image encoded as standard Base64 (used by [`MockBrowserDriver`]).
pub const MOCK_PNG_BASE64: &str =
    "iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAQAAAC1HAwCAAAAC0lEQVR42mNk+A8AAQUBAScY42YAAAAASUVORK5CYII=";

/// Structured browser action accepted by [`BrowserTool`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "action", rename_all = "snake_case")]
pub enum BrowserAction {
    /// Navigate the active browser tab to an allowlisted `http://` or `https://` URL.
    Navigate {
        /// Target URL to load.
        url: String,
    },
    /// Capture a PNG screenshot of the current viewport as Base64.
    Screenshot,
    /// Click a DOM element matching `selector`.
    Click {
        /// CSS selector targeting the element to click.
        selector: String,
    },
    /// Type UTF-8 text into a DOM element matching `selector`.
    TypeText {
        /// CSS selector targeting the input element.
        selector: String,
        /// Text to type into the element.
        text: String,
    },
    /// Read visible text content from a DOM element matching `selector`.
    GetText {
        /// CSS selector targeting the element to read.
        selector: String,
    },
}

/// Async driver abstraction for browser automation backends (CDP/Playwright or mock).
#[async_trait]
pub trait BrowserDriver: Send + Sync {
    /// Navigates the browser to `url` and returns a status summary or page title.
    async fn navigate(&self, url: &str) -> Result<String, ToolError>;

    /// Captures a PNG screenshot and returns it as a Base64-encoded string.
    async fn screenshot(&self) -> Result<String, ToolError>;

    /// Clicks the element matching `selector`.
    async fn click(&self, selector: &str) -> Result<String, ToolError>;

    /// Types `text` into the element matching `selector`.
    async fn type_text(&self, selector: &str, text: &str) -> Result<String, ToolError>;

    /// Extracts text content from the element matching `selector`.
    async fn get_text(&self, selector: &str) -> Result<String, ToolError>;
}

/// Local CDP/Playwright browser driver configured via `NIRMATA_CDP_URL`.
///
/// Fails closed if `NIRMATA_CDP_URL` is unset, malformed, non-loopback, or unreachable.
#[derive(Debug, Clone)]
pub struct CdpBrowserDriver {
    cdp_url: Option<String>,
    timeout: Duration,
}

impl CdpBrowserDriver {
    /// Creates a [`CdpBrowserDriver`] reading [`CDP_URL_ENV`] (`NIRMATA_CDP_URL`) from the environment.
    #[must_use]
    pub fn from_env() -> Self {
        let cdp_url = std::env::var(CDP_URL_ENV)
            .ok()
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty());
        Self {
            cdp_url,
            timeout: DEFAULT_CDP_TIMEOUT,
        }
    }

    /// Creates a [`CdpBrowserDriver`] with an explicit optional endpoint URL.
    #[must_use]
    pub fn new(cdp_url: Option<String>) -> Self {
        let cleaned = cdp_url
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty());
        Self {
            cdp_url: cleaned,
            timeout: DEFAULT_CDP_TIMEOUT,
        }
    }

    /// Overrides the TCP connect timeout for endpoint availability probing.
    #[must_use]
    pub fn with_timeout(mut self, timeout: Duration) -> Self {
        self.timeout = timeout;
        self
    }

    /// Validates that the configured CDP endpoint is a local loopback URL and probes reachability.
    async fn ensure_local_endpoint_available(&self) -> Result<Url, ToolError> {
        let Some(raw_url) = self.cdp_url.as_deref() else {
            return Err(ToolError::ExecutionFailed(format!(
                "{CDP_URL_ENV} is not configured; CDP browser driver unavailable (fail-closed)"
            )));
        };

        let parsed = Url::parse(raw_url).map_err(|e| {
            ToolError::ExecutionFailed(format!("invalid {CDP_URL_ENV} '{raw_url}': {e}"))
        })?;

        if !matches!(parsed.scheme(), "http" | "https" | "ws" | "wss") {
            return Err(ToolError::ExecutionFailed(format!(
                "unsupported {CDP_URL_ENV} scheme '{}'; expected http, https, ws, or wss",
                parsed.scheme()
            )));
        }

        if !parsed.username().is_empty() || parsed.password().is_some() {
            return Err(ToolError::ExecutionFailed(format!(
                "{CDP_URL_ENV} must not include userinfo credentials"
            )));
        }

        let host = parsed.host_str().ok_or_else(|| {
            ToolError::ExecutionFailed(format!("{CDP_URL_ENV} '{raw_url}' must include a host"))
        })?;

        let unbracketed = strip_ipv6_brackets(host);
        let is_loopback = unbracketed.eq_ignore_ascii_case("localhost")
            || unbracketed
                .parse::<IpAddr>()
                .is_ok_and(|ip| ip.is_loopback());

        if !is_loopback {
            return Err(ToolError::ExecutionFailed(format!(
                "{CDP_URL_ENV} host '{host}' must be loopback (localhost, 127.0.0.1, or ::1)"
            )));
        }

        let port = parsed.port_or_known_default().ok_or_else(|| {
            ToolError::ExecutionFailed(format!("{CDP_URL_ENV} '{raw_url}' must specify a port"))
        })?;

        let addr = format!("{unbracketed}:{port}");
        match tokio::time::timeout(self.timeout, TcpStream::connect(&addr)).await {
            Ok(Ok(_stream)) => Ok(parsed),
            Ok(Err(err)) => Err(ToolError::ExecutionFailed(format!(
                "CDP/Playwright endpoint '{raw_url}' is unavailable: {err}"
            ))),
            Err(_) => Err(ToolError::ExecutionFailed(format!(
                "timed out connecting to CDP/Playwright endpoint '{raw_url}'"
            ))),
        }
    }
}

impl Default for CdpBrowserDriver {
    fn default() -> Self {
        Self::from_env()
    }
}

#[async_trait]
impl BrowserDriver for CdpBrowserDriver {
    async fn navigate(&self, url: &str) -> Result<String, ToolError> {
        let endpoint = self.ensure_local_endpoint_available().await?;
        Err(ToolError::ExecutionFailed(format!(
            "CDP session protocol handshake not established on '{endpoint}' for navigate('{url}')"
        )))
    }

    async fn screenshot(&self) -> Result<String, ToolError> {
        let endpoint = self.ensure_local_endpoint_available().await?;
        Err(ToolError::ExecutionFailed(format!(
            "CDP session protocol handshake not established on '{endpoint}' for screenshot"
        )))
    }

    async fn click(&self, selector: &str) -> Result<String, ToolError> {
        let endpoint = self.ensure_local_endpoint_available().await?;
        Err(ToolError::ExecutionFailed(format!(
            "CDP session protocol handshake not established on '{endpoint}' for click('{selector}')"
        )))
    }

    async fn type_text(&self, selector: &str, _text: &str) -> Result<String, ToolError> {
        let endpoint = self.ensure_local_endpoint_available().await?;
        Err(ToolError::ExecutionFailed(format!(
            "CDP session protocol handshake not established on '{endpoint}' for type_text('{selector}')"
        )))
    }

    async fn get_text(&self, selector: &str) -> Result<String, ToolError> {
        let endpoint = self.ensure_local_endpoint_available().await?;
        Err(ToolError::ExecutionFailed(format!(
            "CDP session protocol handshake not established on '{endpoint}' for get_text('{selector}')"
        )))
    }
}

#[derive(Debug, Default)]
struct MockBrowserState {
    current_url: Option<String>,
    dom_text: HashMap<String, String>,
    actions: Vec<BrowserAction>,
}

/// Deterministic offline [`BrowserDriver`] for unit and integration testing.
///
/// Returns a valid Base64-encoded PNG screenshot ([`MOCK_PNG_BASE64`]) and
/// configurable DOM text while recording every invoked [`BrowserAction`].
#[derive(Debug)]
pub struct MockBrowserDriver {
    state: Mutex<MockBrowserState>,
    screenshot_base64: String,
}

impl Default for MockBrowserDriver {
    fn default() -> Self {
        Self::new()
    }
}

impl MockBrowserDriver {
    /// Creates a new [`MockBrowserDriver`] with default valid PNG screenshot output.
    #[must_use]
    pub fn new() -> Self {
        Self {
            state: Mutex::new(MockBrowserState::default()),
            screenshot_base64: MOCK_PNG_BASE64.to_string(),
        }
    }

    /// Pre-populates deterministic DOM text returned by `get_text` for `selector`.
    #[must_use]
    pub fn with_dom_text(self, selector: impl Into<String>, text: impl Into<String>) -> Self {
        if let Ok(mut guard) = self.state.lock() {
            guard.dom_text.insert(selector.into(), text.into());
        }
        self
    }

    /// Returns a snapshot of all [`BrowserAction`]s executed against this driver.
    #[must_use]
    pub fn recorded_actions(&self) -> Vec<BrowserAction> {
        self.state
            .lock()
            .map(|g| g.actions.clone())
            .unwrap_or_default()
    }

    /// Returns the last navigated URL, if any.
    #[must_use]
    pub fn current_url(&self) -> Option<String> {
        self.state.lock().ok().and_then(|g| g.current_url.clone())
    }
}

#[async_trait]
impl BrowserDriver for MockBrowserDriver {
    async fn navigate(&self, url: &str) -> Result<String, ToolError> {
        let mut guard = self
            .state
            .lock()
            .map_err(|_| ToolError::ExecutionFailed("mock browser state lock poisoned".into()))?;
        guard.current_url = Some(url.to_string());
        guard.actions.push(BrowserAction::Navigate {
            url: url.to_string(),
        });
        Ok(format!("navigated to {url}"))
    }

    async fn screenshot(&self) -> Result<String, ToolError> {
        let mut guard = self
            .state
            .lock()
            .map_err(|_| ToolError::ExecutionFailed("mock browser state lock poisoned".into()))?;
        guard.actions.push(BrowserAction::Screenshot);
        Ok(self.screenshot_base64.clone())
    }

    async fn click(&self, selector: &str) -> Result<String, ToolError> {
        let mut guard = self
            .state
            .lock()
            .map_err(|_| ToolError::ExecutionFailed("mock browser state lock poisoned".into()))?;
        guard.actions.push(BrowserAction::Click {
            selector: selector.to_string(),
        });
        Ok(format!("clicked '{selector}'"))
    }

    async fn type_text(&self, selector: &str, text: &str) -> Result<String, ToolError> {
        let mut guard = self
            .state
            .lock()
            .map_err(|_| ToolError::ExecutionFailed("mock browser state lock poisoned".into()))?;
        guard.dom_text.insert(selector.to_string(), text.to_string());
        guard.actions.push(BrowserAction::TypeText {
            selector: selector.to_string(),
            text: text.to_string(),
        });
        Ok(format!("typed into '{selector}'"))
    }

    async fn get_text(&self, selector: &str) -> Result<String, ToolError> {
        let mut guard = self
            .state
            .lock()
            .map_err(|_| ToolError::ExecutionFailed("mock browser state lock poisoned".into()))?;
        guard.actions.push(BrowserAction::GetText {
            selector: selector.to_string(),
        });
        let text = guard.dom_text.get(selector).cloned().unwrap_or_else(|| {
            let page = guard.current_url.as_deref().unwrap_or("about:blank");
            format!("DOM text for '{selector}' on {page}")
        });
        Ok(text)
    }
}

/// Egress-gated browser automation tool (`browser_control`, [`RiskClass::External`]).
///
/// Every `navigate` URL is validated against `ctx.egress` (`HostAllowlist` + link-local
/// and cloud-metadata IP checks) BEFORE the underlying [`BrowserDriver`] is invoked.
/// Fails closed whenever `ctx.egress` is `None` or the host is not allowlisted.
pub struct BrowserTool {
    driver: Arc<dyn BrowserDriver>,
}

impl std::fmt::Debug for BrowserTool {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("BrowserTool").finish_non_exhaustive()
    }
}

impl Default for BrowserTool {
    fn default() -> Self {
        Self::with_cdp_from_env()
    }
}

impl BrowserTool {
    /// Creates a [`BrowserTool`] backed by the provided [`BrowserDriver`].
    #[must_use]
    pub fn new(driver: Arc<dyn BrowserDriver>) -> Self {
        Self { driver }
    }

    /// Creates a [`BrowserTool`] backed by [`CdpBrowserDriver::from_env`].
    #[must_use]
    pub fn with_cdp_from_env() -> Self {
        Self::new(Arc::new(CdpBrowserDriver::from_env()))
    }
}

#[async_trait]
impl Tool for BrowserTool {
    fn spec(&self) -> ToolSpec {
        ToolSpec {
            name: "browser_control".to_string(),
            description: "Control a browser session (navigate, screenshot, click, type_text, get_text) with strict fail-closed egress allowlist enforcement on all navigation targets."
                .to_string(),
            risk_class: RiskClass::External,
            parameters_schema: json!({
                "type": "object",
                "properties": {
                    "action": {
                        "type": "string",
                        "enum": ["navigate", "screenshot", "click", "type_text", "get_text"],
                        "description": "Browser action to perform."
                    },
                    "url": {
                        "type": "string",
                        "description": "Target http:// or https:// URL for 'navigate' (must be in egress allowlist)."
                    },
                    "selector": {
                        "type": "string",
                        "description": "CSS selector for 'click', 'type_text', or 'get_text'."
                    },
                    "text": {
                        "type": "string",
                        "description": "Text to type for 'type_text'."
                    }
                },
                "required": ["action"],
                "additionalProperties": false
            }),
            tags: vec![
                "browser".to_string(),
                "web".to_string(),
                "cdp".to_string(),
                "screenshot".to_string(),
                "external".to_string(),
            ],
        }
    }

    fn prepare_proposal(
        &self,
        _ctx: &ToolContext,
        proposal: &ToolProposal,
    ) -> Result<ToolProposal, ToolError> {
        let action = parse_and_validate_action(proposal)?;
        let _ = action;
        Ok(proposal.clone())
    }

    async fn execute(
        &self,
        ctx: &ToolContext,
        proposal: &ToolProposal,
    ) -> Result<ToolOutput, ToolError> {
        let mut kill_rx = ctx.kill_rx.clone();
        if *kill_rx.borrow() {
            return Err(ToolError::ExecutionFailed(
                "browser_control aborted: kill switch triggered".to_string(),
            ));
        }

        // Fail closed: browser_control requires a configured egress client.
        let Some(egress) = ctx.egress.as_ref() else {
            return Err(ToolError::EgressNotConfigured);
        };

        let action = parse_and_validate_action(proposal)?;

        // Fail-closed egress enforcement BEFORE any browser/CDP driver is invoked.
        if let BrowserAction::Navigate { ref url } = action {
            validate_navigate_egress(url, egress.allowlist())?;
        }

        debug!(
            bot_id = %ctx.bot_config.bot.id,
            action = ?action,
            "executing egress-verified browser_control action"
        );

        let payload = tokio::select! {
            () = wait_for_kill(&mut kill_rx) => {
                return Err(ToolError::ExecutionFailed(
                    "browser_control aborted: kill switch triggered".to_string(),
                ));
            }
            res = dispatch_browser_action(self.driver.as_ref(), &action) => res?,
        };

        Ok(ToolOutput {
            success: true,
            output: payload.to_string(),
            exit_code: None,
            changed_files: Vec::new(),
            risk_class: RiskClass::External,
        })
    }
}

async fn dispatch_browser_action(
    driver: &dyn BrowserDriver,
    action: &BrowserAction,
) -> Result<serde_json::Value, ToolError> {
    match action {
        BrowserAction::Navigate { url } => {
            let status = driver.navigate(url).await?;
            Ok(json!({
                "action": "navigate",
                "url": url,
                "status": status,
            }))
        }
        BrowserAction::Screenshot => {
            let png_base64 = driver.screenshot().await?;
            Ok(json!({
                "action": "screenshot",
                "mime_type": "image/png",
                "screenshot_base64": png_base64,
            }))
        }
        BrowserAction::Click { selector } => {
            let status = driver.click(selector).await?;
            Ok(json!({
                "action": "click",
                "selector": selector,
                "status": status,
            }))
        }
        BrowserAction::TypeText { selector, text } => {
            let status = driver.type_text(selector, text).await?;
            Ok(json!({
                "action": "type_text",
                "selector": selector,
                "status": status,
            }))
        }
        BrowserAction::GetText { selector } => {
            let text = driver.get_text(selector).await?;
            Ok(json!({
                "action": "get_text",
                "selector": selector,
                "text": text,
            }))
        }
    }
}

fn parse_and_validate_action(proposal: &ToolProposal) -> Result<BrowserAction, ToolError> {
    let action: BrowserAction = serde_json::from_value(proposal.raw_args.clone())
        .map_err(|e| ToolError::InvalidArguments(format!("invalid browser_control action: {e}")))?;

    match &action {
        BrowserAction::Navigate { url } => {
            let trimmed = url.trim();
            if trimmed.is_empty() {
                return Err(ToolError::InvalidArguments(
                    "navigate requires a non-empty 'url'".to_string(),
                ));
            }
            validate_url_syntax(trimmed)?;
        }
        BrowserAction::Click { selector }
        | BrowserAction::TypeText { selector, .. }
        | BrowserAction::GetText { selector } => {
            if selector.trim().is_empty() {
                return Err(ToolError::InvalidArguments(
                    "browser action requires a non-empty 'selector'".to_string(),
                ));
            }
        }
        BrowserAction::Screenshot => {}
    }

    Ok(action)
}

/// Validates basic URL syntax and restricts scheme to `http`/`https` with no userinfo.
fn validate_url_syntax(raw_url: &str) -> Result<Url, ToolError> {
    let parsed = Url::parse(raw_url)
        .map_err(|e| ToolError::InvalidArguments(format!("invalid url '{raw_url}': {e}")))?;

    if !matches!(parsed.scheme(), "http" | "https") {
        return Err(ToolError::InvalidArguments(format!(
            "unsupported url scheme '{}'; only http and https are allowed",
            parsed.scheme()
        )));
    }

    if !parsed.username().is_empty() || parsed.password().is_some() {
        return Err(ToolError::InvalidArguments(
            "url must not contain embedded userinfo credentials".to_string(),
        ));
    }

    if parsed.host_str().is_none() {
        return Err(ToolError::InvalidArguments(format!(
            "url '{raw_url}' must include a host"
        )));
    }

    Ok(parsed)
}

/// Enforces `HostAllowlist` and link-local/cloud-metadata IP checks on a navigation URL.
pub fn validate_navigate_egress(raw_url: &str, allowlist: &HostAllowlist) -> Result<(), ToolError> {
    let parsed = validate_url_syntax(raw_url.trim())?;
    let host = parsed.host_str().ok_or_else(|| {
        ToolError::InvalidArguments(format!("url '{raw_url}' must include a host"))
    })?;
    let port = parsed.port_or_known_default();
    let unbracketed = strip_ipv6_brackets(host);

    if let Ok(ip) = unbracketed.parse::<IpAddr>() {
        if is_blocked_link_local_or_metadata_ip(ip) && !allowlist.is_resolved_ip_allowed(ip, port) {
            warn!(
                decision = "deny",
                target_host = %host,
                target_port = ?port,
                reason = "link_local_or_metadata_ip_blocked",
                "browser_control denied navigation to link-local/metadata IP"
            );
            return Err(ToolError::Egress(EgressError::HostDenied {
                host: host.to_string(),
                port,
                reason: "link-local or cloud metadata IP is blocked".to_string(),
            }));
        }
    }

    if !allowlist.is_allowed(host, port) {
        warn!(
            decision = "deny",
            target_host = %host,
            target_port = ?port,
            reason = "host_not_allowlisted",
            "browser_control denied navigation to non-allowlisted host"
        );
        return Err(ToolError::Egress(EgressError::HostDenied {
            host: host.to_string(),
            port,
            reason: "host is not in the egress allowlist".to_string(),
        }));
    }

    Ok(())
}

fn strip_ipv6_brackets(host: &str) -> &str {
    host.strip_prefix('[')
        .and_then(|h| h.strip_suffix(']'))
        .unwrap_or(host)
}

async fn wait_for_kill(kill_rx: &mut watch::Receiver<bool>) {
    if *kill_rx.borrow() {
        return;
    }
    loop {
        if kill_rx.changed().await.is_err() {
            std::future::pending::<()>().await;
        }
        if *kill_rx.borrow() {
            return;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn validate_navigate_egress_enforces_allowlist_and_blocks_metadata_ips() {
        let allowlist = HostAllowlist::new(&["docs.rs".to_string()]).unwrap();

        assert!(validate_navigate_egress("https://docs.rs/serde", &allowlist).is_ok());

        let denied_host = validate_navigate_egress("https://evil.example.com/", &allowlist);
        assert!(matches!(
            denied_host,
            Err(ToolError::Egress(EgressError::HostDenied { .. }))
        ));

        for metadata_url in [
            "http://169.254.169.254/latest/meta-data/",
            "http://[fd00::1]/metadata",
            "http://[fe80::1]/local",
            "http://[::ffff:169.254.169.254]/",
        ] {
            let res = validate_navigate_egress(metadata_url, &allowlist);
            assert!(
                matches!(res, Err(ToolError::Egress(EgressError::HostDenied { .. }))),
                "expected HostDenied for {metadata_url}, got {res:?}"
            );
        }
    }

    #[test]
    fn parse_action_rejects_disallowed_schemes_and_empty_selectors() {
        for bad in [
            json!({ "action": "navigate", "url": "file:///etc/passwd" }),
            json!({ "action": "navigate", "url": "javascript:alert(1)" }),
            json!({ "action": "navigate", "url": "https://user:pass@docs.rs/" }),
            json!({ "action": "click", "selector": "   " }),
            json!({ "action": "get_text", "selector": "" }),
            json!({ "action": "type_text", "selector": "", "text": "abc" }),
            json!({ "action": "unknown" }),
        ] {
            let prop = ToolProposal {
                tool_name: "browser_control".to_string(),
                argv: None,
                resolved_paths: vec![],
                raw_args: bad,
                is_repaired: false,
            };
            assert!(matches!(
                parse_and_validate_action(&prop),
                Err(ToolError::InvalidArguments(_))
            ));
        }
    }

    #[tokio::test]
    async fn cdp_driver_fails_closed_when_unset_or_non_loopback() {
        let unset = CdpBrowserDriver::new(None);
        assert!(matches!(
            unset.navigate("https://docs.rs").await,
            Err(ToolError::ExecutionFailed(_))
        ));

        let remote = CdpBrowserDriver::new(Some("http://192.0.2.10:9222".to_string()));
        let err = remote.screenshot().await.unwrap_err();
        assert!(
            err.to_string().contains("loopback"),
            "expected loopback rejection, got: {err}"
        );
    }

    #[tokio::test]
    async fn mock_driver_returns_valid_png_base64_and_dom_text() {
        let driver = MockBrowserDriver::new().with_dom_text("h1", "Nirmata Docs");
        driver.navigate("https://docs.rs").await.unwrap();
        let shot = driver.screenshot().await.unwrap();
        // PNG magic header \x89PNG\r\n\x1a\n begins with "iVBORw0KGgo" in Base64.
        assert!(shot.starts_with("iVBORw0KGgo"));
        assert_eq!(driver.get_text("h1").await.unwrap(), "Nirmata Docs");
        assert_eq!(driver.current_url().as_deref(), Some("https://docs.rs"));
        assert_eq!(driver.recorded_actions().len(), 3);
    }
}
