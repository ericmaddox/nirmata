//! Egress-gated browser automation tool (`browser_control`) with a pure-Rust
//! Chrome DevTools Protocol (CDP) driver (`CdpBrowserDriver`) and deterministic
//! offline [`MockBrowserDriver`].
//!
//! Enforces strict fail-closed host allowlisting and link-local/cloud-metadata IP
//! blocking through [`nirmata_egress::EgressClient`] before any browser or CDP
//! driver is invoked.

use std::collections::HashMap;
use std::net::IpAddr;
use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::sync::atomic::{AtomicU16, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use async_trait::async_trait;
use futures_util::{SinkExt, StreamExt};
use nirmata_core::RiskClass;
use nirmata_egress::{is_blocked_link_local_or_metadata_ip, EgressError, HostAllowlist};
use nirmata_policy::ToolProposal;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use tempfile::TempDir;
use tokio::io::{AsyncBufReadExt, BufReader};
use tokio::net::TcpStream;
use tokio::process::{Child, Command};
use tokio::sync::{watch, Mutex as AsyncMutex};
use tokio_tungstenite::tungstenite::Message;
use tokio_tungstenite::{connect_async, MaybeTlsStream, WebSocketStream};
use tracing::{debug, warn};
use url::Url;

use crate::error::ToolError;
use crate::registry::{Tool, ToolContext, ToolOutput, ToolSpec};
use crate::web_tools::{
    collapse_whitespace, strip_invisible_unicode, truncate_chars, wrap_untrusted_web,
    DEFAULT_MAX_BODY_CHARS,
};

/// Environment variable specifying an existing local CDP endpoint URL.
pub const CDP_URL_ENV: &str = "NIRMATA_CDP_URL";
/// Environment variable overriding the Chrome/Chromium/Edge binary path.
pub const CHROME_PATH_ENV: &str = "NIRMATA_CHROME_PATH";
/// Environment variable (`"1"`) to launch Chrome in visible headful mode instead of `--headless=new`.
pub const BROWSER_HEADFUL_ENV: &str = "NIRMATA_BROWSER_HEADFUL";

/// Default timeout for CDP commands.
const DEFAULT_CDP_TIMEOUT: Duration = Duration::from_secs(15);
/// Minimum timeout for waiting on Chrome's initial DevTools listening URL.
const DEFAULT_CDP_STARTUP_TIMEOUT: Duration = Duration::from_secs(30);
/// Maximum Chrome launch attempts when waiting for the DevTools URL times out.
const CDP_STARTUP_MAX_ATTEMPTS: usize = 2;
/// Maximum number of recent stderr lines retained for startup diagnostics.
const CDP_STDERR_TAIL_LINES: usize = 10;
/// Maximum byte length retained per Chrome stderr line.
const CDP_STDERR_MAX_LINE_BYTES: usize = 512;
/// Default scroll distance in CSS pixels.
const DEFAULT_SCROLL_AMOUNT: i32 = 500;

/// Valid 1x1 transparent PNG image encoded as standard Base64 (used by [`MockBrowserDriver`]).
pub const MOCK_PNG_BASE64: &str =
    "iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAQAAAC1HAwCAAAAC0lEQVR42mNk+A8AAQUBAScY42YAAAAASUVORK5CYII=";

fn default_scroll_amount() -> i32 {
    DEFAULT_SCROLL_AMOUNT
}

/// Structured browser action accepted by [`BrowserTool`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "action", rename_all = "snake_case")]
pub enum BrowserAction {
    /// Navigate the active browser tab to an allowlisted `http://` or `https://` URL.
    Navigate {
        /// Target URL to load.
        url: String,
    },
    /// Return compact `@e1`, `@e2`, ... interactive element refs + page title/URL.
    Snapshot,
    /// Capture a PNG screenshot of the current viewport as Base64.
    Screenshot,
    /// Click a DOM element matching a CSS selector or `@eN` ref from `Snapshot`.
    Click {
        /// CSS selector or `@eN` reference targeting the element to click.
        selector: String,
    },
    /// Type UTF-8 text into a DOM element matching a CSS selector or `@eN` ref.
    TypeText {
        /// CSS selector or `@eN` reference targeting the input element.
        selector: String,
        /// Text to type into the element.
        text: String,
        /// Whether to press Enter / submit the enclosing form after typing.
        #[serde(default)]
        submit: bool,
    },
    /// Scroll the viewport up or down by `amount` pixels (default 500).
    Scroll {
        /// Scroll direction: `"up"` or `"down"`.
        direction: String,
        /// Scroll distance in pixels (default 500).
        #[serde(default = "default_scroll_amount")]
        amount: i32,
    },
    /// Read sanitized visible text content from a CSS selector, `@eN` ref, or the entire body.
    GetText {
        /// Optional CSS selector or `@eN` ref (omit to read full `document.body.innerText`).
        #[serde(default)]
        selector: Option<String>,
    },
}

/// Result returned by interactive browser actions that also capture a viewport screenshot.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BrowserStepResult {
    /// Human- and model-readable status summary.
    pub status: String,
    /// Optional Base64-encoded PNG screenshot captured immediately after the action.
    pub screenshot_base64: Option<String>,
}

/// Async driver abstraction for browser automation backends (pure-Rust CDP or mock).
#[async_trait]
pub trait BrowserDriver: Send + Sync {
    /// Navigates the browser to `url`, waits for load, and captures a screenshot.
    async fn navigate(&self, url: &str) -> Result<BrowserStepResult, ToolError>;

    /// Tags visible interactive elements with `@e1`, `@e2`, ... and returns a compact summary.
    async fn snapshot(&self) -> Result<String, ToolError>;

    /// Captures a PNG screenshot and returns it as a Base64-encoded string.
    async fn screenshot(&self) -> Result<String, ToolError>;

    /// Clicks the element matching `selector` (CSS selector or `@eN` ref) and captures a screenshot.
    async fn click(&self, selector: &str) -> Result<BrowserStepResult, ToolError>;

    /// Types `text` into the element matching `selector`, optionally submits, and captures a screenshot.
    async fn type_text(
        &self,
        selector: &str,
        text: &str,
        submit: bool,
    ) -> Result<BrowserStepResult, ToolError>;

    /// Scrolls the viewport `"up"` or `"down"` by `amount` pixels and captures a screenshot.
    async fn scroll(&self, direction: &str, amount: i32) -> Result<BrowserStepResult, ToolError>;

    /// Extracts visible text from `selector` (CSS or `@eN`) or `document.body` when `None`.
    async fn get_text(&self, selector: Option<&str>) -> Result<String, ToolError>;

    /// Configures the loopback egress proxy port (`--proxy-server=http://127.0.0.1:<port>`).
    fn set_proxy_port(&self, _port: Option<u16>) {}

    /// Immediately terminates any active browser session / spawned child process.
    async fn kill_session(&self) {}
}

/// Locates an installed Chrome, Chromium, or Microsoft Edge binary on Windows, macOS, or Linux.
///
/// Checks `NIRMATA_CHROME_PATH` first, then standard platform installation directories,
/// and finally `PATH` entries.
#[must_use]
pub fn find_chrome_binary() -> Option<PathBuf> {
    if let Ok(env_path) = std::env::var(CHROME_PATH_ENV) {
        let trimmed = env_path.trim();
        if !trimmed.is_empty() {
            let p = PathBuf::from(trimmed);
            if p.is_file() {
                return Some(p);
            }
        }
    }

    let mut candidates: Vec<PathBuf> = Vec::new();

    #[cfg(windows)]
    {
        candidates.push(PathBuf::from(
            r"C:\Program Files\Google\Chrome\Application\chrome.exe",
        ));
        candidates.push(PathBuf::from(
            r"C:\Program Files (x86)\Google\Chrome\Application\chrome.exe",
        ));
        if let Ok(local_app_data) = std::env::var("LOCALAPPDATA") {
            candidates.push(
                PathBuf::from(local_app_data)
                    .join("Google")
                    .join("Chrome")
                    .join("Application")
                    .join("chrome.exe"),
            );
        }
        candidates.push(PathBuf::from(
            r"C:\Program Files (x86)\Microsoft\Edge\Application\msedge.exe",
        ));
        candidates.push(PathBuf::from(
            r"C:\Program Files\Microsoft\Edge\Application\msedge.exe",
        ));
    }

    #[cfg(target_os = "macos")]
    {
        candidates.push(PathBuf::from(
            "/Applications/Google Chrome.app/Contents/MacOS/Google Chrome",
        ));
        candidates.push(PathBuf::from(
            "/Applications/Chromium.app/Contents/MacOS/Chromium",
        ));
        candidates.push(PathBuf::from(
            "/Applications/Microsoft Edge.app/Contents/MacOS/Microsoft Edge",
        ));
    }

    #[cfg(all(unix, not(target_os = "macos")))]
    {
        // Prefer native .deb Google Chrome before distro Chromium wrappers (Ubuntu's
        // `/usr/bin/chromium` is often a Snap stub that rejects `/tmp` user-data-dir).
        for p in [
            "/usr/bin/google-chrome",
            "/usr/bin/google-chrome-stable",
            "/usr/bin/chromium",
            "/usr/bin/chromium-browser",
            "/snap/bin/chromium",
        ] {
            candidates.push(PathBuf::from(p));
        }
    }

    for candidate in candidates {
        if candidate.is_file() {
            return Some(candidate);
        }
    }

    // Fallback: search PATH for common browser executable names.
    if let Ok(path_var) = std::env::var("PATH") {
        let names: &[&str] = if cfg!(windows) {
            &["chrome.exe", "msedge.exe", "chromium.exe"]
        } else {
            &["chromium", "chromium-browser", "google-chrome", "msedge"]
        };
        for dir in std::env::split_paths(&path_var) {
            for name in names {
                let p = dir.join(name);
                if p.is_file() {
                    return Some(p);
                }
            }
        }
    }

    None
}

type CdpWs = WebSocketStream<MaybeTlsStream<TcpStream>>;

struct CdpSession {
    ws: CdpWs,
    next_id: u64,
    child: Option<Child>,
    _profile_dir: Option<TempDir>,
    current_url: String,
}

impl CdpSession {
    async fn send_cdp(
        &mut self,
        method: &str,
        params: Value,
        timeout: Duration,
    ) -> Result<Value, ToolError> {
        self.next_id = self.next_id.wrapping_add(1);
        let id = self.next_id;
        let payload = json!({
            "id": id,
            "method": method,
            "params": params,
        })
        .to_string();

        self.ws
            .send(Message::Text(payload.into()))
            .await
            .map_err(|e| ToolError::ExecutionFailed(format!("CDP send '{method}' failed: {e}")))?;

        let read_fut = async {
            loop {
                match self.ws.next().await {
                    Some(Ok(Message::Text(text))) => {
                        let Ok(val) = serde_json::from_str::<Value>(text.as_str()) else {
                            continue;
                        };
                        if val.get("id").and_then(Value::as_u64) == Some(id) {
                            if let Some(err) = val.get("error") {
                                return Err(ToolError::ExecutionFailed(format!(
                                    "CDP '{method}' error: {err}"
                                )));
                            }
                            return Ok(val.get("result").cloned().unwrap_or_else(|| json!({})));
                        }
                    }
                    Some(Ok(Message::Ping(data))) => {
                        let _ = self.ws.send(Message::Pong(data)).await;
                    }
                    Some(Ok(Message::Close(_))) | None => {
                        return Err(ToolError::ExecutionFailed(format!(
                            "CDP WebSocket closed while waiting for '{method}'"
                        )));
                    }
                    Some(Ok(_)) => {}
                    Some(Err(e)) => {
                        return Err(ToolError::ExecutionFailed(format!(
                            "CDP WebSocket read error for '{method}': {e}"
                        )));
                    }
                }
            }
        };

        tokio::time::timeout(timeout, read_fut)
            .await
            .map_err(|_| ToolError::ExecutionFailed(format!("CDP '{method}' timed out")))?
    }

    async fn eval_js(&mut self, expression: &str, timeout: Duration) -> Result<Value, ToolError> {
        let res = self
            .send_cdp(
                "Runtime.evaluate",
                json!({
                    "expression": expression,
                    "returnByValue": true,
                    "awaitPromise": true,
                }),
                timeout,
            )
            .await?;

        if let Some(exc) = res.get("exceptionDetails") {
            let desc = exc
                .pointer("/exception/description")
                .or_else(|| exc.get("text"))
                .and_then(Value::as_str)
                .unwrap_or("JS evaluation exception");
            return Err(ToolError::ExecutionFailed(format!(
                "browser JS evaluation failed: {desc}"
            )));
        }

        Ok(res
            .pointer("/result/value")
            .cloned()
            .unwrap_or(Value::Null))
    }

    async fn capture_screenshot(&mut self, timeout: Duration) -> Result<String, ToolError> {
        let res = self
            .send_cdp(
                "Page.captureScreenshot",
                json!({ "format": "png" }),
                timeout,
            )
            .await?;
        res.get("data")
            .and_then(Value::as_str)
            .map(ToString::to_string)
            .ok_or_else(|| {
                ToolError::ExecutionFailed("CDP Page.captureScreenshot returned no data".into())
            })
    }

    async fn wait_for_ready(&mut self, timeout: Duration) {
        let deadline = tokio::time::Instant::now() + Duration::from_secs(3).min(timeout);
        while tokio::time::Instant::now() < deadline {
            if let Ok(Value::String(state)) =
                self.eval_js("document.readyState", Duration::from_secs(2)).await
            {
                if state == "complete" || state == "interactive" {
                    break;
                }
            }
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
        tokio::time::sleep(Duration::from_millis(150)).await;
    }

    async fn shutdown(&mut self) {
        let _ = self.ws.close(None).await;
        if let Some(mut child) = self.child.take() {
            kill_chrome_process_tree(&mut child);
            let _ = tokio::time::timeout(Duration::from_secs(3), child.wait()).await;
        }
        cleanup_profile_dir(self._profile_dir.take());
    }
}

impl Drop for CdpSession {
    fn drop(&mut self) {
        if let Some(mut child) = self.child.take() {
            kill_chrome_process_tree(&mut child);
            for _ in 0..10 {
                if matches!(child.try_wait(), Ok(Some(_)) | Err(_)) {
                    break;
                }
                std::thread::sleep(Duration::from_millis(20));
            }
        }
        cleanup_profile_dir(self._profile_dir.take());
    }
}

/// Terminates the spawned Chrome leader and, on Unix, its entire process group
/// (Renderer/GPU/Network helper subprocesses) so no orphaned helpers survive.
fn kill_chrome_process_tree(child: &mut Child) {
    #[cfg(unix)]
    if let Some(pid) = child.id() {
        if let Ok(pgid) = i32::try_from(pid) {
            if pgid > 0 {
                // SAFETY: `launch_isolated_chrome_once` spawns Chrome with `process_group(0)`,
                // placing Chrome and all helper subprocesses into process group `pgid`.
                unsafe {
                    libc::kill(-pgid, libc::SIGKILL);
                }
            }
        }
    }
    let _ = child.start_kill();
}

/// Removes an ephemeral Chrome profile directory, retrying briefly in case a helper
/// subprocess is still releasing file handles immediately after SIGKILL.
fn cleanup_profile_dir(profile_dir: Option<TempDir>) {
    let Some(dir) = profile_dir else {
        return;
    };
    let path = dir.path().to_path_buf();
    if dir.close().is_ok() {
        return;
    }
    for attempt in 0..5 {
        std::thread::sleep(Duration::from_millis(50));
        match std::fs::remove_dir_all(&path) {
            Ok(()) => return,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return,
            Err(e) if attempt == 4 => {
                warn!(
                    path = %path.display(),
                    error = %e,
                    "failed to remove ephemeral Chrome profile directory after retries"
                );
                return;
            }
            Err(_) => {}
        }
    }
}

async fn cleanup_spawned_chrome(child: Option<Child>, profile_dir: Option<TempDir>) {
    if let Some(mut child) = child {
        kill_chrome_process_tree(&mut child);
        let _ = tokio::time::timeout(Duration::from_secs(3), child.wait()).await;
    }
    cleanup_profile_dir(profile_dir);
}

/// Pure-Rust Chrome DevTools Protocol (CDP) browser driver.
///
/// Supports two modes:
/// 1. Explicit loopback CDP endpoint via [`CdpBrowserDriver::new`] or `NIRMATA_CDP_URL`.
/// 2. Lazy auto-launch via [`CdpBrowserDriver::auto_discover`], spawning Chrome/Edge in
///    an isolated ephemeral `TempDir` profile (`--headless=new` unless `NIRMATA_BROWSER_HEADFUL=1`,
///    loopback debugging port, and optional `--proxy-server=http://127.0.0.1:<port>`).
pub struct CdpBrowserDriver {
    cdp_url: Option<String>,
    auto_launch: bool,
    timeout: Duration,
    proxy_port: Arc<AtomicU16>,
    session: Arc<AsyncMutex<Option<CdpSession>>>,
}

impl std::fmt::Debug for CdpBrowserDriver {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("CdpBrowserDriver")
            .field("cdp_url", &self.cdp_url)
            .field("auto_launch", &self.auto_launch)
            .field("timeout", &self.timeout)
            .field("proxy_port", &self.proxy_port.load(Ordering::Relaxed))
            .finish_non_exhaustive()
    }
}

impl CdpBrowserDriver {
    /// Creates a [`CdpBrowserDriver`] that connects to `NIRMATA_CDP_URL` if set,
    /// otherwise lazily spawns an isolated local Chrome/Chromium/Edge process.
    #[must_use]
    pub fn auto_discover() -> Self {
        let cdp_url = std::env::var(CDP_URL_ENV)
            .ok()
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty());
        let auto_launch = cdp_url.is_none();
        Self {
            cdp_url,
            auto_launch,
            timeout: DEFAULT_CDP_TIMEOUT,
            proxy_port: Arc::new(AtomicU16::new(0)),
            session: Arc::new(AsyncMutex::new(None)),
        }
    }

    /// Creates a [`CdpBrowserDriver`] configured from environment (`NIRMATA_CDP_URL` or auto-launch).
    #[must_use]
    pub fn from_env() -> Self {
        Self::auto_discover()
    }

    /// Creates a [`CdpBrowserDriver`] bound strictly to an explicit optional loopback CDP URL
    /// (does not auto-launch Chrome when `cdp_url` is `None`; fails closed).
    #[must_use]
    pub fn new(cdp_url: Option<String>) -> Self {
        let cleaned = cdp_url
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty());
        Self {
            cdp_url: cleaned,
            auto_launch: false,
            timeout: DEFAULT_CDP_TIMEOUT,
            proxy_port: Arc::new(AtomicU16::new(0)),
            session: Arc::new(AsyncMutex::new(None)),
        }
    }

    /// Overrides the CDP command/connect timeout.
    #[must_use]
    pub fn with_timeout(mut self, timeout: Duration) -> Self {
        self.timeout = timeout;
        self
    }

    async fn ensure_session<'a>(
        &self,
        guard: &'a mut Option<CdpSession>,
    ) -> Result<&'a mut CdpSession, ToolError> {
        if guard.is_none() {
            let new_session = self.connect_or_launch().await?;
            *guard = Some(new_session);
        }
        guard
            .as_mut()
            .ok_or_else(|| ToolError::ExecutionFailed("CDP session unavailable".into()))
    }

    async fn connect_or_launch(&self) -> Result<CdpSession, ToolError> {
        if let Some(raw_url) = self.cdp_url.as_deref() {
            let parsed = validate_loopback_cdp_url(raw_url)?;
            let ws_url = resolve_page_ws_url(&parsed, self.timeout).await?;
            return open_cdp_ws(&ws_url, None, None, self.timeout).await;
        }

        if !self.auto_launch {
            return Err(ToolError::ExecutionFailed(format!(
                "{CDP_URL_ENV} is not configured; CDP browser driver unavailable (fail-closed)"
            )));
        }

        let chrome_path = find_chrome_binary().ok_or_else(|| {
            ToolError::ExecutionFailed(format!(
                "no Chrome/Chromium/Edge binary found; set {CHROME_PATH_ENV} or {CDP_URL_ENV}"
            ))
        })?;

        let proxy_port = self.proxy_port.load(Ordering::Relaxed);
        let proxy_opt = (proxy_port != 0).then_some(proxy_port);
        launch_isolated_chrome(&chrome_path, proxy_opt, self.timeout).await
    }
}

impl Default for CdpBrowserDriver {
    fn default() -> Self {
        Self::auto_discover()
    }
}

fn validate_loopback_cdp_url(raw_url: &str) -> Result<Url, ToolError> {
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

    if parsed.port_or_known_default().is_none() {
        return Err(ToolError::ExecutionFailed(format!(
            "{CDP_URL_ENV} '{raw_url}' must specify a port"
        )));
    }

    Ok(parsed)
}

async fn resolve_page_ws_url(endpoint: &Url, timeout: Duration) -> Result<String, ToolError> {
    if matches!(endpoint.scheme(), "ws" | "wss") && endpoint.path().contains("/devtools/page/") {
        return Ok(endpoint.to_string());
    }

    let host = endpoint.host_str().unwrap_or("127.0.0.1");
    let port = endpoint.port_or_known_default().ok_or_else(|| {
        ToolError::ExecutionFailed(format!("CDP endpoint '{endpoint}' missing port"))
    })?;
    let http_base = format!("http://{host}:{port}");

    let client = reqwest::Client::builder()
        .no_proxy()
        .timeout(timeout)
        .build()
        .map_err(|e| ToolError::ExecutionFailed(format!("failed to build CDP HTTP client: {e}")))?;

    // Probe /json/list first for an existing page target.
    let list_url = format!("{http_base}/json/list");
    let resp = client.get(&list_url).send().await.map_err(|e| {
        ToolError::ExecutionFailed(format!(
            "CDP endpoint '{endpoint}' is unavailable at /json/list: {e}"
        ))
    })?;

    let targets: Vec<Value> = resp.json().await.map_err(|e| {
        ToolError::ExecutionFailed(format!("invalid CDP /json/list JSON response: {e}"))
    })?;

    if let Some(ws_url) = targets.iter().find_map(|t| {
        if t.get("type").and_then(Value::as_str) == Some("page") {
            t.get("webSocketDebuggerUrl")
                .and_then(Value::as_str)
                .map(ToString::to_string)
        } else {
            None
        }
    }) {
        validate_loopback_cdp_url(&ws_url)?;
        return Ok(ws_url);
    }

    // No page target yet: create one via /json/new.
    let new_url = format!("{http_base}/json/new?about:blank");
    let created: Value = match client.put(&new_url).send().await {
        Ok(r) if r.status().is_success() => r.json().await.map_err(|e| {
            ToolError::ExecutionFailed(format!("invalid CDP /json/new JSON response: {e}"))
        })?,
        _ => client
            .get(&new_url)
            .send()
            .await
            .map_err(|e| ToolError::ExecutionFailed(format!("CDP /json/new failed: {e}")))?
            .json()
            .await
            .map_err(|e| {
                ToolError::ExecutionFailed(format!("invalid CDP /json/new JSON response: {e}"))
            })?,
    };

    let ws_url = created
        .get("webSocketDebuggerUrl")
        .and_then(Value::as_str)
        .map(ToString::to_string)
        .ok_or_else(|| {
            ToolError::ExecutionFailed("CDP /json/new did not return webSocketDebuggerUrl".into())
        })?;
    validate_loopback_cdp_url(&ws_url)?;
    Ok(ws_url)
}

fn push_stderr_tail(tail: &mut Vec<String>, line: &str) {
    let trimmed = line.trim();
    if trimmed.is_empty() {
        return;
    }
    let bounded = if trimmed.len() > CDP_STDERR_MAX_LINE_BYTES {
        let mut end = CDP_STDERR_MAX_LINE_BYTES;
        while end > 0 && !trimmed.is_char_boundary(end) {
            end -= 1;
        }
        format!("{}...", &trimmed[..end])
    } else {
        trimmed.to_string()
    };
    if tail.len() >= CDP_STDERR_TAIL_LINES {
        tail.remove(0);
    }
    tail.push(bounded);
}

fn format_cdp_startup_error(base_msg: &str, stderr_tail: &[String]) -> String {
    if stderr_tail.is_empty() {
        base_msg.to_string()
    } else {
        format!("{base_msg} (stderr: {})", stderr_tail.join(" | "))
    }
}

async fn launch_isolated_chrome(
    chrome_path: &Path,
    proxy_port: Option<u16>,
    timeout: Duration,
) -> Result<CdpSession, ToolError> {
    let startup_timeout = timeout.max(DEFAULT_CDP_STARTUP_TIMEOUT);
    let mut last_err = None;
    for attempt in 1..=CDP_STARTUP_MAX_ATTEMPTS {
        match launch_isolated_chrome_once(chrome_path, proxy_port, timeout, startup_timeout).await {
            Ok(session) => return Ok(session),
            Err((true, err)) if attempt < CDP_STARTUP_MAX_ATTEMPTS => {
                debug!(
                    attempt,
                    max_attempts = CDP_STARTUP_MAX_ATTEMPTS,
                    error = %err,
                    "Chrome CDP startup timed out; retrying once"
                );
                last_err = Some(err);
            }
            Err((_, err)) => return Err(err),
        }
    }
    Err(last_err.unwrap_or_else(|| {
        ToolError::ExecutionFailed("timed out waiting for Chrome DevTools listening URL".into())
    }))
}

async fn launch_isolated_chrome_once(
    chrome_path: &Path,
    proxy_port: Option<u16>,
    timeout: Duration,
    startup_timeout: Duration,
) -> Result<CdpSession, (bool, ToolError)> {
    let profile_dir = tempfile::Builder::new()
        .prefix("nirmata-chrome-")
        .tempdir()
        .map_err(|e| {
            (
                false,
                ToolError::ExecutionFailed(format!(
                    "failed to create ephemeral Chrome profile: {e}"
                )),
            )
        })?;

    let headful = std::env::var(BROWSER_HEADFUL_ENV)
        .ok()
        .is_some_and(|v| v.trim() == "1");

    let mut cmd = Command::new(chrome_path);
    cmd.kill_on_drop(true);
    #[cfg(unix)]
    cmd.process_group(0);
    if !headful {
        cmd.arg("--headless=new");
    }
    cmd.arg(format!("--user-data-dir={}", profile_dir.path().display()))
        .arg("--remote-debugging-address=127.0.0.1")
        .arg("--remote-debugging-port=0")
        .arg("--no-first-run")
        .arg("--no-default-browser-check")
        .arg("--disable-background-networking")
        .arg("--disable-sync")
        .arg("--disable-extensions")
        .arg("--disable-gpu")
        .arg("--disable-dev-shm-usage")
        .arg("--mute-audio")
        .arg("--window-size=1280,800");

    if let Some(port) = proxy_port {
        cmd.arg(format!("--proxy-server=http://127.0.0.1:{port}"));
    }

    cmd.arg("about:blank");
    cmd.stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::piped());

    debug!(
        chrome = %chrome_path.display(),
        headful,
        proxy_port = ?proxy_port,
        startup_timeout_secs = startup_timeout.as_secs(),
        "spawning isolated Chrome CDP instance"
    );

    let mut child = cmd.spawn().map_err(|e| {
        (
            false,
            ToolError::ExecutionFailed(format!(
                "failed to spawn Chrome at '{}': {e}",
                chrome_path.display()
            )),
        )
    })?;

    let Some(stderr) = child.stderr.take() else {
        cleanup_spawned_chrome(Some(child), Some(profile_dir)).await;
        return Err((
            false,
            ToolError::ExecutionFailed(
                "failed to capture Chrome stderr for CDP discovery".into(),
            ),
        ));
    };

    let mut reader = BufReader::new(stderr);
    let mut recent_stderr: Vec<String> = Vec::new();
    let wait_res = tokio::time::timeout(startup_timeout, async {
        let mut line = String::new();
        loop {
            line.clear();
            let n = reader.read_line(&mut line).await.map_err(|e| {
                ToolError::ExecutionFailed(format_cdp_startup_error(
                    &format!("failed reading Chrome stderr: {e}"),
                    &recent_stderr,
                ))
            })?;
            if n == 0 {
                return Err(ToolError::ExecutionFailed(format_cdp_startup_error(
                    "Chrome exited before reporting DevTools listening URL",
                    &recent_stderr,
                )));
            }
            if let Some(idx) = line.find("DevTools listening on ") {
                let raw = line[idx + "DevTools listening on ".len()..].trim();
                return Ok(raw.to_string());
            }
            push_stderr_tail(&mut recent_stderr, &line);
        }
    })
    .await;

    let ws_browser_url = match wait_res {
        Ok(Ok(url)) => url,
        Ok(Err(err)) => {
            cleanup_spawned_chrome(Some(child), Some(profile_dir)).await;
            return Err((false, err));
        }
        Err(_) => {
            cleanup_spawned_chrome(Some(child), Some(profile_dir)).await;
            return Err((
                true,
                ToolError::ExecutionFailed(format_cdp_startup_error(
                    "timed out waiting for Chrome DevTools listening URL",
                    &recent_stderr,
                )),
            ));
        }
    };

    // Drain remaining stderr in the background so Chrome never blocks on a full pipe.
    tokio::spawn(async move {
        let mut sink = String::new();
        while let Ok(n) = reader.read_line(&mut sink).await {
            if n == 0 {
                break;
            }
            sink.clear();
        }
    });

    let browser_parsed = match validate_loopback_cdp_url(&ws_browser_url) {
        Ok(parsed) => parsed,
        Err(e) => {
            cleanup_spawned_chrome(Some(child), Some(profile_dir)).await;
            return Err((false, e));
        }
    };
    let page_ws_url = match resolve_page_ws_url(&browser_parsed, timeout).await {
        Ok(url) => url,
        Err(e) => {
            cleanup_spawned_chrome(Some(child), Some(profile_dir)).await;
            return Err((false, e));
        }
    };
    open_cdp_ws(&page_ws_url, Some(child), Some(profile_dir), timeout)
        .await
        .map_err(|e| (false, e))
}

async fn open_cdp_ws(
    page_ws_url: &str,
    child: Option<Child>,
    profile_dir: Option<TempDir>,
    timeout: Duration,
) -> Result<CdpSession, ToolError> {
    let ws = match tokio::time::timeout(timeout, connect_async(page_ws_url)).await {
        Ok(Ok((ws, _))) => ws,
        Ok(Err(e)) => {
            cleanup_spawned_chrome(child, profile_dir).await;
            return Err(ToolError::ExecutionFailed(format!(
                "CDP WebSocket connect failed: {e}"
            )));
        }
        Err(_) => {
            cleanup_spawned_chrome(child, profile_dir).await;
            return Err(ToolError::ExecutionFailed(
                "timed out connecting to CDP WebSocket".into(),
            ));
        }
    };

    let mut session = CdpSession {
        ws,
        next_id: 0,
        child,
        _profile_dir: profile_dir,
        current_url: "about:blank".to_string(),
    };

    if let Err(e) = session.send_cdp("Page.enable", json!({}), timeout).await {
        session.shutdown().await;
        return Err(e);
    }
    if let Err(e) = session.send_cdp("Runtime.enable", json!({}), timeout).await {
        session.shutdown().await;
        return Err(e);
    }

    Ok(session)
}

/// Converts `@eN` snapshot refs into `[data-nirmata-ref="eN"]`; passes raw CSS selectors through.
fn resolve_selector(selector: &str) -> String {
    let trimmed = selector.trim();
    if let Some(rest) = trimmed.strip_prefix('@') {
        if rest.starts_with('e') && rest.len() > 1 && rest[1..].chars().all(|c| c.is_ascii_digit())
        {
            return format!("[data-nirmata-ref=\"{rest}\"]");
        }
    }
    trimmed.to_string()
}

const SNAPSHOT_JS: &str = r#"(() => {
  document.querySelectorAll('[data-nirmata-ref]').forEach(el => el.removeAttribute('data-nirmata-ref'));
  const selector = 'a[href], button, input:not([type="hidden"]), textarea, select, [role="button"], [role="link"], [role="textbox"], [role="checkbox"], [role="radio"], [tabindex]:not([tabindex="-1"])';
  const nodes = Array.from(document.querySelectorAll(selector));
  const items = [];
  let idx = 1;
  for (const el of nodes) {
    if (idx > 100) break;
    const style = window.getComputedStyle(el);
    if (style.display === 'none' || style.visibility === 'hidden') continue;
    const rect = el.getBoundingClientRect();
    if (rect.width <= 0 || rect.height <= 0) continue;
    const refId = 'e' + idx;
    el.setAttribute('data-nirmata-ref', refId);
    const tag = el.tagName.toLowerCase();
    const role = el.getAttribute('role');
    const typeAttr = el.getAttribute('type');
    let kind = role ? role : (typeAttr ? tag + ':' + typeAttr : tag);
    let label = (el.innerText || el.getAttribute('aria-label') || el.getAttribute('placeholder') || el.value || el.getAttribute('title') || '').replace(/\s+/g, ' ').trim().slice(0, 80);
    let extra = '';
    if (tag === 'a' && el.href) extra = ' -> ' + el.href.slice(0, 120);
    if ((tag === 'input' || tag === 'textarea') && el.value) extra += ' value="' + String(el.value).slice(0, 40) + '"';
    items.push('@' + refId + ' [' + kind + '] ' + JSON.stringify(label) + extra);
    idx += 1;
  }
  return {
    url: window.location.href,
    title: document.title || '',
    elements: items
  };
})()"#;

#[async_trait]
impl BrowserDriver for CdpBrowserDriver {
    async fn navigate(&self, url: &str) -> Result<BrowserStepResult, ToolError> {
        let mut guard = self.session.lock().await;
        let session = self.ensure_session(&mut guard).await?;

        let nav = session
            .send_cdp("Page.navigate", json!({ "url": url }), self.timeout)
            .await?;
        if let Some(err_text) = nav.get("errorText").and_then(Value::as_str) {
            return Err(ToolError::ExecutionFailed(format!(
                "navigation to '{url}' failed: {err_text}"
            )));
        }

        session.wait_for_ready(self.timeout).await;

        let meta = session
            .eval_js(
                "({ url: window.location.href, title: document.title || '' })",
                self.timeout,
            )
            .await
            .unwrap_or_else(|_| json!({ "url": url, "title": "" }));

        let final_url = meta
            .get("url")
            .and_then(Value::as_str)
            .unwrap_or(url)
            .to_string();
        let title = meta
            .get("title")
            .and_then(Value::as_str)
            .unwrap_or("")
            .trim()
            .to_string();
        session.current_url = final_url.clone();

        let shot = session.capture_screenshot(self.timeout).await.ok();
        let status = if title.is_empty() {
            format!("Navigated to {final_url}")
        } else {
            format!("Navigated to {final_url} (title: {title})")
        };

        Ok(BrowserStepResult {
            status,
            screenshot_base64: shot,
        })
    }

    async fn snapshot(&self) -> Result<String, ToolError> {
        let mut guard = self.session.lock().await;
        let session = self.ensure_session(&mut guard).await?;

        let val = session.eval_js(SNAPSHOT_JS, self.timeout).await?;
        let url = val
            .get("url")
            .and_then(Value::as_str)
            .unwrap_or(&session.current_url);
        let title = val.get("title").and_then(Value::as_str).unwrap_or("");
        let elements: Vec<&str> = val
            .get("elements")
            .and_then(Value::as_array)
            .map(|arr| arr.iter().filter_map(Value::as_str).collect())
            .unwrap_or_default();

        let mut out = format!("URL: {url}\nTitle: {title}\nInteractive elements:");
        if elements.is_empty() {
            out.push_str("\n(none)");
        } else {
            for line in elements {
                out.push('\n');
                out.push_str(line);
            }
        }
        Ok(strip_invisible_unicode(&out))
    }

    async fn screenshot(&self) -> Result<String, ToolError> {
        let mut guard = self.session.lock().await;
        let session = self.ensure_session(&mut guard).await?;
        session.capture_screenshot(self.timeout).await
    }

    async fn click(&self, selector: &str) -> Result<BrowserStepResult, ToolError> {
        let mut guard = self.session.lock().await;
        let session = self.ensure_session(&mut guard).await?;

        let css = resolve_selector(selector);
        let sel_json = serde_json::to_string(&css).map_err(|e| {
            ToolError::InvalidArguments(format!("failed to encode selector '{selector}': {e}"))
        })?;
        let js = format!(
            r#"(() => {{
  const el = document.querySelector({sel_json});
  if (!el) return {{ ok: false, error: 'element not found' }};
  el.scrollIntoView({{ block: 'center', inline: 'center' }});
  if (typeof el.focus === 'function') el.focus();
  el.click();
  const label = (el.innerText || el.value || el.getAttribute('aria-label') || '').replace(/\s+/g, ' ').trim().slice(0, 80);
  return {{ ok: true, tag: el.tagName.toLowerCase(), label }};
}})()"#
        );

        let res = session.eval_js(&js, self.timeout).await?;
        if res.get("ok").and_then(Value::as_bool) != Some(true) {
            let reason = res
                .get("error")
                .and_then(Value::as_str)
                .unwrap_or("element not found");
            return Err(ToolError::ExecutionFailed(format!(
                "click('{selector}') failed: {reason}"
            )));
        }

        tokio::time::sleep(Duration::from_millis(150)).await;
        let shot = session.capture_screenshot(self.timeout).await.ok();
        let tag = res.get("tag").and_then(Value::as_str).unwrap_or("element");
        let label = res.get("label").and_then(Value::as_str).unwrap_or("");
        let status = if label.is_empty() {
            format!("Clicked {selector} (<{tag}>)")
        } else {
            format!("Clicked {selector} (<{tag}> \"{label}\")")
        };

        Ok(BrowserStepResult {
            status,
            screenshot_base64: shot,
        })
    }

    async fn type_text(
        &self,
        selector: &str,
        text: &str,
        submit: bool,
    ) -> Result<BrowserStepResult, ToolError> {
        let mut guard = self.session.lock().await;
        let session = self.ensure_session(&mut guard).await?;

        let css = resolve_selector(selector);
        let sel_json = serde_json::to_string(&css).map_err(|e| {
            ToolError::InvalidArguments(format!("failed to encode selector '{selector}': {e}"))
        })?;
        let text_json = serde_json::to_string(text).map_err(|e| {
            ToolError::InvalidArguments(format!("failed to encode text: {e}"))
        })?;
        let submit_flag = if submit { "true" } else { "false" };

        let js = format!(
            r#"(() => {{
  const el = document.querySelector({sel_json});
  if (!el) return {{ ok: false, error: 'element not found' }};
  el.scrollIntoView({{ block: 'center', inline: 'center' }});
  if (typeof el.focus === 'function') el.focus();
  const val = {text_json};
  const tag = el.tagName.toLowerCase();
  if (tag === 'input' || tag === 'textarea') {{
    const proto = tag === 'textarea' ? window.HTMLTextAreaElement.prototype : window.HTMLInputElement.prototype;
    const setter = Object.getOwnPropertyDescriptor(proto, 'value')?.set;
    if (setter) setter.call(el, val); else el.value = val;
  }} else if (el.isContentEditable) {{
    el.textContent = val;
  }} else {{
    el.value = val;
  }}
  el.dispatchEvent(new Event('input', {{ bubbles: true }}));
  el.dispatchEvent(new Event('change', {{ bubbles: true }}));
  if ({submit_flag}) {{
    const opts = {{ key: 'Enter', code: 'Enter', keyCode: 13, which: 13, bubbles: true }};
    el.dispatchEvent(new KeyboardEvent('keydown', opts));
    el.dispatchEvent(new KeyboardEvent('keypress', opts));
    el.dispatchEvent(new KeyboardEvent('keyup', opts));
    if (el.form) {{
      if (typeof el.form.requestSubmit === 'function') el.form.requestSubmit();
      else el.form.submit();
    }}
  }}
  return {{ ok: true }};
}})()"#
        );

        let res = session.eval_js(&js, self.timeout).await?;
        if res.get("ok").and_then(Value::as_bool) != Some(true) {
            let reason = res
                .get("error")
                .and_then(Value::as_str)
                .unwrap_or("element not found");
            return Err(ToolError::ExecutionFailed(format!(
                "type_text('{selector}') failed: {reason}"
            )));
        }

        tokio::time::sleep(Duration::from_millis(150)).await;
        let shot = session.capture_screenshot(self.timeout).await.ok();
        let status = if submit {
            format!("Typed into '{selector}' and submitted")
        } else {
            format!("Typed into '{selector}'")
        };

        Ok(BrowserStepResult {
            status,
            screenshot_base64: shot,
        })
    }

    async fn scroll(&self, direction: &str, amount: i32) -> Result<BrowserStepResult, ToolError> {
        let mut guard = self.session.lock().await;
        let session = self.ensure_session(&mut guard).await?;

        let delta_y = if direction.eq_ignore_ascii_case("up") {
            -amount.abs()
        } else {
            amount.abs()
        };
        let js = format!("(() => {{ window.scrollBy(0, {delta_y}); return Math.round(window.scrollY); }})()");
        let scroll_y = session
            .eval_js(&js, self.timeout)
            .await?
            .as_i64()
            .unwrap_or(0);

        tokio::time::sleep(Duration::from_millis(100)).await;
        let shot = session.capture_screenshot(self.timeout).await.ok();
        Ok(BrowserStepResult {
            status: format!("Scrolled {direction} by {}px (scrollY={scroll_y})", amount.abs()),
            screenshot_base64: shot,
        })
    }

    async fn get_text(&self, selector: Option<&str>) -> Result<String, ToolError> {
        let mut guard = self.session.lock().await;
        let session = self.ensure_session(&mut guard).await?;

        let js = match selector {
            Some(sel) => {
                let css = resolve_selector(sel);
                let sel_json = serde_json::to_string(&css).map_err(|e| {
                    ToolError::InvalidArguments(format!("failed to encode selector '{sel}': {e}"))
                })?;
                format!(
                    "(() => {{ const el = document.querySelector({sel_json}); return el ? (el.innerText || el.textContent || '') : null; }})()"
                )
            }
            None => "(() => document.body ? (document.body.innerText || document.body.textContent || '') : '')()".to_string(),
        };

        let val = session.eval_js(&js, self.timeout).await?;
        let Some(raw) = val.as_str() else {
            return Err(ToolError::ExecutionFailed(format!(
                "element not found for get_text({selector:?})"
            )));
        };

        let visible = strip_invisible_unicode(raw);
        let collapsed = collapse_whitespace(&visible);
        let (bounded, _) = truncate_chars(&collapsed, DEFAULT_MAX_BODY_CHARS);
        Ok(bounded)
    }

    fn set_proxy_port(&self, port: Option<u16>) {
        self.proxy_port
            .store(port.unwrap_or(0), Ordering::Relaxed);
    }

    async fn kill_session(&self) {
        let mut guard = self.session.lock().await;
        if let Some(mut session) = guard.take() {
            session.shutdown().await;
        }
    }
}

#[derive(Debug, Default)]
struct MockBrowserState {
    current_url: Option<String>,
    dom_text: HashMap<String, String>,
    snapshot_text: Option<String>,
    scroll_y: i32,
    actions: Vec<BrowserAction>,
}

/// Deterministic offline [`BrowserDriver`] for unit and integration testing.
///
/// Returns a valid Base64-encoded PNG screenshot ([`MOCK_PNG_BASE64`]) and
/// configurable DOM text / snapshot refs while recording every invoked [`BrowserAction`].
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

    /// Pre-populates deterministic `@e1`, `@e2`, ... snapshot output returned by `snapshot`.
    #[must_use]
    pub fn with_snapshot(self, snapshot: impl Into<String>) -> Self {
        if let Ok(mut guard) = self.state.lock() {
            guard.snapshot_text = Some(snapshot.into());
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
    async fn navigate(&self, url: &str) -> Result<BrowserStepResult, ToolError> {
        let mut guard = self
            .state
            .lock()
            .map_err(|_| ToolError::ExecutionFailed("mock browser state lock poisoned".into()))?;
        guard.current_url = Some(url.to_string());
        guard.actions.push(BrowserAction::Navigate {
            url: url.to_string(),
        });
        Ok(BrowserStepResult {
            status: format!("navigated to {url}"),
            screenshot_base64: Some(self.screenshot_base64.clone()),
        })
    }

    async fn snapshot(&self) -> Result<String, ToolError> {
        let mut guard = self
            .state
            .lock()
            .map_err(|_| ToolError::ExecutionFailed("mock browser state lock poisoned".into()))?;
        guard.actions.push(BrowserAction::Snapshot);
        if let Some(custom) = guard.snapshot_text.clone() {
            return Ok(custom);
        }
        let url = guard.current_url.as_deref().unwrap_or("about:blank");
        Ok(format!(
            "URL: {url}\nTitle: Mock Page\nInteractive elements:\n@e1 [button] \"Submit\""
        ))
    }

    async fn screenshot(&self) -> Result<String, ToolError> {
        let mut guard = self
            .state
            .lock()
            .map_err(|_| ToolError::ExecutionFailed("mock browser state lock poisoned".into()))?;
        guard.actions.push(BrowserAction::Screenshot);
        Ok(self.screenshot_base64.clone())
    }

    async fn click(&self, selector: &str) -> Result<BrowserStepResult, ToolError> {
        let mut guard = self
            .state
            .lock()
            .map_err(|_| ToolError::ExecutionFailed("mock browser state lock poisoned".into()))?;
        guard.actions.push(BrowserAction::Click {
            selector: selector.to_string(),
        });
        Ok(BrowserStepResult {
            status: format!("clicked '{selector}'"),
            screenshot_base64: Some(self.screenshot_base64.clone()),
        })
    }

    async fn type_text(
        &self,
        selector: &str,
        text: &str,
        submit: bool,
    ) -> Result<BrowserStepResult, ToolError> {
        let mut guard = self
            .state
            .lock()
            .map_err(|_| ToolError::ExecutionFailed("mock browser state lock poisoned".into()))?;
        guard.dom_text.insert(selector.to_string(), text.to_string());
        guard.actions.push(BrowserAction::TypeText {
            selector: selector.to_string(),
            text: text.to_string(),
            submit,
        });
        Ok(BrowserStepResult {
            status: format!("typed into '{selector}'"),
            screenshot_base64: Some(self.screenshot_base64.clone()),
        })
    }

    async fn scroll(&self, direction: &str, amount: i32) -> Result<BrowserStepResult, ToolError> {
        let mut guard = self
            .state
            .lock()
            .map_err(|_| ToolError::ExecutionFailed("mock browser state lock poisoned".into()))?;
        let delta = if direction.eq_ignore_ascii_case("up") {
            -amount.abs()
        } else {
            amount.abs()
        };
        guard.scroll_y = (guard.scroll_y + delta).max(0);
        guard.actions.push(BrowserAction::Scroll {
            direction: direction.to_string(),
            amount,
        });
        Ok(BrowserStepResult {
            status: format!("scrolled {direction} by {amount}px (scrollY={})", guard.scroll_y),
            screenshot_base64: Some(self.screenshot_base64.clone()),
        })
    }

    async fn get_text(&self, selector: Option<&str>) -> Result<String, ToolError> {
        let mut guard = self
            .state
            .lock()
            .map_err(|_| ToolError::ExecutionFailed("mock browser state lock poisoned".into()))?;
        guard.actions.push(BrowserAction::GetText {
            selector: selector.map(ToString::to_string),
        });
        let key = selector.unwrap_or("body");
        let text = guard.dom_text.get(key).cloned().unwrap_or_else(|| {
            let page = guard.current_url.as_deref().unwrap_or("about:blank");
            format!("DOM text for '{key}' on {page}")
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
        Self::with_cdp_auto()
    }
}

impl BrowserTool {
    /// Creates a [`BrowserTool`] backed by the provided [`BrowserDriver`].
    #[must_use]
    pub fn new(driver: Arc<dyn BrowserDriver>) -> Self {
        Self { driver }
    }

    /// Creates a [`BrowserTool`] backed by [`CdpBrowserDriver::auto_discover`].
    #[must_use]
    pub fn with_cdp_auto() -> Self {
        Self::new(Arc::new(CdpBrowserDriver::auto_discover()))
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
            description: "Control a browser session (navigate, snapshot, screenshot, click, type_text, scroll, get_text) with strict fail-closed egress allowlist enforcement on all navigation targets."
                .to_string(),
            risk_class: RiskClass::External,
            parameters_schema: json!({
                "type": "object",
                "properties": {
                    "action": {
                        "type": "string",
                        "enum": ["navigate", "snapshot", "screenshot", "click", "type_text", "scroll", "get_text"],
                        "description": "Browser action to perform."
                    },
                    "url": {
                        "type": "string",
                        "description": "Target http:// or https:// URL for 'navigate' (must be in egress allowlist)."
                    },
                    "selector": {
                        "type": "string",
                        "description": "CSS selector or @eN snapshot ref for 'click', 'type_text', or 'get_text' (optional for 'get_text')."
                    },
                    "text": {
                        "type": "string",
                        "description": "Text to type for 'type_text'."
                    },
                    "submit": {
                        "type": "boolean",
                        "default": false,
                        "description": "Whether to press Enter / submit the form after 'type_text'."
                    },
                    "direction": {
                        "type": "string",
                        "enum": ["up", "down"],
                        "description": "Scroll direction for 'scroll'."
                    },
                    "amount": {
                        "type": "integer",
                        "minimum": 1,
                        "maximum": 10000,
                        "default": 500,
                        "description": "Scroll distance in pixels for 'scroll'."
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
                "snapshot".to_string(),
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
            self.driver.kill_session().await;
            return Err(ToolError::ExecutionFailed(
                "aborted by kill switch".to_string(),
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

        self.driver.set_proxy_port(ctx.egress_proxy_port);

        debug!(
            bot_id = %ctx.bot_config.bot.id,
            action = ?action,
            "executing egress-verified browser_control action"
        );

        let (payload, screenshot_base64) = tokio::select! {
            () = wait_for_kill(&mut kill_rx) => {
                self.driver.kill_session().await;
                return Err(ToolError::ExecutionFailed(
                    "aborted by kill switch".to_string(),
                ));
            }
            res = dispatch_browser_action(self.driver.as_ref(), &action) => res?,
        };

        Ok(ToolOutput {
            success: true,
            output: payload,
            exit_code: None,
            changed_files: Vec::new(),
            risk_class: RiskClass::External,
            screenshot_base64,
        })
    }
}

async fn dispatch_browser_action(
    driver: &dyn BrowserDriver,
    action: &BrowserAction,
) -> Result<(String, Option<String>), ToolError> {
    match action {
        BrowserAction::Navigate { url } => {
            let step = driver.navigate(url).await?;
            let payload = json!({
                "action": "navigate",
                "url": url,
                "status": step.status,
            })
            .to_string();
            Ok((payload, step.screenshot_base64))
        }
        BrowserAction::Snapshot => {
            let raw = driver.snapshot().await?;
            let framed = wrap_untrusted_web("browser_snapshot", &raw);
            Ok((framed, None))
        }
        BrowserAction::Screenshot => {
            let png_base64 = driver.screenshot().await?;
            let payload = json!({
                "action": "screenshot",
                "mime_type": "image/png",
                "screenshot_base64": png_base64,
            })
            .to_string();
            Ok((payload, Some(png_base64)))
        }
        BrowserAction::Click { selector } => {
            let step = driver.click(selector).await?;
            let payload = json!({
                "action": "click",
                "selector": selector,
                "status": step.status,
            })
            .to_string();
            Ok((payload, step.screenshot_base64))
        }
        BrowserAction::TypeText {
            selector,
            text,
            submit,
        } => {
            let step = driver.type_text(selector, text, *submit).await?;
            let payload = json!({
                "action": "type_text",
                "selector": selector,
                "submit": submit,
                "status": step.status,
            })
            .to_string();
            Ok((payload, step.screenshot_base64))
        }
        BrowserAction::Scroll { direction, amount } => {
            let step = driver.scroll(direction, *amount).await?;
            let payload = json!({
                "action": "scroll",
                "direction": direction,
                "amount": amount,
                "status": step.status,
            })
            .to_string();
            Ok((payload, step.screenshot_base64))
        }
        BrowserAction::GetText { selector } => {
            let raw = driver.get_text(selector.as_deref()).await?;
            let sanitized = collapse_whitespace(&strip_invisible_unicode(&raw));
            let source = selector.as_deref().unwrap_or("document.body");
            let framed = wrap_untrusted_web(source, &sanitized);
            let payload = json!({
                "action": "get_text",
                "selector": selector,
                "text": sanitized,
                "framed": framed,
            })
            .to_string();
            Ok((payload, None))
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
        BrowserAction::Click { selector } | BrowserAction::TypeText { selector, .. } => {
            if selector.trim().is_empty() {
                return Err(ToolError::InvalidArguments(
                    "browser action requires a non-empty 'selector'".to_string(),
                ));
            }
        }
        BrowserAction::GetText { selector } => {
            if let Some(sel) = selector {
                if sel.trim().is_empty() {
                    return Err(ToolError::InvalidArguments(
                        "get_text 'selector' must be non-empty when provided".to_string(),
                    ));
                }
            }
        }
        BrowserAction::Scroll { direction, amount } => {
            if !direction.eq_ignore_ascii_case("up") && !direction.eq_ignore_ascii_case("down") {
                return Err(ToolError::InvalidArguments(format!(
                    "scroll 'direction' must be 'up' or 'down', got '{direction}'"
                )));
            }
            if *amount <= 0 || *amount > 10_000 {
                return Err(ToolError::InvalidArguments(format!(
                    "scroll 'amount' must be between 1 and 10000, got {amount}"
                )));
            }
        }
        BrowserAction::Snapshot | BrowserAction::Screenshot => {}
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
    use nirmata_core::{
        BotConfig, BotMetadata, BotRole, BudgetsConfig, ModelConfig, PermissionProfile,
        PermissionsConfig, ToolsConfig,
    };
    use nirmata_egress::{EgressClient, SecretVault};
    use nirmata_policy::PolicyEngine;
    use nirmata_sandbox::{
        CommandSpec, KillHandle, SandboxBackend, SandboxCapability, SandboxError, SandboxOutput,
    };
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpListener;

    use super::*;

    #[derive(Debug)]
    struct DummySandbox;

    #[async_trait]
    impl SandboxBackend for DummySandbox {
        fn name(&self) -> &'static str {
            "dummy"
        }

        fn capability(&self) -> SandboxCapability {
            SandboxCapability::Enforced {
                backend: "test".to_string(),
            }
        }

        async fn run(
            &self,
            _spec: &CommandSpec,
            _kill_rx: watch::Receiver<bool>,
        ) -> Result<SandboxOutput, SandboxError> {
            unreachable!("not used by browser tests")
        }
    }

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
            json!({ "action": "scroll", "direction": "sideways" }),
            json!({ "action": "scroll", "direction": "down", "amount": 0 }),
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

        // Valid optional selector & defaults
        let ok_text = ToolProposal {
            tool_name: "browser_control".to_string(),
            argv: None,
            resolved_paths: vec![],
            raw_args: json!({ "action": "get_text" }),
            is_repaired: false,
        };
        assert_eq!(
            parse_and_validate_action(&ok_text).unwrap(),
            BrowserAction::GetText { selector: None }
        );

        let ok_scroll = ToolProposal {
            tool_name: "browser_control".to_string(),
            argv: None,
            resolved_paths: vec![],
            raw_args: json!({ "action": "scroll", "direction": "down" }),
            is_repaired: false,
        };
        assert_eq!(
            parse_and_validate_action(&ok_scroll).unwrap(),
            BrowserAction::Scroll {
                direction: "down".to_string(),
                amount: 500,
            }
        );
    }

    #[test]
    fn resolve_selector_maps_at_e_refs_and_preserves_css() {
        assert_eq!(resolve_selector("@e1"), "[data-nirmata-ref=\"e1\"]");
        assert_eq!(resolve_selector("@e42"), "[data-nirmata-ref=\"e42\"]");
        assert_eq!(resolve_selector("#submit-btn"), "#submit-btn");
        assert_eq!(resolve_selector("@notaref"), "@notaref");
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
    async fn mock_driver_actions_populate_tool_output_screenshot_and_snapshot() {
        let driver = Arc::new(
            MockBrowserDriver::new()
                .with_dom_text("h1", "Nirmata Docs")
                .with_snapshot("URL: https://docs.rs\nTitle: Docs\n@e1 [button] \"Go\""),
        );
        let tool = BrowserTool::new(driver.clone());

        let tmp = tempfile::tempdir().unwrap();
        let allowlist = HostAllowlist::new(&["docs.rs".to_string()]).unwrap();
        let egress = Arc::new(EgressClient::new(allowlist, SecretVault::default()).unwrap());
        let kill = KillHandle::new();

        let cfg = BotConfig {
            schema_version: nirmata_core::BOT_CONFIG_SCHEMA_VERSION,
            bot: BotMetadata {
                id: "browser-bot".to_string(),
                name: "Browser Bot".to_string(),
                role: BotRole::Worker,
                description: "test".to_string(),
            },
            model: ModelConfig {
                provider: nirmata_core::ProviderKind::Ollama,
                endpoint: "http://127.0.0.1:11434".to_string(),
                model: "qwen2.5:14b".to_string(),
                windows_override: None,
                pinned_digest: None,
                max_context_tokens: 32_768,
                budget: nirmata_core::ModelBudgetConfig::default(),
            },
            tools: ToolsConfig {
                enabled: vec!["browser_control".to_string()],
                progressive_skills: true,
            },
            permissions: PermissionsConfig {
                profile: PermissionProfile::PowerUser,
                allowed_paths: vec![],
                network_allowlist: vec!["docs.rs".to_string()],
                allow_public_web: false,
                allowed_interpreters: Vec::new(),
                allow_rules: Vec::new(),
                block_rules: Vec::new(),
            },
            budgets: BudgetsConfig::default(),
            mcp_servers: Vec::new(),
        };

        let ctx = ToolContext::new(
            cfg,
            tmp.path().join("bot"),
            tmp.path().join("ws"),
            Arc::new(PolicyEngine::new()),
            Arc::new(DummySandbox),
            kill.subscribe(),
        )
        .with_egress(egress);

        let make_prop = |raw_args: Value| ToolProposal {
            tool_name: "browser_control".to_string(),
            argv: None,
            resolved_paths: vec![],
            raw_args,
            is_repaired: false,
        };

        let nav_out = tool
            .execute(&ctx, &make_prop(json!({ "action": "navigate", "url": "https://docs.rs" })))
            .await
            .unwrap();
        assert!(nav_out
            .screenshot_base64
            .as_deref()
            .is_some_and(|s| s.starts_with("iVBORw0KGgo")));

        let snap_out = tool
            .execute(&ctx, &make_prop(json!({ "action": "snapshot" })))
            .await
            .unwrap();
        assert!(snap_out.output.contains("<untrusted_web_content"));
        assert!(snap_out.output.contains("@e1 [button] \"Go\""));

        let click_out = tool
            .execute(&ctx, &make_prop(json!({ "action": "click", "selector": "@e1" })))
            .await
            .unwrap();
        assert!(click_out.screenshot_base64.is_some());

        let scroll_out = tool
            .execute(
                &ctx,
                &make_prop(json!({ "action": "scroll", "direction": "down", "amount": 300 })),
            )
            .await
            .unwrap();
        assert!(scroll_out.screenshot_base64.is_some());

        let shot_out = tool
            .execute(&ctx, &make_prop(json!({ "action": "screenshot" })))
            .await
            .unwrap();
        assert!(shot_out
            .screenshot_base64
            .as_deref()
            .is_some_and(|s| s.starts_with("iVBORw0KGgo")));

        assert_eq!(driver.recorded_actions().len(), 5);
    }

    #[tokio::test]
    async fn cdp_live_browser_navigate_snapshot_click_screenshot() {
        let Some(chrome) = find_chrome_binary() else {
            eprintln!("skipping cdp_live_browser_navigate_snapshot_click_screenshot: no Chrome/Edge binary found");
            return;
        };
        eprintln!("running live CDP test with browser: {}", chrome.display());

        // Start a local loopback HTML test server.
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let html = r#"<!DOCTYPE html>
<html>
<head><title>Nirmata CDP Test</title></head>
<body>
  <h1 id="status">Initial State</h1>
  <button id="go" onclick="document.getElementById('status').textContent = 'Clicked OK';">Run Action</button>
</body>
</html>"#;

        let server = tokio::spawn(async move {
            for _ in 0..4 {
                let Ok((mut stream, _)) = listener.accept().await else {
                    break;
                };
                let mut buf = [0u8; 2048];
                let _ = stream.read(&mut buf).await;
                let resp = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: text/html; charset=utf-8\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                    html.len(),
                    html
                );
                let _ = stream.write_all(resp.as_bytes()).await;
            }
        });

        let driver = CdpBrowserDriver::auto_discover();
        let url = format!("http://{addr}/");

        let nav = driver.navigate(&url).await.unwrap();
        assert!(
            nav.status.contains("Nirmata CDP Test"),
            "unexpected navigate status: {}",
            nav.status
        );
        assert!(
            nav.screenshot_base64
                .as_deref()
                .is_some_and(|s| s.starts_with("iVBORw0KGgo")),
            "navigate must capture valid PNG base64"
        );

        let snap = driver.snapshot().await.unwrap();
        assert!(
            snap.contains("@e1") && snap.contains("Run Action"),
            "snapshot should tag button as @e1: {snap}"
        );

        let click = driver.click("@e1").await.unwrap();
        assert!(
            click
                .screenshot_base64
                .as_deref()
                .is_some_and(|s| s.starts_with("iVBORw0KGgo")),
            "click must capture valid PNG base64"
        );

        let updated = driver.get_text(Some("#status")).await.unwrap();
        assert_eq!(updated, "Clicked OK");

        let shot = driver.screenshot().await.unwrap();
        assert!(shot.starts_with("iVBORw0KGgo"));

        // Cleanly terminate spawned Chrome process.
        driver.kill_session().await;
        server.abort();
    }

    #[test]
    fn cdp_stderr_tail_bounds_lines_and_formats_startup_errors() {
        let mut tail = Vec::new();
        push_stderr_tail(&mut tail, "   ");
        assert!(tail.is_empty());

        for i in 0..(CDP_STDERR_TAIL_LINES + 3) {
            push_stderr_tail(&mut tail, &format!("line {i}\n"));
        }
        assert_eq!(tail.len(), CDP_STDERR_TAIL_LINES);
        assert_eq!(tail.first().map(String::as_str), Some("line 3"));
        assert_eq!(tail.last().map(String::as_str), Some("line 12"));

        let long_line = "x".repeat(CDP_STDERR_MAX_LINE_BYTES + 20);
        push_stderr_tail(&mut tail, &long_line);
        assert!(tail.last().unwrap().ends_with("..."));
        assert!(tail.last().unwrap().len() <= CDP_STDERR_MAX_LINE_BYTES + 3);

        assert_eq!(
            format_cdp_startup_error("timed out", &[]),
            "timed out"
        );
        assert_eq!(
            format_cdp_startup_error("timed out", &["err one".into(), "err two".into()]),
            "timed out (stderr: err one | err two)"
        );
    }

    #[test]
    fn cleanup_profile_dir_removes_nested_files() {
        let dir = tempfile::Builder::new()
            .prefix("nirmata-chrome-test-")
            .tempdir()
            .unwrap();
        let path = dir.path().to_path_buf();
        let nested = path.join("Default").join("Cache");
        std::fs::create_dir_all(&nested).unwrap();
        std::fs::write(nested.join("index"), b"cached").unwrap();

        cleanup_profile_dir(Some(dir));
        assert!(!path.exists(), "ephemeral Chrome profile dir should be removed");
    }
}
