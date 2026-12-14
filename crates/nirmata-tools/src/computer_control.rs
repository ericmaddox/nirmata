//! VM-isolated computer control tool (`computer_control`).
//!
//! By design, GUI/input automation is **strictly refused on bare-metal hosts**
//! ([`VmIsolationStatus::HostBareMetal`]) and is permitted ONLY when a verified
//! disposable VM boundary ([`VmIsolationStatus::VerifiedDisposableVm`]) is active
//! AND [`nirmata_policy::PolicyEngine`] has approved the invocation.

use std::sync::{Arc, Mutex};
use std::time::Duration;

use async_trait::async_trait;
use nirmata_core::RiskClass;
use nirmata_policy::ToolProposal;
use serde::{Deserialize, Serialize};
use serde_json::json;
use tokio::sync::watch;
use tracing::{debug, warn};

use crate::browser_tool::MOCK_PNG_BASE64;
use crate::error::ToolError;
use crate::registry::{Tool, ToolContext, ToolOutput, ToolSpec};

/// Exact fail-closed error message when `computer_control` is invoked outside a verified disposable VM.
pub const VM_ISOLATION_REQUIRED_MSG: &str =
    "computer_control requires a verified disposable VM boundary";

/// Runtime VM isolation status evaluated fail-closed by [`ComputerControlTool`].
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "status", rename_all = "snake_case")]
pub enum VmIsolationStatus {
    /// Execution is confined within a verified disposable virtual machine boundary.
    VerifiedDisposableVm {
        /// Unique identifier of the disposable VM instance.
        vm_id: String,
        /// Hypervisor or microVM backend enforcing isolation (e.g., `hyper-v`, `firecracker`, `qemu`).
        hypervisor: String,
    },
    /// Execution is running directly on the host OS without a verified disposable VM boundary.
    #[default]
    HostBareMetal,
}

impl VmIsolationStatus {
    /// Verifies that a disposable VM boundary is active with non-empty metadata.
    ///
    /// Fails closed with [`ToolError::SandboxNotEnforced`] on [`Self::HostBareMetal`]
    /// or empty VM metadata.
    pub fn require_verified_vm(&self) -> Result<(&str, &str), ToolError> {
        match self {
            Self::VerifiedDisposableVm { vm_id, hypervisor } => {
                if vm_id.trim().is_empty() || hypervisor.trim().is_empty() {
                    return Err(ToolError::SandboxNotEnforced(
                        VM_ISOLATION_REQUIRED_MSG.to_string(),
                    ));
                }
                Ok((vm_id.as_str(), hypervisor.as_str()))
            }
            Self::HostBareMetal => Err(ToolError::SandboxNotEnforced(
                VM_ISOLATION_REQUIRED_MSG.to_string(),
            )),
        }
    }
}

/// Mouse button targeted by [`ComputerAction::MouseClick`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum MouseButton {
    /// Primary (left) mouse button.
    Left,
    /// Secondary (right) mouse button.
    Right,
    /// Middle mouse button / scroll wheel click.
    Middle,
}

/// Structured desktop input action accepted by [`ComputerControlTool`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "action", rename_all = "snake_case")]
pub enum ComputerAction {
    /// Capture a PNG screenshot of the disposable VM display as Base64.
    Screenshot,
    /// Move the cursor to `(x, y)` in display coordinates.
    MouseMove {
        /// Horizontal pixel coordinate (0-based).
        x: u32,
        /// Vertical pixel coordinate (0-based).
        y: u32,
    },
    /// Move to `(x, y)` and click `button`.
    MouseClick {
        /// Horizontal pixel coordinate (0-based).
        x: u32,
        /// Vertical pixel coordinate (0-based).
        y: u32,
        /// Mouse button to click (`left`, `right`, or `middle`).
        button: MouseButton,
    },
    /// Type a UTF-8 text string into the focused VM window.
    KeyType {
        /// Text to type.
        text: String,
    },
    /// Press a named key or key combination (e.g., `Enter`, `Escape`, `Ctrl+C`).
    KeyPress {
        /// Key identifier to press.
        key: String,
    },
}

/// Async driver abstraction for disposable-VM desktop input and screen capture.
#[async_trait]
pub trait InputDriver: Send + Sync {
    /// Captures a PNG screenshot of the VM display and returns it as Base64.
    async fn screenshot(&self) -> Result<String, ToolError>;

    /// Moves the pointer to `(x, y)`.
    async fn mouse_move(&self, x: u32, y: u32) -> Result<(), ToolError>;

    /// Clicks `button` at `(x, y)`.
    async fn mouse_click(&self, x: u32, y: u32, button: MouseButton) -> Result<(), ToolError>;

    /// Types `text` into the currently focused window.
    async fn key_type(&self, text: &str) -> Result<(), ToolError>;

    /// Presses a single named `key` or chord.
    async fn key_press(&self, key: &str) -> Result<(), ToolError>;
}

/// Fail-closed placeholder [`InputDriver`] used when no VM input backend is attached.
#[derive(Debug, Default, Clone, Copy)]
pub struct UnavailableInputDriver;

#[async_trait]
impl InputDriver for UnavailableInputDriver {
    async fn screenshot(&self) -> Result<String, ToolError> {
        Err(ToolError::SandboxNotEnforced(
            "no disposable VM input driver is attached (fail-closed)".to_string(),
        ))
    }

    async fn mouse_move(&self, _x: u32, _y: u32) -> Result<(), ToolError> {
        Err(ToolError::SandboxNotEnforced(
            "no disposable VM input driver is attached (fail-closed)".to_string(),
        ))
    }

    async fn mouse_click(&self, _x: u32, _y: u32, _button: MouseButton) -> Result<(), ToolError> {
        Err(ToolError::SandboxNotEnforced(
            "no disposable VM input driver is attached (fail-closed)".to_string(),
        ))
    }

    async fn key_type(&self, _text: &str) -> Result<(), ToolError> {
        Err(ToolError::SandboxNotEnforced(
            "no disposable VM input driver is attached (fail-closed)".to_string(),
        ))
    }

    async fn key_press(&self, _key: &str) -> Result<(), ToolError> {
        Err(ToolError::SandboxNotEnforced(
            "no disposable VM input driver is attached (fail-closed)".to_string(),
        ))
    }
}

/// Deterministic offline [`InputDriver`] for testing coordinate bounds, action logging,
/// and instant kill-switch abort behavior.
#[derive(Debug)]
pub struct MockInputDriver {
    width: u32,
    height: u32,
    delay: Option<Duration>,
    actions: Mutex<Vec<ComputerAction>>,
    screenshot_base64: String,
}

impl Default for MockInputDriver {
    fn default() -> Self {
        Self::new(1920, 1080)
    }
}

impl MockInputDriver {
    /// Creates a [`MockInputDriver`] with the specified display dimensions (`width x height`).
    #[must_use]
    pub fn new(width: u32, height: u32) -> Self {
        Self {
            width,
            height,
            delay: None,
            actions: Mutex::new(Vec::new()),
            screenshot_base64: MOCK_PNG_BASE64.to_string(),
        }
    }

    /// Configures an artificial per-action delay (useful for testing mid-flight `kill_rx` abort).
    #[must_use]
    pub fn with_delay(mut self, delay: Duration) -> Self {
        self.delay = Some(delay);
        self
    }

    /// Returns a snapshot of all completed [`ComputerAction`]s logged by this driver.
    #[must_use]
    pub fn recorded_actions(&self) -> Vec<ComputerAction> {
        self.actions
            .lock()
            .map(|g| g.clone())
            .unwrap_or_default()
    }

    fn check_bounds(&self, x: u32, y: u32) -> Result<(), ToolError> {
        if x >= self.width || y >= self.height {
            return Err(ToolError::InvalidArguments(format!(
                "coordinates ({x}, {y}) out of display bounds ({}x{})",
                self.width, self.height
            )));
        }
        Ok(())
    }

    async fn maybe_delay(&self) {
        if let Some(delay) = self.delay {
            tokio::time::sleep(delay).await;
        }
    }

    fn record(&self, action: ComputerAction) -> Result<(), ToolError> {
        let mut guard = self
            .actions
            .lock()
            .map_err(|_| ToolError::ExecutionFailed("mock input driver lock poisoned".into()))?;
        guard.push(action);
        Ok(())
    }
}

#[async_trait]
impl InputDriver for MockInputDriver {
    async fn screenshot(&self) -> Result<String, ToolError> {
        self.maybe_delay().await;
        self.record(ComputerAction::Screenshot)?;
        Ok(self.screenshot_base64.clone())
    }

    async fn mouse_move(&self, x: u32, y: u32) -> Result<(), ToolError> {
        self.check_bounds(x, y)?;
        self.maybe_delay().await;
        self.record(ComputerAction::MouseMove { x, y })
    }

    async fn mouse_click(&self, x: u32, y: u32, button: MouseButton) -> Result<(), ToolError> {
        self.check_bounds(x, y)?;
        self.maybe_delay().await;
        self.record(ComputerAction::MouseClick { x, y, button })
    }

    async fn key_type(&self, text: &str) -> Result<(), ToolError> {
        self.maybe_delay().await;
        self.record(ComputerAction::KeyType {
            text: text.to_string(),
        })
    }

    async fn key_press(&self, key: &str) -> Result<(), ToolError> {
        self.maybe_delay().await;
        self.record(ComputerAction::KeyPress {
            key: key.to_string(),
        })
    }
}

/// VM-isolated desktop computer control tool (`computer_control`, [`RiskClass::Destructive`]).
///
/// Unconditionally refuses execution on [`VmIsolationStatus::HostBareMetal`] (even if
/// [`nirmata_policy::PolicyEngine`] approved the call) and aborts immediately when
/// `ctx.kill_rx` is triggered.
pub struct ComputerControlTool {
    driver: Arc<dyn InputDriver>,
}

impl std::fmt::Debug for ComputerControlTool {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ComputerControlTool").finish_non_exhaustive()
    }
}

impl Default for ComputerControlTool {
    fn default() -> Self {
        Self::with_unavailable_driver()
    }
}

impl ComputerControlTool {
    /// Creates a [`ComputerControlTool`] backed by the provided [`InputDriver`].
    #[must_use]
    pub fn new(driver: Arc<dyn InputDriver>) -> Self {
        Self { driver }
    }

    /// Creates a fail-closed [`ComputerControlTool`] backed by [`UnavailableInputDriver`].
    #[must_use]
    pub fn with_unavailable_driver() -> Self {
        Self::new(Arc::new(UnavailableInputDriver))
    }
}

#[async_trait]
impl Tool for ComputerControlTool {
    fn spec(&self) -> ToolSpec {
        ToolSpec {
            name: "computer_control".to_string(),
            description: "Control mouse, keyboard, and screen capture strictly inside a verified disposable VM boundary (refused on bare-metal hosts)."
                .to_string(),
            risk_class: RiskClass::Destructive,
            parameters_schema: json!({
                "type": "object",
                "properties": {
                    "action": {
                        "type": "string",
                        "enum": ["screenshot", "mouse_move", "mouse_click", "key_type", "key_press"],
                        "description": "Computer control action to execute inside the disposable VM."
                    },
                    "x": {
                        "type": "integer",
                        "minimum": 0,
                        "description": "Horizontal pixel coordinate for 'mouse_move' or 'mouse_click'."
                    },
                    "y": {
                        "type": "integer",
                        "minimum": 0,
                        "description": "Vertical pixel coordinate for 'mouse_move' or 'mouse_click'."
                    },
                    "button": {
                        "type": "string",
                        "enum": ["left", "right", "middle"],
                        "description": "Mouse button for 'mouse_click'."
                    },
                    "text": {
                        "type": "string",
                        "description": "UTF-8 text to type for 'key_type'."
                    },
                    "key": {
                        "type": "string",
                        "description": "Named key or shortcut for 'key_press'."
                    }
                },
                "required": ["action"],
                "additionalProperties": false
            }),
            tags: vec![
                "computer".to_string(),
                "gui".to_string(),
                "vm".to_string(),
                "input".to_string(),
                "destructive".to_string(),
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
        // 1. Strict fail-closed VM isolation guard: NEVER execute on HostBareMetal.
        let (vm_id, hypervisor) = match ctx.vm_isolation.require_verified_vm() {
            Ok(info) => info,
            Err(err) => {
                warn!(
                    bot_id = %ctx.bot_config.bot.id,
                    vm_isolation = ?ctx.vm_isolation,
                    "computer_control refused: host bare-metal or unverified VM boundary"
                );
                return Err(err);
            }
        };

        // 2. Immediate kill-switch check before dispatching any input event.
        let mut kill_rx = ctx.kill_rx.clone();
        if *kill_rx.borrow() {
            return Err(ToolError::ExecutionFailed(
                "computer_control aborted: kill switch triggered".to_string(),
            ));
        }

        // 3. Parse and validate structured action arguments.
        let action = parse_and_validate_action(proposal)?;

        debug!(
            bot_id = %ctx.bot_config.bot.id,
            vm_id = %vm_id,
            hypervisor = %hypervisor,
            action = ?action,
            "executing VM-isolated computer_control action"
        );

        // 4. Execute with instant kill-switch abort via tokio::select!.
        let payload = tokio::select! {
            () = wait_for_kill(&mut kill_rx) => {
                warn!(
                    bot_id = %ctx.bot_config.bot.id,
                    vm_id = %vm_id,
                    "computer_control aborted mid-execution by kill switch"
                );
                return Err(ToolError::ExecutionFailed(
                    "computer_control aborted: kill switch triggered".to_string(),
                ));
            }
            res = dispatch_input_action(self.driver.as_ref(), &action, vm_id, hypervisor) => res?,
        };

        Ok(ToolOutput {
            success: true,
            output: payload.to_string(),
            exit_code: None,
            changed_files: Vec::new(),
            risk_class: RiskClass::Destructive,
            screenshot_base64: None,
        })
    }
}

async fn dispatch_input_action(
    driver: &dyn InputDriver,
    action: &ComputerAction,
    vm_id: &str,
    hypervisor: &str,
) -> Result<serde_json::Value, ToolError> {
    match action {
        ComputerAction::Screenshot => {
            let png_base64 = driver.screenshot().await?;
            Ok(json!({
                "action": "screenshot",
                "vm_id": vm_id,
                "hypervisor": hypervisor,
                "mime_type": "image/png",
                "screenshot_base64": png_base64,
            }))
        }
        ComputerAction::MouseMove { x, y } => {
            driver.mouse_move(*x, *y).await?;
            Ok(json!({
                "action": "mouse_move",
                "vm_id": vm_id,
                "hypervisor": hypervisor,
                "x": x,
                "y": y,
            }))
        }
        ComputerAction::MouseClick { x, y, button } => {
            driver.mouse_click(*x, *y, *button).await?;
            Ok(json!({
                "action": "mouse_click",
                "vm_id": vm_id,
                "hypervisor": hypervisor,
                "x": x,
                "y": y,
                "button": button,
            }))
        }
        ComputerAction::KeyType { text } => {
            driver.key_type(text).await?;
            Ok(json!({
                "action": "key_type",
                "vm_id": vm_id,
                "hypervisor": hypervisor,
                "chars": text.chars().count(),
            }))
        }
        ComputerAction::KeyPress { key } => {
            driver.key_press(key).await?;
            Ok(json!({
                "action": "key_press",
                "vm_id": vm_id,
                "hypervisor": hypervisor,
                "key": key,
            }))
        }
    }
}

fn parse_and_validate_action(proposal: &ToolProposal) -> Result<ComputerAction, ToolError> {
    let action: ComputerAction = serde_json::from_value(proposal.raw_args.clone()).map_err(
        |e| ToolError::InvalidArguments(format!("invalid computer_control action: {e}")),
    )?;

    match &action {
        ComputerAction::KeyType { text } if text.is_empty() => {
            return Err(ToolError::InvalidArguments(
                "key_type requires non-empty 'text'".to_string(),
            ));
        }
        ComputerAction::KeyPress { key } if key.trim().is_empty() => {
            return Err(ToolError::InvalidArguments(
                "key_press requires non-empty 'key'".to_string(),
            ));
        }
        _ => {}
    }

    Ok(action)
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
    fn vm_isolation_status_fails_closed_on_host_bare_metal_and_empty_metadata() {
        assert_eq!(VmIsolationStatus::default(), VmIsolationStatus::HostBareMetal);

        let err = VmIsolationStatus::HostBareMetal
            .require_verified_vm()
            .unwrap_err();
        assert!(matches!(
            err,
            ToolError::SandboxNotEnforced(ref msg) if msg == VM_ISOLATION_REQUIRED_MSG
        ));

        let empty_id = VmIsolationStatus::VerifiedDisposableVm {
            vm_id: "   ".to_string(),
            hypervisor: "hyper-v".to_string(),
        };
        assert!(matches!(
            empty_id.require_verified_vm(),
            Err(ToolError::SandboxNotEnforced(_))
        ));

        let valid = VmIsolationStatus::VerifiedDisposableVm {
            vm_id: "vm-ephemeral-01".to_string(),
            hypervisor: "firecracker".to_string(),
        };
        assert_eq!(
            valid.require_verified_vm().unwrap(),
            ("vm-ephemeral-01", "firecracker")
        );
    }

    #[tokio::test]
    async fn mock_input_driver_enforces_coordinate_bounds_and_logs_actions() {
        let driver = MockInputDriver::new(1280, 720);

        driver.mouse_move(100, 200).await.unwrap();
        driver.mouse_click(1279, 719, MouseButton::Left).await.unwrap();
        driver.key_type("hello").await.unwrap();
        driver.key_press("Enter").await.unwrap();
        let shot = driver.screenshot().await.unwrap();
        assert!(shot.starts_with("iVBORw0KGgo"));

        // Out-of-bounds coordinates fail closed.
        assert!(matches!(
            driver.mouse_move(1280, 10).await,
            Err(ToolError::InvalidArguments(_))
        ));
        assert!(matches!(
            driver.mouse_click(10, 720, MouseButton::Right).await,
            Err(ToolError::InvalidArguments(_))
        ));

        assert_eq!(driver.recorded_actions().len(), 5);
    }
}
