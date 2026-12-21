//! Error types for the Nirmata headless daemon.

use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use axum::Json;
use serde_json::json;
use thiserror::Error;

/// Fail-closed error type returned by Nirmata daemon operations.
#[derive(Debug, Error)]
pub enum DaemonError {
    /// Requested bot ID is not registered in the daemon.
    #[error("bot not found: {0}")]
    BotNotFound(String),

    /// Requested skill name does not exist on the target bot.
    #[error("skill '{skill}' not found on bot '{bot_id}'")]
    SkillNotFound {
        /// Target bot ID.
        bot_id: String,
        /// Missing skill name.
        skill: String,
    },

    /// Requested approval token does not exist or has already been resolved.
    #[error("approval token not found: {0}")]
    ApprovalNotFound(String),

    /// Requested schedule ID does not exist in the scheduler.
    #[error("schedule not found: {0}")]
    ScheduleNotFound(String),

    /// Requested workspace snapshot ID does not exist.
    #[error("snapshot not found: {0}")]
    SnapshotNotFound(String),

    /// Requested audit tape sequence number does not exist.
    #[error("tape event not found: seq {0}")]
    TapeEventNotFound(u64),

    /// Resource conflict (e.g., duplicate bot ID).
    #[error("conflict: {0}")]
    Conflict(String),

    /// Bot or global kill switch has been triggered; execution is refused.
    #[error("execution refused because kill switch is active: {0}")]
    BotKilled(String),

    /// Missing or invalid authentication credentials.
    #[error("unauthorized: {0}")]
    Unauthorized(String),

    /// Rate limit or concurrency cap exceeded.
    #[error("too many requests: {0}")]
    TooManyRequests(String),

    /// Daily action cap or execution budget was exceeded.
    #[error("budget exceeded: {0}")]
    BudgetExceeded(String),

    /// Malformed or invalid request payload.
    #[error("invalid request: {0}")]
    InvalidRequest(String),

    /// Error propagated from `nirmata-core`.
    #[error("core error: {0}")]
    Core(#[from] nirmata_core::CoreError),

    /// Error propagated from `nirmata-policy`.
    #[error("policy error: {0}")]
    Policy(#[from] nirmata_policy::PolicyError),

    /// Error propagated from `nirmata-model`.
    #[error("model error: {0}")]
    Model(#[from] nirmata_model::ModelError),

    /// Error propagated from `nirmata-tools`.
    #[error("tool error: {0}")]
    Tool(#[from] nirmata_tools::ToolError),

    /// Filesystem or network I/O error.
    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),

    /// JSON serialization or deserialization error.
    #[error("JSON error: {0}")]
    SerdeJson(#[from] serde_json::Error),

    /// Internal daemon invariant failure.
    #[error("internal daemon error: {0}")]
    Internal(String),
}

impl IntoResponse for DaemonError {
    fn into_response(self) -> Response {
        let status = match &self {
            Self::BotNotFound(_)
            | Self::SkillNotFound { .. }
            | Self::ApprovalNotFound(_)
            | Self::ScheduleNotFound(_)
            | Self::SnapshotNotFound(_)
            | Self::TapeEventNotFound(_) => StatusCode::NOT_FOUND,
            Self::InvalidRequest(_) => StatusCode::BAD_REQUEST,
            Self::Unauthorized(_) => StatusCode::UNAUTHORIZED,
            Self::BotKilled(_) | Self::Conflict(_) => StatusCode::CONFLICT,
            Self::BudgetExceeded(_) | Self::TooManyRequests(_) => StatusCode::TOO_MANY_REQUESTS,
            Self::Core(
                nirmata_core::CoreError::Validation(_) | nirmata_core::CoreError::InvalidConfig(_),
            ) => StatusCode::BAD_REQUEST,
            Self::Core(nirmata_core::CoreError::NotFound(_)) => StatusCode::NOT_FOUND,
            Self::Policy(_) => StatusCode::FORBIDDEN,
            Self::Model(_) | Self::Tool(_) | Self::Core(_) | Self::Io(_) | Self::SerdeJson(_) | Self::Internal(_) => {
                StatusCode::INTERNAL_SERVER_ERROR
            }
        };

        let body = Json(json!({
            "error": self.to_string(),
        }));
        (status, body).into_response()
    }
}
