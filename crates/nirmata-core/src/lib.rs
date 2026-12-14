//! Core domain types, schemas, and tamper-evident tape primitives for Nirmata.

pub mod bot;
pub mod error;
pub mod handoff;
pub mod memory;
pub mod risk;
pub mod tape;

pub use bot::{
    parse_skill_frontmatter, validate_skill_name, BotConfig, BotFolder, BotMetadata, BotRole,
    BudgetsConfig, ModelConfig, PermissionsConfig, SkillFile, SkillMetadata, ToolsConfig,
    MAX_SKILL_DESCRIPTION_CHARS,
};
pub use error::CoreError;
pub use handoff::{ChangedFile, HandoffRequest, HandoffResult, HandoffStatus};
pub use memory::{MemoryEntry, MemoryProvenance, PrivateMemoryStore, TrustLevel};
pub use risk::{PermissionProfile, PolicyDecision, RiskClass, TaintSource, TaintState};
pub use tape::{
    compute_event_hash, redact_secrets, NewTapeEvent, TapeEvent, TapeEventType, TapeLog,
    GENESIS_HASH, REDACTION_MARKER,
};
