//! Core domain types, schemas, and tamper-evident tape primitives for Nirmata.

pub mod bot;
pub mod error;
pub mod handoff;
pub mod memory;
pub mod risk;
pub mod tape;

pub use bot::{
    is_valid_sha256_hex, parse_skill_frontmatter, validate_mcp_server_name, validate_skill_name,
    BotConfig, BotFolder, BotMetadata, BotRole, BudgetsConfig, McpServerConfig, McpTransport,
    ModelBudgetConfig, ModelConfig, PermissionsConfig, ProviderKind, SkillFile, SkillMetadata,
    ToolsConfig, BOT_CONFIG_SCHEMA_VERSION, MAX_SKILL_DESCRIPTION_CHARS,
};
pub use error::CoreError;
pub use handoff::{ChangedFile, HandoffRequest, HandoffResult, HandoffStatus};
pub use memory::{
    backup_file_before_migrate, cosine_similarity, sanitize_fts5_query, MemoryEntry, MemoryKind,
    MemoryProvenance, MemorySearchHit, MemoryTrust, PrivateMemoryStore, SqliteMemoryStore,
    TrustLevel, MEMORY_SCHEMA_VERSION,
};
pub use risk::{PermissionProfile, PolicyDecision, RiskClass, TaintSource, TaintState};
pub use tape::{
    compute_event_hash, redact_secrets, NewTapeEvent, TapeEvent, TapeEventType, TapeLog,
    GENESIS_HASH, REDACTION_MARKER,
};
