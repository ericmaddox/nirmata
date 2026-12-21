//! Bot configuration, skill loading, and bot folder representation.

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};

use crate::error::CoreError;
use crate::risk::PermissionProfile;

/// Current on-disk schema version for `bot.toml`.
pub const BOT_CONFIG_SCHEMA_VERSION: u32 = 1;
/// Default maximum context window size in tokens.
pub const DEFAULT_MAX_CONTEXT_TOKENS: usize = 131_072;
/// Default maximum agent steps per run.
pub const DEFAULT_MAX_STEPS_PER_RUN: u32 = 40;
/// Default maximum budget refills per run.
pub const DEFAULT_MAX_REFILLS: u32 = 2;
/// Default daily action cap.
pub const DEFAULT_DAILY_ACTION_CAP: u32 = 200;
/// Default maximum consecutive failures before halting.
pub const DEFAULT_MAX_CONSECUTIVE_FAILURES: u32 = 3;
/// Maximum length (in Unicode scalar values) of a single-line skill description summary.
pub const MAX_SKILL_DESCRIPTION_CHARS: usize = 160;

const fn default_true() -> bool {
    true
}

const fn default_bot_config_schema_version() -> u32 {
    BOT_CONFIG_SCHEMA_VERSION
}

const fn default_max_context_tokens() -> usize {
    DEFAULT_MAX_CONTEXT_TOKENS
}

const fn default_max_steps_per_run() -> u32 {
    DEFAULT_MAX_STEPS_PER_RUN
}

const fn default_max_refills() -> u32 {
    DEFAULT_MAX_REFILLS
}

const fn default_daily_action_cap() -> u32 {
    DEFAULT_DAILY_ACTION_CAP
}

const fn default_max_consecutive_failures() -> u32 {
    DEFAULT_MAX_CONSECUTIVE_FAILURES
}

/// Role of a bot in the Nirmata hierarchy.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum BotRole {
    /// Executes scoped tasks with assigned tools.
    Worker,
    /// Coordinates worker bots; strictly prohibited from destructive local execution tools.
    Lead,
}

/// `[bot]` section of `bot.toml`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BotMetadata {
    /// Unique identifier for the bot.
    pub id: String,
    /// Human-readable bot display name.
    pub name: String,
    /// Role of the bot (`worker` or `lead`).
    pub role: BotRole,
    /// Short description of the bot's purpose.
    #[serde(default)]
    pub description: String,
}

/// Supported model inference provider backends.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ProviderKind {
    /// Local Ollama / OpenAI-compatible server (no API key required).
    #[default]
    Ollama,
    /// OpenAI cloud API (`https://api.openai.com/v1`).
    #[serde(rename = "openai", alias = "open_ai")]
    OpenAi,
    /// Anthropic Messages API (`https://api.anthropic.com`).
    Anthropic,
    /// Google Gemini OpenAI-compatible API (`https://generativelanguage.googleapis.com/v1beta/openai`).
    Gemini,
}

impl ProviderKind {
    /// All supported providers in canonical display order.
    pub const ALL: [Self; 4] = [Self::Ollama, Self::OpenAi, Self::Anthropic, Self::Gemini];

    /// Returns the canonical wire/config string name for this provider.
    #[must_use]
    pub const fn as_str(&self) -> &'static str {
        match self {
            Self::Ollama => "ollama",
            Self::OpenAi => "openai",
            Self::Anthropic => "anthropic",
            Self::Gemini => "gemini",
        }
    }

    /// Parses a provider name case-insensitively, returning `None` if unrecognized.
    #[must_use]
    pub fn from_str_name(name: &str) -> Option<Self> {
        match name.trim().to_ascii_lowercase().as_str() {
            "ollama" => Some(Self::Ollama),
            "openai" | "open_ai" => Some(Self::OpenAi),
            "anthropic" => Some(Self::Anthropic),
            "gemini" => Some(Self::Gemini),
            _ => None,
        }
    }

    /// Returns `true` if this provider requires an API key in the secret vault.
    #[must_use]
    pub const fn requires_key(&self) -> bool {
        !matches!(self, Self::Ollama)
    }

    /// Returns the default base endpoint URL for this provider.
    #[must_use]
    pub const fn default_endpoint(&self) -> &'static str {
        match self {
            Self::Ollama => "http://127.0.0.1:11434/v1",
            Self::OpenAi => "https://api.openai.com/v1",
            Self::Anthropic => "https://api.anthropic.com",
            Self::Gemini => "https://generativelanguage.googleapis.com/v1beta/openai",
        }
    }
}

/// Optional daily token/USD spend caps and cloud escalation routing for `[model.budget]`.
#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq)]
pub struct ModelBudgetConfig {
    /// Optional hard daily cap on total tokens (prompt + completion).
    #[serde(default)]
    pub daily_token_cap: Option<u64>,
    /// Optional hard daily cap on estimated USD spend.
    #[serde(default)]
    pub daily_usd_cap: Option<f64>,
    /// Optional escalation provider for hybrid local-to-cloud routing.
    #[serde(default)]
    pub escalation_provider: Option<ProviderKind>,
    /// Optional escalation model identifier for hybrid local-to-cloud routing.
    #[serde(default)]
    pub escalation_model: Option<String>,
}

/// `[model]` section of `bot.toml`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ModelConfig {
    /// Model provider backend (defaults to `ollama`).
    #[serde(default)]
    pub provider: ProviderKind,
    /// Endpoint URL for the model server.
    pub endpoint: String,
    /// Default model identifier.
    pub model: String,
    /// Optional model override used when running on Windows.
    #[serde(default)]
    pub windows_override: Option<String>,
    /// Optional pinned model digest (e.g., `sha256:...`) for reproducibility.
    #[serde(default)]
    pub pinned_digest: Option<String>,
    /// Maximum context tokens permitted for this bot. Must be > 0.
    #[serde(default = "default_max_context_tokens")]
    pub max_context_tokens: usize,
    /// Optional daily spend/token caps and cloud escalation settings.
    #[serde(default)]
    pub budget: ModelBudgetConfig,
}

/// `[tools]` section of `bot.toml`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ToolsConfig {
    /// Explicit allowlist of enabled tool names.
    #[serde(default)]
    pub enabled: Vec<String>,
    /// Whether skills are disclosed progressively via a compact index + `load_skill` tool.
    /// Defaults to `true` for backward compatibility and KV-cache prefix optimization.
    #[serde(default = "default_true")]
    pub progressive_skills: bool,
}

impl Default for ToolsConfig {
    fn default() -> Self {
        Self {
            enabled: Vec::new(),
            progressive_skills: true,
        }
    }
}

/// `[permissions]` section of `bot.toml`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PermissionsConfig {
    /// High-level permission profile.
    pub profile: PermissionProfile,
    /// Workspace paths the bot is permitted to access.
    #[serde(default)]
    pub allowed_paths: Vec<PathBuf>,
    /// Named host allowlist (optional `:port`). Wildcards and schemes are forbidden.
    #[serde(default)]
    pub network_allowlist: Vec<String>,
    /// Whether the bot may access arbitrary public web hosts (subject to anti-SSRF private/reserved IP blocking).
    #[serde(default)]
    pub allow_public_web: bool,
    /// Optional explicit allowlist of absolute interpreter binary paths (e.g. `/usr/bin/python3`)
    /// permitted for opt-in `python` execution. When empty, a strict platform default allowlist applies.
    #[serde(default)]
    pub allowed_interpreters: Vec<PathBuf>,
    /// Exact per-bot always-allow rules (exact tool name or `host:<hostname>`).
    #[serde(default)]
    pub allow_rules: Vec<String>,
    /// Exact per-bot hard block rules (exact tool name or `host:<hostname>`). Overrides even Turbo.
    #[serde(default)]
    pub block_rules: Vec<String>,
}

/// `[budgets]` section of `bot.toml`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BudgetsConfig {
    /// Maximum steps per single run.
    #[serde(default = "default_max_steps_per_run")]
    pub max_steps_per_run: u32,
    /// Maximum budget refills allowed.
    #[serde(default = "default_max_refills")]
    pub max_refills: u32,
    /// Hard daily cap on actions.
    #[serde(default = "default_daily_action_cap")]
    pub daily_action_cap: u32,
    /// Maximum consecutive failures before aborting.
    #[serde(default = "default_max_consecutive_failures")]
    pub max_consecutive_failures: u32,
}

impl Default for BudgetsConfig {
    fn default() -> Self {
        Self {
            max_steps_per_run: DEFAULT_MAX_STEPS_PER_RUN,
            max_refills: DEFAULT_MAX_REFILLS,
            daily_action_cap: DEFAULT_DAILY_ACTION_CAP,
            max_consecutive_failures: DEFAULT_MAX_CONSECUTIVE_FAILURES,
        }
    }
}

/// Transport mechanism used to communicate with a Model Context Protocol (MCP) server.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum McpTransport {
    /// Local child process communicating via newline-delimited JSON-RPC over stdin/stdout.
    Stdio,
    /// HTTP(S) JSON-RPC endpoint accessed strictly through `nirmata-egress`.
    Http,
}

/// Configuration for a single MCP server entry (`[[mcp_servers]]`) in `bot.toml`.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct McpServerConfig {
    /// Unique server name (1..=64 ASCII alphanumeric, `-`, `_`).
    pub name: String,
    /// Transport mechanism (`stdio` or `http`).
    pub transport: McpTransport,
    /// Executable command path/name (required when `transport == McpTransport::Stdio`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub command: Option<String>,
    /// Optional arguments passed to the `stdio` command.
    #[serde(default)]
    pub args: Vec<String>,
    /// HTTP(S) endpoint URL (required when `transport == McpTransport::Http`; must start with `http://` or `https://`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub url: Option<String>,
    /// Explicit tool allowlist (empty = allow any pinned tool; non-empty = restrict to listed tools).
    #[serde(default)]
    pub allowed_tools: Vec<String>,
    /// Map of `tool_name -> 64-char lowercase hex SHA-256` pinned tool schema hashes.
    #[serde(default)]
    pub pinned_tool_hashes: BTreeMap<String, String>,
}

/// Validates an MCP server name strictly (fail-closed).
///
/// Only non-empty ASCII alphanumeric, `-`, and `_` characters are permitted (1..=64 chars).
/// Rejects empty strings, whitespace, path separators, traversal (`..`), and special characters.
#[must_use]
pub fn validate_mcp_server_name(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= 64
        && name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
}

/// Returns `true` if `hash` is a valid 64-character lowercase hexadecimal SHA-256 digest.
#[must_use]
pub fn is_valid_sha256_hex(hash: &str) -> bool {
    hash.len() == 64
        && hash
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

impl McpServerConfig {
    /// Validates all fail-closed invariants on this MCP server configuration.
    pub fn validate(&self) -> Result<(), CoreError> {
        if !validate_mcp_server_name(&self.name) {
            return Err(CoreError::InvalidConfig(format!(
                "mcp_servers entry name '{}' is invalid (must be 1..=64 ASCII alphanumeric, '-', or '_')",
                self.name
            )));
        }

        match self.transport {
            McpTransport::Stdio => {
                let cmd = self.command.as_deref().map(str::trim).unwrap_or("");
                if cmd.is_empty() {
                    return Err(CoreError::InvalidConfig(format!(
                        "mcp_servers '{}' with stdio transport requires a non-empty 'command'",
                        self.name
                    )));
                }
            }
            McpTransport::Http => {
                let url = self.url.as_deref().map(str::trim).unwrap_or("");
                if !(url.starts_with("http://") || url.starts_with("https://")) {
                    return Err(CoreError::InvalidConfig(format!(
                        "mcp_servers '{}' with http transport requires 'url' starting with http:// or https://",
                        self.name
                    )));
                }
                let after_scheme = url
                    .strip_prefix("https://")
                    .or_else(|| url.strip_prefix("http://"))
                    .unwrap_or("");
                let authority = after_scheme.split(['/', '?', '#']).next().unwrap_or("");
                if authority.is_empty() {
                    return Err(CoreError::InvalidConfig(format!(
                        "mcp_servers '{}' url '{}' must include a host",
                        self.name, url
                    )));
                }
            }
        }

        for (tool_name, hash) in &self.pinned_tool_hashes {
            if tool_name.trim().is_empty() {
                return Err(CoreError::InvalidConfig(format!(
                    "mcp_servers '{}' pinned_tool_hashes contains an empty tool name",
                    self.name
                )));
            }
            if !is_valid_sha256_hex(hash) {
                return Err(CoreError::InvalidConfig(format!(
                    "mcp_servers '{}' pinned hash for tool '{}' must be a 64-char lowercase hex SHA-256",
                    self.name, tool_name
                )));
            }
        }

        Ok(())
    }
}

/// Complete parsed representation of `bot.toml`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct BotConfig {
    /// On-disk schema version (defaults to `1` for existing `bot.toml` files).
    #[serde(default = "default_bot_config_schema_version")]
    pub schema_version: u32,
    /// Bot identity and role metadata.
    pub bot: BotMetadata,
    /// Model configuration.
    pub model: ModelConfig,
    /// Enabled tools configuration.
    #[serde(default)]
    pub tools: ToolsConfig,
    /// Security permissions and egress allowlist.
    pub permissions: PermissionsConfig,
    /// Execution and failure budgets.
    #[serde(default)]
    pub budgets: BudgetsConfig,
    /// Configured MCP servers and their pinned tool schema hashes.
    #[serde(default)]
    pub mcp_servers: Vec<McpServerConfig>,
}

impl BotConfig {
    /// Parses a `bot.toml` string and validates all security invariants (fail-closed).
    pub fn from_toml_str(content: &str) -> Result<Self, CoreError> {
        let config: Self = toml::from_str(content)?;
        config.validate()?;
        Ok(config)
    }

    /// Validates all fail-closed configuration invariants.
    pub fn validate(&self) -> Result<(), CoreError> {
        if self.schema_version == 0 || self.schema_version > BOT_CONFIG_SCHEMA_VERSION {
            return Err(CoreError::InvalidConfig(format!(
                "unsupported bot.toml schema_version {} (supported: 1..={BOT_CONFIG_SCHEMA_VERSION})",
                self.schema_version
            )));
        }
        if self.bot.id.trim().is_empty() {
            return Err(CoreError::InvalidConfig(
                "bot.id must not be empty".to_string(),
            ));
        }
        if self.bot.name.trim().is_empty() {
            return Err(CoreError::InvalidConfig(
                "bot.name must not be empty".to_string(),
            ));
        }
        if self.model.endpoint.trim().is_empty() {
            return Err(CoreError::InvalidConfig(
                "model.endpoint must not be empty".to_string(),
            ));
        }
        if let Some(usd_cap) = self.model.budget.daily_usd_cap {
            if !usd_cap.is_finite() || usd_cap < 0.0 {
                return Err(CoreError::InvalidConfig(
                    "model.budget.daily_usd_cap must be a finite non-negative number".to_string(),
                ));
            }
        }
        if self.model.model.trim().is_empty() {
            return Err(CoreError::InvalidConfig(
                "model.model must not be empty".to_string(),
            ));
        }
        if self.model.max_context_tokens == 0 {
            return Err(CoreError::InvalidConfig(
                "model.max_context_tokens must be greater than 0".to_string(),
            ));
        }
        if self.budgets.max_steps_per_run == 0 {
            return Err(CoreError::InvalidConfig(
                "budgets.max_steps_per_run must be greater than 0".to_string(),
            ));
        }
        if self.budgets.daily_action_cap == 0 {
            return Err(CoreError::InvalidConfig(
                "budgets.daily_action_cap must be greater than 0".to_string(),
            ));
        }
        if self.budgets.max_consecutive_failures == 0 {
            return Err(CoreError::InvalidConfig(
                "budgets.max_consecutive_failures must be greater than 0".to_string(),
            ));
        }

        for entry in &self.permissions.network_allowlist {
            validate_allowlist_host(entry)?;
        }

        let mut seen_mcp_servers = BTreeSet::new();
        for server in &self.mcp_servers {
            server.validate()?;
            if !seen_mcp_servers.insert(server.name.as_str()) {
                return Err(CoreError::InvalidConfig(format!(
                    "duplicate mcp_servers entry name '{}'",
                    server.name
                )));
            }
        }

        if self.bot.role == BotRole::Lead {
            if self.permissions.profile == PermissionProfile::PowerUser {
                return Err(CoreError::InvalidConfig(
                    "lead bot cannot use permission profile 'power_user'".to_string(),
                ));
            }
            for tool in &self.tools.enabled {
                let normalized = tool.trim().to_ascii_lowercase();
                if normalized == "shell" || normalized == "python" {
                    return Err(CoreError::InvalidConfig(format!(
                        "lead bot cannot enable destructive tool '{tool}'"
                    )));
                }
            }
        }

        Ok(())
    }

    /// Returns the effective model identifier for the current platform.
    ///
    /// On Windows (`cfg!(windows)`), returns `model.windows_override` if present and non-empty;
    /// otherwise returns `model.model`.
    #[must_use]
    pub fn effective_model(&self) -> &str {
        if cfg!(windows) {
            if let Some(override_model) = self.model.windows_override.as_deref() {
                if !override_model.trim().is_empty() {
                    return override_model;
                }
            }
        }
        &self.model.model
    }
}

/// Validates a single `permissions.network_allowlist` entry.
///
/// Entries must be named hosts with an optional `:port`.
/// Wildcards (`*`), whitespace, empty strings, URL schemes (`http://`, `https://`, etc.),
/// paths, queries, fragments, or userinfo are strictly rejected.
fn validate_allowlist_host(entry: &str) -> Result<(), CoreError> {
    if entry.is_empty() {
        return Err(CoreError::InvalidConfig(
            "network_allowlist entry must not be empty".to_string(),
        ));
    }
    if entry.chars().any(char::is_whitespace) {
        return Err(CoreError::InvalidConfig(format!(
            "network_allowlist entry '{entry}' must not contain whitespace"
        )));
    }
    if entry.contains('*') {
        return Err(CoreError::InvalidConfig(format!(
            "network_allowlist entry '{entry}' must not contain wildcard '*'"
        )));
    }
    if entry.contains("://") {
        return Err(CoreError::InvalidConfig(format!(
            "network_allowlist entry '{entry}' must not include a URL scheme"
        )));
    }
    if entry.contains('/') || entry.contains('?') || entry.contains('#') || entry.contains('@') {
        return Err(CoreError::InvalidConfig(format!(
            "network_allowlist entry '{entry}' must be a named host with optional :port only"
        )));
    }

    let (host, port_opt) = match entry.rsplit_once(':') {
        Some((h, p)) => (h, Some(p)),
        None => (entry, None),
    };

    if host.is_empty() || host.contains(':') {
        return Err(CoreError::InvalidConfig(format!(
            "network_allowlist entry '{entry}' has an invalid host"
        )));
    }

    // Validate DNS-style named host labels.
    if host.starts_with('.') || host.ends_with('.') || host.contains("..") {
        return Err(CoreError::InvalidConfig(format!(
            "network_allowlist host '{host}' has empty or malformed labels"
        )));
    }
    for label in host.split('.') {
        if label.is_empty()
            || label.starts_with('-')
            || label.ends_with('-')
            || !label
                .chars()
                .all(|c| c.is_ascii_alphanumeric() || c == '-')
        {
            return Err(CoreError::InvalidConfig(format!(
                "network_allowlist host '{host}' contains invalid label '{label}'"
            )));
        }
    }

    if let Some(port_str) = port_opt {
        let port: u16 = port_str.parse().map_err(|_| {
            CoreError::InvalidConfig(format!(
                "network_allowlist entry '{entry}' has invalid port '{port_str}'"
            ))
        })?;
        if port == 0 {
            return Err(CoreError::InvalidConfig(format!(
                "network_allowlist entry '{entry}' port must be > 0"
            )));
        }
    }

    Ok(())
}

/// Validates a skill name strictly (fail-closed).
///
/// Only non-empty ASCII alphanumeric, `-`, and `_` characters are permitted (1..=128 chars).
/// Rejects path traversal (`..`), path separators (`/` and `\`), null bytes, whitespace,
/// dots, and empty strings.
#[must_use]
pub fn validate_skill_name(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= 128
        && name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
}

/// Parsed metadata and Markdown body for a `skills/*.md` document.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SkillMetadata {
    /// Canonical skill name (filename stem).
    pub name: String,
    /// Concise single-line description (<= 160 chars) for progressive skill disclosure.
    pub description: String,
    /// Markdown body of the skill with optional YAML frontmatter stripped.
    pub body: String,
}

/// Truncates a single-line summary string cleanly to at most `max_chars` Unicode scalar values.
fn truncate_summary(input: &str, max_chars: usize) -> String {
    let normalized: String = input.split_whitespace().collect::<Vec<_>>().join(" ");
    let mut chars = normalized.chars();
    let head: String = chars.by_ref().take(max_chars).collect();
    if chars.next().is_some() {
        let mut out: String = head
            .chars()
            .take(max_chars.saturating_sub(3))
            .collect();
        out.push_str("...");
        out
    } else {
        head
    }
}

/// Strips matching single or double quotes from a YAML scalar value.
fn unquote_yaml_scalar(value: &str) -> &str {
    let trimmed = value.trim();
    if trimmed.len() >= 2 {
        let bytes = trimmed.as_bytes();
        if (bytes[0] == b'"' && bytes[trimmed.len() - 1] == b'"')
            || (bytes[0] == b'\'' && bytes[trimmed.len() - 1] == b'\'')
        {
            return &trimmed[1..trimmed.len() - 1];
        }
    }
    trimmed
}

/// Parses optional YAML frontmatter (`---\nname: ...\ndescription: ...\n---`) at the top of a
/// `skills/*.md` file and returns `(description, body)`.
///
/// If no frontmatter `description` is present, falls back cleanly to the first non-empty,
/// non-heading (`#`) line (or heading text stripped of `#` if only headings exist), truncated
/// to `<= 160` characters.
#[must_use]
pub fn parse_skill_frontmatter(name: &str, raw: &str) -> (String, String) {
    let normalized = raw.trim_start_matches('\u{feff}').replace("\r\n", "\n");
    let mut frontmatter_desc: Option<String> = None;
    let body_str: &str;

    if let Some(after_open) = normalized.strip_prefix("---\n") {
        let mut closing_offset: Option<(usize, usize)> = None;
        let mut offset = 0usize;
        for line in after_open.split_inclusive('\n') {
            let trimmed = line.trim();
            if trimmed == "---" {
                closing_offset = Some((offset, offset + line.len()));
                break;
            }
            offset += line.len();
        }
        if closing_offset.is_none() && after_open[offset..].trim() == "---" {
            closing_offset = Some((offset, after_open.len()));
        }

        if let Some((fm_end, body_start)) = closing_offset {
            let fm_block = &after_open[..fm_end];
            for line in fm_block.lines() {
                let line = line.trim();
                if line.is_empty() || line.starts_with('#') {
                    continue;
                }
                if let Some((key, val)) = line.split_once(':') {
                    if key.trim().eq_ignore_ascii_case("description") {
                        let cleaned = unquote_yaml_scalar(val).trim();
                        if !cleaned.is_empty() {
                            frontmatter_desc = Some(cleaned.to_string());
                        }
                    }
                }
            }
            body_str = after_open[body_start..].trim();
        } else {
            body_str = normalized.trim();
        }
    } else {
        body_str = normalized.trim();
    }

    let description = if let Some(desc) = frontmatter_desc {
        truncate_summary(&desc, MAX_SKILL_DESCRIPTION_CHARS)
    } else {
        let first_body_line = body_str
            .lines()
            .map(str::trim)
            .find(|line| !line.is_empty() && !line.starts_with('#'));

        let fallback = if let Some(line) = first_body_line {
            line
        } else {
            body_str
                .lines()
                .map(str::trim)
                .find(|line| !line.is_empty())
                .map(|line| line.trim_start_matches('#').trim())
                .filter(|line| !line.is_empty())
                .unwrap_or(name)
        };
        truncate_summary(fallback, MAX_SKILL_DESCRIPTION_CHARS)
    };

    (description, body_str.to_string())
}

/// A Markdown skill file loaded from a bot's `skills/` directory.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SkillFile {
    /// Skill name (derived from filename stem).
    pub name: String,
    /// Canonical path to the skill file on disk.
    pub path: PathBuf,
    /// Markdown contents of the skill file.
    pub content: String,
    /// Whether this skill is currently enabled.
    pub enabled: bool,
}

impl SkillFile {
    /// Parses optional YAML frontmatter and returns [`SkillMetadata`] (name, <=160-char
    /// single-line description, and Markdown body).
    #[must_use]
    pub fn metadata(&self) -> SkillMetadata {
        let (description, body) = parse_skill_frontmatter(&self.name, &self.content);
        SkillMetadata {
            name: self.name.clone(),
            description,
            body,
        }
    }

    /// Returns a concise single-line summary description (<= 160 chars) for this skill.
    #[must_use]
    pub fn summary(&self) -> String {
        parse_skill_frontmatter(&self.name, &self.content).0
    }
}

/// Loaded on-disk representation of a Nirmata bot folder.
#[derive(Debug, Clone)]
pub struct BotFolder {
    /// Canonicalized root directory of the bot folder.
    pub root: PathBuf,
    /// Validated `bot.toml` configuration.
    pub config: BotConfig,
    /// Contents of `SOUL.md`.
    pub soul: String,
    /// Loaded `skills/*.md` files, sorted deterministically by name.
    pub skills: Vec<SkillFile>,
    /// Path to the bot's private memory directory (`<root>/memory`).
    pub memory_dir: PathBuf,
}

impl BotFolder {
    /// Loads and validates a bot folder from disk.
    ///
    /// Expects `bot.toml` and `SOUL.md` directly inside `root`. Optionally loads
    /// all `*.md` files from `skills/` if the directory exists.
    pub fn load(root: impl AsRef<Path>) -> Result<Self, CoreError> {
        let canonical_root = fs::canonicalize(root.as_ref())?;
        if !canonical_root.is_dir() {
            return Err(CoreError::InvalidConfig(format!(
                "bot folder path '{}' is not a directory",
                canonical_root.display()
            )));
        }

        let config_path = canonical_root.join("bot.toml");
        if !config_path.is_file() {
            return Err(CoreError::NotFound(format!(
                "missing bot.toml in '{}'",
                canonical_root.display()
            )));
        }
        let config_str = fs::read_to_string(&config_path)?;
        let config = BotConfig::from_toml_str(&config_str)?;

        let soul_path = canonical_root.join("SOUL.md");
        if !soul_path.is_file() {
            return Err(CoreError::NotFound(format!(
                "missing SOUL.md in '{}'",
                canonical_root.display()
            )));
        }
        let soul = fs::read_to_string(&soul_path)?;

        let mut skills = Vec::new();
        let skills_dir = canonical_root.join("skills");
        if skills_dir.exists() {
            if !skills_dir.is_dir() {
                return Err(CoreError::InvalidConfig(format!(
                    "'{}' exists but is not a directory",
                    skills_dir.display()
                )));
            }
            for entry in fs::read_dir(&skills_dir)? {
                let entry = entry?;
                let path = entry.path();
                if path.extension().and_then(|e| e.to_str()) == Some("md") && path.is_file() {
                    let canonical_skill = fs::canonicalize(&path)?;
                    if !canonical_skill.starts_with(&canonical_root) {
                        return Err(CoreError::InvalidConfig(format!(
                            "skill file '{}' escapes bot folder root",
                            path.display()
                        )));
                    }
                    let name = path
                        .file_stem()
                        .and_then(|s| s.to_str())
                        .ok_or_else(|| {
                            CoreError::InvalidConfig(format!(
                                "invalid skill filename '{}'",
                                path.display()
                            ))
                        })?
                        .to_string();
                    let content = fs::read_to_string(&canonical_skill)?;
                    skills.push(SkillFile {
                        name,
                        path: canonical_skill,
                        content,
                        enabled: true,
                    });
                }
            }
            skills.sort_by(|a, b| a.name.cmp(&b.name));
        }

        let memory_dir = canonical_root.join("memory");

        Ok(Self {
            root: canonical_root,
            config,
            soul,
            skills,
            memory_dir,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::TempDir;

    fn sample_worker_toml() -> &'static str {
        r#"
[bot]
id = "coder-1"
name = "Rust Coder"
role = "worker"
description = "Implements Rust crates"

[model]
provider = "ollama"
endpoint = "http://127.0.0.1:11434"
model = "qwen2.5-coder:32b"
windows_override = "qwen2.5-coder:14b"
pinned_digest = "sha256:abcdef123456"

[tools]
enabled = ["read_file", "write_file", "shell"]

[permissions]
profile = "workspace_writer"
allowed_paths = ["src", "tests"]
network_allowlist = ["docs.rs", "crates.io:443"]
"#
    }

    #[test]
    fn parse_valid_worker_config_with_defaults() {
        let cfg = BotConfig::from_toml_str(sample_worker_toml()).unwrap();
        assert_eq!(cfg.bot.id, "coder-1");
        assert_eq!(cfg.bot.role, BotRole::Worker);
        assert!(!cfg.permissions.allow_public_web);
        assert_eq!(cfg.model.max_context_tokens, DEFAULT_MAX_CONTEXT_TOKENS);
        assert_eq!(cfg.budgets.max_steps_per_run, DEFAULT_MAX_STEPS_PER_RUN);
        assert_eq!(cfg.budgets.max_refills, DEFAULT_MAX_REFILLS);
        assert_eq!(cfg.budgets.daily_action_cap, DEFAULT_DAILY_ACTION_CAP);
        assert_eq!(
            cfg.budgets.max_consecutive_failures,
            DEFAULT_MAX_CONSECUTIVE_FAILURES
        );

        if cfg!(windows) {
            assert_eq!(cfg.effective_model(), "qwen2.5-coder:14b");
        } else {
            assert_eq!(cfg.effective_model(), "qwen2.5-coder:32b");
        }
    }

    #[test]
    fn effective_model_falls_back_when_no_override() {
        let toml_str = r#"
[bot]
id = "w1"
name = "Worker"
role = "worker"

[model]
provider = "ollama"
endpoint = "http://127.0.0.1:11434"
model = "llama3:8b"

[permissions]
profile = "read_only"
"#;
        let cfg = BotConfig::from_toml_str(toml_str).unwrap();
        assert_eq!(cfg.effective_model(), "llama3:8b");
    }

    #[test]
    fn reject_zero_max_context_tokens() {
        let toml_str = r#"
[bot]
id = "w1"
name = "Worker"
role = "worker"

[model]
provider = "ollama"
endpoint = "http://127.0.0.1:11434"
model = "llama3:8b"
max_context_tokens = 0

[permissions]
profile = "read_only"
"#;
        let err = BotConfig::from_toml_str(toml_str).unwrap_err();
        assert!(matches!(err, CoreError::InvalidConfig(_)));
    }

    #[test]
    fn reject_invalid_network_allowlist_entries() {
        let bad_entries = [
            "",
            "*",
            "*.example.com",
            "https://docs.rs",
            "http://crates.io",
            "docs.rs ",
            " docs.rs",
            "docs.rs/path",
            "docs.rs:0",
            "docs.rs:99999",
            "docs..rs",
            "-bad.com",
            "user@docs.rs",
        ];

        for bad in bad_entries {
            let mut cfg = BotConfig::from_toml_str(sample_worker_toml()).unwrap();
            cfg.permissions.network_allowlist = vec![bad.to_string()];
            let err = cfg.validate().unwrap_err();
            assert!(
                matches!(err, CoreError::InvalidConfig(_)),
                "expected InvalidConfig for allowlist entry '{bad}', got {err:?}"
            );
        }
    }

    #[test]
    fn reject_lead_bot_with_shell_or_python_or_power_user() {
        let base_lead = r#"
[bot]
id = "lead-1"
name = "Lead Coordinator"
role = "lead"

[model]
provider = "ollama"
endpoint = "http://127.0.0.1:11434"
model = "qwen2.5:32b"

[tools]
enabled = ["read_file", "handoff"]

[permissions]
profile = "lead_coordinator"
"#;
        // Valid lead config passes
        let mut cfg = BotConfig::from_toml_str(base_lead).unwrap();
        assert!(cfg.validate().is_ok());

        // Lead with shell fails
        cfg.tools.enabled.push("shell".to_string());
        assert!(matches!(cfg.validate(), Err(CoreError::InvalidConfig(_))));

        // Lead with python (even uppercase) fails
        cfg.tools.enabled = vec!["Python".to_string()];
        assert!(matches!(cfg.validate(), Err(CoreError::InvalidConfig(_))));

        // Lead with PowerUser fails
        cfg.tools.enabled = vec!["read_file".to_string()];
        cfg.permissions.profile = PermissionProfile::PowerUser;
        assert!(matches!(cfg.validate(), Err(CoreError::InvalidConfig(_))));

        // Lead with allow_public_web = true is allowed for governed web research,
        // while wildcards in network_allowlist remain strictly rejected.
        cfg.permissions.profile = PermissionProfile::LeadCoordinator;
        cfg.permissions.allow_public_web = true;
        assert!(cfg.validate().is_ok());

        cfg.permissions.network_allowlist = vec!["*".to_string()];
        assert!(matches!(cfg.validate(), Err(CoreError::InvalidConfig(_))));
    }

    #[test]
    fn worker_with_allow_public_web_validates_and_still_rejects_wildcards() {
        let toml_str = r#"
[bot]
id = "researcher-1"
name = "Web Researcher"
role = "worker"

[model]
provider = "ollama"
endpoint = "http://127.0.0.1:11434"
model = "qwen2.5:14b"

[tools]
enabled = ["read_file", "web_search", "browser_control"]

[permissions]
profile = "workspace_writer"
allow_public_web = true
network_allowlist = ["docs.rs"]
"#;
        let mut cfg = BotConfig::from_toml_str(toml_str).unwrap();
        assert!(cfg.permissions.allow_public_web);

        // Wildcards in network_allowlist remain strictly rejected even when allow_public_web = true
        cfg.permissions.network_allowlist = vec!["*".to_string()];
        assert!(matches!(cfg.validate(), Err(CoreError::InvalidConfig(_))));
    }

    #[test]
    fn bot_folder_loads_config_soul_and_skills() {
        let dir = TempDir::new().unwrap();
        let root = dir.path();

        fs::write(root.join("bot.toml"), sample_worker_toml()).unwrap();
        fs::write(root.join("SOUL.md"), "# Soul\nBe concise and accurate.").unwrap();
        fs::create_dir(root.join("skills")).unwrap();
        fs::write(root.join("skills").join("rust.md"), "# Rust skill").unwrap();
        fs::write(root.join("skills").join("audit.md"), "# Audit skill").unwrap();
        fs::write(root.join("skills").join("notes.txt"), "ignored").unwrap();

        let folder = BotFolder::load(root).unwrap();
        assert_eq!(folder.root, fs::canonicalize(root).unwrap());
        assert_eq!(folder.memory_dir, folder.root.join("memory"));
        assert_eq!(folder.config.bot.id, "coder-1");
        assert!(folder.soul.contains("Be concise"));
        assert_eq!(folder.skills.len(), 2);
        assert_eq!(folder.skills[0].name, "audit");
        assert_eq!(folder.skills[1].name, "rust");
        assert!(folder.skills[0].enabled);
    }

    #[test]
    fn bot_folder_fails_when_soul_missing() {
        let dir = TempDir::new().unwrap();
        fs::write(dir.path().join("bot.toml"), sample_worker_toml()).unwrap();
        let err = BotFolder::load(dir.path()).unwrap_err();
        assert!(matches!(err, CoreError::NotFound(_)));
    }

    #[test]
    fn progressive_skills_defaults_to_true_and_supports_opt_out() {
        let cfg = BotConfig::from_toml_str(sample_worker_toml()).unwrap();
        assert!(cfg.tools.progressive_skills);
        assert!(ToolsConfig::default().progressive_skills);

        let opt_out = r#"
[bot]
id = "legacy-1"
name = "Legacy Bot"
role = "worker"

[model]
provider = "ollama"
endpoint = "http://127.0.0.1:11434"
model = "qwen2.5:14b"

[tools]
enabled = ["read_file"]
progressive_skills = false

[permissions]
profile = "read_only"
"#;
        let cfg_opt_out = BotConfig::from_toml_str(opt_out).unwrap();
        assert!(!cfg_opt_out.tools.progressive_skills);
    }

    #[test]
    fn parse_skill_frontmatter_extracts_description_and_body() {
        let raw = "---\nname: rust-audit\ndescription: \"Audit Rust crates for unsafe code and clippy warnings.\"\n---\n\n# Rust Audit\nRun `cargo clippy -- -D warnings`.\n";
        let (desc, body) = parse_skill_frontmatter("rust-audit", raw);
        assert_eq!(
            desc,
            "Audit Rust crates for unsafe code and clippy warnings."
        );
        assert_eq!(body, "# Rust Audit\nRun `cargo clippy -- -D warnings`.");
    }

    #[test]
    fn parse_skill_frontmatter_falls_back_cleanly_and_truncates() {
        // Fallback to first non-empty, non-heading line.
        let no_fm = "# Rust Skill\n\nAlways run clippy with -D warnings before committing.\nSecond line.";
        let (desc, body) = parse_skill_frontmatter("rust", no_fm);
        assert_eq!(
            desc,
            "Always run clippy with -D warnings before committing."
        );
        assert_eq!(body, no_fm);

        // Heading-only fallback strips leading `#`.
        let heading_only = "## Security Checklist\n";
        let (desc_h, _) = parse_skill_frontmatter("sec", heading_only);
        assert_eq!(desc_h, "Security Checklist");

        // Long line is truncated to <= 160 chars with ellipsis.
        let long_line = "a".repeat(220);
        let (desc_long, _) = parse_skill_frontmatter("long", &long_line);
        assert_eq!(desc_long.chars().count(), MAX_SKILL_DESCRIPTION_CHARS);
        assert!(desc_long.ends_with("..."));

        // Empty content falls back to skill name.
        let (desc_empty, body_empty) = parse_skill_frontmatter("fallback-name", "   \n  ");
        assert_eq!(desc_empty, "fallback-name");
        assert!(body_empty.is_empty());
    }

    #[test]
    fn validate_skill_name_enforces_strict_charset_and_rejects_traversal() {
        for valid in ["rust", "code-review", "audit_v2", "A1_b-2", "0"] {
            assert!(
                validate_skill_name(valid),
                "expected '{valid}' to be valid"
            );
        }
        for invalid in [
            "",
            "..",
            ".",
            "../bot.toml",
            "..\\bot.toml",
            "foo/bar",
            "foo\\bar",
            "skill\0name",
            "rust.md",
            "has space",
            "skill:1",
        ] {
            assert!(
                !validate_skill_name(invalid),
                "expected '{invalid}' to be rejected"
            );
        }
    }

    #[test]
    fn provider_kind_round_trip_and_serde() {
        assert_eq!(ProviderKind::default(), ProviderKind::Ollama);
        for (kind, expected_str) in [
            (ProviderKind::Ollama, "ollama"),
            (ProviderKind::OpenAi, "openai"),
            (ProviderKind::Anthropic, "anthropic"),
            (ProviderKind::Gemini, "gemini"),
        ] {
            assert_eq!(kind.as_str(), expected_str);
            assert_eq!(ProviderKind::from_str_name(expected_str), Some(kind));
            assert_eq!(
                ProviderKind::from_str_name(&expected_str.to_ascii_uppercase()),
                Some(kind)
            );
            let json = serde_json::to_string(&kind).unwrap();
            assert_eq!(json, format!("\"{expected_str}\""));
            let back: ProviderKind = serde_json::from_str(&json).unwrap();
            assert_eq!(back, kind);
        }
        assert_eq!(ProviderKind::from_str_name("open_ai"), Some(ProviderKind::OpenAi));
        assert_eq!(ProviderKind::from_str_name("unknown"), None);
        assert!(!ProviderKind::Ollama.requires_key());
        assert!(ProviderKind::OpenAi.requires_key());
        assert!(ProviderKind::Anthropic.requires_key());
        assert!(ProviderKind::Gemini.requires_key());
    }

    #[test]
    fn model_budget_defaults_and_cloud_config_round_trip() {
        // Backward compatibility: omitting provider & budget defaults cleanly to Ollama + empty budget
        let legacy_toml = r#"
[bot]
id = "legacy-1"
name = "Legacy"
role = "worker"

[model]
endpoint = "http://127.0.0.1:11434/v1"
model = "llama3:8b"

[permissions]
profile = "read_only"
"#;
        let legacy = BotConfig::from_toml_str(legacy_toml).unwrap();
        assert_eq!(legacy.model.provider, ProviderKind::Ollama);
        assert_eq!(legacy.model.budget, ModelBudgetConfig::default());

        // Full cloud + budget config
        let cloud_toml = r#"
[bot]
id = "cloud-1"
name = "Cloud Bot"
role = "worker"

[model]
provider = "openai"
endpoint = "https://api.openai.com/v1"
model = "gpt-4o"

[model.budget]
daily_token_cap = 500000
daily_usd_cap = 5.5
escalation_provider = "anthropic"
escalation_model = "claude-3-5-sonnet-20241022"

[permissions]
profile = "read_only"
"#;
        let cloud = BotConfig::from_toml_str(cloud_toml).unwrap();
        assert_eq!(cloud.model.provider, ProviderKind::OpenAi);
        assert_eq!(cloud.model.budget.daily_token_cap, Some(500_000));
        assert_eq!(cloud.model.budget.daily_usd_cap, Some(5.5));
        assert_eq!(
            cloud.model.budget.escalation_provider,
            Some(ProviderKind::Anthropic)
        );
        assert_eq!(
            cloud.model.budget.escalation_model.as_deref(),
            Some("claude-3-5-sonnet-20241022")
        );

        // Fail-closed: reject negative or NaN daily_usd_cap
        let mut bad = cloud.clone();
        bad.model.budget.daily_usd_cap = Some(-1.0);
        assert!(matches!(bad.validate(), Err(CoreError::InvalidConfig(_))));
        bad.model.budget.daily_usd_cap = Some(f64::NAN);
        assert!(matches!(bad.validate(), Err(CoreError::InvalidConfig(_))));
    }

    #[test]
    fn mcp_servers_config_parses_validates_and_rejects_invalid_entries() {
        let valid_hash = "a".repeat(64);
        let toml_str = format!(
            r#"
[bot]
id = "mcp-bot"
name = "MCP Bot"
role = "worker"

[model]
endpoint = "http://127.0.0.1:11434/v1"
model = "llama3:8b"

[permissions]
profile = "workspace_writer"

[[mcp_servers]]
name = "docs_http"
transport = "http"
url = "https://mcp.example.com/rpc"
allowed_tools = ["search_docs"]

[mcp_servers.pinned_tool_hashes]
search_docs = "{valid_hash}"

[[mcp_servers]]
name = "local-stdio"
transport = "stdio"
command = "mcp-server"
args = ["--stdio"]
"#
        );

        let cfg = BotConfig::from_toml_str(&toml_str).unwrap();
        assert_eq!(cfg.mcp_servers.len(), 2);
        assert_eq!(cfg.mcp_servers[0].name, "docs_http");
        assert_eq!(cfg.mcp_servers[0].transport, McpTransport::Http);
        assert_eq!(
            cfg.mcp_servers[0].url.as_deref(),
            Some("https://mcp.example.com/rpc")
        );
        assert_eq!(
            cfg.mcp_servers[0]
                .pinned_tool_hashes
                .get("search_docs")
                .map(String::as_str),
            Some(valid_hash.as_str())
        );
        assert_eq!(cfg.mcp_servers[1].name, "local-stdio");
        assert_eq!(cfg.mcp_servers[1].transport, McpTransport::Stdio);
        assert_eq!(cfg.mcp_servers[1].command.as_deref(), Some("mcp-server"));

        // Duplicate server name fails closed.
        let mut dup = cfg.clone();
        dup.mcp_servers[1].name = "docs_http".to_string();
        assert!(matches!(dup.validate(), Err(CoreError::InvalidConfig(_))));

        // Invalid server names (empty, spaces, traversal, >64 chars) fail closed.
        let too_long = "a".repeat(65);
        for bad_name in ["", "bad name", "../escape", "foo/bar", "a.b", &too_long] {
            let mut c = cfg.clone();
            c.mcp_servers[0].name = bad_name.to_string();
            assert!(
                matches!(c.validate(), Err(CoreError::InvalidConfig(_))),
                "expected invalid server name '{bad_name}' to fail"
            );
        }

        // Http without http:// or https:// fails closed.
        let mut bad_url = cfg.clone();
        bad_url.mcp_servers[0].url = Some("ftp://mcp.example.com".to_string());
        assert!(matches!(
            bad_url.validate(),
            Err(CoreError::InvalidConfig(_))
        ));
        bad_url.mcp_servers[0].url = None;
        assert!(matches!(
            bad_url.validate(),
            Err(CoreError::InvalidConfig(_))
        ));

        // Stdio without command fails closed.
        let mut bad_cmd = cfg.clone();
        bad_cmd.mcp_servers[1].command = None;
        assert!(matches!(
            bad_cmd.validate(),
            Err(CoreError::InvalidConfig(_))
        ));

        // Invalid pinned hash (not 64 lowercase hex) fails closed.
        let mut bad_hash = cfg.clone();
        bad_hash.mcp_servers[0]
            .pinned_tool_hashes
            .insert("search_docs".to_string(), "A".repeat(64));
        assert!(matches!(
            bad_hash.validate(),
            Err(CoreError::InvalidConfig(_))
        ));
        bad_hash.mcp_servers[0]
            .pinned_tool_hashes
            .insert("search_docs".to_string(), "deadbeef".to_string());
        assert!(matches!(
            bad_hash.validate(),
            Err(CoreError::InvalidConfig(_))
        ));
    }
}
