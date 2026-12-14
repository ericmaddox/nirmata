//! Bot configuration, skill loading, and bot folder representation.

use std::fs;
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};

use crate::error::CoreError;
use crate::risk::PermissionProfile;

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

/// `[model]` section of `bot.toml`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ModelConfig {
    /// Model provider name (e.g., `ollama`, `lmstudio`, `openai_compat`).
    pub provider: String,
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
}

/// `[tools]` section of `bot.toml`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ToolsConfig {
    /// Explicit allowlist of enabled tool names.
    #[serde(default)]
    pub enabled: Vec<String>,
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

/// Complete parsed representation of `bot.toml`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BotConfig {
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
        if self.model.provider.trim().is_empty() {
            return Err(CoreError::InvalidConfig(
                "model.provider must not be empty".to_string(),
            ));
        }
        if self.model.endpoint.trim().is_empty() {
            return Err(CoreError::InvalidConfig(
                "model.endpoint must not be empty".to_string(),
            ));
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

        if self.bot.role == BotRole::Lead {
            if self.permissions.profile == PermissionProfile::PowerUser {
                return Err(CoreError::InvalidConfig(
                    "lead bot cannot use permission profile 'power_user'".to_string(),
                ));
            }
            if self.permissions.allow_public_web {
                return Err(CoreError::InvalidConfig(
                    "lead bot cannot enable 'allow_public_web'".to_string(),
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

        // Lead with allow_public_web = true fails
        cfg.permissions.profile = PermissionProfile::LeadCoordinator;
        cfg.permissions.allow_public_web = true;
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
}
