//! Onboarding model picker: RAM-aware local model recommendation.
//!
//! Design rules (settled with the user, Dec 16, 2026):
//! - Detect total RAM and recommend a model that fits; never auto-set a bot's model.
//! - The catalog is a curated manifest bundled in the repo, never a live registry scrape.
//! - Show download size and expected memory, "Download" when Ollama lacks the model,
//!   "Use" when installed, and honest fit warnings for larger alternatives.
//! - A free-text escape hatch exists, validated before anything is saved.

use serde::{Deserialize, Serialize};

/// One curated local model in the bundled manifest.
#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq)]
pub struct ManifestModel {
    /// Ollama model tag, e.g. `qwen2.5-coder:7b`.
    pub tag: &'static str,
    /// Human-readable display name.
    pub display_name: &'static str,
    /// Approximate download size in gigabytes.
    pub download_gb: f64,
    /// Approximate resident memory in gigabytes at a 16K context.
    pub memory_gb: f64,
    /// Default context window to configure for this model.
    pub context_tokens: usize,
    /// One-line note on what the model is good for.
    pub note: &'static str,
}

/// Curated manifest, smallest first. Sizes are Ollama's published Q4-class
/// downloads; memory adds runtime and KV-cache headroom at 16K context.
pub const MANIFEST: &[ManifestModel] = &[
    ManifestModel {
        tag: "qwen2.5-coder:3b",
        display_name: "Qwen2.5 Coder 3B",
        download_gb: 1.9,
        memory_gb: 2.6,
        context_tokens: 16_384,
        note: "Runs anywhere; basic tool calls, narration can wobble.",
    },
    ManifestModel {
        tag: "qwen2.5-coder:7b",
        display_name: "Qwen2.5 Coder 7B",
        download_gb: 4.7,
        memory_gb: 5.8,
        context_tokens: 16_384,
        note: "Solid coding and tool use on 16 GB machines.",
    },
    ManifestModel {
        tag: "llama3.1:8b",
        display_name: "Llama 3.1 8B",
        download_gb: 4.9,
        memory_gb: 6.0,
        context_tokens: 16_384,
        note: "General-purpose alternative with reliable tool calls.",
    },
    ManifestModel {
        tag: "qwen2.5-coder:14b",
        display_name: "Qwen2.5 Coder 14B",
        download_gb: 9.0,
        memory_gb: 10.5,
        context_tokens: 32_768,
        note: "Noticeably stronger reasoning; wants 24 GB or more.",
    },
    ManifestModel {
        tag: "qwen3-coder:30b",
        display_name: "Qwen3 Coder 30B",
        download_gb: 19.0,
        memory_gb: 21.5,
        context_tokens: 32_768,
        note: "MoE, fast for its size; the 36 GB Studio class pick.",
    },
    ManifestModel {
        tag: "muse-glimmer-1.5",
        display_name: "Muse Glimmer 1.5 (30B)",
        download_gb: 19.0,
        memory_gb: 24.0,
        context_tokens: 32_768,
        note: "Apache 2.0 coding/agent model; requires Ollama 0.40.25+.",
    },
    ManifestModel {
        tag: "qwen2.5-coder:32b",
        display_name: "Qwen2.5 Coder 32B",
        download_gb: 20.0,
        memory_gb: 24.0,
        context_tokens: 32_768,
        note: "Dense 32B; strongest here, slowest per token.",
    },
];

/// How a model fits this machine's RAM.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Fit {
    /// Comfortable: expected memory within 65% of total RAM.
    Fits,
    /// Workable but leaves little headroom: within 85% of total RAM.
    Tight,
    /// Expected memory exceeds 85% of total RAM; expect swapping or failure.
    TooBig,
    /// Total RAM could not be detected.
    Unknown,
}

/// A manifest model annotated for this machine.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct ModelOption {
    /// Ollama model tag.
    pub tag: String,
    /// Human-readable display name.
    pub display_name: String,
    /// Approximate download size in gigabytes.
    pub download_gb: f64,
    /// Approximate resident memory in gigabytes.
    pub memory_gb: f64,
    /// Default context window to configure.
    pub context_tokens: usize,
    /// One-line note.
    pub note: String,
    /// Fit against this machine's RAM.
    pub fit: Fit,
    /// Whether Ollama already has this model (false when Ollama is unreachable).
    pub installed: bool,
    /// True for the single recommended pick.
    pub recommended: bool,
}

/// Response for `GET /api/onboarding/models`.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct OnboardingModelsResponse {
    /// Detected total RAM in gigabytes (0 when detection failed).
    pub total_ram_gb: f64,
    /// Whether the local Ollama server answered.
    pub ollama_reachable: bool,
    /// Resolved Ollama base URL (from `OLLAMA_HOST` or default loopback).
    pub ollama_url: String,
    /// Curated options annotated for this machine, smallest first.
    pub models: Vec<ModelOption>,
    /// Tag of the recommended model, if any fits.
    pub recommended_tag: Option<String>,
}

/// Classifies fit from expected memory against total RAM.
#[must_use]
pub fn classify_fit(memory_gb: f64, total_ram_gb: f64) -> Fit {
    if total_ram_gb <= 0.0 {
        return Fit::Unknown;
    }
    let ratio = memory_gb / total_ram_gb;
    if ratio <= 0.65 {
        Fit::Fits
    } else if ratio <= 0.85 {
        Fit::Tight
    } else {
        Fit::TooBig
    }
}

/// Picks the largest model that fits comfortably; falls back to the largest
/// tight fit, then to none. Never returns a too-big model.
#[must_use]
pub fn recommend(total_ram_gb: f64) -> Option<&'static ManifestModel> {
    if total_ram_gb <= 0.0 {
        return None;
    }
    MANIFEST
        .iter()
        .rev()
        .find(|m| classify_fit(m.memory_gb, total_ram_gb) == Fit::Fits)
        .or_else(|| {
            MANIFEST
                .iter()
                .rev()
                .find(|m| classify_fit(m.memory_gb, total_ram_gb) == Fit::Tight)
        })
}

/// Builds the annotated option list for a machine.
#[must_use]
pub fn build_options(total_ram_gb: f64, installed_tags: &[String]) -> OnboardingModelsResponse {
    let recommended = recommend(total_ram_gb);
    let models = MANIFEST
        .iter()
        .map(|m| ModelOption {
            tag: m.tag.to_string(),
            display_name: m.display_name.to_string(),
            download_gb: m.download_gb,
            memory_gb: m.memory_gb,
            context_tokens: m.context_tokens,
            note: m.note.to_string(),
            fit: classify_fit(m.memory_gb, total_ram_gb),
            installed: installed_tags.iter().any(|t| t == m.tag),
            recommended: recommended.is_some_and(|r| r.tag == m.tag),
        })
        .collect();
    OnboardingModelsResponse {
        total_ram_gb,
        ollama_reachable: false,
        ollama_url: resolve_ollama_base_url(),
        models,
        recommended_tag: recommended.map(|m| m.tag.to_string()),
    }
}

/// Validates a free-text Ollama tag from the escape hatch: a conservative
/// charset, bounded length, no whitespace or shell/path metacharacters.
#[must_use]
pub fn validate_custom_tag(tag: &str) -> bool {
    let tag = tag.trim();
    !tag.is_empty()
        && tag.len() <= 128
        && tag
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '-' | '_' | ':' | '/'))
        && !tag.starts_with(['.', '-', ':', '/'])
        && !tag.ends_with([':', '/'])
        && !tag.contains("..")
        && !tag.contains("//")
}

/// Default local Ollama base URL (native API, no `/v1` suffix).
pub const DEFAULT_OLLAMA_BASE_URL: &str = "http://127.0.0.1:11434";

/// Normalizes an optional `OLLAMA_HOST` value into an HTTP(S) base URL without trailing `/`.
#[must_use]
pub fn normalize_ollama_base_url(raw: Option<&str>) -> String {
    let trimmed = raw.unwrap_or("").trim().trim_end_matches('/');
    if trimmed.is_empty() {
        return DEFAULT_OLLAMA_BASE_URL.to_string();
    }
    if trimmed.starts_with("http://") || trimmed.starts_with("https://") {
        trimmed.to_string()
    } else {
        format!("http://{trimmed}")
    }
}

/// Resolves the Ollama base URL from `OLLAMA_HOST`, falling back to `http://127.0.0.1:11434`.
#[must_use]
pub fn resolve_ollama_base_url() -> String {
    normalize_ollama_base_url(std::env::var("OLLAMA_HOST").ok().as_deref())
}

/// Detects total physical RAM in gigabytes. Returns 0.0 when detection fails;
/// callers treat that as unknown rather than guessing.
#[must_use]
pub fn total_ram_gb() -> f64 {
    #[cfg(any(target_os = "linux", target_os = "macos"))]
    {
        // SAFETY: sysconf with a valid name has no memory-safety preconditions.
        let pages = unsafe { libc::sysconf(libc::_SC_PHYS_PAGES) };
        let page_size = unsafe { libc::sysconf(libc::_SC_PAGESIZE) };
        if pages > 0 && page_size > 0 {
            return (pages as f64 * page_size as f64) / 1_073_741_824.0;
        }
        0.0
    }
    #[cfg(target_os = "windows")]
    {
        use windows_sys::Win32::System::SystemInformation::{
            GlobalMemoryStatusEx, MEMORYSTATUSEX,
        };
        let mut status: MEMORYSTATUSEX = unsafe { std::mem::zeroed() };
        status.dwLength = std::mem::size_of::<MEMORYSTATUSEX>() as u32;
        // SAFETY: status is a valid, correctly sized MEMORYSTATUSEX.
        if unsafe { GlobalMemoryStatusEx(&mut status) } != 0 {
            return status.ullTotalPhys as f64 / 1_073_741_824.0;
        }
        0.0
    }
    #[cfg(not(any(target_os = "linux", target_os = "macos", target_os = "windows")))]
    {
        0.0
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn eight_gb_recommends_3b() {
        assert_eq!(recommend(8.0).map(|m| m.tag), Some("qwen2.5-coder:3b"));
    }

    #[test]
    fn sixteen_gb_recommends_8b_class() {
        assert_eq!(recommend(16.0).map(|m| m.tag), Some("llama3.1:8b"));
    }

    #[test]
    fn thirty_six_gb_recommends_30b() {
        assert_eq!(recommend(36.0).map(|m| m.tag), Some("qwen3-coder:30b"));
    }

    #[test]
    fn manifest_includes_muse_glimmer_1_5() {
        let model = MANIFEST
            .iter()
            .find(|m| m.tag == "muse-glimmer-1.5")
            .expect("muse-glimmer-1.5 missing from MANIFEST");
        assert_eq!(model.download_gb, 19.0);
        assert_eq!(model.memory_gb, 24.0);
        assert_eq!(classify_fit(model.memory_gb, 32.0), Fit::Tight);
        assert_eq!(classify_fit(model.memory_gb, 48.0), Fit::Fits);
        assert!(validate_custom_tag(model.tag));
    }

    #[test]
    fn tiny_ram_recommends_nothing_too_big() {
        // 2 GB: even the 3B is too big, so no recommendation rather than a bad one.
        assert_eq!(recommend(2.0), None);
    }

    #[test]
    fn unknown_ram_recommends_nothing() {
        assert_eq!(recommend(0.0), None);
        assert_eq!(recommend(-1.0), None);
    }

    #[test]
    fn fit_tiers() {
        assert_eq!(classify_fit(2.6, 8.0), Fit::Fits);
        assert_eq!(classify_fit(5.8, 8.0), Fit::Tight);
        assert_eq!(classify_fit(10.5, 8.0), Fit::TooBig);
        assert_eq!(classify_fit(5.8, 0.0), Fit::Unknown);
    }

    #[test]
    fn options_mark_installed_and_recommended() {
        let resp = build_options(8.0, &["qwen2.5-coder:3b".to_string()]);
        assert_eq!(resp.recommended_tag.as_deref(), Some("qwen2.5-coder:3b"));
        let first = &resp.models[0];
        assert!(first.installed && first.recommended);
        assert_eq!(resp.models.iter().filter(|m| m.recommended).count(), 1);
    }

    #[test]
    fn custom_tag_validation() {
        assert!(validate_custom_tag("qwen2.5-coder:7b"));
        assert!(validate_custom_tag("hf.co/user/model:Q4_K_M"));
        assert!(!validate_custom_tag(""));
        assert!(!validate_custom_tag("model; rm -rf /"));
        assert!(!validate_custom_tag("../etc/passwd"));
        assert!(!validate_custom_tag("model name"));
        assert!(!validate_custom_tag("foo:"));
        assert!(!validate_custom_tag("foo/"));
        assert!(!validate_custom_tag("foo//bar"));
        assert!(!validate_custom_tag(&"a".repeat(129)));
    }

    #[test]
    fn ollama_base_url_normalization() {
        assert_eq!(normalize_ollama_base_url(None), DEFAULT_OLLAMA_BASE_URL);
        assert_eq!(normalize_ollama_base_url(Some("  ")), DEFAULT_OLLAMA_BASE_URL);
        assert_eq!(
            normalize_ollama_base_url(Some("127.0.0.1:11435/")),
            "http://127.0.0.1:11435"
        );
        assert_eq!(
            normalize_ollama_base_url(Some("https://ollama.local:8443/")),
            "https://ollama.local:8443"
        );
    }

    #[test]
    fn ram_detection_returns_sane_value() {
        let ram = total_ram_gb();
        assert!(ram == 0.0 || ram >= 1.0, "ram={ram}");
    }
}
