//! Secure per-bot avatar storage, PNG validation, and layered designer recipes.
//!
//! Avatars are stored strictly outside each bot's sandboxed `workspace/` directory
//! at `bots/<id>/avatar.png` (and optional `bots/<id>/avatar.json` for editable
//! designer recipes). Only validated static PNGs (1..=512 px, <= 256 KB) are
//! accepted — raw SVGs are never stored or served, eliminating stored SVG XSS.

use std::fs;
use std::io::Read;
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use uuid::Uuid;

use crate::error::DaemonError;

/// Maximum on-disk byte size for `avatar.json` recipe metadata.
const MAX_AVATAR_RECIPE_BYTES: usize = 8 * 1024;

/// On-disk filename for a bot's custom rasterized avatar PNG.
pub const AVATAR_PNG_FILENAME: &str = "avatar.png";
/// On-disk filename for a bot's optional layered designer recipe JSON.
pub const AVATAR_RECIPE_FILENAME: &str = "avatar.json";
/// Maximum decoded PNG payload size in bytes (256 KB).
pub const MAX_AVATAR_PNG_BYTES: usize = 256 * 1024;
/// Maximum allowed base64 input length (~350 KB) before decoding.
pub const MAX_AVATAR_BASE64_LEN: usize = 360 * 1024;
/// Maximum allowed PNG width or height in pixels.
pub const MAX_AVATAR_DIMENSION: u32 = 512;

const PNG_MAGIC: [u8; 8] = [0x89, b'P', b'N', b'G', 0x0D, 0x0A, 0x1A, 0x0A];

/// Structured recipe for the built-in Grok-Bot-style layered SVG avatar designer.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BotAvatarRecipe {
    /// Body silhouette key (e.g. `"squircle"`, `"capsule"`, `"hex"`, `"cloud"`, `"dome"`, `"orb"`).
    pub shape: String,
    /// Eye style key (e.g. `"dots"`, `"arcs"`, `"visor"`, `"focused"`, `"wink"`, `"wide"`).
    pub eyes: String,
    /// Mouth / expression key (e.g. `"none"`, `"smile"`, `"flat"`, `"cat"`, `"wave"`, `"oh"`).
    pub mouth: String,
    /// Optional top/side accessory key (e.g. `"none"`, `"antenna"`, `"dual_antenna"`, `"halo"`, `"headphones"`, `"crown"`, `"sprout"`).
    pub accessory: String,
    /// Primary accent color in `#RRGGBB` hex notation.
    pub color: String,
    /// Backdrop finish key (e.g. `"matte"`, `"glow"`, `"gradient"`, `"rim"`).
    pub backdrop: String,
}

impl BotAvatarRecipe {
    /// Validates field lengths and hex color syntax so untrusted payloads stay bounded.
    pub fn validate(&self) -> Result<(), DaemonError> {
        let check_token = |field: &str, val: &str| -> Result<(), DaemonError> {
            if val.is_empty() || val.len() > 32 {
                return Err(DaemonError::InvalidRequest(format!(
                    "avatar recipe '{field}' must be 1..=32 characters"
                )));
            }
            if !val
                .chars()
                .all(|c| c.is_ascii_alphanumeric() || c == '_' || c == '-')
            {
                return Err(DaemonError::InvalidRequest(format!(
                    "avatar recipe '{field}' contains invalid characters"
                )));
            }
            Ok(())
        };

        check_token("shape", &self.shape)?;
        check_token("eyes", &self.eyes)?;
        check_token("mouth", &self.mouth)?;
        check_token("accessory", &self.accessory)?;
        check_token("backdrop", &self.backdrop)?;

        let color_bytes = self.color.as_bytes();
        if color_bytes.len() != 7
            || color_bytes[0] != b'#'
            || !color_bytes[1..].iter().all(u8::is_ascii_hexdigit)
        {
            return Err(DaemonError::InvalidRequest(
                "avatar recipe 'color' must be a #RRGGBB hex string".to_string(),
            ));
        }

        Ok(())
    }
}

/// Returns the path to `bots/<id>/avatar.png` (outside `workspace/`).
#[must_use]
pub fn avatar_png_path(bot_root: &Path) -> PathBuf {
    bot_root.join(AVATAR_PNG_FILENAME)
}

/// Returns the path to `bots/<id>/avatar.json` (outside `workspace/`).
#[must_use]
pub fn avatar_recipe_path(bot_root: &Path) -> PathBuf {
    bot_root.join(AVATAR_RECIPE_FILENAME)
}

/// Computes a short 12-character lowercase SHA-256 version tag for cache busting.
#[must_use]
pub fn avatar_version_tag(png_bytes: &[u8]) -> String {
    let digest = Sha256::digest(png_bytes);
    hex::encode(digest)[..12].to_string()
}

/// Validates that `bytes` is a well-formed static PNG within size and dimension limits.
pub fn validate_avatar_png(bytes: &[u8]) -> Result<(u32, u32), DaemonError> {
    if bytes.is_empty() {
        return Err(DaemonError::InvalidRequest(
            "avatar PNG payload is empty".to_string(),
        ));
    }
    if bytes.len() > MAX_AVATAR_PNG_BYTES {
        return Err(DaemonError::InvalidRequest(format!(
            "avatar PNG exceeds maximum size of {} KB",
            MAX_AVATAR_PNG_BYTES / 1024
        )));
    }
    // Minimal PNG header + IHDR chunk is 8 (magic) + 4 (len) + 4 (type) + 13 (IHDR data) + 4 (CRC) = 33 bytes.
    if bytes.len() < 33 || bytes[..8] != PNG_MAGIC {
        return Err(DaemonError::InvalidRequest(
            "avatar upload must be a valid PNG image".to_string(),
        ));
    }
    let ihdr_len = u32::from_be_bytes([bytes[8], bytes[9], bytes[10], bytes[11]]);
    if ihdr_len != 13 || &bytes[12..16] != b"IHDR" {
        return Err(DaemonError::InvalidRequest(
            "avatar PNG is missing a valid IHDR header".to_string(),
        ));
    }
    let width = u32::from_be_bytes([bytes[16], bytes[17], bytes[18], bytes[19]]);
    let height = u32::from_be_bytes([bytes[20], bytes[21], bytes[22], bytes[23]]);
    if width == 0 || height == 0 || width > MAX_AVATAR_DIMENSION || height > MAX_AVATAR_DIMENSION {
        return Err(DaemonError::InvalidRequest(format!(
            "avatar PNG dimensions ({width}x{height}) must be between 1x1 and {MAX_AVATAR_DIMENSION}x{MAX_AVATAR_DIMENSION}"
        )));
    }

    // Walk every PNG chunk from offset 8 to EOF to reject truncated/malformed payloads
    // and require a valid zero-length IEND terminator at EOF.
    let mut offset: usize = 8;
    let mut saw_iend = false;
    while offset < bytes.len() {
        if bytes.len() - offset < 12 {
            return Err(DaemonError::InvalidRequest(
                "avatar PNG contains a truncated chunk header".to_string(),
            ));
        }
        let chunk_len = u32::from_be_bytes([
            bytes[offset],
            bytes[offset + 1],
            bytes[offset + 2],
            bytes[offset + 3],
        ]) as usize;
        let chunk_type = &bytes[offset + 4..offset + 8];
        if !chunk_type.iter().all(u8::is_ascii_alphabetic) {
            return Err(DaemonError::InvalidRequest(
                "avatar PNG contains an invalid chunk type".to_string(),
            ));
        }
        let next_offset = offset
            .checked_add(12)
            .and_then(|v| v.checked_add(chunk_len))
            .ok_or_else(|| {
                DaemonError::InvalidRequest("avatar PNG chunk length overflow".to_string())
            })?;
        if next_offset > bytes.len() {
            return Err(DaemonError::InvalidRequest(
                "avatar PNG chunk is truncated before EOF".to_string(),
            ));
        }
        if chunk_type == b"IEND" {
            if chunk_len != 0 {
                return Err(DaemonError::InvalidRequest(
                    "avatar PNG IEND chunk must have zero length".to_string(),
                ));
            }
            if next_offset != bytes.len() {
                return Err(DaemonError::InvalidRequest(
                    "avatar PNG contains trailing data after IEND".to_string(),
                ));
            }
            saw_iend = true;
            break;
        }
        offset = next_offset;
    }

    if !saw_iend {
        return Err(DaemonError::InvalidRequest(
            "avatar PNG is missing a terminating IEND chunk".to_string(),
        ));
    }

    Ok((width, height))
}

/// Reads at most `max_bytes` from a regular (non-symlink) file, failing closed if the file
/// is a symlink or exceeds `max_bytes` so planted files or `/dev/zero` symlinks cannot OOM the daemon.
fn read_file_bounded(path: &Path, max_bytes: usize) -> Result<Option<Vec<u8>>, DaemonError> {
    let meta = match fs::symlink_metadata(path) {
        Ok(m) => m,
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(err) => {
            return Err(DaemonError::Internal(format!(
                "failed to stat avatar file: {err}"
            )));
        }
    };
    if meta.file_type().is_symlink() || !meta.is_file() {
        return Err(DaemonError::InvalidRequest(
            "avatar file must be a regular file (symlinks are refused)".to_string(),
        ));
    }
    if meta.len() > max_bytes as u64 {
        return Err(DaemonError::InvalidRequest(format!(
            "avatar file exceeds maximum size of {} bytes",
            max_bytes
        )));
    }
    let file = fs::File::open(path).map_err(|err| {
        DaemonError::Internal(format!("failed to open avatar file: {err}"))
    })?;
    let mut buf = Vec::with_capacity((meta.len() as usize).min(max_bytes));
    file.take((max_bytes as u64).saturating_add(1))
        .read_to_end(&mut buf)
        .map_err(|err| DaemonError::Internal(format!("failed to read avatar file: {err}")))?;
    if buf.len() > max_bytes {
        return Err(DaemonError::InvalidRequest(format!(
            "avatar file exceeds maximum size of {} bytes",
            max_bytes
        )));
    }
    Ok(Some(buf))
}

/// Decodes a standard RFC 4648 base64 string (optionally stripping a `data:image/png;base64,` prefix).
pub fn decode_png_base64(input: &str) -> Result<Vec<u8>, DaemonError> {
    let trimmed = input.trim();
    let b64 = trimmed
        .strip_prefix("data:image/png;base64,")
        .unwrap_or(trimmed);

    if b64.is_empty() {
        return Err(DaemonError::InvalidRequest(
            "png_base64 must not be empty".to_string(),
        ));
    }
    if b64.len() > MAX_AVATAR_BASE64_LEN {
        return Err(DaemonError::InvalidRequest(format!(
            "avatar PNG exceeds maximum size of {} KB",
            MAX_AVATAR_PNG_BYTES / 1024
        )));
    }

    let mut out = Vec::with_capacity((b64.len() / 4) * 3);
    let mut buf: u32 = 0;
    let mut bits: u8 = 0;
    let mut seen_pad = false;

    for &byte in b64.as_bytes() {
        if matches!(byte, b' ' | b'\n' | b'\r' | b'\t') {
            continue;
        }
        if byte == b'=' {
            seen_pad = true;
            continue;
        }
        if seen_pad {
            return Err(DaemonError::InvalidRequest(
                "invalid base64 padding in png_base64".to_string(),
            ));
        }
        let val: u32 = match byte {
            b'A'..=b'Z' => (byte - b'A') as u32,
            b'a'..=b'z' => (byte - b'a' + 26) as u32,
            b'0'..=b'9' => (byte - b'0' + 52) as u32,
            b'+' => 62,
            b'/' => 63,
            _ => {
                return Err(DaemonError::InvalidRequest(
                    "invalid base64 character in png_base64".to_string(),
                ));
            }
        };
        buf = (buf << 6) | val;
        bits += 6;
        if bits >= 8 {
            bits -= 8;
            out.push(((buf >> bits) & 0xFF) as u8);
            if out.len() > MAX_AVATAR_PNG_BYTES {
                return Err(DaemonError::InvalidRequest(format!(
                    "avatar PNG exceeds maximum size of {} KB",
                    MAX_AVATAR_PNG_BYTES / 1024
                )));
            }
        }
    }

    Ok(out)
}

/// Reads `(avatar_version, avatar_recipe)` from a bot's folder if present.
#[must_use]
pub fn read_avatar_metadata(bot_root: &Path) -> (Option<String>, Option<BotAvatarRecipe>) {
    let png_path = avatar_png_path(bot_root);
    let version = read_file_bounded(&png_path, MAX_AVATAR_PNG_BYTES)
        .ok()
        .flatten()
        .filter(|bytes| validate_avatar_png(bytes).is_ok())
        .map(|bytes| avatar_version_tag(&bytes));

    let recipe_path = avatar_recipe_path(bot_root);
    let recipe = read_file_bounded(&recipe_path, MAX_AVATAR_RECIPE_BYTES)
        .ok()
        .flatten()
        .and_then(|bytes| String::from_utf8(bytes).ok())
        .and_then(|raw| serde_json::from_str::<BotAvatarRecipe>(&raw).ok())
        .filter(|r| r.validate().is_ok());

    (version, recipe)
}

/// Reads validated raw PNG bytes for `GET /api/bots/{id}/avatar`.
pub fn read_avatar_png(bot_root: &Path) -> Result<Option<Vec<u8>>, DaemonError> {
    let png_path = avatar_png_path(bot_root);
    match read_file_bounded(&png_path, MAX_AVATAR_PNG_BYTES)? {
        Some(bytes) => {
            validate_avatar_png(&bytes)?;
            Ok(Some(bytes))
        }
        None => Ok(None),
    }
}

/// Atomically writes `avatar.png` (and optional `avatar.json`, removing stale recipe on raw upload).
pub fn write_avatar_atomic(
    bot_root: &Path,
    png_bytes: &[u8],
    recipe: Option<&BotAvatarRecipe>,
) -> Result<String, DaemonError> {
    validate_avatar_png(png_bytes)?;
    if let Some(r) = recipe {
        r.validate()?;
    }

    let png_path = avatar_png_path(bot_root);
    let tmp_png = bot_root.join(format!(
        ".{AVATAR_PNG_FILENAME}.tmp.{}",
        Uuid::new_v4().simple()
    ));
    fs::write(&tmp_png, png_bytes).map_err(|err| {
        DaemonError::Internal(format!("failed to write temporary avatar PNG: {err}"))
    })?;
    fs::rename(&tmp_png, &png_path).map_err(|err| {
        let _ = fs::remove_file(&tmp_png);
        DaemonError::Internal(format!("failed to commit avatar PNG: {err}"))
    })?;

    let recipe_path = avatar_recipe_path(bot_root);
    match recipe {
        Some(r) => {
            let json = serde_json::to_string_pretty(r).map_err(|err| {
                DaemonError::Internal(format!("failed to serialize avatar recipe: {err}"))
            })?;
            let tmp_json = bot_root.join(format!(
                ".{AVATAR_RECIPE_FILENAME}.tmp.{}",
                Uuid::new_v4().simple()
            ));
            fs::write(&tmp_json, json).map_err(|err| {
                DaemonError::Internal(format!("failed to write temporary avatar recipe: {err}"))
            })?;
            fs::rename(&tmp_json, &recipe_path).map_err(|err| {
                let _ = fs::remove_file(&tmp_json);
                DaemonError::Internal(format!("failed to commit avatar recipe: {err}"))
            })?;
        }
        None => {
            let _ = fs::remove_file(&recipe_path);
        }
    }

    Ok(avatar_version_tag(png_bytes))
}

/// Removes custom `avatar.png` and `avatar.json` so the bot reverts to its default mascot.
pub fn delete_avatar(bot_root: &Path) -> Result<(), DaemonError> {
    for path in [avatar_png_path(bot_root), avatar_recipe_path(bot_root)] {
        if let Err(err) = fs::remove_file(&path) {
            if err.kind() != std::io::ErrorKind::NotFound {
                return Err(DaemonError::Internal(format!(
                    "failed to remove avatar file {}: {err}",
                    path.display()
                )));
            }
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_valid_png(width: u32, height: u32) -> Vec<u8> {
        let mut bytes = Vec::new();
        bytes.extend_from_slice(&PNG_MAGIC);
        bytes.extend_from_slice(&13u32.to_be_bytes());
        bytes.extend_from_slice(b"IHDR");
        bytes.extend_from_slice(&width.to_be_bytes());
        bytes.extend_from_slice(&height.to_be_bytes());
        bytes.extend_from_slice(&[8, 6, 0, 0, 0]); // bit depth, color type, etc.
        bytes.extend_from_slice(&[0, 0, 0, 0]); // placeholder CRC
        bytes.extend_from_slice(&0u32.to_be_bytes());
        bytes.extend_from_slice(b"IEND");
        bytes.extend_from_slice(&[0xAE, 0x42, 0x60, 0x82]);
        bytes
    }

    #[test]
    fn validates_png_dimensions_and_rejects_svg_and_oversized() {
        let valid = sample_valid_png(256, 256);
        assert_eq!(validate_avatar_png(&valid).unwrap(), (256, 256));

        let svg = b"<svg xmlns='http://www.w3.org/2000/svg'><script>alert(1)</script></svg>";
        assert!(validate_avatar_png(svg).is_err());

        let too_wide = sample_valid_png(1024, 256);
        assert!(validate_avatar_png(&too_wide).is_err());

        let mut too_large = sample_valid_png(256, 256);
        too_large.resize(MAX_AVATAR_PNG_BYTES + 1, 0);
        assert!(validate_avatar_png(&too_large).is_err());
    }

    #[test]
    fn base64_decoder_handles_data_uri_and_rejects_garbage() {
        // "hello" in base64 = "aGVsbG8="
        assert_eq!(decode_png_base64("aGVsbG8=").unwrap(), b"hello");
        assert_eq!(
            decode_png_base64("data:image/png;base64,aGVsbG8=").unwrap(),
            b"hello"
        );
        assert!(decode_png_base64("!!!not-base64!!!").is_err());
    }

    #[test]
    fn write_read_and_delete_avatar_lifecycle() {
        let dir = tempfile::tempdir().unwrap();
        let png = sample_valid_png(128, 128);
        let recipe = BotAvatarRecipe {
            shape: "hex".to_string(),
            eyes: "visor".to_string(),
            mouth: "flat".to_string(),
            accessory: "headphones".to_string(),
            color: "#f59e0b".to_string(),
            backdrop: "glow".to_string(),
        };

        let ver = write_avatar_atomic(dir.path(), &png, Some(&recipe)).unwrap();
        assert_eq!(ver.len(), 12);

        let (read_ver, read_recipe) = read_avatar_metadata(dir.path());
        assert_eq!(read_ver.as_deref(), Some(ver.as_str()));
        assert_eq!(read_recipe, Some(recipe));
        assert_eq!(read_avatar_png(dir.path()).unwrap().as_deref(), Some(png.as_slice()));

        // Uploading a raw image without recipe clears stale recipe JSON.
        write_avatar_atomic(dir.path(), &png, None).unwrap();
        let (read_ver2, read_recipe2) = read_avatar_metadata(dir.path());
        assert!(read_ver2.is_some());
        assert!(read_recipe2.is_none());

        delete_avatar(dir.path()).unwrap();
        let (read_ver3, read_recipe3) = read_avatar_metadata(dir.path());
        assert!(read_ver3.is_none());
        assert!(read_recipe3.is_none());
        assert!(read_avatar_png(dir.path()).unwrap().is_none());
    }
}
