//! Fail-closed path canonicalization, symlink resolution, and containment checks.

use std::fs;
use std::io::ErrorKind;
use std::path::{Component, Path, PathBuf};

use crate::error::PolicyError;

/// Maximum number of symlink hops allowed before aborting with a traversal error.
const MAX_SYMLINK_DEPTH: usize = 40;

/// Resolves, canonicalizes, and validates `raw` against `allowed_roots` and `bot_folder_root`.
///
/// Security invariants (fail-closed):
/// 1. Rejects empty paths, embedded null bytes, Windows device/UNC prefixes (`\\.\`,
///    `\\?\UNC\`, `//?/`), non-local UNC shares (`\\server\share`, `//server/share`),
///    and Windows Alternate Data Streams.
/// 2. Resolves symlinks (including dangling symlinks and Windows junctions) and
///    normalizes `..` segments before performing any containment check.
/// 3. When `write_access` is `true`, ALWAYS denies any target inside `bot_folder_root`
///    (protecting `SOUL.md`, `bot.toml`, `skills/`, hooks, guardrails, and `memory/`).
/// 4. Verifies the resolved path is contained within at least one canonicalized
///    entry of `allowed_roots` (case-insensitive on Windows).
pub fn resolve_and_check_path(
    raw: &Path,
    allowed_roots: &[PathBuf],
    bot_folder_root: &Path,
    write_access: bool,
) -> Result<PathBuf, PolicyError> {
    validate_raw_path(raw)?;

    if allowed_roots.is_empty() {
        return Err(PolicyError::NoAllowedRoots);
    }

    let resolved = resolve_path_components(raw, 0)?;

    // Canonicalize bot_folder_root and enforce unconditional write protection.
    validate_raw_path(bot_folder_root)?;
    let canonical_bot_root = resolve_path_components(bot_folder_root, 0)?;

    if write_access && path_is_within(&resolved, &canonical_bot_root) {
        // Guardrail files/dirs (`bot.toml`, `SOUL.md`, `skills/`, `memory/`, `hooks/`, etc.)
        // are unconditionally read-only to the bot. Only a dedicated `workspace/` subdirectory
        // inside the bot folder may be written to, and ONLY when explicitly listed in `allowed_roots`.
        let canonical_bot_workspace =
            resolve_path_components(&canonical_bot_root.join("workspace"), 0)?;
        let in_explicit_bot_workspace = path_is_within(&resolved, &canonical_bot_workspace)
            && allowed_roots.iter().any(|root| {
                validate_raw_path(root).is_ok()
                    && resolve_path_components(root, 0)
                        .is_ok_and(|cr| path_is_within(&cr, &canonical_bot_workspace))
            });
        if !in_explicit_bot_workspace {
            return Err(PolicyError::BotFolderWriteDenied {
                path: resolved.display().to_string(),
            });
        }
    }

    // Verify containment in at least one canonicalized allowed root.
    let mut matched = false;
    for root in allowed_roots {
        validate_raw_path(root)?;
        let canonical_root = resolve_path_components(root, 0)?;
        if path_is_within(&resolved, &canonical_root) {
            matched = true;
            break;
        }
    }

    if !matched {
        return Err(PolicyError::PathOutsideAllowedRoots {
            path: resolved.display().to_string(),
        });
    }

    Ok(resolved)
}

/// Validates a raw path before any filesystem access: rejects empty paths, null bytes,
/// device prefixes, UNC shares, and malformed verbatim prefixes.
pub(crate) fn validate_raw_path(raw: &Path) -> Result<(), PolicyError> {
    if raw.as_os_str().is_empty() {
        return Err(PolicyError::EmptyPath);
    }

    if has_null_byte(raw) {
        return Err(PolicyError::NullByteInPath);
    }

    let lossy = raw.to_string_lossy();

    // Reject Windows device namespace prefixes (\\.\ and //./).
    if lossy.starts_with(r"\\.\") || lossy.starts_with("//./") {
        return Err(PolicyError::DisallowedPathPrefix {
            path: lossy.into_owned(),
            reason: "Windows device namespace prefix is forbidden".to_string(),
        });
    }

    // Reject forward-slash extended-length prefix (//?/).
    if lossy.starts_with("//?/") {
        return Err(PolicyError::DisallowedPathPrefix {
            path: lossy.into_owned(),
            reason: "forward-slash extended prefix '//?/' is forbidden".to_string(),
        });
    }

    // Inspect verbatim prefix \\?\: only allow \\?\<DriveLetter>:\ (which std::fs::canonicalize produces on Windows).
    // Reject \\?\UNC\, \\?\Volume{...}, \\?\GLOBALROOT, etc.
    if let Some(after_verbatim) = lossy.strip_prefix(r"\\?\") {
        let upper = after_verbatim.to_ascii_uppercase();
        if upper.starts_with("UNC\\") || upper.starts_with("UNC/") {
            return Err(PolicyError::DisallowedPathPrefix {
                path: lossy.into_owned(),
                reason: "UNC extended prefix '\\\\?\\UNC\\' is forbidden".to_string(),
            });
        }
        let bytes = after_verbatim.as_bytes();
        let is_local_drive = bytes.len() >= 3
            && bytes[0].is_ascii_alphabetic()
            && bytes[1] == b':'
            && (bytes[2] == b'\\' || bytes[2] == b'/');
        if !is_local_drive {
            return Err(PolicyError::DisallowedPathPrefix {
                path: lossy.into_owned(),
                reason: "non-drive verbatim prefix '\\\\?\\' is forbidden".to_string(),
            });
        }
    } else if lossy.starts_with(r"\\") || lossy.starts_with("//") {
        // Non-local UNC share (\\server\share or //server/share).
        return Err(PolicyError::DisallowedPathPrefix {
            path: lossy.into_owned(),
            reason: "UNC network share paths are forbidden".to_string(),
        });
    }

    // Platform-specific prefix & component checks on Windows.
    #[cfg(windows)]
    {
        use std::path::Prefix;
        for comp in raw.components() {
            match comp {
                Component::Prefix(p) => match p.kind() {
                    Prefix::VerbatimUNC(_, _) | Prefix::UNC(_, _) => {
                        return Err(PolicyError::DisallowedPathPrefix {
                            path: lossy.into_owned(),
                            reason: "UNC prefix is forbidden".to_string(),
                        });
                    }
                    Prefix::DeviceNS(_) => {
                        return Err(PolicyError::DisallowedPathPrefix {
                            path: lossy.into_owned(),
                            reason: "Windows device namespace prefix is forbidden".to_string(),
                        });
                    }
                    Prefix::Verbatim(_) => {
                        return Err(PolicyError::DisallowedPathPrefix {
                            path: lossy.into_owned(),
                            reason: "non-disk verbatim prefix is forbidden".to_string(),
                        });
                    }
                    Prefix::VerbatimDisk(_) | Prefix::Disk(_) => {}
                },
                Component::Normal(seg) => {
                    // Reject Windows Alternate Data Streams (e.g. file.txt:hidden).
                    if seg.to_string_lossy().contains(':') {
                        return Err(PolicyError::DisallowedPathPrefix {
                            path: lossy.into_owned(),
                            reason: "colon in path segment (Windows ADS) is forbidden".to_string(),
                        });
                    }
                }
                _ => {}
            }
        }
    }

    Ok(())
}

/// Checks whether a path contains an embedded null byte in its native OS encoding.
fn has_null_byte(path: &Path) -> bool {
    #[cfg(windows)]
    {
        use std::os::windows::ffi::OsStrExt;
        path.as_os_str().encode_wide().any(|u| u == 0)
    }
    #[cfg(unix)]
    {
        use std::os::unix::ffi::OsStrExt;
        path.as_os_str().as_bytes().contains(&0)
    }
    #[cfg(not(any(windows, unix)))]
    {
        path.to_string_lossy().contains('\0')
    }
}

/// Resolves a path component-by-component:
/// - Canonicalizes existing prefixes (resolving symlinks, Windows junctions, 8.3 names).
/// - Follows dangling symlinks via `fs::read_link` (bounded by `MAX_SYMLINK_DEPTH`).
/// - Lexically normalizes remaining nonexistent segments without permitting `..` escape above root.
fn resolve_path_components(path: &Path, depth: usize) -> Result<PathBuf, PolicyError> {
    if depth > MAX_SYMLINK_DEPTH {
        return Err(PolicyError::PathTraversalEscape {
            path: path.display().to_string(),
            reason: "maximum symlink resolution depth exceeded".to_string(),
        });
    }

    let absolute = if path.is_absolute() {
        path.to_path_buf()
    } else {
        let cwd = std::env::current_dir().map_err(|source| PolicyError::CanonicalizationFailed {
            path: path.display().to_string(),
            source,
        })?;
        cwd.join(path)
    };

    let mut cur = PathBuf::new();

    for comp in absolute.components() {
        match comp {
            Component::Prefix(p) => {
                cur.push(p.as_os_str());
            }
            Component::RootDir => {
                cur.push(Component::RootDir.as_os_str());
            }
            Component::CurDir => {}
            Component::ParentDir => {
                // Ensure we never pop past the root/prefix.
                if !has_normal_component(&cur) {
                    return Err(PolicyError::PathTraversalEscape {
                        path: path.display().to_string(),
                        reason: "attempted to traverse above filesystem root".to_string(),
                    });
                }
                cur.pop();
            }
            Component::Normal(seg) => {
                cur.push(seg);
                match fs::symlink_metadata(&cur) {
                    Ok(meta) => {
                        if meta.file_type().is_symlink() {
                            let target = fs::read_link(&cur).map_err(|source| {
                                PolicyError::CanonicalizationFailed {
                                    path: cur.display().to_string(),
                                    source,
                                }
                            })?;
                            validate_raw_path(&target)?;
                            let next = if target.is_absolute() {
                                target
                            } else {
                                let parent = cur.parent().unwrap_or_else(|| Path::new(""));
                                parent.join(target)
                            };
                            cur = resolve_path_components(&next, depth + 1)?;
                        } else {
                            // Exists and is not a symlink (could be a Windows junction or real dir/file).
                            // Canonicalize to resolve junctions, case, and short names.
                            cur = fs::canonicalize(&cur).map_err(|source| {
                                PolicyError::CanonicalizationFailed {
                                    path: cur.display().to_string(),
                                    source,
                                }
                            })?;
                        }
                    }
                    Err(e) if e.kind() == ErrorKind::NotFound => {
                        // Nonexistent tail segment; keep lexically normalized in `cur`.
                    }
                    Err(source) => {
                        return Err(PolicyError::CanonicalizationFailed {
                            path: cur.display().to_string(),
                            source,
                        });
                    }
                }
            }
        }
    }

    Ok(cur)
}

/// Returns `true` if `path` has at least one `Component::Normal` segment that can be popped.
fn has_normal_component(path: &Path) -> bool {
    path.components()
        .any(|c| matches!(c, Component::Normal(_)))
}

/// Checks whether `candidate` is equal to or contained within `root`.
///
/// On Windows, strips the verbatim disk prefix (`\\?\`) and performs case-insensitive
/// component-wise comparison so `C:\Foo` and `c:\foo` match safely without string-prefix bypasses.
pub(crate) fn path_is_within(candidate: &Path, root: &Path) -> bool {
    let norm_candidate = normalize_for_comparison(candidate);
    let norm_root = normalize_for_comparison(root);
    norm_candidate.starts_with(&norm_root)
}

/// Normalizes a resolved path for component-wise containment comparison.
fn normalize_for_comparison(path: &Path) -> PathBuf {
    #[cfg(windows)]
    {
        let s = path.to_string_lossy();
        let stripped = s.strip_prefix(r"\\?\").unwrap_or(&s);
        PathBuf::from(stripped.to_lowercase())
    }
    #[cfg(target_os = "macos")]
    {
        PathBuf::from(path.to_string_lossy().to_lowercase())
    }
    #[cfg(not(any(windows, target_os = "macos")))]
    {
        path.to_path_buf()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::TempDir;

    #[test]
    fn allow_existing_and_nonexistent_paths_inside_allowed_root() {
        let tmp = TempDir::new().unwrap();
        let workspace = tmp.path().join("workspace");
        let bot_dir = tmp.path().join("bot");
        fs::create_dir_all(workspace.join("src")).unwrap();
        fs::create_dir_all(&bot_dir).unwrap();
        let existing_file = workspace.join("src").join("main.rs");
        fs::write(&existing_file, "fn main() {}").unwrap();

        let allowed = vec![workspace.clone()];

        // Existing file read & write
        let r1 = resolve_and_check_path(&existing_file, &allowed, &bot_dir, false).unwrap();
        assert!(path_is_within(&r1, &fs::canonicalize(&workspace).unwrap()));

        let r2 = resolve_and_check_path(&existing_file, &allowed, &bot_dir, true).unwrap();
        assert_eq!(r1, r2);

        // Nonexistent nested file write
        let new_file = workspace.join("src").join("new_mod").join("lib.rs");
        let r3 = resolve_and_check_path(&new_file, &allowed, &bot_dir, true).unwrap();
        assert!(path_is_within(&r3, &fs::canonicalize(&workspace).unwrap()));
        assert!(r3.ends_with(Path::new("new_mod").join("lib.rs")));
    }

    #[test]
    fn reject_null_byte_in_path() {
        let tmp = TempDir::new().unwrap();
        let bad = PathBuf::from(format!("{}\0evil.txt", tmp.path().display()));
        let err = resolve_and_check_path(&bad, &[tmp.path().to_path_buf()], tmp.path(), false)
            .unwrap_err();
        assert!(matches!(err, PolicyError::NullByteInPath));
    }

    #[test]
    fn reject_windows_device_and_unc_prefixes() {
        let tmp = TempDir::new().unwrap();
        let allowed = vec![tmp.path().to_path_buf()];
        let bot_dir = tmp.path().join("bot");
        fs::create_dir_all(&bot_dir).unwrap();

        let forbidden = [
            r"\\.\PhysicalDrive0",
            r"\\.\pipe\docker_engine",
            "//./PhysicalDrive0",
            r"\\?\UNC\server\share\file.txt",
            r"\\?\unc\server\share\file.txt",
            "//?/C:/Windows/System32",
            r"\\fileserver\share\secret.txt",
            "//fileserver/share/secret.txt",
            r"\\?\GLOBALROOT\Device\HarddiskVolume1",
        ];

        for raw in forbidden {
            let err =
                resolve_and_check_path(Path::new(raw), &allowed, &bot_dir, false).unwrap_err();
            assert!(
                matches!(err, PolicyError::DisallowedPathPrefix { .. }),
                "expected DisallowedPathPrefix for '{raw}', got {err:?}"
            );
        }
    }

    #[test]
    fn reject_dot_dot_traversal_escape() {
        let tmp = TempDir::new().unwrap();
        let workspace = tmp.path().join("workspace");
        let outside = tmp.path().join("outside");
        let bot_dir = tmp.path().join("bot");
        fs::create_dir_all(workspace.join("sub")).unwrap();
        fs::create_dir_all(&outside).unwrap();
        fs::create_dir_all(&bot_dir).unwrap();
        fs::write(outside.join("secret.txt"), "top secret").unwrap();

        let allowed = vec![workspace.clone()];

        // Existing traversal escape
        let escape1 = workspace.join("sub").join("..").join("..").join("outside").join("secret.txt");
        let err1 = resolve_and_check_path(&escape1, &allowed, &bot_dir, false).unwrap_err();
        assert!(matches!(err1, PolicyError::PathOutsideAllowedRoots { .. }));

        // Nonexistent intermediate dir + traversal escape
        let escape2 = workspace
            .join("nonexistent")
            .join("..")
            .join("..")
            .join("outside")
            .join("new.txt");
        let err2 = resolve_and_check_path(&escape2, &allowed, &bot_dir, true).unwrap_err();
        assert!(matches!(err2, PolicyError::PathOutsideAllowedRoots { .. }));
    }

    #[test]
    fn deny_all_writes_inside_bot_folder_even_if_in_allowed_roots() {
        let tmp = TempDir::new().unwrap();
        let bot_dir = tmp.path().join("bot");
        fs::create_dir_all(bot_dir.join("skills")).unwrap();
        fs::create_dir_all(bot_dir.join("memory")).unwrap();
        fs::write(bot_dir.join("SOUL.md"), "# Soul").unwrap();
        fs::write(bot_dir.join("bot.toml"), "# Config").unwrap();
        fs::write(bot_dir.join("skills").join("rust.md"), "# Skill").unwrap();

        // Even if allowed_roots mistakenly includes the parent of bot_dir!
        let allowed = vec![tmp.path().to_path_buf()];

        let protected_targets = [
            bot_dir.join("SOUL.md"),
            bot_dir.join("bot.toml"),
            bot_dir.join("skills").join("rust.md"),
            bot_dir.join("skills").join("new_skill.md"),
            bot_dir.join("memory").join("notes.json"),
            bot_dir.join("hooks").join("pre.sh"),
        ];

        for target in &protected_targets {
            let err = resolve_and_check_path(target, &allowed, &bot_dir, true).unwrap_err();
            assert!(
                matches!(err, PolicyError::BotFolderWriteDenied { .. }),
                "expected BotFolderWriteDenied for '{}', got {err:?}",
                target.display()
            );
        }

        // Read access to SOUL.md when allowed is permitted
        assert!(resolve_and_check_path(&bot_dir.join("SOUL.md"), &allowed, &bot_dir, false).is_ok());
    }

    #[test]
    fn reject_empty_allowed_roots_fail_closed() {
        let tmp = TempDir::new().unwrap();
        let bot_dir = tmp.path().join("bot");
        fs::create_dir_all(&bot_dir).unwrap();
        let err = resolve_and_check_path(tmp.path(), &[], &bot_dir, false).unwrap_err();
        assert!(matches!(err, PolicyError::NoAllowedRoots));
    }

    #[test]
    fn sibling_prefix_name_does_not_bypass_containment() {
        let tmp = TempDir::new().unwrap();
        let workspace = tmp.path().join("work");
        let sibling = tmp.path().join("work_evil");
        let bot_dir = tmp.path().join("bot");
        fs::create_dir_all(&workspace).unwrap();
        fs::create_dir_all(&sibling).unwrap();
        fs::create_dir_all(&bot_dir).unwrap();

        let target = sibling.join("payload.txt");
        let err = resolve_and_check_path(&target, &[workspace], &bot_dir, true).unwrap_err();
        assert!(matches!(err, PolicyError::PathOutsideAllowedRoots { .. }));
    }

    #[cfg(windows)]
    #[test]
    fn windows_case_insensitive_containment_matches() {
        let tmp = TempDir::new().unwrap();
        let workspace = tmp.path().join("WorkspaceDir");
        let bot_dir = tmp.path().join("BotDir");
        fs::create_dir_all(&workspace).unwrap();
        fs::create_dir_all(&bot_dir).unwrap();

        let file = workspace.join("Hello.txt");
        fs::write(&file, "hi").unwrap();

        // Pass lowercase allowed_root while file has mixed case
        let lower_root = PathBuf::from(workspace.to_string_lossy().to_lowercase());
        let res = resolve_and_check_path(&file, &[lower_root], &bot_dir, true);
        assert!(res.is_ok(), "expected case-insensitive match on Windows, got {res:?}");
    }

    #[test]
    fn symlink_escape_is_blocked() {
        let tmp = TempDir::new().unwrap();
        let workspace = tmp.path().join("workspace");
        let outside = tmp.path().join("outside");
        let bot_dir = tmp.path().join("bot");
        fs::create_dir_all(&workspace).unwrap();
        fs::create_dir_all(&outside).unwrap();
        fs::create_dir_all(&bot_dir).unwrap();
        let secret = outside.join("secret.txt");
        fs::write(&secret, "secret").unwrap();

        let link_path = workspace.join("escape_link");

        // Create a symlink (or directory junction on Windows if symlink privilege is absent).
        #[cfg(unix)]
        let created = std::os::unix::fs::symlink(&outside, &link_path).is_ok();

        #[cfg(windows)]
        let created = {
            if std::os::windows::fs::symlink_dir(&outside, &link_path).is_ok() {
                true
            } else {
                // Fallback to NTFS directory junction (requires no elevated privileges on Windows).
                std::process::Command::new("cmd")
                    .args([
                        "/C",
                        "mklink",
                        "/J",
                        &link_path.to_string_lossy(),
                        &outside.to_string_lossy(),
                    ])
                    .output()
                    .map(|o| o.status.success())
                    .unwrap_or(false)
            }
        };

        assert!(created, "failed to create symlink or junction for escape test");

        // Attempt to read existing file through symlink/junction -> MUST fail
        let target_existing = link_path.join("secret.txt");
        let err = resolve_and_check_path(
            &target_existing,
            std::slice::from_ref(&workspace),
            &bot_dir,
            false,
        )
        .unwrap_err();
        assert!(
            matches!(err, PolicyError::PathOutsideAllowedRoots { .. }),
            "expected PathOutsideAllowedRoots for symlink escape, got {err:?}"
        );

        // Attempt to write nonexistent file through symlink/junction -> MUST fail
        let target_new = link_path.join("pwned.txt");
        let err2 = resolve_and_check_path(&target_new, &[workspace], &bot_dir, true).unwrap_err();
        assert!(
            matches!(err2, PolicyError::PathOutsideAllowedRoots { .. }),
            "expected PathOutsideAllowedRoots for symlink write escape, got {err2:?}"
        );
    }
}
