//! Content-addressed workspace snapshots and fail-closed one-click rollback.
//!
//! Snapshots are stored under `<bot_dir>/snapshots/`:
//! - `blobs/<sha256>` stores deduplicated raw file bytes.
//! - `manifests/<snapshot_id>.json` stores [`WorkspaceSnapshotManifest`].
//!
//! Security invariants:
//! - Snapshot creation uses `fs::symlink_metadata` and skips symlinks so it can never
//!   follow a symlink outside the workspace.
//! - Rollback validates `snapshot_id` (no path traversal), verifies every manifest path
//!   stays strictly inside canonical `workspace_dir` with no symlink traversal, and
//!   verifies every blob's SHA-256 digest and byte length BEFORE modifying any file in
//!   `workspace_dir` (fail-closed).
//! - Retention is capped at [`MAX_SNAPSHOTS_PER_BOT`] newest manifests per bot.

use std::collections::{BTreeMap, HashSet};
use std::fs;
use std::path::{Component, Path, PathBuf};

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use uuid::Uuid;

use crate::error::DaemonError;

/// Maximum number of retained workspace snapshot manifests per bot.
pub const MAX_SNAPSHOTS_PER_BOT: usize = 25;

/// Maximum size of a single regular file captured in a workspace snapshot (16 MiB).
/// Larger files are skipped with a note in [`WorkspaceSnapshotManifest::skipped_files`].
pub const MAX_SNAPSHOT_FILE_BYTES: u64 = 16 * 1024 * 1024;

/// Metadata for a single file captured in a [`WorkspaceSnapshotManifest`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SnapshotFileEntry {
    /// Lowercase hex-encoded SHA-256 digest of the file's raw bytes.
    pub sha256: String,
    /// File length in bytes.
    pub bytes: u64,
}

/// Complete manifest for a content-addressed workspace snapshot.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WorkspaceSnapshotManifest {
    /// Unique snapshot identifier (UUID v4).
    pub id: String,
    /// UTC timestamp when the snapshot was created.
    pub created_at: DateTime<Utc>,
    /// Trigger that initiated the snapshot (e.g., `"file_write"`, `"file_edit"`, `"shell"`, `"overnight"`, `"manual"`).
    pub trigger: String,
    /// Number of regular files captured in this snapshot.
    pub file_count: usize,
    /// Total uncompressed bytes across all captured files.
    pub total_bytes: u64,
    /// Relative forward-slash workspace paths mapped to their content-addressed blob metadata.
    pub files: BTreeMap<String, SnapshotFileEntry>,
    /// Notes describing files skipped during capture (e.g., oversized files).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub skipped_files: Vec<String>,
}

/// Lightweight summary of a workspace snapshot returned by listing and creation APIs.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WorkspaceSnapshotSummary {
    /// Unique snapshot identifier (UUID v4).
    pub id: String,
    /// UTC timestamp when the snapshot was created.
    pub created_at: DateTime<Utc>,
    /// Trigger that initiated the snapshot.
    pub trigger: String,
    /// Number of regular files captured in this snapshot.
    pub file_count: usize,
    /// Total uncompressed bytes across all captured files.
    pub total_bytes: u64,
}

impl From<&WorkspaceSnapshotManifest> for WorkspaceSnapshotSummary {
    fn from(manifest: &WorkspaceSnapshotManifest) -> Self {
        Self {
            id: manifest.id.clone(),
            created_at: manifest.created_at,
            trigger: manifest.trigger.clone(),
            file_count: manifest.file_count,
            total_bytes: manifest.total_bytes,
        }
    }
}

/// Outcome of rolling back a workspace to a captured snapshot.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RollbackResult {
    /// Identifier of the snapshot that was restored.
    pub snapshot_id: String,
    /// Number of files restored from the snapshot manifest.
    pub restored_files: usize,
    /// Number of post-snapshot files removed from the workspace.
    pub removed_files: usize,
}

/// Content-addressed workspace snapshot store rooted at `<bot_dir>/snapshots/`.
#[derive(Debug, Clone)]
pub struct WorkspaceSnapshotStore {
    blobs_dir: PathBuf,
    manifests_dir: PathBuf,
}

impl WorkspaceSnapshotStore {
    /// Creates a [`WorkspaceSnapshotStore`] rooted at `<bot_dir>/snapshots/`.
    #[must_use]
    pub fn new(bot_dir: impl AsRef<Path>) -> Self {
        let root = bot_dir.as_ref().join("snapshots");
        Self {
            blobs_dir: root.join("blobs"),
            manifests_dir: root.join("manifests"),
        }
    }

    /// Captures a content-addressed snapshot of all regular files in `workspace_dir`.
    ///
    /// Symlinks are skipped without ever being followed. Oldest manifests beyond
    /// [`MAX_SNAPSHOTS_PER_BOT`] are pruned automatically along with unreferenced blobs.
    pub fn create_snapshot(
        &self,
        workspace_dir: &Path,
        trigger: impl Into<String>,
    ) -> Result<WorkspaceSnapshotSummary, DaemonError> {
        if !workspace_dir.exists() {
            fs::create_dir_all(workspace_dir)?;
        } else if !workspace_dir.is_dir() {
            return Err(DaemonError::InvalidRequest(format!(
                "workspace path '{}' is not a directory",
                workspace_dir.display()
            )));
        }

        fs::create_dir_all(&self.blobs_dir)?;
        fs::create_dir_all(&self.manifests_dir)?;

        let canonical_ws = fs::canonicalize(workspace_dir)?;
        let mut files = BTreeMap::new();
        let mut total_bytes = 0u64;
        let mut skipped_files = Vec::new();

        self.walk_and_capture(
            &canonical_ws,
            "",
            &mut files,
            &mut total_bytes,
            &mut skipped_files,
        )?;

        let id = Uuid::new_v4().to_string();
        let created_at = Utc::now();
        let trigger = trigger.into();
        let manifest = WorkspaceSnapshotManifest {
            id: id.clone(),
            created_at,
            trigger: trigger.clone(),
            file_count: files.len(),
            total_bytes,
            files,
            skipped_files,
        };

        let manifest_path = self.manifests_dir.join(format!("{id}.json"));
        let serialized = serde_json::to_string_pretty(&manifest)?;
        write_file_atomic(&manifest_path, serialized.as_bytes())?;

        self.prune_old_snapshots()?;

        Ok(WorkspaceSnapshotSummary::from(&manifest))
    }

    /// Lists all retained workspace snapshots ordered newest-first.
    pub fn list_snapshots(&self) -> Result<Vec<WorkspaceSnapshotSummary>, DaemonError> {
        let manifests = self.load_all_manifests()?;
        Ok(manifests
            .iter()
            .map(WorkspaceSnapshotSummary::from)
            .collect())
    }

    /// Rolls back `workspace_dir` byte-for-byte to the snapshot identified by `snapshot_id`.
    ///
    /// Fail-closed pre-flight checks run BEFORE any file in `workspace_dir` is modified:
    /// 1. Validates `snapshot_id` contains no traversal characters.
    /// 2. Validates every relative path in the manifest stays strictly inside canonical `workspace_dir`.
    /// 3. Verifies every blob exists and its SHA-256 digest and byte length match the manifest.
    pub fn rollback(
        &self,
        workspace_dir: &Path,
        snapshot_id: &str,
    ) -> Result<RollbackResult, DaemonError> {
        validate_snapshot_id(snapshot_id)?;

        let manifest_path = self.manifests_dir.join(format!("{snapshot_id}.json"));
        if !manifest_path.is_file() {
            return Err(DaemonError::SnapshotNotFound(snapshot_id.to_string()));
        }

        let raw_manifest = fs::read_to_string(&manifest_path)?;
        let manifest: WorkspaceSnapshotManifest = serde_json::from_str(&raw_manifest)
            .map_err(|e| DaemonError::InvalidRequest(format!("corrupted snapshot manifest: {e}")))?;

        if !workspace_dir.exists() {
            fs::create_dir_all(workspace_dir)?;
        } else if !workspace_dir.is_dir() {
            return Err(DaemonError::InvalidRequest(format!(
                "workspace path '{}' is not a directory",
                workspace_dir.display()
            )));
        }
        let canonical_ws = fs::canonicalize(workspace_dir)?;

        // Phase 1: Fail-closed verification of all paths and blobs BEFORE modifying anything.
        let mut restore_plan: Vec<(String, PathBuf, Vec<u8>)> =
            Vec::with_capacity(manifest.files.len());
        let mut manifest_paths: HashSet<String> = HashSet::with_capacity(manifest.files.len());

        for (rel_path, entry) in &manifest.files {
            let target_path = validate_and_resolve_manifest_path(&canonical_ws, rel_path)?;
            validate_sha256_hex(&entry.sha256)?;

            let blob_path = self.blobs_dir.join(&entry.sha256);
            if !blob_path.is_file() {
                return Err(DaemonError::Internal(format!(
                    "missing snapshot blob '{}' for file '{rel_path}'",
                    entry.sha256
                )));
            }
            let bytes = fs::read(&blob_path)?;
            let actual_sha = compute_sha256_hex(&bytes);
            if actual_sha != entry.sha256 || bytes.len() as u64 != entry.bytes {
                return Err(DaemonError::Internal(format!(
                    "snapshot blob integrity check failed for '{rel_path}': expected {} ({} bytes), found {} ({} bytes)",
                    entry.sha256,
                    entry.bytes,
                    actual_sha,
                    bytes.len()
                )));
            }

            manifest_paths.insert(rel_path.clone());
            restore_plan.push((rel_path.clone(), target_path, bytes));
        }

        // Phase 2: Remove post-snapshot regular files not present in the manifest.
        let mut existing_files = Vec::new();
        collect_workspace_regular_files(&canonical_ws, "", &mut existing_files)?;

        let mut removed_files = 0usize;
        for (rel_path, abs_path) in existing_files {
            if !manifest_paths.contains(&rel_path) {
                fs::remove_file(&abs_path)?;
                removed_files += 1;
            }
        }

        // Phase 3: Restore every manifest file byte-for-byte.
        let mut restored_files = 0usize;
        for (_rel_path, target_path, bytes) in restore_plan {
            if let Some(parent) = target_path.parent() {
                if !parent.as_os_str().is_empty() {
                    fs::create_dir_all(parent)?;
                }
            }
            write_file_atomic(&target_path, &bytes)?;
            restored_files += 1;
        }

        // Phase 4: Prune any empty leftover subdirectories (never removing `canonical_ws` itself).
        prune_empty_subdirs(&canonical_ws, false)?;

        Ok(RollbackResult {
            snapshot_id: snapshot_id.to_string(),
            restored_files,
            removed_files,
        })
    }

    fn walk_and_capture(
        &self,
        dir: &Path,
        rel_prefix: &str,
        files: &mut BTreeMap<String, SnapshotFileEntry>,
        total_bytes: &mut u64,
        skipped_files: &mut Vec<String>,
    ) -> Result<(), DaemonError> {
        let mut entries: Vec<fs::DirEntry> = Vec::new();
        for entry_res in fs::read_dir(dir)? {
            entries.push(entry_res?);
        }
        entries.sort_by_key(|e| e.file_name());

        for entry in entries {
            let entry_path = entry.path();
            // Always use `symlink_metadata` so symlinks are NEVER followed.
            let meta = fs::symlink_metadata(&entry_path)?;
            if meta.file_type().is_symlink() {
                continue;
            }

            let Some(name_str) = entry.file_name().to_str().map(str::to_string) else {
                continue;
            };
            let rel_path = if rel_prefix.is_empty() {
                name_str
            } else {
                format!("{rel_prefix}/{name_str}")
            };

            if meta.is_dir() {
                self.walk_and_capture(&entry_path, &rel_path, files, total_bytes, skipped_files)?;
            } else if meta.is_file() {
                if meta.len() > MAX_SNAPSHOT_FILE_BYTES {
                    skipped_files.push(format!(
                        "{rel_path} (skipped: {} bytes exceeds {MAX_SNAPSHOT_FILE_BYTES} byte snapshot limit)",
                        meta.len()
                    ));
                    continue;
                }
                let bytes = fs::read(&entry_path)?;
                let byte_len = bytes.len() as u64;
                let sha256 = compute_sha256_hex(&bytes);

                let blob_path = self.blobs_dir.join(&sha256);
                write_blob_verified(&blob_path, &sha256, &bytes)?;

                *total_bytes = total_bytes.saturating_add(byte_len);
                files.insert(
                    rel_path,
                    SnapshotFileEntry {
                        sha256,
                        bytes: byte_len,
                    },
                );
            }
        }

        Ok(())
    }

    fn load_all_manifests(&self) -> Result<Vec<WorkspaceSnapshotManifest>, DaemonError> {
        if !self.manifests_dir.is_dir() {
            return Ok(Vec::new());
        }

        let mut manifests = Vec::new();
        for entry_res in fs::read_dir(&self.manifests_dir)? {
            let entry = entry_res?;
            let path = entry.path();
            let meta = fs::symlink_metadata(&path)?;
            if meta.file_type().is_symlink() || !meta.is_file() {
                continue;
            }
            let is_json = path
                .extension()
                .and_then(|e| e.to_str())
                .is_some_and(|e| e.eq_ignore_ascii_case("json"));
            if !is_json {
                continue;
            }
            let content = fs::read_to_string(&path)?;
            if let Ok(manifest) = serde_json::from_str::<WorkspaceSnapshotManifest>(&content) {
                manifests.push(manifest);
            }
        }

        // Newest-first ordering with deterministic ID tie-breaker.
        manifests.sort_by(|a, b| b.created_at.cmp(&a.created_at).then_with(|| b.id.cmp(&a.id)));
        Ok(manifests)
    }

    fn prune_old_snapshots(&self) -> Result<(), DaemonError> {
        let manifests = self.load_all_manifests()?;
        if manifests.len() <= MAX_SNAPSHOTS_PER_BOT {
            return Ok(());
        }

        let (keep, remove) = manifests.split_at(MAX_SNAPSHOTS_PER_BOT);
        for old in remove {
            let path = self.manifests_dir.join(format!("{}.json", old.id));
            if path.is_file() {
                let _ = fs::remove_file(path);
            }
        }

        // Garbage-collect blobs no longer referenced by any retained manifest.
        let mut live_blobs: HashSet<&str> = HashSet::new();
        for m in keep {
            for entry in m.files.values() {
                live_blobs.insert(entry.sha256.as_str());
            }
        }

        if self.blobs_dir.is_dir() {
            for entry_res in fs::read_dir(&self.blobs_dir)? {
                let entry = entry_res?;
                let path = entry.path();
                if let Some(name) = entry.file_name().to_str() {
                    if !live_blobs.contains(name) && path.is_file() {
                        let _ = fs::remove_file(path);
                    }
                }
            }
        }

        Ok(())
    }
}

/// Writes `bytes` to `target` atomically via a same-directory temp file + `sync_all()` +
/// `rename()`, syncing the parent directory on Unix for power-loss durability.
fn write_file_atomic(target: &Path, bytes: &[u8]) -> Result<(), DaemonError> {
    use std::io::Write;
    let parent = target.parent().unwrap_or_else(|| Path::new("."));
    let file_name = target
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("snapshot");
    let tmp_path = parent.join(format!(".{file_name}.tmp-{}", Uuid::new_v4()));

    let write_res = (|| -> std::io::Result<()> {
        let mut f = fs::File::create(&tmp_path)?;
        f.write_all(bytes)?;
        f.sync_all()?;
        drop(f);
        fs::rename(&tmp_path, target)?;
        Ok(())
    })();

    if let Err(err) = write_res {
        let _ = fs::remove_file(&tmp_path);
        return Err(DaemonError::Io(err));
    }

    #[cfg(unix)]
    if let Ok(dir) = fs::File::open(parent) {
        let _ = dir.sync_all();
    }

    Ok(())
}

/// Checks whether an existing content-addressed blob has the expected length and SHA-256 digest.
fn blob_matches(blob_path: &Path, expected_sha256: &str, expected_len: u64) -> bool {
    let Ok(meta) = fs::symlink_metadata(blob_path) else {
        return false;
    };
    if !meta.is_file() || meta.len() != expected_len {
        return false;
    }
    let Ok(existing) = fs::read(blob_path) else {
        return false;
    };
    compute_sha256_hex(&existing) == expected_sha256
}

/// Stores a content-addressed blob atomically. If a blob already exists at `blob_path`, verifies
/// its size and SHA-256 digest before trusting it, repairing corrupt/truncated blobs and handling
/// Windows rename-over-existing-destination errors safely.
fn write_blob_verified(
    blob_path: &Path,
    expected_sha256: &str,
    bytes: &[u8],
) -> Result<(), DaemonError> {
    let expected_len = bytes.len() as u64;
    if blob_path.exists() {
        if blob_matches(blob_path, expected_sha256, expected_len) {
            return Ok(());
        }
        // Corrupt or truncated blob on disk: remove so rename succeeds on Windows too.
        let _ = fs::remove_file(blob_path);
    }

    match write_file_atomic(blob_path, bytes) {
        Ok(()) => Ok(()),
        Err(err) => {
            if blob_path.exists() && blob_matches(blob_path, expected_sha256, expected_len) {
                Ok(())
            } else {
                Err(err)
            }
        }
    }
}

/// Validates a snapshot ID against traversal or unsafe characters.
pub fn validate_snapshot_id(snapshot_id: &str) -> Result<(), DaemonError> {
    if snapshot_id.is_empty() || snapshot_id.len() > 64 {
        return Err(DaemonError::InvalidRequest(
            "snapshot_id must be 1..=64 ASCII alphanumeric/'-'/'_' characters".to_string(),
        ));
    }
    if !snapshot_id
        .chars()
        .all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_')
    {
        return Err(DaemonError::InvalidRequest(format!(
            "invalid snapshot_id '{snapshot_id}': contains forbidden characters"
        )));
    }
    Ok(())
}

/// Validates a manifest relative path and resolves it strictly inside `canonical_ws`.
fn validate_and_resolve_manifest_path(
    canonical_ws: &Path,
    rel_path: &str,
) -> Result<PathBuf, DaemonError> {
    if rel_path.is_empty()
        || rel_path.starts_with('/')
        || rel_path.starts_with('\\')
        || rel_path.contains('\\')
        || rel_path.contains('\0')
    {
        return Err(DaemonError::InvalidRequest(format!(
            "invalid snapshot manifest path '{rel_path}': must be a relative forward-slash path"
        )));
    }

    let path = Path::new(rel_path);
    let mut resolved = canonical_ws.to_path_buf();
    let mut component_count = 0usize;

    for comp in path.components() {
        match comp {
            Component::Normal(part) => {
                let part_str = part.to_string_lossy();
                if part_str.contains(':') {
                    return Err(DaemonError::InvalidRequest(format!(
                        "invalid snapshot manifest path '{rel_path}': drive/stream prefix forbidden"
                    )));
                }
                resolved.push(part);
                component_count += 1;

                // Fail closed if any existing intermediate or target path is a symlink.
                if let Ok(meta) = fs::symlink_metadata(&resolved) {
                    if meta.file_type().is_symlink() {
                        return Err(DaemonError::InvalidRequest(format!(
                            "rollback refused: workspace path '{rel_path}' traverses a symlink"
                        )));
                    }
                }
            }
            Component::ParentDir | Component::RootDir | Component::Prefix(_) | Component::CurDir => {
                return Err(DaemonError::InvalidRequest(format!(
                    "invalid snapshot manifest path '{rel_path}': path traversal or non-relative component forbidden"
                )));
            }
        }
    }

    if component_count == 0 || !resolved.starts_with(canonical_ws) {
        return Err(DaemonError::InvalidRequest(format!(
            "invalid snapshot manifest path '{rel_path}': escapes workspace root"
        )));
    }

    Ok(resolved)
}

fn validate_sha256_hex(sha: &str) -> Result<(), DaemonError> {
    if sha.len() != 64 || !sha.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err(DaemonError::InvalidRequest(format!(
            "invalid SHA-256 digest in snapshot manifest: '{sha}'"
        )));
    }
    Ok(())
}

fn compute_sha256_hex(bytes: &[u8]) -> String {
    let mut hasher = Sha256::new();
    hasher.update(bytes);
    hex::encode(hasher.finalize())
}

fn collect_workspace_regular_files(
    dir: &Path,
    rel_prefix: &str,
    out: &mut Vec<(String, PathBuf)>,
) -> Result<(), DaemonError> {
    for entry_res in fs::read_dir(dir)? {
        let entry = entry_res?;
        let entry_path = entry.path();
        let meta = fs::symlink_metadata(&entry_path)?;
        if meta.file_type().is_symlink() {
            continue;
        }
        let Some(name_str) = entry.file_name().to_str().map(str::to_string) else {
            continue;
        };
        let rel_path = if rel_prefix.is_empty() {
            name_str
        } else {
            format!("{rel_prefix}/{name_str}")
        };
        if meta.is_dir() {
            collect_workspace_regular_files(&entry_path, &rel_path, out)?;
        } else if meta.is_file() {
            out.push((rel_path, entry_path));
        }
    }
    Ok(())
}

fn prune_empty_subdirs(dir: &Path, remove_self_if_empty: bool) -> Result<bool, DaemonError> {
    let mut is_empty = true;
    for entry_res in fs::read_dir(dir)? {
        let entry = entry_res?;
        let path = entry.path();
        let meta = fs::symlink_metadata(&path)?;
        if meta.file_type().is_symlink() {
            is_empty = false;
            continue;
        }
        if meta.is_dir() {
            let child_removed = prune_empty_subdirs(&path, true)?;
            if !child_removed {
                is_empty = false;
            }
        } else {
            is_empty = false;
        }
    }
    if is_empty && remove_self_if_empty {
        fs::remove_dir(dir)?;
        return Ok(true);
    }
    Ok(false)
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::TempDir;

    #[test]
    fn create_snapshot_modify_and_rollback_restores_byte_for_byte() {
        let tmp = TempDir::new().unwrap();
        let bot_dir = tmp.path().join("bot");
        let ws = bot_dir.join("workspace");
        fs::create_dir_all(ws.join("src")).unwrap();

        let main_rs = ws.join("src").join("main.rs");
        let keep_txt = ws.join("keep.txt");
        let binary_dat = ws.join("data.bin");
        fs::write(&main_rs, "fn main() { println!(\"v1\"); }\n").unwrap();
        fs::write(&keep_txt, "original content").unwrap();
        fs::write(&binary_dat, [0u8, 1, 2, 255, 42, 13, 10]).unwrap();

        let store = WorkspaceSnapshotStore::new(&bot_dir);
        let snap = store.create_snapshot(&ws, "file_write").unwrap();
        assert_eq!(snap.trigger, "file_write");
        assert_eq!(snap.file_count, 3);
        assert!(snap.total_bytes > 0);

        // Mutate workspace: edit a file, delete a file, add a new file in a new subdir.
        fs::write(&main_rs, "fn main() { panic!(\"corrupted\"); }\n").unwrap();
        fs::remove_file(&keep_txt).unwrap();
        fs::create_dir_all(ws.join("extra").join("nested")).unwrap();
        let post_snap_file = ws.join("extra").join("nested").join("new.txt");
        fs::write(&post_snap_file, "should be removed").unwrap();

        // Rollback
        let res = store.rollback(&ws, &snap.id).unwrap();
        assert_eq!(res.snapshot_id, snap.id);
        assert_eq!(res.restored_files, 3);
        assert_eq!(res.removed_files, 1);

        // Verify byte-for-byte restoration and cleanup of post-snapshot file & empty subdirs.
        assert_eq!(
            fs::read_to_string(&main_rs).unwrap(),
            "fn main() { println!(\"v1\"); }\n"
        );
        assert_eq!(fs::read_to_string(&keep_txt).unwrap(), "original content");
        assert_eq!(fs::read(&binary_dat).unwrap(), vec![0u8, 1, 2, 255, 42, 13, 10]);
        assert!(!post_snap_file.exists());
        assert!(!ws.join("extra").exists());
    }

    #[test]
    fn rollback_rejects_path_traversal_in_manifest_fail_closed() {
        let tmp = TempDir::new().unwrap();
        let bot_dir = tmp.path().join("bot");
        let ws = bot_dir.join("workspace");
        fs::create_dir_all(&ws).unwrap();
        let untouched = ws.join("safe.txt");
        fs::write(&untouched, "safe").unwrap();

        let store = WorkspaceSnapshotStore::new(&bot_dir);
        fs::create_dir_all(&store.blobs_dir).unwrap();
        fs::create_dir_all(&store.manifests_dir).unwrap();

        let payload = b"evil";
        let sha = compute_sha256_hex(payload);
        fs::write(store.blobs_dir.join(&sha), payload).unwrap();

        for bad_path in [
            "../outside.txt",
            "/etc/passwd",
            "sub/../../escape.txt",
            "sub\\backslash.txt",
            "C:evil.txt",
        ] {
            let mut files = BTreeMap::new();
            files.insert(
                bad_path.to_string(),
                SnapshotFileEntry {
                    sha256: sha.clone(),
                    bytes: payload.len() as u64,
                },
            );
            let bad_manifest = WorkspaceSnapshotManifest {
                id: "malicious-snap".to_string(),
                created_at: Utc::now(),
                trigger: "manual".to_string(),
                file_count: 1,
                total_bytes: payload.len() as u64,
                files,
                skipped_files: Vec::new(),
            };
            fs::write(
                store.manifests_dir.join("malicious-snap.json"),
                serde_json::to_string_pretty(&bad_manifest).unwrap(),
            )
            .unwrap();

            let err = store.rollback(&ws, "malicious-snap").unwrap_err();
            assert!(
                matches!(err, DaemonError::InvalidRequest(_)),
                "expected InvalidRequest for '{bad_path}', got {err:?}"
            );
            // Workspace must remain completely untouched.
            assert_eq!(fs::read_to_string(&untouched).unwrap(), "safe");
        }

        // Also reject traversal in snapshot_id itself.
        let err = store.rollback(&ws, "../escape").unwrap_err();
        assert!(matches!(err, DaemonError::InvalidRequest(_)));
    }

    #[test]
    fn rollback_fails_closed_on_tampered_blob_before_modifying_workspace() {
        let tmp = TempDir::new().unwrap();
        let bot_dir = tmp.path().join("bot");
        let ws = bot_dir.join("workspace");
        fs::create_dir_all(&ws).unwrap();
        let file = ws.join("doc.txt");
        fs::write(&file, "v1").unwrap();

        let store = WorkspaceSnapshotStore::new(&bot_dir);
        let snap = store.create_snapshot(&ws, "manual").unwrap();

        // Update workspace to v2 and add an extra file.
        fs::write(&file, "v2").unwrap();
        let extra = ws.join("extra.txt");
        fs::write(&extra, "keep me if rollback aborts").unwrap();

        // Tamper with the stored blob on disk.
        let sha = compute_sha256_hex(b"v1");
        fs::write(store.blobs_dir.join(&sha), b"TAMPERED").unwrap();

        let err = store.rollback(&ws, &snap.id).unwrap_err();
        assert!(matches!(err, DaemonError::Internal(_)));

        // Fail-closed: workspace must NOT have been partially modified or had extra.txt deleted!
        assert_eq!(fs::read_to_string(&file).unwrap(), "v2");
        assert_eq!(
            fs::read_to_string(&extra).unwrap(),
            "keep me if rollback aborts"
        );
    }

    #[test]
    fn snapshot_skips_symlinks_pointing_outside_workspace() {
        let tmp = TempDir::new().unwrap();
        let bot_dir = tmp.path().join("bot");
        let ws = bot_dir.join("workspace");
        fs::create_dir_all(&ws).unwrap();

        let outside_secret = tmp.path().join("outside_secret.txt");
        fs::write(&outside_secret, "TOP_SECRET_OUTSIDE").unwrap();
        fs::write(ws.join("normal.txt"), "hello").unwrap();

        let link_path = ws.join("escape_link.txt");
        let symlink_created = {
            #[cfg(unix)]
            {
                std::os::unix::fs::symlink(&outside_secret, &link_path).is_ok()
            }
            #[cfg(windows)]
            {
                std::os::windows::fs::symlink_file(&outside_secret, &link_path).is_ok()
            }
        };

        let store = WorkspaceSnapshotStore::new(&bot_dir);
        let snap = store.create_snapshot(&ws, "manual").unwrap();

        // Only `normal.txt` must be captured; symlink must NEVER be followed.
        assert_eq!(snap.file_count, 1);
        let manifest: WorkspaceSnapshotManifest = serde_json::from_str(
            &fs::read_to_string(store.manifests_dir.join(format!("{}.json", snap.id))).unwrap(),
        )
        .unwrap();
        assert!(manifest.files.contains_key("normal.txt"));
        if symlink_created {
            assert!(!manifest.files.contains_key("escape_link.txt"));
        }
    }

    #[test]
    fn retention_cap_prunes_oldest_snapshots_beyond_25() {
        let tmp = TempDir::new().unwrap();
        let bot_dir = tmp.path().join("bot");
        let ws = bot_dir.join("workspace");
        fs::create_dir_all(&ws).unwrap();

        let store = WorkspaceSnapshotStore::new(&bot_dir);
        let mut created_ids = Vec::new();
        for i in 0..30 {
            fs::write(ws.join("counter.txt"), format!("version-{i}")).unwrap();
            let snap = store.create_snapshot(&ws, format!("step-{i}")).unwrap();
            created_ids.push(snap.id);
        }

        let listed = store.list_snapshots().unwrap();
        assert_eq!(listed.len(), MAX_SNAPSHOTS_PER_BOT);
        assert_eq!(listed.len(), 25);

        // Verify newest-first ordering (created_at descending).
        for pair in listed.windows(2) {
            assert!(pair[0].created_at >= pair[1].created_at);
        }

        // Verify manifest files on disk match the retention cap.
        let manifest_files: Vec<_> = fs::read_dir(&store.manifests_dir)
            .unwrap()
            .filter_map(Result::ok)
            .collect();
        assert_eq!(manifest_files.len(), MAX_SNAPSHOTS_PER_BOT);

        // Verify the newest snapshot is retained and contains version-29.
        let newest = &listed[0];
        assert_eq!(newest.trigger, "step-29");
    }

    #[test]
    fn truncated_existing_blob_is_repaired_on_snapshot() {
        let tmp = TempDir::new().unwrap();
        let bot_dir = tmp.path().join("bot");
        let ws = bot_dir.join("workspace");
        fs::create_dir_all(&ws).unwrap();
        let payload = b"important content that must survive";
        fs::write(ws.join("data.txt"), payload).unwrap();

        let store = WorkspaceSnapshotStore::new(&bot_dir);
        fs::create_dir_all(&store.blobs_dir).unwrap();
        let sha = compute_sha256_hex(payload);
        // Simulate a crashed mid-write leaving a truncated blob under the final SHA-256 name.
        let blob_path = store.blobs_dir.join(&sha);
        fs::write(&blob_path, b"trunc").unwrap();

        let snap = store.create_snapshot(&ws, "repair-test").unwrap();
        assert_eq!(snap.file_count, 1);
        assert_eq!(fs::read(&blob_path).unwrap(), payload);
        // Rollback must now succeed cleanly.
        fs::write(ws.join("data.txt"), b"changed").unwrap();
        store.rollback(&ws, &snap.id).unwrap();
        assert_eq!(fs::read(ws.join("data.txt")).unwrap(), payload);
    }

    #[test]
    fn atomic_manifest_write_leaves_no_temp_files() {
        let tmp = TempDir::new().unwrap();
        let bot_dir = tmp.path().join("bot");
        let ws = bot_dir.join("workspace");
        fs::create_dir_all(&ws).unwrap();
        fs::write(ws.join("a.txt"), "hello").unwrap();

        let store = WorkspaceSnapshotStore::new(&bot_dir);
        let snap = store.create_snapshot(&ws, "atomic-test").unwrap();
        let entries: Vec<String> = fs::read_dir(&store.manifests_dir)
            .unwrap()
            .filter_map(Result::ok)
            .map(|e| e.file_name().to_string_lossy().to_string())
            .collect();
        assert_eq!(entries, vec![format!("{}.json", snap.id)]);
    }

    #[test]
    fn oversized_file_is_skipped_with_manifest_note() {
        let tmp = TempDir::new().unwrap();
        let bot_dir = tmp.path().join("bot");
        let ws = bot_dir.join("workspace");
        fs::create_dir_all(&ws).unwrap();
        fs::write(ws.join("small.txt"), "ok").unwrap();
        // Sparse/oversized file > MAX_SNAPSHOT_FILE_BYTES.
        let big = fs::File::create(ws.join("huge.bin")).unwrap();
        big.set_len(MAX_SNAPSHOT_FILE_BYTES + 1024).unwrap();
        drop(big);

        let store = WorkspaceSnapshotStore::new(&bot_dir);
        let snap = store.create_snapshot(&ws, "oversized-test").unwrap();
        assert_eq!(snap.file_count, 1);

        let manifest: WorkspaceSnapshotManifest = serde_json::from_str(
            &fs::read_to_string(store.manifests_dir.join(format!("{}.json", snap.id))).unwrap(),
        )
        .unwrap();
        assert!(manifest.files.contains_key("small.txt"));
        assert!(!manifest.files.contains_key("huge.bin"));
        assert_eq!(manifest.skipped_files.len(), 1);
        assert!(
            manifest.skipped_files[0].contains("huge.bin"),
            "unexpected skip note: {:?}",
            manifest.skipped_files
        );
    }
}