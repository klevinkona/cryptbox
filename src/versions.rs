use crate::config::{AppConfig, AppPaths, CLOUD_TRASH_DIR, VAULT_REMOTE_NAME};
use crate::rclone;
use anyhow::{Context, Result, bail};
use chrono::{NaiveDateTime, Utc};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::{Component, Path, PathBuf};

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct VersionSnapshot {
    pub id: String,
    pub rel_path: String,
    pub size_bytes: u64,
    #[serde(default)]
    pub captured_at: String,
    #[serde(default)]
    pub is_deleted: bool,
    #[serde(default)]
    pub from_cloud: bool,
}

fn format_snapshot_ts(id: &str) -> String {
    NaiveDateTime::parse_from_str(id, "%Y%m%d-%H%M%S")
        .map(|dt| dt.format("%Y-%m-%d %H:%M:%S UTC").to_string())
        .unwrap_or_else(|_| id.to_string())
}

/// Returns a fresh timestamped backup directory path under `data/versions/`.
pub fn next_backup_dir(paths: &AppPaths) -> PathBuf {
    let id = Utc::now().format("%Y%m%d-%H%M%S").to_string();
    paths.versions_dir().join(id)
}

fn is_safe_component(s: &str) -> bool {
    !s.is_empty()
        && !s.contains('/')
        && !s.contains('\\')
        && !s.contains("..")
        && Path::new(s)
            .components()
            .all(|c| matches!(c, Component::Normal(_)))
}

fn is_safe_relative(rel: &str) -> bool {
    let p = Path::new(rel);
    !rel.is_empty()
        && !p.is_absolute()
        && p.components().all(|c| matches!(c, Component::Normal(_)))
}

fn walk_snapshot(
    snap_root: &Path,
    dir: &Path,
    id: &str,
    sync_dir: Option<&Path>,
    out: &mut Vec<VersionSnapshot>,
) {
    let Ok(rd) = fs::read_dir(dir) else {
        return;
    };
    let captured_at = format_snapshot_ts(id);
    for entry in rd.flatten() {
        let p = entry.path();
        if p.is_dir() {
            walk_snapshot(snap_root, &p, id, sync_dir, out);
            continue;
        }
        if !p.is_file() {
            continue;
        }
        let Ok(rel) = p.strip_prefix(snap_root) else {
            continue;
        };
        let rel_path = rel.to_string_lossy().replace('\\', "/");
        let is_deleted = sync_dir.is_some_and(|d| !d.join(&rel_path).exists());
        let size_bytes = entry.metadata().map(|m| m.len()).unwrap_or(0);
        out.push(VersionSnapshot {
            id: id.to_string(),
            rel_path,
            size_bytes,
            captured_at: captured_at.clone(),
            is_deleted,
            from_cloud: false,
        });
    }
}

/// Lists all saved file version snapshots, newest first, marking deleted files relative to `sync_dir`.
pub fn list_versions_for_vault(paths: &AppPaths, sync_dir: Option<&Path>) -> Vec<VersionSnapshot> {
    let root = paths.versions_dir();
    let Ok(rd) = fs::read_dir(&root) else {
        return Vec::new();
    };
    let mut items = Vec::new();
    for entry in rd.flatten() {
        let p = entry.path();
        if !p.is_dir() {
            continue;
        }
        let Some(id) = p.file_name().and_then(|n| n.to_str()) else {
            continue;
        };
        walk_snapshot(&p, &p, id, sync_dir, &mut items);
    }
    items.sort_by(|a, b| b.id.cmp(&a.id).then_with(|| a.rel_path.cmp(&b.rel_path)));
    items
}

/// Lists all saved file version snapshots, newest first.
pub fn list_versions(paths: &AppPaths) -> Vec<VersionSnapshot> {
    list_versions_for_vault(paths, None)
}

/// Returns total disk usage of all stored Trash & Version History snapshots.
pub fn total_versions_bytes(paths: &AppPaths) -> u64 {
    list_versions_for_vault(paths, None)
        .iter()
        .map(|v| v.size_bytes)
        .sum()
}

/// Restores the newest snapshot for every currently-deleted file in `sync_dir`.
/// Returns `(restored_count, restored_bytes)`.
pub fn restore_all_deleted(paths: &AppPaths, sync_dir: &Path) -> Result<(usize, u64)> {
    let items = list_versions_for_vault(paths, Some(sync_dir));
    let mut restored_paths = BTreeSet::new();
    let mut count = 0usize;
    let mut bytes = 0u64;
    for item in items {
        if !item.is_deleted || restored_paths.contains(&item.rel_path) {
            continue;
        }
        if restore_version(paths, sync_dir, &item.id, &item.rel_path).is_ok() {
            restored_paths.insert(item.rel_path);
            count += 1;
            bytes = bytes.saturating_add(item.size_bytes);
        }
    }
    Ok((count, bytes))
}

/// Permanently deletes a single version snapshot item after strict path-traversal validation.
/// Returns the reclaimed byte count.
pub fn delete_version_item(paths: &AppPaths, snapshot_id: &str, rel_path: &str) -> Result<u64> {
    if !is_safe_component(snapshot_id) {
        bail!("invalid snapshot id '{snapshot_id}'");
    }
    if !is_safe_relative(rel_path) {
        bail!("invalid relative path '{rel_path}'");
    }
    let root_canon = fs::canonicalize(paths.versions_dir())
        .context("version history directory does not exist")?;
    let target_abs = root_canon.join(snapshot_id).join(rel_path);
    let target_canon = fs::canonicalize(&target_abs)
        .with_context(|| format!("snapshot not found: {snapshot_id}/{rel_path}"))?;
    if !target_canon.starts_with(&root_canon) || !target_canon.is_file() {
        bail!("snapshot path escapes version history directory");
    }
    let reclaimed = fs::metadata(&target_canon).map(|m| m.len()).unwrap_or(0);
    fs::remove_file(&target_canon)?;
    // Clean up empty parent dirs up to `root_canon`.
    let mut cur = target_canon.parent().map(Path::to_path_buf);
    while let Some(dir) = cur {
        if dir == root_canon || !dir.starts_with(&root_canon) {
            break;
        }
        if fs::remove_dir(&dir).is_err() {
            break;
        }
        cur = dir.parent().map(Path::to_path_buf);
    }
    Ok(reclaimed)
}

/// Permanently removes all Trash & Version History snapshots.
/// Returns `(removed_file_count, reclaimed_bytes)`.
pub fn empty_trash(paths: &AppPaths) -> Result<(usize, u64)> {
    let root = paths.versions_dir();
    if !root.exists() {
        return Ok((0, 0));
    }
    let items = list_versions_for_vault(paths, None);
    let count = items.len();
    let bytes: u64 = items.iter().map(|v| v.size_bytes).sum();
    for entry in fs::read_dir(&root)?.flatten() {
        let p = entry.path();
        if p.is_dir() {
            let _ = fs::remove_dir_all(&p);
        } else if p.is_file() {
            let _ = fs::remove_file(&p);
        }
    }
    fs::create_dir_all(&root)?;
    crate::set_private_permissions(&root, 0o700);
    Ok((count, bytes))
}

/// Restores a snapshot file into `sync_dir` after strict path-traversal validation.
pub fn restore_version(
    paths: &AppPaths,
    sync_dir: &Path,
    snapshot_id: &str,
    rel_path: &str,
) -> Result<PathBuf> {
    if !is_safe_component(snapshot_id) {
        bail!("invalid snapshot id '{snapshot_id}'");
    }
    if !is_safe_relative(rel_path) {
        bail!("invalid relative path '{rel_path}'");
    }
    let root_canon = fs::canonicalize(paths.versions_dir())
        .context("version history directory does not exist")?;
    let src_abs = root_canon.join(snapshot_id).join(rel_path);
    let src_canon =
        fs::canonicalize(&src_abs).with_context(|| format!("snapshot not found: {snapshot_id}/{rel_path}"))?;
    if !src_canon.starts_with(&root_canon) || !src_canon.is_file() {
        bail!("snapshot path escapes version history directory");
    }

    fs::create_dir_all(sync_dir)?;
    let dest = sync_dir.join(rel_path);
    if let Some(parent) = dest.parent() {
        fs::create_dir_all(parent)?;
    }
    fs::copy(&src_canon, &dest)
        .with_context(|| format!("failed to restore {} to {}", src_canon.display(), dest.display()))?;
    Ok(dest)
}

/// Deletes empty snapshot directories and any snapshot older than `retention_days`.
pub fn prune_old_versions(paths: &AppPaths, retention_days: u32) -> usize {
    let root = paths.versions_dir();
    let Ok(rd) = fs::read_dir(&root) else {
        return 0;
    };
    let cutoff = Utc::now().naive_utc() - chrono::Duration::days(i64::from(retention_days.max(1)));
    let mut removed = 0usize;
    for entry in rd.flatten() {
        let p = entry.path();
        if !p.is_dir() {
            continue;
        }
        let is_empty = fs::read_dir(&p).is_ok_and(|mut it| it.next().is_none());
        if is_empty {
            let _ = fs::remove_dir(&p);
            continue;
        }
        if let Some(name) = p.file_name().and_then(|n| n.to_str())
            && let Ok(ts) = NaiveDateTime::parse_from_str(name, "%Y%m%d-%H%M%S")
            && ts < cutoff
            && fs::remove_dir_all(&p).is_ok()
        {
            removed += 1;
        }
    }
    removed
}

/// Lists encrypted cloud Trash snapshots stored under `cryptbox_vault:.cryptbox_trash`.
pub fn list_cloud_versions(paths: &AppPaths, config: &AppConfig) -> Result<Vec<VersionSnapshot>> {
    if config.enabled_accounts().is_empty() {
        return Ok(Vec::new());
    }
    if !paths.rclone_conf().is_file() {
        rclone::write_rclone_config(paths, config)?;
    }
    let target = format!("{VAULT_REMOTE_NAME}:{CLOUD_TRASH_DIR}");
    let out = rclone::rclone_command(Some(paths))
        .arg("--ask-password=false")
        .arg("--config")
        .arg(paths.rclone_conf())
        .args(["lsf", "-R", "--files-only", "--format", "ps", &target])
        .output()
        .context("failed to execute `rclone lsf` for cloud trash")?;

    if !out.status.success() {
        let err = String::from_utf8_lossy(&out.stderr).to_ascii_lowercase();
        if err.contains("directory not found") || err.contains("doesn't exist") || err.contains("not found") {
            return Ok(Vec::new());
        }
        bail!("failed to list cloud trash: {}", String::from_utf8_lossy(&out.stderr).trim());
    }

    let mut items = Vec::new();
    for line in String::from_utf8_lossy(&out.stdout).lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        let (path_part, size_part) = trimmed.rsplit_once(';').unwrap_or((trimmed, "0"));
        let Some((snap_id, rel_raw)) = path_part.split_once('/') else {
            continue;
        };
        let rel_path = rel_raw.replace('\\', "/");
        if !is_safe_component(snap_id) || !is_safe_relative(&rel_path) {
            continue;
        }
        let size_bytes = size_part.trim().parse::<u64>().unwrap_or(0);
        let is_deleted = !config.sync_dir.join(&rel_path).exists();
        items.push(VersionSnapshot {
            id: snap_id.to_string(),
            rel_path,
            size_bytes,
            captured_at: format_snapshot_ts(snap_id),
            is_deleted,
            from_cloud: true,
        });
    }
    items.sort_by(|a, b| b.id.cmp(&a.id).then_with(|| a.rel_path.cmp(&b.rel_path)));
    Ok(items)
}

/// Restores a single file from `cryptbox_vault:.cryptbox_trash/<snapshot_id>/<rel_path>` into `config.sync_dir`.
pub fn restore_cloud_version(
    paths: &AppPaths,
    config: &AppConfig,
    snapshot_id: &str,
    rel_path: &str,
) -> Result<PathBuf> {
    if !is_safe_component(snapshot_id) {
        bail!("invalid snapshot id '{snapshot_id}'");
    }
    if !is_safe_relative(rel_path) {
        bail!("invalid relative path '{rel_path}'");
    }
    if !paths.rclone_conf().is_file() {
        rclone::write_rclone_config(paths, config)?;
    }
    let src = format!("{VAULT_REMOTE_NAME}:{CLOUD_TRASH_DIR}/{snapshot_id}/{rel_path}");
    let dest = config.sync_dir.join(rel_path);
    if let Some(parent) = dest.parent() {
        fs::create_dir_all(parent)?;
    }
    let out = rclone::rclone_command(Some(paths))
        .arg("--ask-password=false")
        .arg("--config")
        .arg(paths.rclone_conf())
        .arg("copyto")
        .arg(&src)
        .arg(&dest)
        .output()
        .context("failed to execute `rclone copyto` for cloud trash restore")?;
    if !out.status.success() {
        bail!(
            "cloud trash restore failed for '{snapshot_id}/{rel_path}': {}",
            String::from_utf8_lossy(&out.stderr).trim()
        );
    }
    Ok(dest)
}

/// Permanently removes all encrypted cloud Trash snapshots (`cryptbox_vault:.cryptbox_trash`).
pub fn empty_cloud_trash(paths: &AppPaths, config: &AppConfig) -> Result<()> {
    if config.enabled_accounts().is_empty() {
        return Ok(());
    }
    if !paths.rclone_conf().is_file() {
        rclone::write_rclone_config(paths, config)?;
    }
    let target = format!("{VAULT_REMOTE_NAME}:{CLOUD_TRASH_DIR}");
    let out = rclone::rclone_command(Some(paths))
        .arg("--ask-password=false")
        .arg("--config")
        .arg(paths.rclone_conf())
        .args(["purge", &target])
        .output()
        .context("failed to execute `rclone purge` for cloud trash")?;
    if !out.status.success() {
        let err = String::from_utf8_lossy(&out.stderr).to_ascii_lowercase();
        if !err.contains("directory not found") && !err.contains("doesn't exist") && !err.contains("not found") {
            bail!("failed to empty cloud trash: {}", String::from_utf8_lossy(&out.stderr).trim());
        }
    }
    Ok(())
}

/// Returns distinct rewind points `(snapshot_id, captured_at, file_count)` sorted newest-first.
pub fn list_rewind_points(snapshots: &[VersionSnapshot]) -> Vec<(String, String, usize)> {
    let mut map: BTreeMap<String, (String, BTreeSet<String>)> = BTreeMap::new();
    for s in snapshots {
        let entry = map
            .entry(s.id.clone())
            .or_insert_with(|| (s.captured_at.clone(), BTreeSet::new()));
        entry.1.insert(s.rel_path.clone());
    }
    let mut out: Vec<(String, String, usize)> = map
        .into_iter()
        .map(|(id, (ts, files))| (id, ts, files.len()))
        .collect();
    out.sort_by(|a, b| b.0.cmp(&a.0));
    out
}

/// Point-in-time Vault Rewind: restores every file backed up at or after `target_snapshot_id`
/// to its earliest state in `[target_snapshot_id, latest]`, undoing mass edits/deletes or ransomware.
/// Prefers local snapshots over cloud snapshots when both exist for the same snapshot id.
pub fn rewind_vault_to_snapshot(
    paths: &AppPaths,
    config: &AppConfig,
    target_snapshot_id: &str,
    include_cloud: bool,
) -> Result<usize> {
    if !is_safe_component(target_snapshot_id) {
        bail!("invalid snapshot id '{target_snapshot_id}'");
    }
    let mut all = list_versions_for_vault(paths, Some(&config.sync_dir));
    if include_cloud
        && let Ok(cloud) = list_cloud_versions(paths, config)
    {
        all.extend(cloud);
    }

    // For each distinct rel_path, pick the earliest snapshot with id >= target_snapshot_id,
    // preferring local (from_cloud == false) on ties.
    let mut chosen: BTreeMap<String, VersionSnapshot> = BTreeMap::new();
    for snap in all {
        if snap.id.as_str() < target_snapshot_id {
            continue;
        }
        match chosen.get(&snap.rel_path) {
            None => {
                chosen.insert(snap.rel_path.clone(), snap);
            }
            Some(existing) => {
                let is_better = snap.id < existing.id
                    || (snap.id == existing.id && !snap.from_cloud && existing.from_cloud);
                if is_better {
                    chosen.insert(snap.rel_path.clone(), snap);
                }
            }
        }
    }

    let mut restored = 0usize;
    for snap in chosen.into_values() {
        let res = if snap.from_cloud {
            restore_cloud_version(paths, config, &snap.id, &snap.rel_path)
        } else {
            restore_version(paths, &config.sync_dir, &snap.id, &snap.rel_path)
        };
        if res.is_ok() {
            restored += 1;
        }
    }
    Ok(restored)
}
