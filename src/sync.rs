use crate::config::{AppConfig, AppPaths, VAULT_REMOTE_NAME};
use crate::rclone;
use anyhow::{Context, Result, bail};
use chrono::{DateTime, Utc};
use fs2::FileExt;
use serde::{Deserialize, Serialize};
use std::fs::{self, OpenOptions};
use std::io::Write;
use std::path::{Component, Path, PathBuf};
use std::time::{Duration, Instant};

const MAX_LOG_BYTES: u64 = 1_024 * 1_024; // 1 MiB
const MAX_RECENT_ACTIVITY: usize = 30;

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq, Default)]
#[serde(rename_all = "lowercase")]
pub enum SyncState {
    #[default]
    Uninitialized,
    Idle,
    Syncing,
    Paused,
    Error,
}

impl SyncState {
    pub fn label(self) -> &'static str {
        match self {
            SyncState::Uninitialized => "Not Configured",
            SyncState::Idle => "Up to Date",
            SyncState::Syncing => "Syncing...",
            SyncState::Paused => "Paused",
            SyncState::Error => "Sync Error",
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RecentActivity {
    pub file: String,
    pub action: String,
    pub timestamp: DateTime<Utc>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct ConflictItem {
    pub conflict_rel_path: String,
    pub original_rel_path: String,
    pub size_bytes: u64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ConflictChoice {
    KeepOriginal,
    KeepConflict,
    KeepBoth,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct ActiveTransfer {
    pub name: String,
    pub bytes: u64,
    pub size: u64,
    pub percent: f32,
    pub speed_bps: f64,
    pub eta_secs: Option<u64>,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct TransferProgress {
    pub bytes_done: u64,
    pub bytes_total: u64,
    pub speed_bps: f64,
    pub eta_secs: Option<u64>,
    pub current_file: String,
    pub percent: f32,
    #[serde(default)]
    pub active_transfers: Vec<ActiveTransfer>,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct SyncStatus {
    pub state: SyncState,
    pub message: String,
    pub last_sync_at: Option<DateTime<Utc>>,
    pub last_sync_duration_ms: Option<u64>,
    pub last_error: Option<String>,
    pub paused: bool,
    #[serde(default)]
    pub paused_until: Option<DateTime<Utc>>,
    pub bisync_initialized: bool,
    pub total_syncs: u64,
    pub daemon_pid: Option<u32>,
    #[serde(default)]
    pub recent_activity: Vec<RecentActivity>,
    #[serde(default)]
    pub conflicts: Vec<ConflictItem>,
    #[serde(default)]
    pub needs_force_sync: bool,
    #[serde(default)]
    pub integrity_warnings: Vec<String>,
    #[serde(default)]
    pub progress: Option<TransferProgress>,
    #[serde(default)]
    pub quota_limited_banner: Option<String>,
    #[serde(default)]
    pub account_upload_cooldowns: std::collections::BTreeMap<String, DateTime<Utc>>,
    #[serde(default)]
    pub last_mirror_sync_at: Option<DateTime<Utc>>,
    #[serde(default)]
    pub last_registry_sync_at: Option<DateTime<Utc>>,
    #[serde(default)]
    pub last_cloud_manifest_check_at: Option<DateTime<Utc>>,
}

impl SyncStatus {
    pub fn active_nc_accounts(&self, now: DateTime<Utc>) -> std::collections::BTreeSet<String> {
        self.account_upload_cooldowns
            .iter()
            .filter(|(_, until)| **until > now)
            .map(|(name, _)| name.clone())
            .collect()
    }

    pub fn load(paths: &AppPaths) -> Self {
        fs::read_to_string(paths.status_json())
            .ok()
            .and_then(|s| serde_json::from_str(&s).ok())
            .unwrap_or_else(|| {
                let state = if paths.is_initialized() {
                    SyncState::Idle
                } else {
                    SyncState::Uninitialized
                };
                Self {
                    state,
                    message: state.label().to_string(),
                    ..Default::default()
                }
            })
    }

    pub fn save(&self, paths: &AppPaths) -> Result<()> {
        paths.ensure_dirs()?;
        let data = serde_json::to_string_pretty(self)?;
        crate::write_private_atomic(&paths.status_json(), data.as_bytes())
    }

    /// Performs an exclusive file-locked read-modify-write update on `status.json`.
    pub fn update<F: FnOnce(&mut Self)>(paths: &AppPaths, f: F) -> Result<Self> {
        paths.ensure_dirs()?;
        let lock_path = paths.data_dir.join("status.lock");
        let lock_file = OpenOptions::new()
            .create(true)
            .write(true)
            .truncate(false)
            .open(&lock_path)
            .with_context(|| format!("failed to open {}", lock_path.display()))?;
        crate::set_private_permissions(&lock_path, 0o600);
        lock_file
            .lock_exclusive()
            .context("failed to lock status.json")?;
        let mut st = Self::load(paths);
        f(&mut st);
        let res = st.save(paths);
        let _ = lock_file.unlock();
        res?;
        Ok(st)
    }
}

#[derive(Debug, Clone, Default)]
pub struct SyncOptions {
    pub force_resync: bool,
    pub force: bool,
    pub dry_run: bool,
}

#[derive(Debug, Clone)]
pub struct SyncRunResult {
    pub duration_ms: u64,
    pub used_resync: bool,
    pub output: String,
}

pub fn append_log(paths: &AppPaths, line: &str) {
    let _ = paths.ensure_dirs();
    let log_path = paths.sync_log();
    if let Ok(meta) = fs::metadata(&log_path)
        && meta.len() > MAX_LOG_BYTES
        && let Ok(existing) = fs::read_to_string(&log_path)
    {
        let mut keep_from = existing.len().saturating_sub((MAX_LOG_BYTES / 2) as usize);
        while keep_from < existing.len() && !existing.is_char_boundary(keep_from) {
            keep_from += 1;
        }
        let trimmed = existing
            .get(keep_from..)
            .and_then(|s| s.find('\n').map(|i| &s[i + 1..]))
            .unwrap_or(&existing[keep_from..]);
        let _ = crate::write_private_atomic(&log_path, trimmed.as_bytes());
    }

    if let Ok(mut f) = OpenOptions::new().create(true).append(true).open(&log_path) {
        let ts = Utc::now().format("%Y-%m-%d %H:%M:%S UTC");
        let _ = writeln!(f, "[{ts}] {line}");
        crate::set_private_permissions(&log_path, 0o600);
    }
}

/// Clears stale `rclone bisync` listing and lock files after a bundle re-import or `sync_dir` change.
pub fn reset_bisync_state(paths: &AppPaths) -> Result<()> {
    let dir = paths.bisync_workdir();
    if !dir.exists() {
        return Ok(());
    }
    for entry in fs::read_dir(&dir)?.flatten() {
        let p = entry.path();
        if p.is_file()
            && p.extension()
                .and_then(|e| e.to_str())
                .is_some_and(|ext| matches!(ext, "lst" | "lst-new" | "lst-old" | "lst-err" | "lck"))
        {
            let _ = fs::remove_file(p);
        }
    }
    Ok(())
}

fn count_local_files(dir: &Path, cap: usize) -> usize {
    let mut count = 0usize;
    let Ok(entries) = fs::read_dir(dir) else {
        return 0;
    };
    for entry in entries.flatten() {
        let Ok(ft) = entry.file_type() else {
            continue;
        };
        if ft.is_symlink() {
            continue;
        }
        if ft.is_dir() {
            count += count_local_files(&entry.path(), cap.saturating_sub(count));
        } else if ft.is_file() {
            count += 1;
        }
        if count > cap {
            return count;
        }
    }
    count
}

/// Recursively counts readable plaintext files in `dir` (up to `cap`), ignoring symlinks,
/// internal `.cryptbox_*` / `.tmp_*` entries, and raw `rclone crypt` (`RCLONE\x00\x00`) blobs.
pub fn count_local_plaintext_files(dir: &Path, cap: usize) -> usize {
    let mut count = 0usize;
    let Ok(entries) = fs::read_dir(dir) else {
        return 0;
    };
    for entry in entries.flatten() {
        let name = entry.file_name().to_string_lossy().to_string();
        if name.starts_with(".cryptbox_") || name.starts_with(".tmp_") {
            continue;
        }
        let Ok(ft) = entry.file_type() else {
            continue;
        };
        if ft.is_symlink() {
            continue;
        }
        let p = entry.path();
        if ft.is_dir() {
            count += count_local_plaintext_files(&p, cap.saturating_sub(count));
        } else if ft.is_file() && !rclone::is_rclone_crypt_file(&p) {
            count += 1;
        }
        if count > cap {
            return count;
        }
    }
    count
}

fn is_bisync_safety_abort(output: &str) -> bool {
    let lower = output.to_ascii_lowercase();
    lower.contains("all files were changed") || lower.contains("too many deletes")
}

fn is_empty_dir_abort(output: &str) -> bool {
    let lower = output.to_ascii_lowercase();
    lower.contains("cannot sync to an empty directory")
        || lower.contains("empty current path1 listing")
}

pub fn read_recent_logs(paths: &AppPaths, max_lines: usize) -> Vec<String> {
    let Ok(content) = fs::read_to_string(paths.sync_log()) else {
        return Vec::new();
    };
    let lines: Vec<String> = content.lines().map(|l| l.to_string()).collect();
    if lines.len() <= max_lines {
        lines
    } else {
        lines[lines.len() - max_lines..].to_vec()
    }
}

pub fn has_bisync_listings(paths: &AppPaths) -> bool {
    let Ok(entries) = fs::read_dir(paths.bisync_workdir()) else {
        return false;
    };
    entries.flatten().any(|e| {
        e.path()
            .extension()
            .and_then(|ext| ext.to_str())
            .is_some_and(|ext| ext == "lst" || ext == "lst-new")
    })
}

/// Detects rclone bisync `.conflict<N>` filenames and returns the inferred original filename.
fn detect_original_name(file_name: &str) -> Option<String> {
    const MARKER: &str = ".conflict";
    for (idx, _) in file_name.rmatch_indices(MARKER) {
        let before = &file_name[..idx];
        if before.is_empty() {
            continue;
        }
        let after = &file_name[idx + MARKER.len()..];
        let digits_len = after.bytes().take_while(|b| b.is_ascii_digit()).count();
        if digits_len == 0 {
            continue;
        }
        let tail = &after[digits_len..];
        if tail.is_empty() {
            return Some(before.to_string());
        }
        if tail.starts_with('.') {
            return Some(format!("{before}{tail}"));
        }
    }
    None
}

fn walk_conflicts(root: &Path, dir: &Path, out: &mut Vec<ConflictItem>) {
    let Ok(entries) = fs::read_dir(dir) else {
        return;
    };
    for entry in entries.flatten() {
        let Ok(ft) = entry.file_type() else {
            continue;
        };
        if ft.is_symlink() {
            continue;
        }
        let path = entry.path();
        if ft.is_dir() {
            walk_conflicts(root, &path, out);
            continue;
        }
        if !ft.is_file() {
            continue;
        }
        let Some(name) = path.file_name().and_then(|n| n.to_str()) else {
            continue;
        };
        let Some(orig_name) = detect_original_name(name) else {
            continue;
        };
        let Ok(rel) = path.strip_prefix(root) else {
            continue;
        };
        let orig_rel = match rel.parent() {
            Some(p) if !p.as_os_str().is_empty() => p.join(&orig_name),
            _ => PathBuf::from(&orig_name),
        };
        let size_bytes = entry.metadata().map(|m| m.len()).unwrap_or(0);
        out.push(ConflictItem {
            conflict_rel_path: rel.to_string_lossy().replace('\\', "/"),
            original_rel_path: orig_rel.to_string_lossy().replace('\\', "/"),
            size_bytes,
        });
    }
}

/// Recursively scans `sync_dir` for unresolved `rclone bisync` conflict copies.
pub fn scan_conflicts(sync_dir: &Path) -> Vec<ConflictItem> {
    let mut items = Vec::new();
    walk_conflicts(sync_dir, sync_dir, &mut items);
    items.sort_by(|a, b| a.conflict_rel_path.cmp(&b.conflict_rel_path));
    items
}

fn is_safe_relative(rel: &str) -> bool {
    let p = Path::new(rel);
    if p.is_absolute() || rel.is_empty() {
        return false;
    }
    p.components()
        .all(|c| matches!(c, Component::Normal(_)))
}

fn next_kept_path(orig_path: &Path) -> PathBuf {
    let parent = orig_path.parent().unwrap_or_else(|| Path::new("."));
    let stem = orig_path
        .file_stem()
        .and_then(|s| s.to_str())
        .unwrap_or("file");
    let ext = orig_path.extension().and_then(|e| e.to_str());
    for n in 1..10_000u32 {
        let candidate_name = match ext {
            Some(e) if !e.is_empty() => format!("{stem}.kept-{n}.{e}"),
            _ => format!("{stem}.kept-{n}"),
        };
        let candidate = parent.join(candidate_name);
        if !candidate.exists() {
            return candidate;
        }
    }
    parent.join(format!("{stem}.kept"))
}

/// Resolves a single `rclone bisync` conflict file strictly within `sync_dir`.
pub fn resolve_conflict(
    sync_dir: &Path,
    conflict_rel: &str,
    choice: ConflictChoice,
) -> Result<()> {
    if !is_safe_relative(conflict_rel) {
        bail!("invalid conflict path '{conflict_rel}'");
    }
    let root_canon = fs::canonicalize(sync_dir)
        .with_context(|| format!("sync dir not accessible: {}", sync_dir.display()))?;
    let conflict_abs = root_canon.join(conflict_rel);
    let conflict_canon = fs::canonicalize(&conflict_abs)
        .with_context(|| format!("conflict file not found: {conflict_rel}"))?;
    if !conflict_canon.starts_with(&root_canon) {
        bail!("conflict path escapes sync directory");
    }

    let file_name = conflict_canon
        .file_name()
        .and_then(|n| n.to_str())
        .context("invalid conflict filename")?;
    let orig_name = detect_original_name(file_name)
        .with_context(|| format!("'{file_name}' is not a recognized conflict copy"))?;
    let parent = conflict_canon.parent().context("missing parent directory")?;
    if !parent.starts_with(&root_canon) {
        bail!("conflict parent escapes sync directory");
    }
    let orig_abs = parent.join(orig_name);

    match choice {
        ConflictChoice::KeepOriginal => {
            if !orig_abs.exists() {
                bail!(
                    "original file '{}' does not exist; use Keep Cloud Copy or Keep Both instead",
                    orig_abs.display()
                );
            }
            fs::remove_file(&conflict_canon)
                .with_context(|| format!("failed to remove {}", conflict_canon.display()))?;
        }
        ConflictChoice::KeepConflict => {
            if orig_abs.exists() {
                let orig_canon = fs::canonicalize(&orig_abs)?;
                if !orig_canon.starts_with(&root_canon) {
                    bail!("original path escapes sync directory");
                }
                fs::remove_file(&orig_canon)
                    .with_context(|| format!("failed to replace {}", orig_canon.display()))?;
            }
            fs::rename(&conflict_canon, &orig_abs).with_context(|| {
                format!(
                    "failed to move {} to {}",
                    conflict_canon.display(),
                    orig_abs.display()
                )
            })?;
        }
        ConflictChoice::KeepBoth => {
            let kept = next_kept_path(&orig_abs);
            fs::rename(&conflict_canon, &kept)
                .with_context(|| format!("failed to rename to {}", kept.display()))?;
        }
    }

    Ok(())
}

/// Parses a single `rclone --use-json-log --stats 1s` JSON line containing live transfer stats.
pub fn parse_rclone_stats_json(line: &str) -> Option<TransferProgress> {
    let trimmed = line.trim();
    if !trimmed.starts_with('{') || !trimmed.contains("\"stats\"") {
        return None;
    }
    let val: serde_json::Value = serde_json::from_str(trimmed).ok()?;
    let stats = val.get("stats")?;
    let bytes_done = stats.get("bytes").and_then(|v| v.as_u64()).unwrap_or(0);
    let bytes_total = stats.get("totalBytes").and_then(|v| v.as_u64()).unwrap_or(0);
    let speed_bps = stats.get("speed").and_then(|v| v.as_f64()).unwrap_or(0.0);
    let eta_secs = stats.get("eta").and_then(|v| v.as_u64());
    let active_transfers: Vec<ActiveTransfer> = stats
        .get("transferring")
        .and_then(|t| t.as_array())
        .map(|arr| {
            arr.iter()
                .filter_map(|item| {
                    let name = item.get("name").and_then(|n| n.as_str())?.to_string();
                    let bytes = item.get("bytes").and_then(|v| v.as_u64()).unwrap_or(0);
                    let size = item.get("size").and_then(|v| v.as_u64()).unwrap_or(0);
                    let pct = item
                        .get("percentage")
                        .and_then(|v| v.as_f64())
                        .map(|p| p as f32)
                        .unwrap_or_else(|| {
                            if size > 0 {
                                ((bytes as f64 / size as f64) * 100.0).clamp(0.0, 100.0) as f32
                            } else {
                                0.0
                            }
                        });
                    let sp = item.get("speedAvg").or_else(|| item.get("speed")).and_then(|v| v.as_f64()).unwrap_or(0.0);
                    let eta = item.get("eta").and_then(|v| v.as_u64());
                    Some(ActiveTransfer {
                        name,
                        bytes,
                        size,
                        percent: pct.clamp(0.0, 100.0),
                        speed_bps: sp,
                        eta_secs: eta,
                    })
                })
                .collect()
        })
        .unwrap_or_default();
    let current_file = active_transfers
        .first()
        .map(|t| t.name.clone())
        .unwrap_or_default();
    let percent = if bytes_total > 0 {
        ((bytes_done as f64 / bytes_total as f64) * 100.0).clamp(0.0, 100.0) as f32
    } else if let Some(msg) = val.get("msg").and_then(|m| m.as_str())
        && msg.contains("100%")
    {
        100.0
    } else {
        0.0
    };
    Some(TransferProgress {
        bytes_done,
        bytes_total,
        speed_bps,
        eta_secs,
        current_file,
        percent,
        active_transfers,
    })
}

/// Copies each configured critical folder to BOTH dedicated per-account encrypted mirror remotes (#17).
fn dir_size_bytes(dir: &Path) -> u64 {
    let Ok(entries) = fs::read_dir(dir) else {
        return 0;
    };
    let mut total = 0u64;
    for ent in entries.flatten() {
        let Ok(ft) = ent.file_type() else {
            continue;
        };
        if ft.is_symlink() {
            continue;
        }
        if ft.is_dir() {
            total = total.saturating_add(dir_size_bytes(&ent.path()));
        } else if ft.is_file()
            && let Ok(meta) = ent.metadata()
        {
            total = total.saturating_add(meta.len());
        }
    }
    total
}

fn replica_has_space(quota: Option<&rclone::PoolQuota>, acc_name: &str, needed_bytes: u64) -> bool {
    let Some(q) = quota else {
        return true;
    };
    let Some(acc) = q.accounts.iter().find(|a| a.name == acc_name) else {
        return true;
    };
    let Some(free) = acc.free_bytes else {
        return true;
    };
    let min_needed = needed_bytes.saturating_add(needed_bytes / 5);
    let min_reserve = acc.total_bytes.map(|t| t / 10).unwrap_or(0);
    free >= min_needed && free >= min_reserve
}

pub fn sync_critical_mirrors(paths: &AppPaths, config: &AppConfig) -> Result<usize> {
    let enabled = config.enabled_accounts();
    if !config.mirrors_active() {
        return Ok(0);
    }
    let mut targets: Vec<(String, bool)> = Vec::new();
    for raw_folder in &config.mirror_folders {
        let folder = raw_folder.trim().trim_matches('/').to_string();
        if !folder.is_empty()
            && is_safe_relative(&folder)
            && !targets.iter().any(|(f, _)| f == &folder)
        {
            targets.push((folder, true));
        }
    }
    if config.auto_mirror_all
        && let Ok(entries) = fs::read_dir(&config.sync_dir)
    {
        for ent in entries.flatten() {
            let Ok(ft) = ent.file_type() else {
                continue;
            };
            if ft.is_symlink() || !ft.is_dir() {
                continue;
            }
            let name = ent.file_name().to_string_lossy().to_string();
            if name.starts_with('.')
                || !is_safe_relative(&name)
                || config
                    .mirror_excluded_folders
                    .iter()
                    .any(|e| e.trim().trim_matches('/') == name)
                || targets.iter().any(|(f, _)| f == &name)
            {
                continue;
            }
            targets.push((name, false));
        }
    }
    if targets.is_empty() {
        return Ok(0);
    }
    let quota_cache = rclone::load_quota_cache(paths);
    let mut mirrored = 0usize;
    for (folder, is_explicit) in targets {
        let local_src = config.sync_dir.join(&folder);
        if !local_src.is_dir() {
            continue;
        }
        if !is_explicit {
            let needed = dir_size_bytes(&local_src);
            let space_ok = enabled
                .iter()
                .take(2)
                .all(|acc| replica_has_space(quota_cache.as_ref(), &acc.name, needed));
            if !space_ok {
                append_log(
                    paths,
                    &format!(
                        "Skipping auto 2x Mirror for '{folder}': insufficient free space on replica account(s)"
                    ),
                );
                continue;
            }
        }
        for (idx, acc) in enabled.iter().take(2).enumerate() {
            if acc.provider == crate::config::AccountProvider::Local {
                let _ = fs::create_dir_all(Path::new(&acc.remote_subdir).join("cryptbox_mirrors"));
            }
            let dest = format!("cryptbox_mirror_{idx}:{folder}");
            let out = rclone::rclone_command(Some(paths))
                .arg("copy")
                .arg(&local_src)
                .arg(&dest)
                .arg("--ask-password=false")
                .arg("--config")
                .arg(paths.rclone_conf())
                .output()
                .with_context(|| format!("failed to mirror '{folder}' to replica {idx}"))?;
            if !out.status.success() {
                bail!(
                    "critical mirror '{folder}' replica {idx} failed: {}",
                    String::from_utf8_lossy(&out.stderr).trim()
                );
            }
        }
        mirrored += 1;
    }
    Ok(mirrored)
}

/// Returns a conservative `--tpslimit` for providers with strict API rate limits
/// (OneDrive, SharePoint, Google Drive, MEGA, Dropbox, Box, pCloud) to avoid 429/503 throttling.
pub fn recommended_tpslimit(config: &AppConfig) -> Option<&'static str> {
    let mut strictest: Option<u8> = None;
    for acct in config.enabled_accounts() {
        let limit = match acct.provider.rclone_type() {
            "onedrive" | "sharepoint" => Some(4u8),
            "mega" | "drive" | "dropbox" | "box" | "pcloud" => Some(8u8),
            _ => None,
        };
        if let Some(l) = limit {
            strictest = Some(strictest.map_or(l, |cur| cur.min(l)));
        }
    }
    match strictest {
        Some(4) => Some("4"),
        Some(8) => Some("8"),
        _ => None,
    }
}

/// Performs one-way archival copy (`rclone copy`, local → cloud only) for folders configured
/// in `archive_only_folders` so local deletions never remove archived cloud copies.
pub fn sync_archive_only_folders(paths: &AppPaths, config: &AppConfig) -> Result<usize> {
    if config.archive_only_folders.is_empty() || config.enabled_accounts().is_empty() {
        return Ok(0);
    }
    let mut synced = 0usize;
    for folder in &config.archive_only_folders {
        let clean = folder.trim().replace('\\', "/");
        let clean = clean.trim_matches('/');
        if clean.is_empty() || !is_safe_relative(clean) {
            continue;
        }
        let local_dir = config.sync_dir.join(clean);
        if !local_dir.is_dir() {
            continue;
        }
        let remote_dst = format!("{VAULT_REMOTE_NAME}:{clean}");
        let mut cmd = rclone::rclone_command(Some(paths));
        cmd.arg("copy")
            .arg(&local_dir)
            .arg(&remote_dst)
            .arg("--ask-password=false")
            .arg("--config")
            .arg(paths.rclone_conf())
            .arg("--create-empty-src-dirs");
        if let Some(tps) = recommended_tpslimit(config) {
            cmd.arg("--tpslimit")
                .arg(tps)
                .arg("--tpslimit-burst")
                .arg(tps);
        }
        let out = cmd
            .output()
            .context("failed to run `rclone copy` for archive folder")?;
        if !out.status.success() {
            let err = String::from_utf8_lossy(&out.stderr);
            anyhow::bail!("one-way archive failed for '{clean}': {}", err.trim());
        }
        synced += 1;
    }
    Ok(synced)
}

/// Structured result of a dry-run sync preview showing what would change without modifying files.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct SyncPreview {
    pub would_upload: Vec<String>,
    pub would_download: Vec<String>,
    pub would_delete_local: Vec<String>,
    pub would_delete_cloud: Vec<String>,
    pub raw_summary: String,
}

/// Runs `rclone bisync --dry-run` and returns a structured preview of pending uploads,
/// downloads, and deletions without modifying any local or cloud files.
pub fn preview_sync_changes(paths: &AppPaths, config: &AppConfig) -> Result<SyncPreview> {
    config.write_filter_file(paths)?;
    let vault_remote = format!("{VAULT_REMOTE_NAME}:");
    let mut cmd = rclone::rclone_command(Some(paths));
    cmd.arg("bisync")
        .arg(&config.sync_dir)
        .arg(&vault_remote)
        .arg("--ask-password=false")
        .arg("--config")
        .arg(paths.rclone_conf())
        .arg("--workdir")
        .arg(paths.bisync_workdir())
        .arg("--filters-file")
        .arg(paths.filter_file())
        .arg("--dry-run")
        .arg("--verbose");
    if !has_bisync_listings(paths) {
        cmd.arg("--resync").arg("--resync-mode").arg("newer");
    }
    if let Some(tps) = recommended_tpslimit(config) {
        cmd.arg("--tpslimit")
            .arg(tps)
            .arg("--tpslimit-burst")
            .arg(tps);
    }
    let out = cmd
        .output()
        .context("failed to run `rclone bisync --dry-run`")?;
    let combined = format!(
        "{}\n{}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    let mut preview = SyncPreview {
        raw_summary: combined.trim().to_string(),
        ..Default::default()
    };
    for line in combined.lines() {
        let lower = line.to_ascii_lowercase();
        if lower.contains("not copying") || lower.contains("skipped") {
            let entry = line.trim().to_string();
            if lower.contains("path2") || lower.contains("-> path2") {
                preview.would_upload.push(entry);
            } else if lower.contains("path1") || lower.contains("-> path1") {
                preview.would_download.push(entry);
            }
        } else if lower.contains("not deleting") {
            let entry = line.trim().to_string();
            if lower.contains("path2") {
                preview.would_delete_cloud.push(entry);
            } else {
                preview.would_delete_local.push(entry);
            }
        }
    }
    Ok(preview)
}

fn is_process_alive(pid: u64) -> bool {
    #[cfg(target_os = "linux")]
    {
        Path::new(&format!("/proc/{pid}")).exists()
    }
    #[cfg(all(unix, not(target_os = "linux")))]
    {
        if pid == 0 || pid > i32::MAX as u64 {
            return false;
        }
        // SAFETY: signal 0 checks process existence/permission without delivering a signal.
        unsafe {
            libc::kill(pid as libc::pid_t, 0) == 0
                || std::io::Error::last_os_error().raw_os_error() == Some(libc::EPERM)
        }
    }
    #[cfg(target_os = "windows")]
    {
        if pid == 0 || pid > u32::MAX as u64 {
            return false;
        }
        use std::os::windows::process::CommandExt;
        const CREATE_NO_WINDOW: u32 = 0x0800_0000;
        std::process::Command::new("tasklist")
            .args(["/FI", &format!("PID eq {pid}"), "/NH", "/FO", "CSV"])
            .creation_flags(CREATE_NO_WINDOW)
            .output()
            .is_ok_and(|o| String::from_utf8_lossy(&o.stdout).contains(&format!(",\"{pid}\",")))
    }
    #[cfg(not(any(unix, target_os = "windows")))]
    {
        let _ = pid;
        false
    }
}

/// Removes orphaned `rclone bisync` `.lck` files in `bisync_workdir()` whose recorded PID
/// is no longer running (or unreadable). Callers should hold `sync.lock`.
pub fn prune_stale_bisync_locks(paths: &AppPaths) -> usize {
    let dir = paths.bisync_workdir();
    let Ok(rd) = fs::read_dir(&dir) else {
        return 0;
    };
    let mut pruned = 0usize;
    for ent in rd.flatten() {
        let path = ent.path();
        if path.extension().and_then(|e| e.to_str()) != Some("lck") {
            continue;
        }
        let pid_opt = fs::read_to_string(&path).ok().and_then(|raw| {
            let v: serde_json::Value = serde_json::from_str(&raw).ok()?;
            v.get("PID").and_then(|p| {
                p.as_u64()
                    .or_else(|| p.as_str().and_then(|s| s.trim().parse::<u64>().ok()))
            })
        });
        let still_alive = pid_opt.is_some_and(is_process_alive);
        if !still_alive && fs::remove_file(&path).is_ok() {
            pruned += 1;
        }
    }
    pruned
}

/// Extracts human-readable error text from a raw `rclone --use-json-log` line and strips
/// ANSI color escape sequences so errors display cleanly in CLI and GUI.
pub fn format_rclone_error_line(line: &str) -> String {
    let raw_msg = serde_json::from_str::<serde_json::Value>(line.trim())
        .ok()
        .and_then(|v| v.get("msg").and_then(|m| m.as_str()).map(ToString::to_string))
        .unwrap_or_else(|| line.to_string());

    let mut no_ansi = String::with_capacity(raw_msg.len());
    let mut chars = raw_msg.chars().peekable();
    while let Some(c) = chars.next() {
        if c == '\x1b' && chars.peek() == Some(&'[') {
            chars.next();
            for nc in chars.by_ref() {
                if ('@'..='~').contains(&nc) {
                    break;
                }
            }
            continue;
        }
        no_ansi.push(c);
    }
    let collapsed: String = no_ansi.split_whitespace().collect::<Vec<_>>().join(" ");
    if collapsed.is_empty() {
        rclone::clean_rclone_stderr(line)
    } else {
        collapsed
    }
}

fn summarize_rclone_sync_stats(combined: &str) -> Option<String> {
    for line in combined.lines().rev() {
        let Ok(v) = serde_json::from_str::<serde_json::Value>(line.trim()) else {
            continue;
        };
        let Some(stats) = v.get("stats") else {
            continue;
        };
        let checks = stats.get("checks").and_then(|c| c.as_u64()).unwrap_or(0);
        let transfers = stats.get("transfers").and_then(|t| t.as_u64()).unwrap_or(0);
        let bytes = stats.get("bytes").and_then(|b| b.as_u64()).unwrap_or(0);
        return Some(format!(
            "{checks} checks, {transfers} transferred ({})",
            rclone::format_bytes(bytes)
        ));
    }
    None
}

/// Restores a critical mirrored folder from replica 0 or replica 1 back into `sync_dir` (#17).
pub fn restore_critical_mirror(
    paths: &AppPaths,
    config: &AppConfig,
    folder: &str,
    replica_idx: usize,
) -> Result<()> {
    let clean = folder.trim().trim_matches('/');
    if !is_safe_relative(clean) {
        bail!("invalid mirror folder path '{folder}'");
    }
    if replica_idx > 1 {
        bail!("replica index must be 0 or 1");
    }
    if config.enabled_accounts().len() < 2 {
        bail!("dual-account mirroring requires at least 2 enabled accounts");
    }
    rclone::write_rclone_config(paths, config)?;
    let src = format!("cryptbox_mirror_{replica_idx}:{clean}");
    let dest = config.sync_dir.join(clean);
    fs::create_dir_all(&dest)?;
    let out = rclone::rclone_command(Some(paths))
        .arg("copy")
        .arg(&src)
        .arg(&dest)
        .arg("--ask-password=false")
        .arg("--config")
        .arg(paths.rclone_conf())
        .output()
        .with_context(|| format!("failed to restore mirror '{clean}' from replica {replica_idx}"))?;
    if !out.status.success() {
        bail!(
            "mirror restore failed: {}",
            String::from_utf8_lossy(&out.stderr).trim()
        );
    }
    Ok(())
}

/// Parses `rclone bisync --verbose` output lines (both JSON log and plain text) into `RecentActivity`.
fn parse_activity_from_output(output: &str, now: DateTime<Utc>) -> Vec<RecentActivity> {
    let mut items = Vec::new();
    for line in output.lines() {
        let trimmed = line.trim();
        if trimmed.starts_with('{')
            && let Ok(val) = serde_json::from_str::<serde_json::Value>(trimmed)
        {
            if let (Some(file), Some(msg)) = (
                val.get("object").and_then(|v| v.as_str()),
                val.get("msg").and_then(|v| v.as_str()),
            ) {
                let action = match msg.trim() {
                    "Copied (new)" => "Uploaded & Encrypted",
                    "Copied (replaced existing)" => "Updated & Encrypted",
                    "Deleted" => "Deleted",
                    "Moved (server-side)" | "Moved" => "Moved",
                    "Updated modification time" => "Metadata Synced",
                    "Made directory" => "Folder Created",
                    _ => continue,
                };
                if !file.is_empty() && !file.ends_with(".lst") && !file.ends_with(".lst-new") {
                    items.push(RecentActivity {
                        file: file.to_string(),
                        action: action.to_string(),
                        timestamp: now,
                    });
                }
            }
            continue;
        }
        let Some(pos) = line.find("INFO") else {
            continue;
        };
        let rest = &line[pos + 4..];
        let Some(colon_pos) = rest.find(':') else {
            continue;
        };
        let msg = rest[colon_pos + 1..].trim();
        let Some((file_part, action_raw)) = msg.rsplit_once(": ") else {
            continue;
        };
        let file = file_part.trim();
        if file.is_empty()
            || file.starts_with('-')
            || file.contains("Path1")
            || file.contains("Path2")
            || file.ends_with(".lst")
            || file.ends_with(".lst-new")
            || file.ends_with(".lst-old")
        {
            continue;
        }
        let action = match action_raw.trim() {
            "Copied (new)" => "Uploaded & Encrypted",
            "Copied (replaced existing)" => "Updated & Encrypted",
            "Deleted" => "Deleted",
            "Moved (server-side)" | "Moved" => "Moved",
            "Updated modification time" => "Metadata Synced",
            "Made directory" => "Folder Created",
            _ => continue,
        };
        items.push(RecentActivity {
            file: file.to_string(),
            action: action.to_string(),
            timestamp: now,
        });
    }
    items.reverse();
    items
}

/// Computes when a bandwidth-quota cooldown should automatically resume.
/// For `"next_day"` (default), waits until `00:15` local time the next calendar day
/// OR `now + 6h`, whichever is later (covers MEGA's 6-hour rolling window near midnight).
pub fn compute_quota_resume_time_with_offset(
    now_utc: DateTime<Utc>,
    local_offset_secs: i32,
    mode: &str,
) -> Option<DateTime<Utc>> {
    match mode.trim().to_ascii_lowercase().as_str() {
        "off" | "none" | "false" => None,
        "6h" => Some(now_utc + chrono::Duration::hours(6)),
        "12h" => Some(now_utc + chrono::Duration::hours(12)),
        "24h" => Some(now_utc + chrono::Duration::hours(24)),
        _ => {
            use chrono::{FixedOffset, TimeZone};
            let offset = FixedOffset::east_opt(local_offset_secs)
                .unwrap_or_else(|| FixedOffset::east_opt(0).unwrap());
            let now_local = now_utc.with_timezone(&offset);
            let next_date = now_local.date_naive().succ_opt()?;
            let target_naive = next_date.and_hms_opt(0, 15, 0)?;
            let next_day_utc = offset
                .from_local_datetime(&target_naive)
                .single()
                .map(|dt| dt.with_timezone(&Utc))
                .unwrap_or_else(|| now_utc + chrono::Duration::hours(12));
            let min_wait = now_utc + chrono::Duration::hours(6);
            Some(next_day_utc.max(min_wait))
        }
    }
}

pub fn compute_quota_resume_time_local(
    now_utc: DateTime<Utc>,
    mode: &str,
) -> Option<DateTime<Utc>> {
    let offset_secs = chrono::Local::now().offset().local_minus_utc();
    compute_quota_resume_time_with_offset(now_utc, offset_secs, mode)
}

pub fn seconds_until_next_day() -> u64 {
    let now = Utc::now();
    let resume = compute_quota_resume_time_local(now, "next_day")
        .unwrap_or_else(|| now + chrono::Duration::hours(12));
    (resume - now).num_seconds().max(60) as u64
}

/// Pauses automatic syncing until next day (local `00:15` or at least `+6h`).
/// Works whether or not the background daemon is currently running.
pub fn pause_until_tomorrow(paths: &AppPaths) -> Result<DateTime<Utc>> {
    let now = Utc::now();
    let resume_at = compute_quota_resume_time_local(now, "next_day")
        .unwrap_or_else(|| now + chrono::Duration::hours(12));
    let secs = (resume_at - now).num_seconds().max(60) as u64;
    if crate::ipc::is_daemon_running(paths) {
        let _ = crate::ipc::send_request(paths, &crate::ipc::IpcRequest::PauseFor { seconds: secs });
    } else {
        let local_str = DateTime::<chrono::Local>::from(resume_at)
            .format("%b %d at %H:%M")
            .to_string();
        let mut st = SyncStatus::load(paths);
        st.paused = true;
        st.state = SyncState::Paused;
        st.paused_until = Some(resume_at);
        st.message = format!("Paused until {local_str}");
        st.save(paths)?;
        append_log(paths, &format!("Paused automatic sync until {local_str}"));
    }
    Ok(resume_at)
}

/// Clears manual/cooldown pauses and per-account `:nc` upload cooldowns, then resumes daemon if running.
pub fn clear_pause_and_cooldowns(paths: &AppPaths) -> Result<()> {
    let mut st = SyncStatus::load(paths);
    st.paused = false;
    st.paused_until = None;
    st.quota_limited_banner = None;
    st.account_upload_cooldowns.clear();
    if st.state == SyncState::Paused {
        st.state = SyncState::Idle;
        st.message = "Resuming sync...".to_string();
    }
    st.save(paths)?;
    if crate::ipc::is_daemon_running(paths) {
        let _ = crate::ipc::send_request(paths, &crate::ipc::IpcRequest::Resume);
    }
    Ok(())
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BandwidthQuotaHit {
    pub provider_hint: String,
    pub account_hint: Option<String>,
    pub detail: String,
}

/// Extracts only diagnostic message text (never `object` filenames) to eliminate false positives.
fn extract_diagnostic_message(line: &str) -> Option<String> {
    let trimmed = line.trim();
    if trimmed.is_empty() {
        return None;
    }
    if trimmed.starts_with('{')
        && let Ok(val) = serde_json::from_str::<serde_json::Value>(trimmed)
    {
        let level = val
            .get("level")
            .and_then(|v| v.as_str())
            .unwrap_or("")
            .to_ascii_lowercase();
        if !matches!(level.as_str(), "error" | "warning" | "notice" | "critical") {
            return None;
        }
        let msg = val.get("msg").and_then(|v| v.as_str())?.trim();
        if msg.starts_with("Transferred:")
            || matches!(
                msg,
                "Copied (new)" | "Copied (replaced existing)" | "Deleted" | "Moved" | "Made directory"
            )
        {
            return None;
        }
        return Some(msg.to_string());
    }
    if trimmed.contains("ERROR")
        || trimmed.contains("CRITICAL")
        || trimmed.contains("NOTICE")
        || trimmed.contains("Failed")
        || trimmed.contains("HTTP error")
    {
        return Some(trimmed.to_string());
    }
    None
}

/// Returns `true` when a single rclone stderr line indicates a hard provider bandwidth quota error
/// (used to stop `rclone` early after 3 repeated hits instead of hanging for hours).
pub fn is_hard_bandwidth_quota_line(line: &str) -> bool {
    let Some(msg) = extract_diagnostic_message(line) else {
        return false;
    };
    let lower = msg.to_ascii_lowercase();
    [
        "509 bandwidth",
        "http error 509",
        "bandwidth limit exceeded",
        "bandwidth quota exceeded",
        "transfer quota exceeded",
        "download quota exceeded",
        "upload quota exceeded",
        "userratelimitexceeded",
        "api_eoverquota",
    ]
    .iter()
    .any(|pat| lower.contains(pat))
}

/// Inspects `rclone` output for cloud transfer bandwidth quota errors (especially free MEGA `509`
/// and Google Drive `userRateLimitExceeded`), avoiding false positives on user filenames.
pub fn detect_bandwidth_quota_error(
    output: &str,
    accounts: &[crate::config::CloudAccount],
) -> Option<BandwidthQuotaHit> {
    let all_mega = !accounts.is_empty()
        && accounts
            .iter()
            .filter(|a| a.enabled)
            .all(|a| a.provider == crate::config::AccountProvider::Mega);

    for line in output.lines() {
        let Some(msg) = extract_diagnostic_message(line) else {
            continue;
        };
        let lower = msg.to_ascii_lowercase();
        let disk_full = lower.contains("disk full") || lower.contains("no space left");
        let matched = [
            "509 bandwidth limit",
            "http error 509",
            "status 509",
            "status code 509",
            "509 transfer",
            "bandwidth limit exceeded",
            "bandwidth quota exceeded",
            "transfer quota exceeded",
            "transfer limit exceeded",
            "download quota exceeded",
            "upload quota exceeded",
            "daily upload limit",
            "daily transfer limit",
            "traffic limit exceeded",
            "userratelimitexceeded",
            "user rate limit exceeded",
            "api_eoverquota",
        ]
        .iter()
        .any(|pat| lower.contains(pat))
            || (!disk_full && lower.contains("over quota") && (all_mega || lower.contains("mega")));

        if !matched {
            continue;
        }

        let account_hint = accounts
            .iter()
            .filter(|a| a.enabled)
            .find(|a| {
                let n = &a.name;
                msg.contains(&format!("{n}:"))
                    || msg.contains(&format!("[{n}]"))
                    || msg.contains(&format!("remote \"{n}"))
            })
            .map(|a| a.name.clone());

        let provider_hint = if let Some(acc_name) = &account_hint
            && let Some(acc) = accounts.iter().find(|a| &a.name == acc_name)
        {
            acc.provider.display_name()
        } else if lower.contains("userratelimitexceeded") || lower.contains("googleapi") {
            "Google Drive".to_string()
        } else if lower.contains("509")
            || lower.contains("mega")
            || lower.contains("eoverquota")
            || all_mega
        {
            "MEGA".to_string()
        } else {
            "Cloud provider".to_string()
        };

        return Some(BandwidthQuotaHit {
            provider_hint,
            account_hint,
            detail: msg,
        });
    }
    None
}

/// Validates that an external backup folder exists and does not overlap with `sync_dir`.
pub fn validate_backup_folder(sync_dir: &Path, ext_dir: &Path) -> Result<PathBuf> {
    if !ext_dir.exists() || !ext_dir.is_dir() {
        bail!("backup folder does not exist or is not a directory: {}", ext_dir.display());
    }
    let ext_canon = fs::canonicalize(ext_dir)
        .with_context(|| format!("failed to canonicalize {}", ext_dir.display()))?;
    let sync_canon = fs::canonicalize(sync_dir).unwrap_or_else(|_| sync_dir.to_path_buf());
    if ext_canon.starts_with(&sync_canon) || sync_canon.starts_with(&ext_canon) {
        bail!(
            "backup folder '{}' must not overlap with your CryptBox sync directory '{}'",
            ext_dir.display(),
            sync_dir.display()
        );
    }
    Ok(ext_canon)
}

fn backup_label_for(ext_canon: &Path, used: &mut std::collections::BTreeSet<String>) -> String {
    let base = ext_canon
        .file_name()
        .and_then(|n| n.to_str())
        .map(|s| s.trim())
        .filter(|s| !s.is_empty())
        .unwrap_or("folder");
    let safe_base: String = base
        .chars()
        .map(|c| if c.is_ascii_alphanumeric() || c == '_' || c == '-' || c == ' ' { c } else { '_' })
        .collect();
    let mut candidate = safe_base.clone();
    let mut idx = 2usize;
    while used.contains(&candidate) {
        candidate = format!("{safe_base}_{idx}");
        idx += 1;
    }
    used.insert(candidate.clone());
    candidate
}

fn mirror_external_dir(
    root_src: &Path,
    src_dir: &Path,
    dest_dir: &Path,
    excludes: &[String],
) -> usize {
    let mut changed = 0usize;
    let _ = fs::create_dir_all(dest_dir);
    let mut expected_names = std::collections::HashSet::new();

    if let Ok(rd) = fs::read_dir(src_dir) {
        for entry in rd.flatten() {
            let src_p = entry.path();
            let Ok(ft) = entry.file_type() else {
                continue;
            };
            if ft.is_symlink() {
                continue;
            }
            let name = entry.file_name();
            let name_str = name.to_string_lossy().to_string();
            if name_str.starts_with(".tmp_") || crate::daemon::is_excluded_path(root_src, &src_p, excludes) {
                continue;
            }
            let dst_p = dest_dir.join(&name);
            expected_names.insert(name);
            if ft.is_dir() {
                changed += mirror_external_dir(root_src, &src_p, &dst_p, excludes);
            } else if ft.is_file() {
                let src_meta = match entry.metadata() {
                    Ok(m) => m,
                    Err(_) => continue,
                };
                let needs_copy = match fs::metadata(&dst_p) {
                    Ok(dm) => {
                        let s_mt = src_meta.modified().ok();
                        let d_mt = dm.modified().ok();
                        dm.len() != src_meta.len() || s_mt != d_mt
                    }
                    Err(_) => true,
                };
                if needs_copy && fs::copy(&src_p, &dst_p).is_ok() {
                    if let Ok(mt) = src_meta.modified()
                        && let Ok(f) = fs::File::options().write(true).open(&dst_p)
                    {
                        let _ = f.set_modified(mt);
                    }
                    changed += 1;
                }
            }
        }
    }

    if let Ok(rd) = fs::read_dir(dest_dir) {
        for entry in rd.flatten() {
            let name = entry.file_name();
            if !expected_names.contains(&name) {
                let p = entry.path();
                if p.is_dir() {
                    let _ = fs::remove_dir_all(&p);
                } else {
                    let _ = fs::remove_file(&p);
                }
                changed += 1;
            }
        }
    }
    changed
}

/// Mirrors configured external local folders (e.g. `~/Documents`) into `<sync_dir>/Backups/<Name>/`
/// so they are automatically encrypted and synced to your cloud pool.
pub fn stage_external_backups(paths: &AppPaths, config: &AppConfig) -> Result<usize> {
    if config.backup_folders.is_empty() {
        return Ok(0);
    }
    let backups_root = config.sync_dir.join("Backups");
    let mut used = std::collections::BTreeSet::new();
    let mut total_changes = 0usize;

    for raw in &config.backup_folders {
        let trimmed = raw.trim();
        if trimmed.is_empty() {
            continue;
        }
        let ext_path = Path::new(trimmed);
        let ext_canon = match validate_backup_folder(&config.sync_dir, ext_path) {
            Ok(p) => p,
            Err(e) => {
                append_log(paths, &format!("External backup skipped for '{trimmed}': {e}"));
                continue;
            }
        };
        let label = backup_label_for(&ext_canon, &mut used);
        let dest = backups_root.join(&label);
        let n = mirror_external_dir(&ext_canon, &ext_canon, &dest, &config.exclude_patterns);
        total_changes += n;
    }
    if total_changes > 0 {
        append_log(
            paths,
            &format!("Staged {total_changes} external folder backup change(s) into Backups/"),
        );
    }
    Ok(total_changes)
}

/// Runs a single bidirectional encrypted sync using `rclone bisync` under an exclusive lock.
pub fn run_sync(
    paths: &AppPaths,
    config: &AppConfig,
    opts: SyncOptions,
) -> Result<SyncRunResult> {
    if crate::devices::DeviceRegistry::is_this_device_revoked(paths) {
        let mut st = SyncStatus::load(paths);
        st.state = SyncState::Error;
        st.message = "Device revoked — re-pair or rotate vault keys".to_string();
        st.last_error = Some(st.message.clone());
        let _ = st.save(paths);
        bail!("this device has been revoked from the vault registry");
    }

    paths.ensure_dirs()?;
    let mut active_cfg = config.clone();
    fs::create_dir_all(&active_cfg.sync_dir).with_context(|| {
        format!(
            "failed to create local sync directory {}",
            active_cfg.sync_dir.display()
        )
    })?;
    fs::create_dir_all(paths.bisync_workdir()).context("failed to create bisync workdir")?;

    // Acquire exclusive lock so CLI, GUI, and daemon never collide.
    let lock_file = OpenOptions::new()
        .create(true)
        .write(true)
        .truncate(false)
        .open(paths.sync_lock())
        .context("failed to open sync lock file")?;
    lock_file
        .try_lock_exclusive()
        .map_err(|_| anyhow::anyhow!("another sync is already in progress"))?;

    // Prune any expired per-account upload cooldowns before writing managed rclone.conf.
    let mut status = SyncStatus::load(paths);
    let now_prune = Utc::now();
    let before_nc = status.account_upload_cooldowns.len();
    status.account_upload_cooldowns.retain(|_, exp| *exp > now_prune);
    if status.account_upload_cooldowns.len() != before_nc {
        let _ = status.save(paths);
    }

    let record_pre_sync_err = |status: &mut SyncStatus, err: &anyhow::Error| {
        let raw_msg = format!("{err:#}");
        let clean_msg = {
            let c = rclone::clean_rclone_stderr(&raw_msg);
            if c.is_empty() { raw_msg } else { c }
        };
        append_log(paths, &format!("Sync FAILED: {clean_msg}"));
        if !opts.dry_run {
            status.state = SyncState::Error;
            status.message = clean_msg.clone();
            status.last_error = Some(clean_msg);
            status.progress = None;
            let _ = status.save(paths);
        }
        let _ = lock_file.unlock();
    };

    // Automatic cloud hydration: when local folder has no plaintext files (or contains
    // only accidental raw ciphertext) and cloud storage has files, automatically clean/adopt/pull
    // decrypted files locally before running `rclone bisync`.
    if !opts.dry_run {
        match auto_hydrate_empty_local_locked(
            paths,
            &mut active_cfg,
            &mut status,
            opts.force_resync,
            None,
        ) {
            Ok(true) => {
                append_log(
                    paths,
                    "Automatic Cloud -> Local hydration populated local folder — initializing bisync baseline",
                );
            }
            Ok(false) => {}
            Err(e) => {
                record_pre_sync_err(&mut status, &e);
                return Err(e);
            }
        }
    }

    if active_cfg.enabled_accounts().is_empty() {
        let err = anyhow::anyhow!(
            "no enabled cloud accounts configured. Add at least one account first."
        );
        record_pre_sync_err(&mut status, &err);
        return Err(err);
    }

    if !opts.dry_run
        && !active_cfg.gphotos_auto_import_remote.trim().is_empty()
        && let Err(e) = crate::photos::sync_google_photos_import(paths, &active_cfg, false)
    {
        append_log(paths, &format!("Google Photos auto-import warning: {e}"));
    }

    // Ensure managed rclone.conf, filter file, and upstream dirs are up to date.
    if let Err(e) = rclone::write_rclone_config(paths, &active_cfg) {
        record_pre_sync_err(&mut status, &e);
        return Err(e);
    }
    if let Err(e) = active_cfg.write_filter_file(paths) {
        record_pre_sync_err(&mut status, &e);
        return Err(e);
    }
    if let Err(e) = rclone::ensure_remote_dirs(paths, &active_cfg) {
        record_pre_sync_err(&mut status, &e);
        return Err(e);
    }

    if !opts.dry_run && !active_cfg.backup_folders.is_empty() {
        let _ = stage_external_backups(paths, &active_cfg);
    }

    let empty_baseline_and_local = count_local_files(&active_cfg.sync_dir, 1) == 0
        && crate::lansync::load_bisync_baseline_paths(paths).is_empty();
    let need_resync = opts.force_resync
        || active_cfg.needs_resync
        || !has_bisync_listings(paths)
        || empty_baseline_and_local;

    status.state = SyncState::Syncing;
    status.message = if need_resync {
        "Initializing encrypted bidirectional sync...".to_string()
    } else {
        "Syncing encrypted vault...".to_string()
    };
    let _ = status.save(paths);

    append_log(
        paths,
        &format!(
            "Starting bisync (resync={}, dry_run={}, bwlimit={}, dir={})",
            need_resync,
            opts.dry_run,
            if active_cfg.bwlimit.trim().is_empty() {
                "unlimited"
            } else {
                active_cfg.bwlimit.trim()
            },
            active_cfg.sync_dir.display()
        ),
    );

    let start = Instant::now();
    let vault_remote = format!("{VAULT_REMOTE_NAME}:");
    let backup_dir = if active_cfg.versioning_enabled && !opts.dry_run && !need_resync {
        let bd = crate::versions::next_backup_dir(paths);
        let _ = fs::create_dir_all(&bd);
        crate::set_private_permissions(&paths.versions_dir(), 0o700);
        Some(bd)
    } else {
        None
    };

    let modern_bisync = rclone::detected_rclone_version() >= (1, 66, 0);
    let pruned_lcks = prune_stale_bisync_locks(paths);
    if pruned_lcks > 0 {
        append_log(
            paths,
            &format!("Removed {pruned_lcks} orphaned rclone bisync lock file(s)"),
        );
    }
    let run_bisync_once = |force_flag: bool| -> Result<(std::process::ExitStatus, String)> {
        use std::io::{BufRead, BufReader};
        use std::process::Stdio;

        let mut cmd = rclone::rclone_command(Some(paths));
        cmd.arg("bisync")
            .arg(&active_cfg.sync_dir)
            .arg(&vault_remote)
            .arg("--ask-password=false")
            .arg("--config")
            .arg(paths.rclone_conf())
            .arg("--workdir")
            .arg(paths.bisync_workdir())
            .arg("--filters-file")
            .arg(paths.filter_file());
        if modern_bisync {
            cmd.arg("--conflict-resolve")
                .arg(&active_cfg.conflict_resolve)
                .arg("--conflict-loser")
                .arg("num")
                .arg("--resilient")
                .arg("--recover")
                .arg("--max-lock")
                .arg("2m")
                .arg("--create-empty-src-dirs");
        }
        cmd.arg("--use-json-log")
            .arg("--stats")
            .arg("1s")
            .arg("--stats-log-level")
            .arg("NOTICE")
            .arg("--verbose")
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());

        let now_mins = {
            use chrono::Timelike;
            let local = chrono::Local::now();
            (local.hour() * 60 + local.minute()) as u16
        };
        let effective_bwlimit =
            match crate::devices::evaluate_power_policy(&active_cfg, false, false, now_mins) {
                crate::devices::PowerPolicyDecision::Allow { effective_bwlimit } => effective_bwlimit,
                crate::devices::PowerPolicyDecision::AutoPause { .. } => None,
            };

        if modern_bisync
            && let Some(bd) = &backup_dir
        {
            cmd.arg("--backup-dir1").arg(bd);
            if let Some(snap_id) = bd.file_name().and_then(|n| n.to_str()) {
                let cloud_bd = format!(
                    "{VAULT_REMOTE_NAME}:{}/{snap_id}",
                    crate::config::CLOUD_TRASH_DIR
                );
                cmd.arg("--backup-dir2").arg(cloud_bd);
            }
        }
        if let Some(limit) = effective_bwlimit.as_deref()
            && !limit.trim().is_empty()
        {
            cmd.arg("--bwlimit").arg(limit.trim());
        }
        if let Some(tps) = recommended_tpslimit(&active_cfg) {
            cmd.arg("--tpslimit")
                .arg(tps)
                .arg("--tpslimit-burst")
                .arg(tps);
        }
        if need_resync {
            cmd.arg("--resync");
            if modern_bisync {
                cmd.arg("--resync-mode").arg("newer");
            }
        }
        if force_flag {
            cmd.arg("--force");
        }
        if opts.dry_run {
            cmd.arg("--dry-run");
        }

        let mut child = cmd.spawn().context("failed to execute `rclone bisync`")?;
        let stderr = child.stderr.take();
        let stdout = child.stdout.take();

        let mut collected = String::new();
        let mut last_progress_save = Instant::now() - Duration::from_secs(1);
        let mut live_status = SyncStatus::load(paths);
        let mut hard_quota_hits = 0usize;

        if let Some(err_stream) = stderr {
            for line in BufReader::new(err_stream).lines().map_while(Result::ok) {
                if let Some(prog) = parse_rclone_stats_json(&line)
                    && last_progress_save.elapsed() >= Duration::from_millis(500)
                {
                    live_status.state = SyncState::Syncing;
                    live_status.progress = Some(prog);
                    let _ = live_status.save(paths);
                    last_progress_save = Instant::now();
                }
                if is_hard_bandwidth_quota_line(&line) {
                    hard_quota_hits += 1;
                }
                collected.push_str(&line);
                collected.push('\n');
                if hard_quota_hits >= 3 {
                    append_log(
                        paths,
                        "Detected repeated cloud bandwidth quota error — stopping rclone early to avoid provider IP penalty",
                    );
                    let _ = child.kill();
                    break;
                }
            }
        }
        if let Some(out_stream) = stdout {
            for line in BufReader::new(out_stream).lines().map_while(Result::ok) {
                collected.push_str(&line);
                collected.push('\n');
            }
        }
        let exit = child.wait().context("failed waiting for `rclone bisync`")?;
        if hard_quota_hits >= 3 {
            let _ = prune_stale_bisync_locks(paths);
        }
        Ok((exit, collected.trim().to_string()))
    };

    let (mut exit_status, mut combined) = match run_bisync_once(opts.force) {
        Ok(res) => res,
        Err(e) => {
            record_pre_sync_err(&mut status, &e);
            return Err(e);
        }
    };

    // In tiny vaults (<= 3 local files), editing or deleting a single file triggers
    // rclone bisync's "all files were changed" safety abort. Retry once with --force.
    if !exit_status.success()
        && !opts.force
        && is_bisync_safety_abort(&combined)
        && count_local_files(&active_cfg.sync_dir, 4) <= 3
    {
        append_log(
            paths,
            "Small vault (<=3 files): retrying bisync with --force to allow legitimate change",
        );
        let retry = match run_bisync_once(true) {
            Ok(res) => res,
            Err(e) => {
                record_pre_sync_err(&mut status, &e);
                return Err(e);
            }
        };
        exit_status = retry.0;
        combined = retry.1;
    }

    let mut cooldown_failover_acc: Option<String> = None;
    if !exit_status.success()
        && !opts.dry_run
        && let Some(hit) = detect_bandwidth_quota_error(&combined, &active_cfg.accounts)
    {
        let enabled = active_cfg.enabled_accounts();
        if enabled.len() >= 2
            && let Some(acc_name) = &hit.account_hint
            && !status.account_upload_cooldowns.contains_key(acc_name)
        {
            let mut next_nc = status.active_nc_accounts(Utc::now());
            next_nc.insert(acc_name.clone());
            let writable_left = enabled.iter().filter(|a| !next_nc.contains(&a.name)).count();
            if writable_left >= 1 {
                let until = Utc::now() + chrono::Duration::hours(6);
                status.account_upload_cooldowns.insert(acc_name.clone(), until);
                let _ = status.save(paths);
                let _ = rclone::write_rclone_config(paths, &active_cfg);
                append_log(
                    paths,
                    &format!(
                        "Account '{acc_name}' hit transfer quota — marking read-only (:nc) for 6h and continuing sync on remaining pool accounts"
                    ),
                );
                let retry = run_bisync_once(opts.force)?;
                exit_status = retry.0;
                combined = retry.1;
                if exit_status.success() {
                    cooldown_failover_acc = Some(acc_name.clone());
                }
            }
        }
    }

    let duration_ms = start.elapsed().as_millis() as u64;

    if exit_status.success() {
        if let Some(summary) = summarize_rclone_sync_stats(&combined) {
            append_log(
                paths,
                &format!("Sync completed cleanly in {duration_ms} ms ({summary})"),
            );
        } else {
            append_log(paths, &format!("Sync completed in {duration_ms} ms"));
        }

        if !opts.dry_run {
            let now = Utc::now();
            let mut new_items = parse_activity_from_output(&combined, now);
            let had_activity = !new_items.is_empty();
            if had_activity {
                new_items.append(&mut status.recent_activity);
                new_items.truncate(MAX_RECENT_ACTIVITY);
                status.recent_activity = new_items;
            }
            status.conflicts = scan_conflicts(&active_cfg.sync_dir);
            let check_cloud_manifest = had_activity
                || need_resync
                || status
                    .last_cloud_manifest_check_at
                    .is_none_or(|t| (now - t).num_minutes() >= 15);
            if active_cfg.integrity_manifest_enabled {
                match crate::integrity::verify_and_update_manifest_with_options(
                    paths,
                    &active_cfg,
                    check_cloud_manifest,
                ) {
                    Ok(warnings) => {
                        for w in &warnings {
                            append_log(paths, &format!("INTEGRITY WARNING: {w}"));
                        }
                        status.integrity_warnings = warnings;
                        if check_cloud_manifest {
                            status.last_cloud_manifest_check_at = Some(now);
                        }
                    }
                    Err(e) => {
                        append_log(paths, &format!("Manifest update skipped: {e}"));
                    }
                }
            } else {
                status.integrity_warnings.clear();
            }
            status.state = if status.paused {
                SyncState::Paused
            } else {
                SyncState::Idle
            };
            status.message = if let Some(acc_name) = &cooldown_failover_acc {
                format!("Synced with '{acc_name}' in read-only cooldown ({duration_ms} ms)")
            } else if status.conflicts.is_empty() {
                format!("Synced cleanly ({duration_ms} ms)")
            } else {
                format!(
                    "Synced with {} conflict(s) to review",
                    status.conflicts.len()
                )
            };
            status.last_sync_at = Some(now);
            status.last_sync_duration_ms = Some(duration_ms);
            status.last_error = None;
            status.needs_force_sync = false;
            status.progress = None;
            status.quota_limited_banner = None;
            if !status.paused {
                status.paused_until = None;
            }
            status.bisync_initialized = true;
            status.total_syncs += 1;

            if active_cfg.versioning_enabled {
                let _ = crate::versions::prune_old_versions(paths, active_cfg.version_retention_days);
            }
            let mirror_due = had_activity
                || need_resync
                || status
                    .last_mirror_sync_at
                    .is_none_or(|t| (now - t).num_hours() >= 6);
            if active_cfg.mirrors_active() && mirror_due {
                match sync_critical_mirrors(paths, &active_cfg) {
                    Ok(n) => {
                        status.last_mirror_sync_at = Some(now);
                        if n > 0 {
                            append_log(
                                paths,
                                &format!("Mirrored {n} critical folder(s) across 2 accounts"),
                            );
                        }
                    }
                    Err(e) => {
                        append_log(paths, &format!("Critical mirror warning: {e}"));
                    }
                }
            }
            if !active_cfg.archive_only_folders.is_empty() {
                match sync_archive_only_folders(paths, &active_cfg) {
                    Ok(n) if n > 0 => {
                        append_log(paths, &format!("Archived {n} one-way folder(s) to cloud"));
                    }
                    Err(e) => {
                        append_log(paths, &format!("One-way archive warning: {e}"));
                    }
                    _ => {}
                }
            }
            let registry_due = had_activity
                || need_resync
                || status
                    .last_registry_sync_at
                    .is_none_or(|t| (now - t).num_minutes() >= 15);
            if registry_due {
                crate::devices::sync_registry_with_cloud(paths, &active_cfg);
                status.last_registry_sync_at = Some(now);
            }
            let _ = status.save(paths);

            if active_cfg.needs_resync {
                let mut updated = active_cfg.clone();
                updated.needs_resync = false;
                let _ = updated.save(paths);
            }
        }

        let _ = lock_file.unlock();
        Ok(SyncRunResult {
            duration_ms,
            used_resync: need_resync,
            output: combined,
        })
    } else {
        // Check for free MEGA / cloud transfer bandwidth quota errors.
        if !opts.dry_run
            && let Some(hit2) = detect_bandwidth_quota_error(&combined, &active_cfg.accounts)
            && let Some(resume_at) =
                compute_quota_resume_time_local(Utc::now(), &active_cfg.quota_limit_action)
        {
            let local_str = DateTime::<chrono::Local>::from(resume_at)
                .format("%b %d at %H:%M")
                .to_string();
            let banner = format!(
                "{} bandwidth limit reached — auto-paused until {} so your quota can reset. Already-uploaded files are safe and sync will resume automatically.",
                hit2.provider_hint, local_str
            );
            status.state = SyncState::Paused;
            status.paused = true;
            status.paused_until = Some(resume_at);
            status.quota_limited_banner = Some(banner.clone());
            status.message = banner.clone();
            status.last_error = None;
            status.needs_force_sync = false;
            status.progress = None;
            status.conflicts = scan_conflicts(&active_cfg.sync_dir);
            let _ = status.save(paths);
            append_log(paths, &format!("BANDWIDTH QUOTA COOLDOWN: {banner}"));
            let _ = lock_file.unlock();
            bail!("{banner}");
        }

        let safety_abort = is_bisync_safety_abort(&combined);
        let empty_dir_abort = is_empty_dir_abort(&combined);
        let summary_err = if empty_dir_abort {
            "Safety abort: local sync folder is empty. Keep at least one file or click 'Force Full Resync' to restore files from the cloud.".to_string()
        } else if safety_abort {
            "Safety abort: too many files changed/deleted. Review your files and click 'Approve & Force Sync' (or run `cryptbox sync --force`).".to_string()
        } else {
            let line = combined
                .lines()
                .rev()
                .find(|l| l.contains("ERROR") || l.contains("CRITICAL") || !l.trim().is_empty())
                .unwrap_or("rclone bisync failed");
            let cleaned = format_rclone_error_line(line);
            if cleaned.is_empty() {
                "rclone bisync failed".to_string()
            } else {
                cleaned
            }
        };

        append_log(paths, &format!("Sync FAILED ({duration_ms} ms): {summary_err}"));
        for line in combined.lines().rev().take(8).collect::<Vec<_>>().into_iter().rev() {
            append_log(paths, &format!("  err: {line}"));
        }

        if !opts.dry_run {
            status.state = SyncState::Error;
            status.message = summary_err.clone();
            status.last_error = Some(summary_err.clone());
            status.last_sync_duration_ms = Some(duration_ms);
            status.needs_force_sync = safety_abort;
            status.progress = None;
            status.conflicts = scan_conflicts(&active_cfg.sync_dir);
            let _ = status.save(paths);
        }

        let _ = lock_file.unlock();
        bail!("rclone bisync failed: {summary_err}");
    }
}

fn acquire_sync_lock_with_wait(paths: &AppPaths, wait_ms: u64) -> Result<fs::File> {
    let lock_file = OpenOptions::new()
        .create(true)
        .write(true)
        .truncate(false)
        .open(paths.sync_lock())
        .context("failed to open sync lock file")?;
    let deadline = Instant::now() + Duration::from_millis(wait_ms);
    loop {
        match lock_file.try_lock_exclusive() {
            Ok(()) => return Ok(lock_file),
            Err(_) if Instant::now() < deadline => {
                std::thread::sleep(Duration::from_millis(200));
            }
            Err(_) => bail!("another sync is already in progress"),
        }
    }
}

fn run_rclone_copy_with_progress(
    paths: &AppPaths,
    config: &AppConfig,
    mut cmd: std::process::Command,
    label: &str,
) -> Result<(std::process::ExitStatus, String)> {
    use std::io::{BufRead, BufReader};
    use std::process::Stdio;

    cmd.arg("--use-json-log")
        .arg("--stats")
        .arg("1s")
        .arg("--stats-log-level")
        .arg("NOTICE")
        .arg("--verbose")
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());

    let mut child = cmd
        .spawn()
        .with_context(|| format!("failed to execute `rclone copy` for {label}"))?;
    let stderr = child.stderr.take();
    let stdout = child.stdout.take();

    let mut collected = String::new();
    let mut last_progress_save = Instant::now() - Duration::from_secs(1);
    let mut live_status = SyncStatus::load(paths);
    let mut hard_quota_hits = 0usize;
    let _ = config;

    if let Some(err_stream) = stderr {
        for line in BufReader::new(err_stream).lines().map_while(Result::ok) {
            if let Some(prog) = parse_rclone_stats_json(&line)
                && last_progress_save.elapsed() >= Duration::from_millis(500)
            {
                live_status.state = SyncState::Syncing;
                live_status.progress = Some(prog);
                let _ = live_status.save(paths);
                last_progress_save = Instant::now();
            }
            if is_hard_bandwidth_quota_line(&line) {
                hard_quota_hits += 1;
            }
            collected.push_str(&line);
            collected.push('\n');
            if hard_quota_hits >= 3 {
                append_log(
                    paths,
                    "Detected repeated cloud bandwidth quota error during pull — stopping rclone early to avoid provider IP penalty",
                );
                let _ = child.kill();
                break;
            }
        }
    }
    if let Some(out_stream) = stdout {
        for line in BufReader::new(out_stream).lines().map_while(Result::ok) {
            collected.push_str(&line);
            collected.push('\n');
        }
    }
    let exit = child.wait().context("failed waiting for `rclone copy`")?;
    Ok((exit, collected.trim().to_string()))
}

fn handle_pull_quota_pause(
    paths: &AppPaths,
    config: &AppConfig,
    status: &mut SyncStatus,
    combined: &str,
) -> Option<String> {
    let hit = detect_bandwidth_quota_error(combined, &config.accounts)?;
    let resume_at = compute_quota_resume_time_local(Utc::now(), &config.quota_limit_action)?;
    let local_str = DateTime::<chrono::Local>::from(resume_at)
        .format("%b %d at %H:%M")
        .to_string();
    let banner = format!(
        "{} bandwidth limit reached — auto-paused until {} so your quota can reset. Already-downloaded files are safe locally and you can pull the rest later.",
        hit.provider_hint, local_str
    );
    status.state = SyncState::Paused;
    status.paused = true;
    status.paused_until = Some(resume_at);
    status.quota_limited_banner = Some(banner.clone());
    status.message = banner.clone();
    status.last_error = None;
    status.progress = None;
    let _ = status.save(paths);
    append_log(paths, &format!("BANDWIDTH QUOTA COOLDOWN (pull): {banner}"));
    Some(banner)
}

/// Lock-free helper (caller holds `sync.lock`) that copies all files from `cryptbox_vault:` into
/// `config.sync_dir` as readable plaintext and resets `bisync` listings.
fn copy_vault_to_local_locked(
    paths: &AppPaths,
    config: &AppConfig,
    status: &mut SyncStatus,
) -> Result<String> {
    rclone::write_rclone_config(paths, config)?;
    config.write_filter_file(paths)?;

    status.state = SyncState::Syncing;
    status.message = "Pulling cloud folders & files locally...".to_string();
    status.last_error = None;
    status.progress = None;
    let _ = status.save(paths);

    append_log(
        paths,
        &format!(
            "Starting Cloud -> Local vault pull into {}",
            config.sync_dir.display()
        ),
    );
    let src = format!("{VAULT_REMOTE_NAME}:");
    let mut cmd = rclone::rclone_command(Some(paths));
    cmd.arg("copy")
        .arg(&src)
        .arg(&config.sync_dir)
        .arg("--ask-password=false")
        .arg("--config")
        .arg(paths.rclone_conf())
        .arg("--filter-from")
        .arg(paths.filter_file())
        .arg("--create-empty-src-dirs");

    let now_mins = {
        use chrono::Timelike;
        let local = chrono::Local::now();
        (local.hour() * 60 + local.minute()) as u16
    };
    if let crate::devices::PowerPolicyDecision::Allow {
        effective_bwlimit: Some(limit),
    } = crate::devices::evaluate_power_policy(config, false, false, now_mins)
        && !limit.trim().is_empty()
    {
        cmd.arg("--bwlimit").arg(limit.trim());
    }

    let (exit_status, combined) = run_rclone_copy_with_progress(paths, config, cmd, "vault")?;
    if !exit_status.success() {
        if let Some(banner) = handle_pull_quota_pause(paths, config, status, &combined) {
            bail!("{banner}");
        }
        let line = combined
            .lines()
            .rev()
            .find(|l| l.contains("ERROR") || l.contains("CRITICAL") || !l.trim().is_empty())
            .unwrap_or("rclone copy failed");
        let summary = {
            let c = rclone::clean_rclone_stderr(line);
            if c.is_empty() {
                "rclone copy failed".to_string()
            } else {
                c
            }
        };
        bail!("cloud pull failed: {summary}");
    }

    let now = Utc::now();
    let mut new_items = parse_activity_from_output(&combined, now);
    if !new_items.is_empty() {
        new_items.append(&mut status.recent_activity);
        new_items.truncate(MAX_RECENT_ACTIVITY);
        status.recent_activity = new_items;
    }
    let _ = reset_bisync_state(paths);
    Ok(combined)
}

/// Lock-free helper (caller holds `sync.lock`) that copies plain (unencrypted) files from a single
/// account into `dest_dir`, skipping vault subfolders and removing any accidental ciphertext.
fn copy_plain_account_to_local_locked(
    paths: &AppPaths,
    config: &AppConfig,
    acc: &crate::config::CloudAccount,
    dest_dir: &Path,
    status: &mut SyncStatus,
) -> Result<String> {
    rclone::write_rclone_config(paths, config)?;
    let clean_sub = acc.remote_subdir.trim_matches('/');
    let src_spec = if acc.provider == crate::config::AccountProvider::Local {
        acc.remote_subdir.clone()
    } else {
        format!("{}:", acc.name)
    };

    status.state = SyncState::Syncing;
    status.message = format!("Pulling existing files from '{}' locally...", acc.name);
    status.last_error = None;
    status.progress = None;
    let _ = status.save(paths);

    append_log(
        paths,
        &format!(
            "Starting plain Cloud -> Local pull from '{}' into {}",
            acc.name,
            dest_dir.display()
        ),
    );
    let mut cmd = rclone::rclone_command(Some(paths));
    cmd.arg("copy")
        .arg(&src_spec)
        .arg(dest_dir)
        .arg("--ask-password=false")
        .arg("--config")
        .arg(paths.rclone_conf())
        .arg("--create-empty-src-dirs")
        .arg("--exclude")
        .arg("/CryptBoxVault/**")
        .arg("--exclude")
        .arg("/cryptbox_vault/**")
        .arg("--exclude")
        .arg("/.cryptbox_*");
    if acc.provider != crate::config::AccountProvider::Local && !clean_sub.is_empty() {
        cmd.arg("--exclude").arg(format!("/{clean_sub}/**"));
    }

    let (exit_status, combined) = run_rclone_copy_with_progress(paths, config, cmd, &acc.name)?;
    if !exit_status.success() {
        if let Some(banner) = handle_pull_quota_pause(paths, config, status, &combined) {
            bail!("{banner}");
        }
        let line = combined
            .lines()
            .rev()
            .find(|l| l.contains("ERROR") || l.contains("CRITICAL") || !l.trim().is_empty())
            .unwrap_or("rclone copy failed");
        let summary = {
            let c = rclone::clean_rclone_stderr(line);
            if c.is_empty() {
                "rclone copy failed".to_string()
            } else {
                c
            }
        };
        bail!("pull from '{}' failed: {summary}", acc.name);
    }

    // Safety net: remove any accidental raw `RCLONE\x00\x00` ciphertext immediately.
    let found_cipher = rclone::scan_local_rclone_ciphertext(dest_dir, 300);
    if !found_cipher.is_empty() {
        let removed = rclone::remove_local_ciphertext_files(dest_dir).unwrap_or(0);
        bail!(
            "Blocked raw pull from '{}': detected {removed} encrypted (unreadable) file(s) and removed them from your local folder. Connect your existing encrypted vault (e.g. 'clouds_encrypted') and click 'Download from Cloud' so CryptBox decrypts them locally.",
            acc.name
        );
    }

    let now = Utc::now();
    let mut new_items = parse_activity_from_output(&combined, now);
    if !new_items.is_empty() {
        new_items.append(&mut status.recent_activity);
        new_items.truncate(MAX_RECENT_ACTIVITY);
        status.recent_activity = new_items;
    }
    Ok(combined)
}

fn copy_user_prefs(dst: &mut AppConfig, src: &AppConfig) {
    dst.poll_interval_secs = src.poll_interval_secs;
    dst.debounce_secs = src.debounce_secs;
    dst.bwlimit = src.bwlimit.clone();
    dst.pause_on_battery = src.pause_on_battery;
    dst.pause_on_metered = src.pause_on_metered;
    dst.quiet_hours_bwlimit = src.quiet_hours_bwlimit.clone();
    dst.quiet_hours_range = src.quiet_hours_range.clone();
    dst.quota_limit_action = src.quota_limit_action.clone();
    dst.close_to_tray = src.close_to_tray;
    dst.theme_mode = src.theme_mode.clone();
    dst.light_mode = src.light_mode;
    dst.lan_push_enabled = src.lan_push_enabled;
    dst.lan_sync_enabled = src.lan_sync_enabled;
    dst.push_relay_url = src.push_relay_url.clone();
    dst.integrity_manifest_enabled = src.integrity_manifest_enabled;
    dst.versioning_enabled = src.versioning_enabled;
    dst.version_retention_days = src.version_retention_days;
    dst.exclude_patterns = src.exclude_patterns.clone();
    dst.backup_folders = src.backup_folders.clone();
    dst.desktop_auto_lock_mins = src.desktop_auto_lock_mins;
    dst.webdav_bind_addr = src.webdav_bind_addr.clone();
    dst.webdav_user = src.webdav_user.clone();
    dst.selective_excluded_folders = src.selective_excluded_folders.clone();
    dst.auto_import_plain_root = src.auto_import_plain_root;
}

/// Result summary after applying per-machine Selective Folder Sync settings.
#[derive(Debug, Clone, Default)]
pub struct SelectiveSyncReport {
    pub excluded_folders: Vec<String>,
    pub newly_excluded: Vec<String>,
    pub newly_included: Vec<String>,
    pub removed_local_folders: Vec<String>,
    pub kept_unsynced_local_folders: Vec<String>,
}

/// Applies the full list of cloud-only (excluded) folders for THIS machine.
///
/// Safety ordering: writes `filters.txt` (anchored `- /<folder>/**`), marks `needs_resync = true`,
/// and clears `bisync` listings BEFORE deleting any local folder copy — and only deletes a local
/// folder when it is confirmed to exist in `cryptbox_vault:`.
pub fn apply_selective_sync_folders(
    paths: &AppPaths,
    config: &mut AppConfig,
    excluded_folders: Vec<String>,
    remove_local_copies: bool,
) -> Result<SelectiveSyncReport> {
    use std::collections::BTreeSet;

    let mut next_set = BTreeSet::new();
    for raw in excluded_folders {
        let norm = AppConfig::normalize_selective_folder(&raw)?;
        next_set.insert(norm);
    }
    let next_excluded: Vec<String> = next_set.iter().cloned().collect();

    let mut prev_set = BTreeSet::new();
    for raw in &config.selective_excluded_folders {
        if let Ok(norm) = AppConfig::normalize_selective_folder(raw) {
            prev_set.insert(norm);
        }
    }
    // Also detect legacy `<folder>/**` or `/<folder>/**` rules in `exclude_patterns`.
    let mut legacy_dirs = BTreeSet::new();
    for p in &config.exclude_patterns {
        let clean = p.trim().trim_start_matches('/');
        if let Some(dir) = clean.strip_suffix("/**")
            && !dir.contains('*')
            && let Ok(norm) = AppConfig::normalize_selective_folder(dir)
        {
            legacy_dirs.insert(norm.clone());
            prev_set.insert(norm);
        }
    }

    let newly_excluded: Vec<String> = next_set.difference(&prev_set).cloned().collect();
    let newly_included: Vec<String> = prev_set.difference(&next_set).cloned().collect();

    config.selective_excluded_folders = next_excluded.clone();
    // Clean any matching legacy pattern entries for folders managed by selective sync.
    if !legacy_dirs.is_empty() {
        config.exclude_patterns.retain(|p| {
            let clean = p.trim().trim_start_matches('/');
            if let Some(dir) = clean.strip_suffix("/**")
                && !dir.contains('*')
                && let Ok(norm) = AppConfig::normalize_selective_folder(dir)
            {
                return !(next_set.contains(&norm) || newly_included.contains(&norm));
            }
            true
        });
    }

    // Critical safety ordering: persist updated filter rules & reset bisync state FIRST
    // so local folder removal can never propagate as a cloud deletion.
    config.needs_resync = true;
    config.save(paths)?;
    reset_bisync_state(paths)?;
    let _ = crate::ipc::send_request(paths, &crate::ipc::IpcRequest::ReloadConfig);

    let mut removed_local_folders = Vec::new();
    let mut kept_unsynced_local_folders = Vec::new();

    if remove_local_copies {
        let root_canon = fs::canonicalize(&config.sync_dir).ok();
        for rel in &newly_excluded {
            let local_path = config.sync_dir.join(rel);
            if !local_path.is_dir() {
                continue;
            }
            let is_inside = match (&root_canon, fs::canonicalize(&local_path).ok()) {
                (Some(r), Some(lp)) => lp.starts_with(r) && lp != *r,
                _ => false,
            };
            if !is_inside {
                continue;
            }
            if rclone::cloud_vault_path_exists(paths, config, rel) {
                fs::remove_dir_all(&local_path).with_context(|| {
                    format!(
                        "failed to remove local copy of cloud-only folder {}",
                        local_path.display()
                    )
                })?;
                append_log(
                    paths,
                    &format!("Selective sync: removed local copy of '{rel}' (kept safe in cloud)"),
                );
                removed_local_folders.push(rel.clone());
            } else {
                append_log(
                    paths,
                    &format!(
                        "Selective sync: kept local '{rel}' on disk because it is not yet synced to cloud"
                    ),
                );
                kept_unsynced_local_folders.push(rel.clone());
            }
        }
    }

    Ok(SelectiveSyncReport {
        excluded_folders: next_excluded,
        newly_excluded,
        newly_included,
        removed_local_folders,
        kept_unsynced_local_folders,
    })
}

/// Toggles a single folder between synced locally (`sync_locally = true`) and cloud-only (`false`).
pub fn set_folder_selective_sync(
    paths: &AppPaths,
    config: &mut AppConfig,
    folder: &str,
    sync_locally: bool,
    remove_local_copy: bool,
) -> Result<SelectiveSyncReport> {
    let norm = AppConfig::normalize_selective_folder(folder)?;
    let mut excluded: Vec<String> = config.selective_excluded_folders.clone();
    if sync_locally {
        excluded.retain(|f| {
            let f_clean = f.trim().replace('\\', "/");
            let f_clean = f_clean.trim_matches('/');
            f_clean != norm
        });
    } else if !excluded.iter().any(|f| {
        let f_clean = f.trim().replace('\\', "/");
        let f_clean = f_clean.trim_matches('/');
        f_clean == norm
    }) {
        excluded.push(norm);
    }
    apply_selective_sync_folders(paths, config, excluded, remove_local_copy)
}

/// Configures this machine to sync ONLY the specified top-level folders (keeping all others cloud-only).
pub fn sync_only_folders(
    paths: &AppPaths,
    config: &mut AppConfig,
    keep_folders: &[String],
    remove_local_copies: bool,
) -> Result<SelectiveSyncReport> {
    use std::collections::BTreeSet;
    let mut keep_set = BTreeSet::new();
    for raw in keep_folders {
        keep_set.insert(AppConfig::normalize_selective_folder(raw)?);
    }
    let all_top = rclone::list_vault_folders(paths, config)?;
    let excluded: Vec<String> = all_top
        .into_iter()
        .filter(|f| !keep_set.contains(f))
        .collect();
    apply_selective_sync_folders(paths, config, excluded, remove_local_copies)
}

/// Automatic Cloud -> Local hydration (caller holds `sync.lock`).
/// Returns `Ok(true)` if existing cloud files were automatically pulled locally.
fn auto_hydrate_empty_local_locked(
    paths: &AppPaths,
    active_cfg: &mut AppConfig,
    status: &mut SyncStatus,
    force_resync: bool,
    sys_rclone_conf_override: Option<&Path>,
) -> Result<bool> {
    fs::create_dir_all(&active_cfg.sync_dir)?;
    if count_local_plaintext_files(&active_cfg.sync_dir, 1) > 0 {
        return Ok(false);
    }

    let has_accidental_ciphertext =
        !rclone::scan_local_rclone_ciphertext(&active_cfg.sync_dir, 20).is_empty();

    // Preserve safety abort if user intentionally deleted the last file of an already-synced vault.
    let had_prior_synced_files = has_bisync_listings(paths)
        && status.bisync_initialized
        && !active_cfg.needs_resync
        && !force_resync
        && !has_accidental_ciphertext
        && !crate::lansync::load_bisync_baseline_paths(paths).is_empty();
    if had_prior_synced_files {
        return Ok(false);
    }

    if has_accidental_ciphertext {
        let removed = rclone::remove_local_ciphertext_files(&active_cfg.sync_dir).unwrap_or(0);
        let _ = reset_bisync_state(paths);
        active_cfg.needs_resync = true;
        let _ = active_cfg.save(paths);
        append_log(
            paths,
            &format!(
                "Auto-cleaned {removed} accidental raw rclone ciphertext file(s) from local sync folder"
            ),
        );
    }

    // 1. Existing files in currently configured `cryptbox_vault:`
    if !active_cfg.enabled_accounts().is_empty() {
        let _ = rclone::write_rclone_config(paths, active_cfg);
        let _ = active_cfg.write_filter_file(paths);
        if let Ok(entries) = rclone::list_cloud_vault_dir(paths, active_cfg, "")
            && !entries.is_empty()
        {
            append_log(
                paths,
                &format!(
                    "Local folder is empty while cloud vault has {} top-level item(s) — auto-pulling decrypted files",
                    entries.len()
                ),
            );
            copy_vault_to_local_locked(paths, active_cfg, status)?;
            active_cfg.needs_resync = true;
            let _ = active_cfg.save(paths);
            return Ok(true);
        }
    }

    // 2. Unadopted non-empty `type = crypt` remote in system `rclone.conf` (e.g. `clouds_encrypted`)
    let sys_conf = sys_rclone_conf_override.map(Path::to_path_buf).or_else(|| {
        if rclone::is_system_profile_paths(paths) {
            rclone::system_rclone_config_path()
        } else {
            None
        }
    });
    let mut sys_remotes: Vec<rclone::SystemRcloneRemote> = Vec::new();
    if let Some(conf_p) = sys_conf
        && let Ok(rclone::SystemRcloneScan::Found { remotes }) =
            rclone::discover_rclone_remotes_at_path(&conf_p, false, None)
    {
        let allow_auto_adopt = active_cfg.enabled_accounts().is_empty() || has_accidental_ciphertext;
        if allow_auto_adopt {
            for cr in remotes.iter().filter(|r| {
                r.remote_type == "crypt"
                    && !rclone::crypt_remote_matches_config(Some(paths), r, active_cfg)
            }) {
                if let Ok(mut adopted_cfg) =
                    rclone::adopt_existing_crypt_remote(&remotes, cr, active_cfg.sync_dir.clone())
                {
                    copy_user_prefs(&mut adopted_cfg, active_cfg);
                    adopted_cfg.needs_resync = true;
                    let _ = rclone::write_rclone_config(paths, &adopted_cfg);
                    let _ = adopted_cfg.write_filter_file(paths);
                    if let Ok(entries) = rclone::list_cloud_vault_dir(paths, &adopted_cfg, "")
                        && entries.iter().any(|e| !e.name.starts_with(".cryptbox_"))
                    {
                        append_log(
                            paths,
                            &format!(
                                "Auto-adopted existing encrypted remote '{}' ({} top-level item(s)) — pulling decrypted files locally",
                                cr.name,
                                entries.len()
                            ),
                        );
                        *active_cfg = adopted_cfg;
                        let _ = active_cfg.save(paths);
                        copy_vault_to_local_locked(paths, active_cfg, status)?;
                        return Ok(true);
                    }
                }
            }
        }
        sys_remotes = remotes;
        if allow_auto_adopt && !active_cfg.enabled_accounts().is_empty() {
            let _ = rclone::write_rclone_config(paths, active_cfg);
        }
    }

    // 3. Plain (unencrypted) files on enabled cloud accounts (only when explicitly opted in)
    if active_cfg.auto_import_plain_root {
        let plain_candidates: Vec<_> = active_cfg
            .enabled_accounts()
            .into_iter()
            .filter(|acc| {
                acc.provider != crate::config::AccountProvider::Local
                    && !acc.remote_subdir.trim_matches('/').is_empty()
                    && rclone::find_crypt_remote_wrapping_account(&sys_remotes, &acc.name).is_none()
            })
            .cloned()
            .collect();
        let mut pulled_any_plain = false;
        for acc in plain_candidates {
            let clean_sub = acc.remote_subdir.trim_matches('/');
            if let Ok(entries) = rclone::list_raw_account_dir(paths, active_cfg, &acc.name, "") {
                let plain_entries: Vec<_> = entries
                    .into_iter()
                    .filter(|e| {
                        e.name != "CryptBoxVault"
                            && e.name != "cryptbox_vault"
                            && e.name != clean_sub
                            && !e.name.starts_with(".cryptbox_")
                    })
                    .collect();
                if !plain_entries.is_empty()
                    && !rclone::listing_looks_like_ciphertext(&plain_entries)
                {
                    append_log(
                        paths,
                        &format!(
                            "Auto-pulling {} plain item(s) from '{}' locally",
                            plain_entries.len(),
                            acc.name
                        ),
                    );
                    copy_plain_account_to_local_locked(
                        paths,
                        active_cfg,
                        &acc,
                        &active_cfg.sync_dir,
                        status,
                    )?;
                    pulled_any_plain = true;
                }
            }
        }
        if pulled_any_plain {
            let _ = reset_bisync_state(paths);
            active_cfg.needs_resync = true;
            let _ = active_cfg.save(paths);
            return Ok(true);
        }
    }

    Ok(false)
}

/// Public wrapper for automatic Cloud -> Local hydration with an optional explicit
/// system `rclone.conf` path (used by tests and CLI/daemon tooling).
pub fn auto_hydrate_empty_local_with_system_conf(
    paths: &AppPaths,
    config: &mut AppConfig,
    sys_rclone_conf: Option<&Path>,
) -> Result<bool> {
    paths.ensure_dirs()?;
    let lock_file = acquire_sync_lock_with_wait(paths, 4_000)?;
    let mut status = SyncStatus::load(paths);
    let res = auto_hydrate_empty_local_locked(paths, config, &mut status, false, sys_rclone_conf);
    let _ = lock_file.unlock();
    res
}

/// Non-destructively pulls all encrypted vault folders & files from `cryptbox_vault:` into
/// `config.sync_dir`, then resets `bisync` listings and marks `needs_resync = true` so the next
/// two-way sync starts cleanly with the newly populated local folder.
pub fn pull_vault_from_cloud(paths: &AppPaths, config: &AppConfig) -> Result<SyncRunResult> {
    if config.enabled_accounts().is_empty() {
        bail!("no enabled cloud accounts configured. Add at least one account first.");
    }
    if crate::devices::DeviceRegistry::is_this_device_revoked(paths) {
        let mut st = SyncStatus::load(paths);
        st.state = SyncState::Error;
        st.message = "Device revoked — re-pair or rotate vault keys".to_string();
        st.last_error = Some(st.message.clone());
        let _ = st.save(paths);
        bail!("this device has been revoked from the vault registry");
    }

    paths.ensure_dirs()?;
    fs::create_dir_all(&config.sync_dir).with_context(|| {
        format!(
            "failed to create local sync directory {}",
            config.sync_dir.display()
        )
    })?;

    let lock_file = acquire_sync_lock_with_wait(paths, 4_000)?;
    let mut status = SyncStatus::load(paths);
    let record_err = |st: &mut SyncStatus, err: &anyhow::Error| {
        let raw = format!("{err:#}");
        let clean = {
            let c = rclone::clean_rclone_stderr(&raw);
            if c.is_empty() { raw } else { c }
        };
        append_log(paths, &format!("Pull FAILED: {clean}"));
        st.state = SyncState::Error;
        st.message = clean.clone();
        st.last_error = Some(clean);
        st.progress = None;
        let _ = st.save(paths);
        let _ = lock_file.unlock();
    };

    if let Err(e) = rclone::write_rclone_config(paths, config) {
        record_err(&mut status, &e);
        return Err(e);
    }
    if let Err(e) = config.write_filter_file(paths) {
        record_err(&mut status, &e);
        return Err(e);
    }

    status.state = SyncState::Syncing;
    status.message = "Pulling cloud folders & files locally...".to_string();
    status.last_error = None;
    status.progress = None;
    let _ = status.save(paths);

    append_log(
        paths,
        &format!(
            "Starting Cloud -> Local vault pull into {}",
            config.sync_dir.display()
        ),
    );
    let start = Instant::now();
    let src = format!("{VAULT_REMOTE_NAME}:");
    let mut cmd = rclone::rclone_command(Some(paths));
    cmd.arg("copy")
        .arg(&src)
        .arg(&config.sync_dir)
        .arg("--ask-password=false")
        .arg("--config")
        .arg(paths.rclone_conf())
        .arg("--filter-from")
        .arg(paths.filter_file())
        .arg("--create-empty-src-dirs");

    let now_mins = {
        use chrono::Timelike;
        let local = chrono::Local::now();
        (local.hour() * 60 + local.minute()) as u16
    };
    if let crate::devices::PowerPolicyDecision::Allow {
        effective_bwlimit: Some(limit),
    } = crate::devices::evaluate_power_policy(config, false, false, now_mins)
        && !limit.trim().is_empty()
    {
        cmd.arg("--bwlimit").arg(limit.trim());
    }

    let (exit_status, combined) = match run_rclone_copy_with_progress(paths, config, cmd, "vault") {
        Ok(r) => r,
        Err(e) => {
            record_err(&mut status, &e);
            return Err(e);
        }
    };
    let duration_ms = start.elapsed().as_millis() as u64;

    if exit_status.success() {
        let now = Utc::now();
        let mut new_items = parse_activity_from_output(&combined, now);
        if !new_items.is_empty() {
            new_items.append(&mut status.recent_activity);
            new_items.truncate(MAX_RECENT_ACTIVITY);
            status.recent_activity = new_items;
        }
        let _ = reset_bisync_state(paths);
        let mut updated_cfg = config.clone();
        updated_cfg.needs_resync = true;
        let _ = updated_cfg.save(paths);

        status.state = if status.paused {
            SyncState::Paused
        } else {
            SyncState::Idle
        };
        status.message = format!("Pulled cloud files locally ({duration_ms} ms)");
        status.last_sync_at = Some(now);
        status.last_sync_duration_ms = Some(duration_ms);
        status.last_error = None;
        status.needs_force_sync = false;
        status.progress = None;
        status.quota_limited_banner = None;
        status.total_syncs += 1;
        let _ = status.save(paths);
        append_log(paths, &format!("Pull completed in {duration_ms} ms"));
        let _ = lock_file.unlock();
        Ok(SyncRunResult {
            duration_ms,
            used_resync: true,
            output: combined,
        })
    } else {
        if let Some(banner) = handle_pull_quota_pause(paths, config, &mut status, &combined) {
            let _ = lock_file.unlock();
            bail!("{banner}");
        }
        let line = combined
            .lines()
            .rev()
            .find(|l| l.contains("ERROR") || l.contains("CRITICAL") || !l.trim().is_empty())
            .unwrap_or("rclone copy failed");
        let summary = {
            let c = rclone::clean_rclone_stderr(line);
            if c.is_empty() {
                "rclone copy failed".to_string()
            } else {
                c
            }
        };
        append_log(paths, &format!("Pull FAILED ({duration_ms} ms): {summary}"));
        status.state = SyncState::Error;
        status.message = summary.clone();
        status.last_error = Some(summary.clone());
        status.last_sync_duration_ms = Some(duration_ms);
        status.progress = None;
        let _ = status.save(paths);
        let _ = lock_file.unlock();
        bail!("cloud pull failed: {summary}");
    }
}

/// Non-destructively pulls existing plain (unencrypted) folders & files from a single cloud/local
/// account root directly into `config.sync_dir` (when `into_root` is `true`) or
/// `config.sync_dir/Imported_<account>/`, safely excluding any encrypted vault subfolders.
pub fn pull_plain_account_to_local(
    paths: &AppPaths,
    config: &AppConfig,
    account_name: &str,
    into_root: bool,
) -> Result<PathBuf> {
    let acc = config
        .accounts
        .iter()
        .find(|a| a.name == account_name)
        .with_context(|| format!("account '{account_name}' not found"))?;
    let clean_sub = acc.remote_subdir.trim_matches('/');
    if acc.is_pool_compatible()
        && acc.provider != crate::config::AccountProvider::Local
        && clean_sub.is_empty()
    {
        bail!(
            "Account '{}' stores encrypted vault files at its root — click 'Pull cloud -> local' on Home or Files so CryptBox decrypts them into your local folder.",
            acc.name
        );
    }
    // Block raw pulls on accounts backed by an existing rclone `crypt` remote (e.g. `clouds_encrypted`).
    if let Ok(rclone::SystemRcloneScan::Found { remotes }) =
        rclone::discover_system_rclone_remotes(false, None)
        && let Some(cr) = rclone::find_crypt_remote_wrapping_account(&remotes, &acc.name)
    {
        bail!(
            "Account '{}' is backed by your encrypted vault '{}'. Do not import it raw (that downloads encrypted files). Connect '{}' on Dashboard or Accounts, then click 'Download from Cloud' to download normal readable files.",
            acc.name,
            cr.name,
            cr.name
        );
    }
    // Pre-flight listing check: refuse to copy raw rclone ciphertext into the local sync folder.
    if let Ok(entries) = rclone::list_raw_account_dir(paths, config, account_name, "")
        && rclone::listing_looks_like_ciphertext(&entries)
    {
        bail!(
            "Account '{}' contains encrypted (unreadable) file(s) (not plain files). Connect your encrypted vault on Dashboard or Accounts and click 'Download from Cloud' so CryptBox decrypts them into normal readable local files.",
            acc.name
        );
    }

    paths.ensure_dirs()?;
    let dest_dir = if into_root {
        config.sync_dir.clone()
    } else {
        config.sync_dir.join(format!("Imported_{}", acc.name))
    };
    fs::create_dir_all(&dest_dir).with_context(|| {
        format!(
            "failed to create local destination directory {}",
            dest_dir.display()
        )
    })?;

    let lock_file = acquire_sync_lock_with_wait(paths, 4_000)?;
    let mut status = SyncStatus::load(paths);
    let record_err = |st: &mut SyncStatus, err: &anyhow::Error| {
        let raw = format!("{err:#}");
        let clean = {
            let c = rclone::clean_rclone_stderr(&raw);
            if c.is_empty() { raw } else { c }
        };
        append_log(paths, &format!("Pull FAILED: {clean}"));
        st.state = SyncState::Error;
        st.message = clean.clone();
        st.last_error = Some(clean);
        st.progress = None;
        let _ = st.save(paths);
        let _ = lock_file.unlock();
    };

    if let Err(e) = rclone::write_rclone_config(paths, config) {
        record_err(&mut status, &e);
        return Err(e);
    }

    let src_spec = if acc.provider == crate::config::AccountProvider::Local {
        acc.remote_subdir.clone()
    } else {
        format!("{}:", acc.name)
    };

    status.state = SyncState::Syncing;
    status.message = format!("Pulling existing files from '{}' locally...", acc.name);
    status.last_error = None;
    status.progress = None;
    let _ = status.save(paths);

    append_log(
        paths,
        &format!(
            "Starting plain Cloud -> Local pull from '{}' into {}",
            acc.name,
            dest_dir.display()
        ),
    );
    let start = Instant::now();
    let mut cmd = rclone::rclone_command(Some(paths));
    cmd.arg("copy")
        .arg(&src_spec)
        .arg(&dest_dir)
        .arg("--ask-password=false")
        .arg("--config")
        .arg(paths.rclone_conf())
        .arg("--create-empty-src-dirs")
        .arg("--exclude")
        .arg("/CryptBoxVault/**")
        .arg("--exclude")
        .arg("/cryptbox_vault/**")
        .arg("--exclude")
        .arg("/.cryptbox_*");
    if acc.provider != crate::config::AccountProvider::Local && !clean_sub.is_empty() {
        cmd.arg("--exclude").arg(format!("/{clean_sub}/**"));
    }

    let (exit_status, combined) =
        match run_rclone_copy_with_progress(paths, config, cmd, &acc.name) {
            Ok(r) => r,
            Err(e) => {
                record_err(&mut status, &e);
                return Err(e);
            }
        };
    let duration_ms = start.elapsed().as_millis() as u64;

    if exit_status.success() {
        // Safety net: if any downloaded files contain raw `RCLONE\x00\x00` ciphertext (e.g.
        // `filename_encryption = off` or `obfuscate`), remove them immediately so local files
        // are never left encrypted on disk.
        let found_cipher = rclone::scan_local_rclone_ciphertext(&dest_dir, 300);
        if !found_cipher.is_empty() {
            let removed = rclone::remove_local_ciphertext_files(&dest_dir).unwrap_or(0);
            let msg = format!(
                "Blocked raw pull from '{}': detected {removed} encrypted (unreadable) file(s) and removed them from your local folder. Connect your existing encrypted vault (e.g. 'clouds_encrypted') and click 'Download from Cloud' so CryptBox decrypts them locally.",
                acc.name
            );
            append_log(paths, &msg);
            status.state = SyncState::Error;
            status.message = msg.clone();
            status.last_error = Some(msg.clone());
            status.progress = None;
            let _ = status.save(paths);
            let _ = lock_file.unlock();
            bail!("{msg}");
        }

        let now = Utc::now();
        let mut new_items = parse_activity_from_output(&combined, now);
        if !new_items.is_empty() {
            new_items.append(&mut status.recent_activity);
            new_items.truncate(MAX_RECENT_ACTIVITY);
            status.recent_activity = new_items;
        }
        let _ = reset_bisync_state(paths);
        let mut updated_cfg = config.clone();
        updated_cfg.needs_resync = true;
        let _ = updated_cfg.save(paths);

        status.state = if status.paused {
            SyncState::Paused
        } else {
            SyncState::Idle
        };
        status.message = format!(
            "Pulled files from '{}' into {}",
            acc.name,
            dest_dir.display()
        );
        status.last_sync_at = Some(now);
        status.last_sync_duration_ms = Some(duration_ms);
        status.last_error = None;
        status.progress = None;
        status.total_syncs += 1;
        let _ = status.save(paths);
        append_log(
            paths,
            &format!("Pull from '{}' completed in {duration_ms} ms", acc.name),
        );
        let _ = lock_file.unlock();
        Ok(dest_dir)
    } else {
        if let Some(banner) = handle_pull_quota_pause(paths, config, &mut status, &combined) {
            let _ = lock_file.unlock();
            bail!("{banner}");
        }
        let line = combined
            .lines()
            .rev()
            .find(|l| l.contains("ERROR") || l.contains("CRITICAL") || !l.trim().is_empty())
            .unwrap_or("rclone copy failed");
        let summary = {
            let c = rclone::clean_rclone_stderr(line);
            if c.is_empty() {
                "rclone copy failed".to_string()
            } else {
                c
            }
        };
        append_log(
            paths,
            &format!("Pull FAILED for '{}' ({duration_ms} ms): {summary}", acc.name),
        );
        status.state = SyncState::Error;
        status.message = summary.clone();
        status.last_error = Some(summary.clone());
        status.last_sync_duration_ms = Some(duration_ms);
        status.progress = None;
        let _ = status.save(paths);
        let _ = lock_file.unlock();
        bail!("pull from '{}' failed: {summary}", acc.name);
    }
}
