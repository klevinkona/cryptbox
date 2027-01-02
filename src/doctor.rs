use crate::config::{AppConfig, AppPaths};
use crate::integrity;
use crate::ipc::{self, IpcRequest};
use crate::keyring;
use crate::mount;
use crate::pqcrypto;
use crate::rclone;
#[cfg(unix)]
use anyhow::Result;
use fs2::FileExt;
use serde::{Deserialize, Serialize};
use std::fs::{self, OpenOptions};
#[cfg(unix)]
use std::path::Path;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum CheckSeverity {
    Ok,
    Warn,
    Fail,
}

impl CheckSeverity {
    pub fn tag(self) -> &'static str {
        match self {
            CheckSeverity::Ok => "OK",
            CheckSeverity::Warn => "WARN",
            CheckSeverity::Fail => "FAIL",
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DoctorCheck {
    pub id: String,
    pub label: String,
    pub severity: CheckSeverity,
    pub detail: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub hint: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DoctorReport {
    pub version: String,
    pub profile: String,
    pub checks: Vec<DoctorCheck>,
    pub ok_count: usize,
    pub warn_count: usize,
    pub fail_count: usize,
}

impl DoctorReport {
    fn from_checks(profile: String, checks: Vec<DoctorCheck>) -> Self {
        let mut ok_count = 0usize;
        let mut warn_count = 0usize;
        let mut fail_count = 0usize;
        for c in &checks {
            match c.severity {
                CheckSeverity::Ok => ok_count += 1,
                CheckSeverity::Warn => warn_count += 1,
                CheckSeverity::Fail => fail_count += 1,
            }
        }
        Self {
            version: env!("CARGO_PKG_VERSION").to_string(),
            profile,
            checks,
            ok_count,
            warn_count,
            fail_count,
        }
    }
}

fn check_rclone_binary() -> DoctorCheck {
    let bin = rclone::rclone_bin();
    let ver = rclone::detected_rclone_version();
    let ver_str = format!("v{}.{}.{}", ver.0, ver.1, ver.2);
    if ver == (0, 0, 0) {
        return DoctorCheck {
            id: "rclone_binary".to_string(),
            label: "rclone binary".to_string(),
            severity: CheckSeverity::Fail,
            detail: format!("could not run `{}`", bin.display()),
            hint: Some("Install rclone >= 1.66 or reinstall the CryptBox .deb package.".to_string()),
        };
    }
    if ver >= (1, 66, 0) {
        DoctorCheck {
            id: "rclone_binary".to_string(),
            label: "rclone binary".to_string(),
            severity: CheckSeverity::Ok,
            detail: format!("{} ({ver_str})", bin.display()),
            hint: None,
        }
    } else if ver >= (1, 61, 0) {
        DoctorCheck {
            id: "rclone_binary".to_string(),
            label: "rclone binary".to_string(),
            severity: CheckSeverity::Warn,
            detail: format!("{} ({ver_str} — bisync flags need >= 1.66)", bin.display()),
            hint: Some("Upgrade rclone to 1.66+ for full bisync resilience features.".to_string()),
        }
    } else {
        DoctorCheck {
            id: "rclone_binary".to_string(),
            label: "rclone binary".to_string(),
            severity: CheckSeverity::Fail,
            detail: format!("{} ({ver_str} < 1.61)", bin.display()),
            hint: Some("Upgrade rclone to 1.66+ (lacks native config encryption & modern bisync).".to_string()),
        }
    }
}

fn check_vault_config(paths: &AppPaths) -> (DoctorCheck, Option<AppConfig>) {
    if !paths.config_toml().exists() {
        return (
            DoctorCheck {
                id: "vault_config".to_string(),
                label: "Vault configuration".to_string(),
                severity: CheckSeverity::Warn,
                detail: format!("not initialized yet ({})", paths.config_toml().display()),
                hint: Some("Run `cryptbox init` or open the GUI setup wizard.".to_string()),
            },
            None,
        );
    }
    if crate::config::is_zero_trust_locked(paths) {
        return (
            DoctorCheck {
                id: "vault_config".to_string(),
                label: "Vault configuration".to_string(),
                severity: CheckSeverity::Warn,
                detail: "Zero-Trust vault is locked (Master Passphrase not loaded in RAM)".to_string(),
                hint: Some("Set CRYPTBOX_MASTER_PASS or unlock in the CryptBox GUI.".to_string()),
            },
            None,
        );
    }
    match AppConfig::load(paths) {
        Ok(cfg) => {
            let enabled = cfg.enabled_accounts().len();
            let dir_ok = if cfg.sync_dir.exists() {
                cfg.sync_dir.is_dir()
                    && fs::metadata(&cfg.sync_dir)
                        .map(|m| !m.permissions().readonly())
                        .unwrap_or(false)
            } else {
                false
            };
            if !dir_ok {
                return (
                    DoctorCheck {
                        id: "vault_config".to_string(),
                        label: "Vault configuration".to_string(),
                        severity: CheckSeverity::Warn,
                        detail: format!(
                            "{enabled} active account(s), sync dir missing or read-only: {}",
                            cfg.sync_dir.display()
                        ),
                        hint: Some("Create or fix write permissions on your local sync folder.".to_string()),
                    },
                    Some(cfg),
                );
            }
            let detail = format!(
                "{enabled} enabled / {} total account(s), sync_dir={}",
                cfg.accounts.len(),
                cfg.sync_dir.display()
            );
            (
                DoctorCheck {
                    id: "vault_config".to_string(),
                    label: "Vault configuration".to_string(),
                    severity: CheckSeverity::Ok,
                    detail,
                    hint: if enabled == 0 {
                        Some("Add at least one cloud account via `cryptbox account` or the GUI.".to_string())
                    } else {
                        None
                    },
                },
                Some(cfg),
            )
        }
        Err(e) => (
            DoctorCheck {
                id: "vault_config".to_string(),
                label: "Vault configuration".to_string(),
                severity: CheckSeverity::Fail,
                detail: format!("failed to load config.toml: {e}"),
                hint: Some("Check your keyring secret or CRYPTBOX_CONFIG_PASS.".to_string()),
            },
            None,
        ),
    }
}

fn check_secret_permissions(paths: &AppPaths) -> DoctorCheck {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let targets: [(&str, std::path::PathBuf, u32); 5] = [
            ("config_dir", paths.config_dir.clone(), 0o700),
            ("data_dir", paths.data_dir.clone(), 0o700),
            ("config.toml", paths.config_toml(), 0o600),
            ("rclone.conf", paths.rclone_conf(), 0o600),
            (".config_key", paths.config_dir.join(".config_key"), 0o600),
        ];
        let mut bad = Vec::new();
        let mut checked = 0usize;
        for (name, path, expected_mode) in targets {
            if !path.exists() {
                continue;
            }
            checked += 1;
            if let Ok(meta) = fs::metadata(&path) {
                let mode = meta.permissions().mode() & 0o777;
                if (mode & 0o077) != 0 {
                    bad.push(format!("{name} ({mode:04o}, expected {expected_mode:04o})"));
                }
            }
        }
        if bad.is_empty() {
            DoctorCheck {
                id: "secret_permissions".to_string(),
                label: "Secret file permissions".to_string(),
                severity: CheckSeverity::Ok,
                detail: format!("checked {checked} path(s), all restricted to owner"),
                hint: None,
            }
        } else {
            DoctorCheck {
                id: "secret_permissions".to_string(),
                label: "Secret file permissions".to_string(),
                severity: CheckSeverity::Fail,
                detail: format!("overly permissive: {}", bad.join(", ")),
                hint: Some("Run `chmod 700` on CryptBox dirs and `chmod 600` on secret files.".to_string()),
            }
        }
    }
    #[cfg(not(unix))]
    {
        let _ = paths;
        DoctorCheck {
            id: "secret_permissions".to_string(),
            label: "Secret file permissions".to_string(),
            severity: CheckSeverity::Ok,
            detail: "managed by Windows NTFS ACLs / DPAPI".to_string(),
            hint: None,
        }
    }
}

fn check_encryption_at_rest(paths: &AppPaths) -> DoctorCheck {
    let backend = keyring::active_backend_label(paths);
    if !paths.config_toml().exists() {
        return DoctorCheck {
            id: "encryption_at_rest".to_string(),
            label: "Encryption at rest".to_string(),
            severity: CheckSeverity::Ok,
            detail: format!("not initialized yet (backend: {backend})"),
            hint: None,
        };
    }
    let toml_enc = keyring::is_config_toml_encrypted(paths);
    let conf_exists = paths.rclone_conf().exists();
    let conf_enc = keyring::is_rclone_conf_encrypted(paths);
    let ok = toml_enc && (!conf_exists || conf_enc);
    DoctorCheck {
        id: "encryption_at_rest".to_string(),
        label: "Encryption at rest".to_string(),
        severity: if ok { CheckSeverity::Ok } else { CheckSeverity::Warn },
        detail: format!(
            "config.toml={} | rclone.conf={} | backend={backend}",
            if toml_enc { "encrypted" } else { "plaintext" },
            if !conf_exists {
                "missing"
            } else if conf_enc {
                "encrypted"
            } else {
                "obscured-only"
            }
        ),
        hint: if ok {
            None
        } else {
            Some("Enable 'Encrypt local config.toml & rclone.conf' in Settings.".to_string())
        },
    }
}

fn check_daemon_health(paths: &AppPaths) -> DoctorCheck {
    let expected = format!("pong:{}", env!("CARGO_PKG_VERSION"));
    match ipc::send_request(paths, &IpcRequest::Ping) {
        Ok(ipc::IpcResponse::Ok { message, .. }) if message == expected => DoctorCheck {
            id: "daemon_health".to_string(),
            label: "Background daemon".to_string(),
            severity: CheckSeverity::Ok,
            detail: format!("running ({message})"),
            hint: None,
        },
        Ok(ipc::IpcResponse::Ok { message, .. }) => DoctorCheck {
            id: "daemon_health".to_string(),
            label: "Background daemon".to_string(),
            severity: CheckSeverity::Warn,
            detail: format!("version mismatch (daemon='{message}', expected='{expected}')"),
            hint: Some("Restart daemon (`systemctl --user restart cryptbox-daemon.service` or `cryptbox daemon`).".to_string()),
        },
        _ => DoctorCheck {
            id: "daemon_health".to_string(),
            label: "Background daemon".to_string(),
            severity: CheckSeverity::Warn,
            detail: "not running".to_string(),
            hint: Some("Start auto-sync with `cryptbox daemon` or `systemctl --user enable --now cryptbox-daemon.service`.".to_string()),
        },
    }
}

fn check_stale_locks(paths: &AppPaths) -> DoctorCheck {
    let mut notes = Vec::new();
    let mut sync_active = false;
    let sync_lock = paths.sync_lock();
    if sync_lock.exists()
        && let Ok(f) = OpenOptions::new().read(true).write(true).open(&sync_lock)
    {
        if f.try_lock_exclusive().is_ok() {
            let _ = f.unlock();
        } else {
            sync_active = true;
            notes.push("sync.lock is currently held by an active sync".to_string());
        }
    }
    let stale_bisync = if !sync_active {
        fs::read_dir(paths.bisync_workdir())
            .map(|rd| {
                rd.flatten()
                    .filter(|e| e.path().extension().and_then(|x| x.to_str()) == Some("lck"))
                    .count()
            })
            .unwrap_or(0)
    } else {
        0
    };
    if stale_bisync > 0 {
        notes.push(format!("{stale_bisync} orphaned bisync .lck file(s)"));
    }
    let mount_info = mount::active_mount_info(paths);
    if let Some((pid, mp)) = mount_info {
        notes.push(format!("Smart Sync mounted (pid={pid}, {mp})"));
    }
    let webdav_info = mount::active_webdav_info(paths);
    if let Some((pid, url, _)) = webdav_info {
        notes.push(format!("WebDAV active (pid={pid}, {url})"));
    }
    let detail = if notes.is_empty() {
        "no stale locks or orphaned PID files".to_string()
    } else {
        notes.join(" • ")
    };
    DoctorCheck {
        id: "stale_locks".to_string(),
        label: "Locks & PID files".to_string(),
        severity: if stale_bisync > 0 {
            CheckSeverity::Warn
        } else {
            CheckSeverity::Ok
        },
        detail,
        hint: if stale_bisync > 0 {
            Some("Orphaned bisync .lck files are automatically cleaned on the next sync.".to_string())
        } else {
            None
        },
    }
}

fn check_mount_support() -> DoctorCheck {
    match mount::check_mount_support() {
        Ok(msg) => DoctorCheck {
            id: "mount_support".to_string(),
            label: "Smart Sync mount support".to_string(),
            severity: CheckSeverity::Ok,
            detail: msg,
            hint: None,
        },
        Err(e) => DoctorCheck {
            id: "mount_support".to_string(),
            label: "Smart Sync mount support".to_string(),
            severity: CheckSeverity::Warn,
            detail: e.to_string(),
            hint: Some("Optional: install `fuse3` (Linux) or WinFsp (Windows) for virtual drive mounting.".to_string()),
        },
    }
}

#[cfg(unix)]
fn free_bytes_at(path: &Path) -> Result<u64> {
    use std::ffi::CString;
    use std::os::unix::ffi::OsStrExt;

    let probe = if path.exists() {
        path
    } else {
        path.parent().unwrap_or_else(|| Path::new("/"))
    };
    let c_path = CString::new(probe.as_os_str().as_bytes())?;
    let mut stat: libc::statvfs = unsafe { std::mem::zeroed() };
    let rc = unsafe { libc::statvfs(c_path.as_ptr(), &mut stat) };
    if rc != 0 {
        anyhow::bail!("statvfs failed for {}", probe.display());
    }
    #[allow(clippy::unnecessary_cast)]
    let avail = (stat.f_bavail as u64).saturating_mul(stat.f_frsize as u64);
    Ok(avail)
}

fn check_disk_space(paths: &AppPaths, cfg: Option<&AppConfig>) -> DoctorCheck {
    #[cfg(unix)]
    {
        let target = cfg
            .map(|c| c.sync_dir.as_path())
            .filter(|p| p.exists())
            .unwrap_or(paths.data_dir.as_path());
        match free_bytes_at(target) {
            Ok(free) => {
                let gib = 1024u64 * 1024 * 1024;
                let mib = 1024u64 * 1024;
                let severity = if free >= gib {
                    CheckSeverity::Ok
                } else if free >= 200 * mib {
                    CheckSeverity::Warn
                } else {
                    CheckSeverity::Fail
                };
                DoctorCheck {
                    id: "disk_space".to_string(),
                    label: "Local disk space".to_string(),
                    severity,
                    detail: format!("{} free on {}", rclone::format_bytes(free), target.display()),
                    hint: if severity == CheckSeverity::Ok {
                        None
                    } else {
                        Some("Free disk space or exclude large folders with `cryptbox selective exclude`.".to_string())
                    },
                }
            }
            Err(e) => DoctorCheck {
                id: "disk_space".to_string(),
                label: "Local disk space".to_string(),
                severity: CheckSeverity::Warn,
                detail: format!("unable to check free space: {e}"),
                hint: None,
            },
        }
    }
    #[cfg(not(unix))]
    {
        let _ = (paths, cfg);
        DoctorCheck {
            id: "disk_space".to_string(),
            label: "Local disk space".to_string(),
            severity: CheckSeverity::Ok,
            detail: "skipped on non-Unix host".to_string(),
            hint: None,
        }
    }
}

fn check_integrity_manifest(paths: &AppPaths, cfg: Option<&AppConfig>) -> DoctorCheck {
    let mpath = integrity::manifest_path(paths);
    if !mpath.is_file() {
        return DoctorCheck {
            id: "integrity_manifest".to_string(),
            label: "Integrity manifest".to_string(),
            severity: CheckSeverity::Warn,
            detail: "no manifest.json created yet".to_string(),
            hint: Some("Run `cryptbox sync` to generate the ML-DSA-87 + Ed25519 signed manifest.".to_string()),
        };
    }
    let Some(cfg) = cfg else {
        return DoctorCheck {
            id: "integrity_manifest".to_string(),
            label: "Integrity manifest".to_string(),
            severity: CheckSeverity::Warn,
            detail: "cannot verify signature until vault config is unlocked".to_string(),
            hint: None,
        };
    };
    let raw = match fs::read_to_string(&mpath) {
        Ok(s) => s,
        Err(e) => {
            return DoctorCheck {
                id: "integrity_manifest".to_string(),
                label: "Integrity manifest".to_string(),
                severity: CheckSeverity::Fail,
                detail: format!("unreadable manifest.json: {e}"),
                hint: Some("Check file permissions or run `cryptbox sync`.".to_string()),
            };
        }
    };
    let parsed: integrity::SignedManifest = match serde_json::from_str(&raw) {
        Ok(m) => m,
        Err(e) => {
            return DoctorCheck {
                id: "integrity_manifest".to_string(),
                label: "Integrity manifest".to_string(),
                severity: CheckSeverity::Fail,
                detail: format!("corrupted manifest.json: {e}"),
                hint: Some("Investigate external modification before running `cryptbox sync`.".to_string()),
            };
        }
    };
    match integrity::verify_manifest_signature_details(&parsed, Some(paths), cfg) {
        Ok(()) => DoctorCheck {
            id: "integrity_manifest".to_string(),
            label: "Integrity manifest".to_string(),
            severity: CheckSeverity::Ok,
            detail: format!(
                "valid signature (seq={}, {} tracked file(s))",
                parsed.sequence,
                parsed.entries.len()
            ),
            hint: None,
        },
        Err(reason) => DoctorCheck {
            id: "integrity_manifest".to_string(),
            label: "Integrity manifest".to_string(),
            severity: CheckSeverity::Fail,
            detail: format!("signature INVALID: {reason}"),
            hint: Some("manifest.json may have been modified externally; audit vault before syncing.".to_string()),
        },
    }
}

fn check_process_hardening() -> DoctorCheck {
    let h = pqcrypto::harden_process_memory();
    let ok = h.dumpable_cleared && h.core_dumps_disabled;
    DoctorCheck {
        id: "process_hardening".to_string(),
        label: "Process memory guard".to_string(),
        severity: if ok || cfg!(not(unix)) {
            CheckSeverity::Ok
        } else {
            CheckSeverity::Warn
        },
        detail: format!(
            "dumpable_off={} | core_dumps_off={} | mlock={}",
            h.dumpable_cleared, h.core_dumps_disabled, h.mlock_supported
        ),
        hint: None,
    }
}

fn check_inotify_watches(cfg: Option<&AppConfig>) -> DoctorCheck {
    #[cfg(target_os = "linux")]
    {
        let max_watches = fs::read_to_string("/proc/sys/fs/inotify/max_user_watches")
            .ok()
            .and_then(|s| s.trim().parse::<u64>().ok());
        let Some(limit) = max_watches else {
            return DoctorCheck {
                id: "inotify_watches".to_string(),
                label: "Linux inotify watches".to_string(),
                severity: CheckSeverity::Ok,
                detail: "/proc/sys/fs/inotify/max_user_watches not readable".to_string(),
                hint: None,
            };
        };
        let mut dir_count: u64 = 0;
        if let Some(c) = cfg
            && c.sync_dir.is_dir()
        {
            let mut stack = vec![c.sync_dir.clone()];
            while let Some(dir) = stack.pop() {
                dir_count += 1;
                if dir_count >= 50_000 {
                    break;
                }
                if let Ok(rd) = fs::read_dir(&dir) {
                    for ent in rd.flatten() {
                        if let Ok(ft) = ent.file_type()
                            && ft.is_dir()
                            && !ft.is_symlink()
                        {
                            stack.push(ent.path());
                        }
                    }
                }
            }
        }
        let low_limit = limit < 65_536 || (dir_count > 0 && dir_count.saturating_mul(2) > limit);
        DoctorCheck {
            id: "inotify_watches".to_string(),
            label: "Linux inotify watches".to_string(),
            severity: if low_limit {
                CheckSeverity::Warn
            } else {
                CheckSeverity::Ok
            },
            detail: format!("max_user_watches={limit}, vault_dirs~={dir_count}"),
            hint: if low_limit {
                Some(
                    "Increase fs.inotify.max_user_watches (e.g. `sudo sysctl -w fs.inotify.max_user_watches=524288` and persist in /etc/sysctl.d/99-cryptbox.conf) so large folders never miss instant change events."
                        .to_string(),
                )
            } else {
                None
            },
        }
    }
    #[cfg(not(target_os = "linux"))]
    {
        let _ = cfg;
        DoctorCheck {
            id: "inotify_watches".to_string(),
            label: "Linux inotify watches".to_string(),
            severity: CheckSeverity::Ok,
            detail: "inotify check not applicable on this OS".to_string(),
            hint: None,
        }
    }
}

/// Runs all 11 CryptBox environment, security, daemon, and storage health checks.
pub fn run_doctor(paths: &AppPaths) -> DoctorReport {
    let profile = AppPaths::active_profile_name();
    let mut checks = Vec::with_capacity(11);
    checks.push(check_rclone_binary());
    let (cfg_check, cfg) = check_vault_config(paths);
    checks.push(cfg_check);
    checks.push(check_secret_permissions(paths));
    checks.push(check_encryption_at_rest(paths));
    checks.push(check_daemon_health(paths));
    checks.push(check_stale_locks(paths));
    checks.push(check_mount_support());
    checks.push(check_disk_space(paths, cfg.as_ref()));
    checks.push(check_integrity_manifest(paths, cfg.as_ref()));
    checks.push(check_process_hardening());
    checks.push(check_inotify_watches(cfg.as_ref()));
    DoctorReport::from_checks(profile, checks)
}

/// Formats a `DoctorReport` as a readable aligned CLI summary table.
pub fn format_report_text(report: &DoctorReport) -> String {
    let mut out = String::new();
    out.push_str(&format!(
        "CryptBox v{} Doctor — profile '{}'\n",
        report.version, report.profile
    ));
    out.push_str("------------------------------------------------------------\n");
    for c in &report.checks {
        out.push_str(&format!(
            "  [{:<4}] {:<26} {}\n",
            c.severity.tag(),
            c.label,
            c.detail
        ));
        if let Some(hint) = &c.hint {
            out.push_str(&format!("         -> {hint}\n"));
        }
    }
    out.push_str("------------------------------------------------------------\n");
    out.push_str(&format!(
        "Summary: {} ok, {} warning(s), {} failure(s)\n",
        report.ok_count, report.warn_count, report.fail_count
    ));
    out
}
