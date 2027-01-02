use crate::config::{AccountProvider, AppConfig, AppPaths, CloudAccount, VAULT_REMOTE_NAME};
use crate::{rclone, sync};
use anyhow::{Context, Result, bail};
use chrono::{DateTime, Utc};
use hmac::{Hmac, Mac};
use serde::{Deserialize, Serialize};
use sha2::Sha512;
use std::collections::BTreeMap;
use std::fs;
use std::path::Path;

type HmacSha512 = Hmac<Sha512>;

pub const DEVICES_REGISTRY_FILE: &str = ".cryptbox_devices.json";
pub const POOL_CONFIG_CLOUD_FILE: &str = ".cryptbox_pool_config.json";

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct DeviceRecord {
    pub device_id: String,
    pub hostname: String,
    pub os: String,
    pub app_version: String,
    pub first_seen_at: DateTime<Utc>,
    pub last_sync_at: DateTime<Utc>,
    #[serde(default)]
    pub revoked: bool,
    #[serde(default)]
    pub revoked_at: Option<DateTime<Utc>>,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct DeviceRegistry {
    #[serde(default)]
    pub devices: Vec<DeviceRecord>,
}

/// Returns or generates a stable per-installation device ID stored under `data_dir/device_id`.
pub fn local_device_id(paths: &AppPaths) -> Result<String> {
    paths.ensure_dirs()?;
    let id_file = paths.data_dir.join("device_id");
    if let Ok(raw) = fs::read_to_string(&id_file) {
        let trimmed = raw.trim().to_string();
        if !trimmed.is_empty() && trimmed.len() <= 64 {
            return Ok(trimmed);
        }
    }
    let id = crate::random_hex(8);
    fs::write(&id_file, &id)?;
    crate::set_private_permissions(&id_file, 0o600);
    Ok(id)
}

pub fn local_hostname() -> String {
    let raw = std::env::var("HOSTNAME")
        .or_else(|_| std::env::var("COMPUTERNAME"))
        .ok()
        .or_else(|| fs::read_to_string("/etc/hostname").ok())
        .unwrap_or_else(|| "cryptbox-device".to_string());
    let cleaned: String = raw
        .trim()
        .chars()
        .filter(|c| c.is_ascii_graphic() || *c == ' ')
        .take(64)
        .collect();
    if cleaned.is_empty() {
        "cryptbox-device".to_string()
    } else {
        cleaned
    }
}

pub fn current_os_label() -> &'static str {
    if cfg!(target_os = "android") {
        "Android"
    } else if cfg!(target_os = "windows") {
        "Windows"
    } else if cfg!(target_os = "macos") {
        "macOS"
    } else {
        "Linux"
    }
}

impl DeviceRegistry {
    fn registry_path(paths: &AppPaths) -> std::path::PathBuf {
        paths.data_dir.join("devices.json")
    }

    pub fn load(paths: &AppPaths) -> Self {
        let p = Self::registry_path(paths);
        fs::read_to_string(&p)
            .ok()
            .and_then(|s| serde_json::from_str(&s).ok())
            .unwrap_or_default()
    }

    pub fn save(&self, paths: &AppPaths) -> Result<()> {
        paths.ensure_dirs()?;
        let p = Self::registry_path(paths);
        let tmp = paths.data_dir.join(".tmp_devices.json");
        let json = serde_json::to_string_pretty(self)?;
        fs::write(&tmp, json)?;
        crate::set_private_permissions(&tmp, 0o600);
        fs::rename(&tmp, &p)?;
        crate::set_private_permissions(&p, 0o600);
        Ok(())
    }

    pub fn merge_from(&mut self, other: &DeviceRegistry) {
        for rem in &other.devices {
            if let Some(cur) = self.devices.iter_mut().find(|d| d.device_id == rem.device_id) {
                if rem.last_sync_at > cur.last_sync_at {
                    cur.hostname = rem.hostname.clone();
                    cur.os = rem.os.clone();
                    cur.app_version = rem.app_version.clone();
                    cur.last_sync_at = rem.last_sync_at;
                }
                if rem.first_seen_at < cur.first_seen_at {
                    cur.first_seen_at = rem.first_seen_at;
                }
                if rem.revoked {
                    cur.revoked = true;
                    cur.revoked_at = match (cur.revoked_at, rem.revoked_at) {
                        (Some(a), Some(b)) => Some(a.max(b)),
                        (Some(a), None) => Some(a),
                        (None, Some(b)) => Some(b),
                        (None, None) => None,
                    };
                }
            } else {
                self.devices.push(rem.clone());
            }
        }
    }

    /// Upserts this device into the local `data/devices.json` registry while preserving
    /// any existing `revoked` flag.
    pub fn record_heartbeat(paths: &AppPaths) -> Result<DeviceRecord> {
        let dev_id = local_device_id(paths)?;
        let now = Utc::now();
        let host = local_hostname();
        let os = current_os_label().to_string();
        let ver = env!("CARGO_PKG_VERSION").to_string();

        let mut reg = Self::load(paths);
        let record = if let Some(existing) = reg.devices.iter_mut().find(|d| d.device_id == dev_id) {
            existing.hostname = host;
            existing.os = os;
            existing.app_version = ver;
            existing.last_sync_at = now;
            existing.clone()
        } else {
            let rec = DeviceRecord {
                device_id: dev_id,
                hostname: host,
                os,
                app_version: ver,
                first_seen_at: now,
                last_sync_at: now,
                revoked: false,
                revoked_at: None,
            };
            reg.devices.push(rec.clone());
            rec
        };
        reg.save(paths)?;
        Ok(record)
    }

    pub fn is_this_device_revoked(paths: &AppPaths) -> bool {
        let Ok(dev_id) = local_device_id(paths) else {
            return false;
        };
        Self::load(paths)
            .devices
            .iter()
            .any(|d| d.device_id == dev_id && d.revoked)
    }

    pub fn set_device_revoked(paths: &AppPaths, device_id: &str, revoked: bool) -> Result<bool> {
        let mut reg = Self::load(paths);
        let Some(dev) = reg.devices.iter_mut().find(|d| d.device_id == device_id) else {
            return Ok(false);
        };
        dev.revoked = revoked;
        dev.revoked_at = if revoked { Some(Utc::now()) } else { None };
        reg.save(paths)?;
        Ok(true)
    }

    pub fn remove_device(paths: &AppPaths, device_id: &str) -> Result<bool> {
        let mut reg = Self::load(paths);
        let before = reg.devices.len();
        reg.devices.retain(|d| d.device_id != device_id);
        let changed = reg.devices.len() != before;
        if changed {
            reg.save(paths)?;
        }
        Ok(changed)
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct SignedPoolConfig {
    version: u32,
    updated_at: DateTime<Utc>,
    origin_device_id: String,
    origin_hostname: String,
    accounts: Vec<CloudAccount>,
    hmac_sha512_hex: String,
}

#[derive(Debug, Clone)]
pub struct PendingPoolUpdate {
    pub origin_hostname: String,
    pub updated_at: DateTime<Utc>,
    pub added_accounts: Vec<String>,
    pub removed_accounts: Vec<String>,
    pub updated_accounts: Vec<String>,
    pub cloud_accounts: Vec<CloudAccount>,
}

fn pool_config_hmac(
    paths: Option<&AppPaths>,
    config: &AppConfig,
    snap: &SignedPoolConfig,
) -> Result<Vec<u8>> {
    let ikm = crate::pqcrypto::canonical_vault_ikm(paths, config);
    let key = crate::pqcrypto::hkdf_sha512_expand32(
        b"cryptbox-pool-sync-v1",
        ikm.as_slice(),
        b"hmac-sha512",
    );
    let canonical = serde_json::to_vec(&(
        snap.version,
        snap.updated_at.timestamp(),
        &snap.origin_device_id,
        &snap.origin_hostname,
        &snap.accounts,
    ))
    .context("failed to serialize canonical pool config")?;
    let mut mac = <HmacSha512 as Mac>::new_from_slice(key.as_bytes()).expect("HMAC key valid");
    mac.update(&canonical);
    Ok(mac.finalize().into_bytes().to_vec())
}

fn hex_encode_pool(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

fn hex_decode_pool(s: &str) -> Option<Vec<u8>> {
    if !s.len().is_multiple_of(2) {
        return None;
    }
    let mut out = Vec::with_capacity(s.len() / 2);
    for i in (0..s.len()).step_by(2) {
        out.push(u8::from_str_radix(&s[i..i + 2], 16).ok()?);
    }
    Some(out)
}

/// Publishes the current non-local cloud account pool to `cryptbox_vault:.cryptbox_pool_config.json`
/// signed with an HMAC-SHA512 key derived from the canonical vault credentials.
pub fn publish_pool_config_to_cloud(paths: &AppPaths, config: &AppConfig) -> Result<()> {
    let cloud_accounts: Vec<CloudAccount> = config
        .accounts
        .iter()
        .filter(|a| a.provider != AccountProvider::Local)
        .cloned()
        .collect();
    if config.enabled_accounts().is_empty() || cloud_accounts.is_empty() {
        return Ok(());
    }
    paths.ensure_dirs()?;
    if !paths.rclone_conf().is_file() {
        rclone::write_rclone_config(paths, config)?;
    }

    let mut snap = SignedPoolConfig {
        version: 1,
        updated_at: Utc::now(),
        origin_device_id: local_device_id(paths)?,
        origin_hostname: local_hostname(),
        accounts: cloud_accounts,
        hmac_sha512_hex: String::new(),
    };
    let tag = pool_config_hmac(Some(paths), config, &snap)?;
    snap.hmac_sha512_hex = hex_encode_pool(&tag);

    let tmp_path = paths
        .tmp_dir()
        .join(format!("pool-config-{}.json", crate::random_hex(6)));
    let _guard = crate::TempFileGuard::new(tmp_path.clone());
    let json = serde_json::to_vec_pretty(&snap)?;
    crate::write_private_atomic(&tmp_path, &json)?;

    let remote = format!("{VAULT_REMOTE_NAME}:{POOL_CONFIG_CLOUD_FILE}");
    let out = rclone::rclone_command(Some(paths))
        .arg("copyto")
        .arg(&tmp_path)
        .arg(&remote)
        .args(["--ask-password=false", "--config"])
        .arg(paths.rclone_conf())
        .output()
        .context("failed to upload signed pool config")?;
    if !out.status.success() {
        bail!(
            "failed to publish pool config: {}",
            String::from_utf8_lossy(&out.stderr).trim()
        );
    }

    // Also mirror to the first enabled account directly so peers that haven't added
    // newer accounts yet (and wouldn't see files placed on them by `mfs`) still see it.
    let enabled = config.enabled_accounts();
    if enabled.len() >= 2 {
        let mut single_cfg = config.clone();
        single_cfg.accounts = vec![enabled[0].clone()];
        let single_ini = zeroize::Zeroizing::new(rclone::render_rclone_config(&single_cfg));
        let single_conf = paths
            .tmp_dir()
            .join(format!("pool-single-{}.conf", crate::random_hex(6)));
        let _single_guard = crate::TempFileGuard::new(single_conf.clone());
        if crate::write_private_atomic(&single_conf, single_ini.as_bytes()).is_ok() {
            let _ = rclone::rclone_command(Some(paths))
                .env_remove("RCLONE_CONFIG_PASS")
                .arg("copyto")
                .arg(&tmp_path)
                .arg(&remote)
                .args(["--ask-password=false", "--config"])
                .arg(&single_conf)
                .output();
        }
    }
    Ok(())
}

/// Checks `cryptbox_vault:.cryptbox_pool_config.json` for signed cloud-account pool updates
/// published by another device. Rejects tampered signatures and ignores machine-local accounts.
pub fn check_cloud_pool_update(
    paths: &AppPaths,
    config: &AppConfig,
) -> Result<Option<PendingPoolUpdate>> {
    if config.enabled_accounts().is_empty() {
        return Ok(None);
    }
    if !paths.rclone_conf().is_file() {
        rclone::write_rclone_config(paths, config)?;
    }
    let remote = format!("{VAULT_REMOTE_NAME}:{POOL_CONFIG_CLOUD_FILE}");
    let out = rclone::rclone_command(Some(paths))
        .args(["cat", &remote, "--ask-password=false", "--config"])
        .arg(paths.rclone_conf())
        .output()
        .context("failed to read cloud pool config")?;
    if !out.status.success() {
        let err = String::from_utf8_lossy(&out.stderr).to_ascii_lowercase();
        if err.contains("not found") || err.contains("doesn't exist") {
            return Ok(None);
        }
        return Ok(None);
    }
    if out.stdout.is_empty() {
        return Ok(None);
    }

    let snap: SignedPoolConfig =
        serde_json::from_slice(&out.stdout).context("invalid cloud pool config JSON")?;
    if snap.version != 1 {
        bail!("unsupported cloud pool config version: {}", snap.version);
    }
    let sig = hex_decode_pool(&snap.hmac_sha512_hex).context("malformed pool config HMAC")?;
    let ikm = crate::pqcrypto::canonical_vault_ikm(Some(paths), config);
    let key = crate::pqcrypto::hkdf_sha512_expand32(
        b"cryptbox-pool-sync-v1",
        ikm.as_slice(),
        b"hmac-sha512",
    );
    let canonical = serde_json::to_vec(&(
        snap.version,
        snap.updated_at.timestamp(),
        &snap.origin_device_id,
        &snap.origin_hostname,
        &snap.accounts,
    ))?;
    let mut mac = <HmacSha512 as Mac>::new_from_slice(key.as_bytes()).expect("HMAC key valid");
    mac.update(&canonical);
    if mac.verify_slice(&sig).is_err() {
        bail!("cloud pool config signature verification FAILED (possible tampering)");
    }

    if snap.origin_device_id == local_device_id(paths).unwrap_or_default() {
        return Ok(None);
    }

    let mut remote_cloud: Vec<CloudAccount> = Vec::new();
    for acc in snap.accounts {
        if acc.provider == AccountProvider::Local {
            continue;
        }
        crate::config::validate_account(&acc)?;
        remote_cloud.push(acc);
    }

    let local_map: BTreeMap<&str, &CloudAccount> = config
        .accounts
        .iter()
        .filter(|a| a.provider != AccountProvider::Local)
        .map(|a| (a.name.as_str(), a))
        .collect();
    let remote_map: BTreeMap<&str, &CloudAccount> = remote_cloud
        .iter()
        .map(|a| (a.name.as_str(), a))
        .collect();

    let mut added_accounts = Vec::new();
    let mut updated_accounts = Vec::new();
    let mut removed_accounts = Vec::new();

    for (name, r_acc) in &remote_map {
        match local_map.get(name) {
            None => added_accounts.push((*name).to_string()),
            Some(l_acc) => {
                if l_acc.provider != r_acc.provider
                    || l_acc.remote_subdir != r_acc.remote_subdir
                    || l_acc.enabled != r_acc.enabled
                    || l_acc.options != r_acc.options
                {
                    updated_accounts.push((*name).to_string());
                }
            }
        }
    }
    for name in local_map.keys() {
        if !remote_map.contains_key(name) {
            removed_accounts.push((*name).to_string());
        }
    }

    if added_accounts.is_empty() && updated_accounts.is_empty() && removed_accounts.is_empty() {
        return Ok(None);
    }

    Ok(Some(PendingPoolUpdate {
        origin_hostname: snap.origin_hostname,
        updated_at: snap.updated_at,
        added_accounts,
        removed_accounts,
        updated_accounts,
        cloud_accounts: remote_cloud,
    }))
}

/// Applies a verified `PendingPoolUpdate` to `config`, preserving any machine-local
/// `AccountProvider::Local` accounts while replacing non-local accounts with the pool snapshot.
pub fn apply_cloud_pool_update(
    paths: &AppPaths,
    config: &mut AppConfig,
    update: &PendingPoolUpdate,
) -> Result<usize> {
    let mut next_accounts: Vec<CloudAccount> = config
        .accounts
        .iter()
        .filter(|a| a.provider == AccountProvider::Local)
        .cloned()
        .collect();
    let mut applied = 0usize;
    for acc in &update.cloud_accounts {
        if acc.provider == AccountProvider::Local {
            continue;
        }
        crate::config::validate_account(acc)?;
        next_accounts.push(acc.clone());
        applied += 1;
    }
    config.accounts = next_accounts;
    config.needs_resync = true;
    config.save(paths)?;
    rclone::write_rclone_config(paths, config)?;
    Ok(applied)
}

/// Out-of-band encrypted sync of `data/devices.json` with `cryptbox_vault:.cryptbox_devices.json`.
/// Kept excluded from `rclone bisync` so empty-vault safety checks (#7) remain unaffected.
pub fn sync_registry_with_cloud(paths: &AppPaths, cfg: &AppConfig) {
    let remote = format!("{VAULT_REMOTE_NAME}:{DEVICES_REGISTRY_FILE}");
    let mut local = DeviceRegistry::load(paths);
    if let Ok(out) = rclone::rclone_command(Some(paths))
        .args(["cat", &remote, "--ask-password=false", "--config"])
        .arg(paths.rclone_conf())
        .output()
        && out.status.success()
        && let Ok(remote_reg) = serde_json::from_slice::<DeviceRegistry>(&out.stdout)
    {
        local.merge_from(&remote_reg);
        let _ = local.save(paths);
    }
    let _ = DeviceRegistry::record_heartbeat(paths);
    if !cfg.enabled_accounts().is_empty() {
        let _ = rclone::rclone_command(Some(paths))
            .arg("copyto")
            .arg(DeviceRegistry::registry_path(paths))
            .arg(&remote)
            .args(["--ask-password=false", "--config"])
            .arg(paths.rclone_conf())
            .output();
    }
}

/// Generates the next rotated remote subfolder name (e.g. `cryptbox_vault` -> `cryptbox_vault_r2`).
pub fn next_rotated_subdir(cur: &str) -> String {
    let trimmed = cur.trim().trim_end_matches('/');
    if trimmed.is_empty() {
        return "cryptbox_vault_r2".to_string();
    }
    if let Some((prefix, suffix)) = trimmed.rsplit_once("_r")
        && !prefix.is_empty()
        && let Ok(n) = suffix.parse::<u32>()
    {
        return format!("{prefix}_r{}", n.saturating_add(1));
    }
    format!("{trimmed}_r2")
}

fn write_rotation_rclone_conf(path: &Path, old_cfg: &AppConfig, new_cfg: &AppConfig) -> Result<()> {
    let mut out = String::new();
    for acc in old_cfg.enabled_accounts() {
        out.push_str(&format!("[{}]\n", acc.name));
        out.push_str(&format!("type = {}\n", acc.provider.rclone_type()));
        for (k, v) in &acc.options {
            out.push_str(&format!("{k} = {v}\n"));
        }
        out.push('\n');
    }

    let push_pool_and_crypt = |buf: &mut String, cfg: &AppConfig, suffix: &str| {
        let enabled = cfg.enabled_accounts();
        let crypt_target = if enabled.len() == 1 {
            enabled[0].upstream_spec()
        } else {
            let upstreams: Vec<String> = enabled
                .iter()
                .map(|a| {
                    let s = a.upstream_spec();
                    if s.contains(' ') {
                        format!("\"{s}\"")
                    } else {
                        s
                    }
                })
                .collect();
            buf.push_str(&format!("[cryptbox_pool_{suffix}]\n"));
            buf.push_str("type = union\n");
            buf.push_str(&format!("upstreams = {}\n", upstreams.join(" ")));
            buf.push_str(&format!("action_policy = {}\n", cfg.union_action_policy));
            buf.push_str(&format!("create_policy = {}\n", cfg.union_create_policy));
            buf.push_str(&format!("search_policy = {}\n\n", cfg.union_search_policy));
            format!("cryptbox_pool_{suffix}:")
        };
        buf.push_str(&format!("[cryptbox_vault_{suffix}]\n"));
        buf.push_str("type = crypt\n");
        buf.push_str(&format!("remote = {crypt_target}\n"));
        buf.push_str(&format!("filename_encryption = {}\n", cfg.crypt_filename_encryption));
        buf.push_str(&format!("filename_encoding = {}\n", cfg.crypt_filename_encoding));
        buf.push_str(&format!(
            "directory_name_encryption = {}\n",
            cfg.crypt_directory_name_encryption
        ));
        buf.push_str(&format!("password = {}\n", cfg.crypt_password_obscured));
        if !cfg.crypt_salt_obscured.is_empty() {
            buf.push_str(&format!("password2 = {}\n", cfg.crypt_salt_obscured));
        }
        buf.push('\n');
    };

    push_pool_and_crypt(&mut out, old_cfg, "old");
    push_pool_and_crypt(&mut out, new_cfg, "new");

    fs::write(path, out)?;
    crate::set_private_permissions(path, 0o600);
    Ok(())
}

/// Rotates vault encryption password + salt and migrates encrypted cloud data into a fresh
/// rotated subfolder (`*_r2`, `*_r3`, ...). Returns the new plaintext `(password, salt)`.
pub fn rotate_vault_keys(
    paths: &AppPaths,
    cfg: &mut AppConfig,
    custom_password: Option<String>,
    custom_salt: Option<String>,
) -> Result<(String, String)> {
    paths.ensure_dirs()?;
    let new_pw = match custom_password.map(|s| s.trim().to_string()).filter(|s| !s.is_empty()) {
        Some(p) if p.len() >= 8 => p,
        Some(_) => bail!("new vault password must be at least 8 characters"),
        None => crate::generate_secret(64),
    };
    let new_salt = match custom_salt.map(|s| s.trim().to_string()).filter(|s| !s.is_empty()) {
        Some(s) if s.len() >= 8 => s,
        Some(_) => bail!("new vault salt must be at least 8 characters"),
        None => crate::generate_secret(64),
    };

    let pw_obs = rclone::obscure_password(Some(paths), &new_pw)?;
    let salt_obs = rclone::obscure_password(Some(paths), &new_salt)?;

    let old_cfg = cfg.clone();
    let mut new_cfg = cfg.clone();
    new_cfg.crypt_password_obscured = pw_obs;
    new_cfg.crypt_salt_obscured = salt_obs;
    for acc in &mut new_cfg.accounts {
        let next = next_rotated_subdir(&acc.remote_subdir);
        if acc.provider == AccountProvider::Local {
            let _ = fs::create_dir_all(&next);
        }
        acc.remote_subdir = next;
    }

    if !old_cfg.enabled_accounts().is_empty() {
        let tmp_conf = paths.tmp_dir().join(".tmp_rotate_rclone.conf");
        write_rotation_rclone_conf(&tmp_conf, &old_cfg, &new_cfg)?;
        let _cleanup = TempFileGuard(&tmp_conf);

        // Ensure new remote dirs exist for cloud providers
        for acc in new_cfg.enabled_accounts() {
            if acc.provider == AccountProvider::Local {
                fs::create_dir_all(&acc.remote_subdir)?;
            } else {
                let _ = rclone::rclone_command(Some(paths))
                    .args(["mkdir", &acc.upstream_spec(), "--ask-password=false", "--config"])
                    .arg(&tmp_conf)
                    .output();
            }
        }

        // Check whether old vault remote is readable before copying
        let probe = rclone::rclone_command(Some(paths))
            .args(["lsf", "cryptbox_vault_old:", "--ask-password=false", "--config"])
            .arg(&tmp_conf)
            .output()
            .context("failed to probe existing encrypted vault during key rotation")?;
        if probe.status.success() {
            let copy_out = rclone::rclone_command(Some(paths))
                .args([
                    "copy",
                    "cryptbox_vault_old:",
                    "cryptbox_vault_new:",
                    "--ask-password=false",
                    "--config",
                ])
                .arg(&tmp_conf)
                .output()
                .context("failed to copy vault to rotated encryption keys")?;
            if !copy_out.status.success() {
                bail!(
                    "key rotation copy failed (old vault untouched): {}",
                    String::from_utf8_lossy(&copy_out.stderr).trim()
                );
            }
            // Best-effort purge of old ciphertext directories after verified copy
            for acc in old_cfg.enabled_accounts() {
                let _ = rclone::rclone_command(Some(paths))
                    .args(["purge", &acc.upstream_spec(), "--ask-password=false", "--config"])
                    .arg(&tmp_conf)
                    .output();
            }
        }
    }

    // Prune revoked devices from registry and heartbeat this device
    let mut reg = DeviceRegistry::load(paths);
    reg.devices.retain(|d| !d.revoked);
    let _ = reg.save(paths);
    let _ = DeviceRegistry::record_heartbeat(paths);

    new_cfg.needs_resync = true;
    *cfg = new_cfg;
    let _ = sync::reset_bisync_state(paths);
    cfg.save(paths)?;
    rclone::write_rclone_config(paths, cfg)?;
    sync::append_log(paths, "Rotated vault encryption keys & pruned revoked devices");

    Ok((new_pw, new_salt))
}

struct TempFileGuard<'a>(&'a Path);
impl Drop for TempFileGuard<'_> {
    fn drop(&mut self) {
        let _ = fs::remove_file(self.0);
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PowerPolicyDecision {
    Allow { effective_bwlimit: Option<String> },
    AutoPause { reason: String },
}

/// Detects whether the device is currently discharging on laptop battery power.
pub fn detect_on_battery() -> bool {
    #[cfg(target_os = "linux")]
    {
        let Ok(rd) = fs::read_dir("/sys/class/power_supply") else {
            return false;
        };
        for entry in rd.flatten() {
            let p = entry.path();
            let typ = fs::read_to_string(p.join("type")).unwrap_or_default();
            if typ.trim().eq_ignore_ascii_case("battery") {
                let status = fs::read_to_string(p.join("status")).unwrap_or_default();
                if status.trim().eq_ignore_ascii_case("discharging") {
                    return true;
                }
            }
        }
        false
    }
    #[cfg(not(target_os = "linux"))]
    {
        false
    }
}

/// Detects whether the active network connection is marked metered (Linux NetworkManager).
pub fn detect_metered_network() -> bool {
    #[cfg(target_os = "linux")]
    {
        if !Path::new("/usr/bin/nmcli").exists() {
            return false;
        }
        let Ok(out) = std::process::Command::new("/usr/bin/nmcli")
            .args(["-t", "-f", "GENERAL.METERED", "dev", "show"])
            .output()
        else {
            return false;
        };
        if !out.status.success() {
            return false;
        }
        String::from_utf8_lossy(&out.stdout)
            .to_ascii_lowercase()
            .contains("yes")
    }
    #[cfg(not(target_os = "linux"))]
    {
        false
    }
}

/// Parses `"HH:MM-HH:MM"` into `(start_minutes, end_minutes)` since midnight.
pub fn parse_hhmm_range(raw: &str) -> Option<(u16, u16)> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return None;
    }
    let (a, b) = trimmed.split_once('-')?;
    let parse_one = |s: &str| -> Option<u16> {
        let (hh, mm) = s.trim().split_once(':')?;
        let h: u16 = hh.trim().parse().ok()?;
        let m: u16 = mm.trim().parse().ok()?;
        if h > 23 || m > 59 {
            return None;
        }
        Some(h * 60 + m)
    };
    Some((parse_one(a)?, parse_one(b)?))
}

/// Evaluates laptop battery, metered Wi-Fi, and quiet-hours bandwidth scheduling policy.
pub fn evaluate_power_policy(
    cfg: &AppConfig,
    on_battery: bool,
    on_metered: bool,
    now_local_minutes: u16,
) -> PowerPolicyDecision {
    if cfg.pause_on_battery && on_battery {
        return PowerPolicyDecision::AutoPause {
            reason: "on battery power".to_string(),
        };
    }
    if cfg.pause_on_metered && on_metered {
        return PowerPolicyDecision::AutoPause {
            reason: "on metered network".to_string(),
        };
    }
    let quiet_limit = cfg.quiet_hours_bwlimit.trim();
    if !quiet_limit.is_empty()
        && let Some((start, end)) = parse_hhmm_range(&cfg.quiet_hours_range)
    {
        let in_window = if start <= end {
            now_local_minutes >= start && now_local_minutes < end
        } else {
            // Overnight window e.g. 22:00-07:00
            now_local_minutes >= start || now_local_minutes < end
        };
        if in_window {
            return PowerPolicyDecision::Allow {
                effective_bwlimit: Some(quiet_limit.to_string()),
            };
        }
    }
    let base = cfg.bwlimit.trim();
    PowerPolicyDecision::Allow {
        effective_bwlimit: if base.is_empty() {
            None
        } else {
            Some(base.to_string())
        },
    }
}
