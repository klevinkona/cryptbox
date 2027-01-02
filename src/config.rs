use anyhow::{Context, Result, bail};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};

pub const POOL_REMOTE_NAME: &str = "cryptbox_pool";
pub const VAULT_REMOTE_NAME: &str = "cryptbox_vault";
pub const VAULT_RAW_REMOTE_NAME: &str = "cryptbox_vault_raw";
pub const CLOUD_TRASH_DIR: &str = ".cryptbox_trash";
pub const DEFAULT_LAN_PUSH_PORT: u16 = 47921;
pub const DEFAULT_LAN_SYNC_PORT: u16 = 47922;
pub const DEFAULT_WEBDAV_ADDR: &str = "127.0.0.1:8085";
pub const ENCRYPTED_CONFIG_HEADER: &str = "# CRYPTBOX_CONFIG_ENC_V1";
pub const ENCRYPTED_CONFIG_HEADER_V2: &str = "# CRYPTBOX_CONFIG_ENC_V2";
pub const ZEROTRUST_CONFIG_HEADER_V2: &str = "# CRYPTBOX_CONFIG_ZEROTRUST_V2";
pub const DEFAULT_PROFILE_NAME: &str = "default";

/// Validates a CryptBox vault profile name (alphanumeric, `-`, `_`, 1..=32 chars).
pub fn validate_profile_name(name: &str) -> Result<String> {
    let trimmed = name.trim().to_ascii_lowercase();
    if trimmed.is_empty() || trimmed.len() > 32 {
        bail!("profile name must be 1 to 32 characters");
    }
    if !trimmed
        .chars()
        .all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_')
    {
        bail!("profile name may only contain letters, digits, '-' and '_'");
    }
    Ok(trimmed)
}

#[derive(Debug, Clone)]
pub struct VaultProfileSummary {
    pub name: String,
    pub paths: AppPaths,
    pub initialized: bool,
    pub sync_dir: Option<PathBuf>,
    pub account_count: usize,
    pub account_emails: Vec<String>,
    pub providers: Vec<String>,
    pub total_bytes: Option<u64>,
    pub used_bytes: Option<u64>,
    pub free_bytes: Option<u64>,
    pub active: bool,
}

/// Resolved filesystem paths for CryptBox state and configuration.
/// Set `CRYPTBOX_HOME` to isolate all paths (handy for testing or multiple profiles).
#[derive(Debug, Clone)]
pub struct AppPaths {
    pub config_dir: PathBuf,
    pub data_dir: PathBuf,
    pub runtime_dir: PathBuf,
}

impl AppPaths {
    pub fn base_dirs() -> Result<(PathBuf, PathBuf, PathBuf)> {
        if let Ok(custom) = std::env::var("CRYPTBOX_HOME") {
            let base = PathBuf::from(custom);
            return Ok((base.join("config"), base.join("data"), base.join("run")));
        }

        let config_dir = dirs::config_dir()
            .context("unable to determine XDG config directory")?
            .join("cryptbox");
        let data_dir = dirs::data_local_dir()
            .context("unable to determine XDG data directory")?
            .join("cryptbox");
        let runtime_dir = dirs::runtime_dir()
            .map(|p| p.join("cryptbox"))
            .unwrap_or_else(|| data_dir.join("run"));

        Ok((config_dir, data_dir, runtime_dir))
    }

    pub fn active_profile_name() -> String {
        if let Ok(env_p) = std::env::var("CRYPTBOX_PROFILE")
            && let Ok(valid) = validate_profile_name(&env_p)
        {
            return valid;
        }
        if let Ok((cfg_base, _, _)) = Self::base_dirs()
            && let Ok(raw) = fs::read_to_string(cfg_base.join("active_profile"))
            && let Ok(valid) = validate_profile_name(&raw)
        {
            return valid;
        }
        DEFAULT_PROFILE_NAME.to_string()
    }

    pub fn set_active_profile_name(name: &str) -> Result<String> {
        let valid = validate_profile_name(name)?;
        let (cfg_base, _, _) = Self::base_dirs()?;
        fs::create_dir_all(&cfg_base)?;
        crate::set_private_permissions(&cfg_base, 0o700);
        let p = cfg_base.join("active_profile");
        crate::write_private_atomic(&p, valid.as_bytes())?;
        Ok(valid)
    }

    pub fn resolve_profile(name: &str) -> Result<Self> {
        let valid = validate_profile_name(name)?;
        let (cfg_base, data_base, run_base) = Self::base_dirs()?;
        if valid == DEFAULT_PROFILE_NAME {
            Ok(Self {
                config_dir: cfg_base,
                data_dir: data_base,
                runtime_dir: run_base,
            })
        } else {
            Ok(Self {
                config_dir: cfg_base.join("profiles").join(&valid),
                data_dir: data_base.join("profiles").join(&valid),
                runtime_dir: run_base.join("profiles").join(&valid),
            })
        }
    }

    pub fn create_profile(name: &str) -> Result<Self> {
        let valid = validate_profile_name(name)?;
        let paths = Self::resolve_profile(&valid)?;
        paths.ensure_dirs()?;
        Self::set_active_profile_name(&valid)?;
        Ok(paths)
    }

    /// Removes a named CryptBox vault profile's local config/data/runtime directories.
    /// Never deletes the user's synced files or the `default` profile.
    pub fn delete_profile(name: &str) -> Result<()> {
        let valid = validate_profile_name(name)?;
        if valid == DEFAULT_PROFILE_NAME {
            bail!("the 'default' profile cannot be removed");
        }
        let paths = Self::resolve_profile(&valid)?;
        for dir in [&paths.config_dir, &paths.data_dir, &paths.runtime_dir] {
            if dir.exists() {
                let _ = fs::remove_dir_all(dir);
            }
        }
        if Self::active_profile_name() == valid {
            let _ = Self::set_active_profile_name(DEFAULT_PROFILE_NAME);
        }
        Ok(())
    }

    pub fn list_profiles() -> Vec<VaultProfileSummary> {
        let Ok((cfg_base, _, _)) = Self::base_dirs() else {
            return Vec::new();
        };
        let active_name = Self::active_profile_name();
        let mut names = vec![DEFAULT_PROFILE_NAME.to_string()];
        let profiles_dir = cfg_base.join("profiles");
        if let Ok(rd) = fs::read_dir(&profiles_dir) {
            let mut extra: Vec<String> = rd
                .flatten()
                .filter(|e| e.path().is_dir())
                .filter_map(|e| e.file_name().to_str().map(|s| s.to_string()))
                .filter(|n| n != DEFAULT_PROFILE_NAME && validate_profile_name(n).is_ok())
                .collect();
            extra.sort();
            names.extend(extra);
        }

        let mut out = Vec::new();
        for name in names {
            let Ok(paths) = Self::resolve_profile(&name) else {
                continue;
            };
            let cfg = AppConfig::load(&paths).ok();
            let cached = crate::rclone::load_quota_cache(&paths);
            let (total_bytes, used_bytes, free_bytes) = match cached {
                Some(q) if q.known_count > 0 => {
                    (Some(q.total_bytes), Some(q.used_bytes), Some(q.free_bytes))
                }
                _ => (None, None, None),
            };
            let account_emails: Vec<String> = cfg
                .as_ref()
                .map(|c| {
                    c.accounts
                        .iter()
                        .filter_map(|a| a.account_email().map(ToString::to_string))
                        .collect()
                })
                .unwrap_or_default();
            let providers: Vec<String> = cfg
                .as_ref()
                .map(|c| {
                    c.accounts
                        .iter()
                        .map(|a| a.provider.rclone_type().to_string())
                        .collect()
                })
                .unwrap_or_default();
            out.push(VaultProfileSummary {
                initialized: cfg.is_some(),
                sync_dir: cfg.as_ref().map(|c| c.sync_dir.clone()),
                account_count: cfg.as_ref().map(|c| c.accounts.len()).unwrap_or(0),
                account_emails,
                providers,
                total_bytes,
                used_bytes,
                free_bytes,
                active: name == active_name,
                name,
                paths,
            });
        }
        out
    }

    pub fn resolve() -> Result<Self> {
        Self::resolve_profile(&Self::active_profile_name())
    }

    pub fn from_root(root: &Path) -> Self {
        Self {
            config_dir: root.join("config"),
            data_dir: root.join("data"),
            runtime_dir: root.join("run"),
        }
    }

    pub fn ensure_dirs(&self) -> Result<()> {
        for dir in [&self.config_dir, &self.data_dir, &self.runtime_dir, &self.tmp_dir()] {
            fs::create_dir_all(dir)
                .with_context(|| format!("failed to create directory {}", dir.display()))?;
            crate::set_private_permissions(dir, 0o700);
        }
        Ok(())
    }

    pub fn tmp_dir(&self) -> PathBuf {
        self.data_dir.join("tmp")
    }

    pub fn config_toml(&self) -> PathBuf {
        self.config_dir.join("config.toml")
    }

    pub fn rclone_conf(&self) -> PathBuf {
        self.config_dir.join("rclone.conf")
    }

    pub fn filter_file(&self) -> PathBuf {
        self.config_dir.join("filters.txt")
    }

    pub fn bisync_workdir(&self) -> PathBuf {
        self.data_dir.join("bisync")
    }

    pub fn versions_dir(&self) -> PathBuf {
        self.data_dir.join("versions")
    }

    pub fn status_json(&self) -> PathBuf {
        self.data_dir.join("status.json")
    }

    pub fn quota_cache_json(&self) -> PathBuf {
        self.data_dir.join("quota_cache.json")
    }

    pub fn sync_log(&self) -> PathBuf {
        self.data_dir.join("sync.log")
    }

    pub fn sync_lock(&self) -> PathBuf {
        self.data_dir.join("sync.lock")
    }

    pub fn ipc_socket(&self) -> PathBuf {
        self.runtime_dir.join("daemon.sock")
    }

    pub fn ipc_addr_file(&self) -> PathBuf {
        self.runtime_dir.join("daemon.addr")
    }

    pub fn is_initialized(&self) -> bool {
        self.config_toml().exists()
    }
}

/// Returns `true` for rclone backends that cannot store arbitrary encrypted `rclone crypt`
/// files or subdirectories (e.g. media-only Google Photos API or read-only HTTP remotes).
pub fn is_pool_incompatible_rclone_type(rtype: &str) -> bool {
    matches!(
        rtype.trim().to_ascii_lowercase().as_str(),
        "google photos" | "gphotos" | "http"
    )
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "lowercase")]
pub enum AccountProvider {
    Mega,
    Local,
    Generic(String),
}

impl AccountProvider {
    pub fn rclone_type(&self) -> &str {
        match self {
            AccountProvider::Mega => "mega",
            AccountProvider::Local => "local",
            AccountProvider::Generic(t) => t.as_str(),
        }
    }

    pub fn display_name(&self) -> String {
        match self {
            AccountProvider::Mega => "MEGA".to_string(),
            AccountProvider::Local => "Local Folder".to_string(),
            AccountProvider::Generic(t) => match t.as_str() {
                "drive" => "Google Drive".to_string(),
                "google photos" | "gphotos" => "Google Photos".to_string(),
                "onedrive" => "OneDrive".to_string(),
                "dropbox" => "Dropbox".to_string(),
                "pcloud" => "pCloud".to_string(),
                "box" => "Box".to_string(),
                "yandex" => "Yandex Disk".to_string(),
                "hidrive" => "HiDrive".to_string(),
                "zoho" => "Zoho WorkDrive".to_string(),
                "jottacloud" => "Jottacloud".to_string(),
                "putio" => "Put.io".to_string(),
                "sharefile" => "ShareFile".to_string(),
                "webdav" => "WebDAV".to_string(),
                "s3" => "S3".to_string(),
                "b2" => "Backblaze B2".to_string(),
                "sftp" => "SFTP".to_string(),
                "protondrive" => "Proton Drive".to_string(),
                "koofr" => "Koofr".to_string(),
                "filen" => "Filen".to_string(),
                "smb" => "SMB".to_string(),
                "ftp" => "FTP".to_string(),
                "storj" => "Storj".to_string(),
                other => other.to_uppercase(),
            },
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CloudAccount {
    pub name: String,
    pub provider: AccountProvider,
    #[serde(default = "default_true")]
    pub enabled: bool,
    /// Subfolder inside this remote where encrypted union data lives.
    /// For `local` provider this holds the absolute backing directory path.
    #[serde(default = "default_remote_subdir")]
    pub remote_subdir: String,
    /// Raw rclone backend parameters (e.g. `user`, `pass` [obscured], `token`, etc.)
    #[serde(default)]
    pub options: BTreeMap<String, String>,
}

impl CloudAccount {
    /// Returns `true` if this backend supports arbitrary encrypted `rclone crypt` storage.
    pub fn is_pool_compatible(&self) -> bool {
        !is_pool_incompatible_rclone_type(self.provider.rclone_type())
    }

    /// Returns the account's email or username if stored in `options` (`user`, `email`, `username`).
    pub fn account_email(&self) -> Option<&str> {
        for key in ["user", "email", "username", "account"] {
            if let Some(v) = self.options.get(key) {
                let t = v.trim();
                if !t.is_empty() {
                    return Some(t);
                }
            }
        }
        None
    }

    /// Returns the rclone upstream spec used inside `[cryptbox_pool]`.
    pub fn upstream_spec(&self) -> String {
        match self.provider {
            AccountProvider::Local => {
                // For local remotes, `remote_subdir` is the backing directory path.
                let path = self.remote_subdir.trim_end_matches('/');
                format!("{}:{}", self.name, path)
            }
            _ => {
                let subdir = self.remote_subdir.trim_matches('/');
                if subdir.is_empty() {
                    format!("{}:", self.name)
                } else {
                    format!("{}:{}", self.name, subdir)
                }
            }
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AppConfig {
    pub sync_dir: PathBuf,
    #[serde(default = "default_poll_interval")]
    pub poll_interval_secs: u64,
    #[serde(default = "default_debounce")]
    pub debounce_secs: u64,
    #[serde(default = "default_create_policy")]
    pub union_create_policy: String,
    #[serde(default = "default_action_policy")]
    pub union_action_policy: String,
    #[serde(default = "default_search_policy")]
    pub union_search_policy: String,
    #[serde(default = "default_conflict_resolve")]
    pub conflict_resolve: String,
    #[serde(default = "default_filename_encryption")]
    pub crypt_filename_encryption: String,
    #[serde(default = "default_filename_encoding")]
    pub crypt_filename_encoding: String,
    #[serde(default = "default_true")]
    pub crypt_directory_name_encryption: bool,
    pub crypt_password_obscured: String,
    pub crypt_salt_obscured: String,
    #[serde(default)]
    pub bwlimit: String,
    #[serde(default)]
    pub needs_resync: bool,
    #[serde(default)]
    pub close_to_tray: bool,
    #[serde(default = "default_true")]
    pub lan_push_enabled: bool,
    #[serde(default = "default_lan_push_port")]
    pub lan_push_port: u16,
    #[serde(default)]
    pub push_relay_url: String,
    #[serde(default = "default_true")]
    pub encrypt_rclone_conf: bool,
    #[serde(default = "default_true")]
    pub integrity_manifest_enabled: bool,
    #[serde(default)]
    pub mirror_folders: Vec<String>,
    #[serde(default = "default_true")]
    pub auto_mirror_all: bool,
    #[serde(default)]
    pub mirror_excluded_folders: Vec<String>,
    /// Top-level folders synced in one-way archival backup mode (local → cloud only).
    /// Excluded from `rclone bisync` and copied with `rclone copy` so cloud files are
    /// preserved even if deleted locally to save disk space.
    #[serde(default)]
    pub archive_only_folders: Vec<String>,
    #[serde(default)]
    pub gphotos_auto_import_remote: String,
    #[serde(default = "default_true")]
    pub versioning_enabled: bool,
    #[serde(default = "default_version_retention")]
    pub version_retention_days: u32,
    #[serde(default = "default_true")]
    pub setup_completed: bool,
    #[serde(default)]
    pub light_mode: bool,
    #[serde(default = "default_theme_mode")]
    pub theme_mode: String,
    #[serde(default)]
    pub pause_on_battery: bool,
    #[serde(default)]
    pub pause_on_metered: bool,
    #[serde(default)]
    pub quiet_hours_bwlimit: String,
    #[serde(default)]
    pub quiet_hours_range: String,
    #[serde(default = "default_quota_limit_action")]
    pub quota_limit_action: String,
    #[serde(default = "default_true")]
    pub lan_sync_enabled: bool,
    #[serde(default = "default_lan_sync_port")]
    pub lan_sync_port: u16,
    #[serde(default)]
    pub chunker_enabled: bool,
    #[serde(default = "default_chunk_size")]
    pub chunk_size: String,
    #[serde(default)]
    pub desktop_lock_hash: String,
    #[serde(default)]
    pub desktop_auto_lock_mins: u32,
    #[serde(default)]
    pub backup_folders: Vec<String>,
    #[serde(default = "default_webdav_addr")]
    pub webdav_bind_addr: String,
    #[serde(default = "default_webdav_user")]
    pub webdav_user: String,
    #[serde(default)]
    pub webdav_pass_obscured: String,
    #[serde(default)]
    pub zero_trust_ram_only: bool,
    #[serde(default)]
    pub auto_import_plain_root: bool,
    #[serde(default)]
    pub accounts: Vec<CloudAccount>,
    #[serde(default)]
    pub selective_excluded_folders: Vec<String>,
    #[serde(default = "default_excludes")]
    pub exclude_patterns: Vec<String>,
}

fn default_true() -> bool {
    true
}

fn default_lan_push_port() -> u16 {
    DEFAULT_LAN_PUSH_PORT
}

fn default_lan_sync_port() -> u16 {
    DEFAULT_LAN_SYNC_PORT
}

fn default_chunk_size() -> String {
    "256M".to_string()
}

fn default_webdav_addr() -> String {
    DEFAULT_WEBDAV_ADDR.to_string()
}

fn default_webdav_user() -> String {
    "cryptbox".to_string()
}

fn default_version_retention() -> u32 {
    30
}

fn default_theme_mode() -> String {
    "system".to_string()
}

fn default_quota_limit_action() -> String {
    "6h".to_string()
}

fn default_remote_subdir() -> String {
    "cryptbox_vault".to_string()
}

fn default_poll_interval() -> u64 {
    60
}

fn default_debounce() -> u64 {
    3
}

fn default_create_policy() -> String {
    "mfs".to_string()
}

fn default_action_policy() -> String {
    "epall".to_string()
}

fn default_search_policy() -> String {
    "ff".to_string()
}

fn default_conflict_resolve() -> String {
    "newer".to_string()
}

fn default_filename_encryption() -> String {
    "standard".to_string()
}

fn default_filename_encoding() -> String {
    "base32".to_string()
}

pub fn default_excludes() -> Vec<String> {
    vec![
        "*.swp".to_string(),
        "*.swo".to_string(),
        "*.tmp".to_string(),
        ".tmp_*".to_string(),
        "*~".to_string(),
        ".~*".to_string(),
        ".DS_Store".to_string(),
        "Thumbs.db".to_string(),
        ".Trash-*/**".to_string(),
        "*.part".to_string(),
        "*.crdownload".to_string(),
    ]
}

pub fn default_sync_dir() -> PathBuf {
    dirs::home_dir()
        .unwrap_or_else(|| PathBuf::from("."))
        .join("CryptBox")
}

pub fn validate_account_name(name: &str) -> Result<()> {
    if name.is_empty() || name.len() > 48 {
        bail!("account name must be between 1 and 48 characters");
    }
    if name == POOL_REMOTE_NAME || name == VAULT_REMOTE_NAME {
        bail!("account name '{}' is reserved", name);
    }
    if !name
        .chars()
        .all(|c| c.is_ascii_alphanumeric() || c == '_' || c == '-')
    {
        bail!("account name may only contain letters, digits, '_' and '-'");
    }
    Ok(())
}

pub fn validate_no_control_chars(field: &str, value: &str) -> Result<()> {
    if value.contains('\n') || value.contains('\r') || value.contains('\0') {
        bail!("{field} must not contain newline or control characters");
    }
    Ok(())
}

pub fn validate_rclone_type(rtype: &str) -> Result<()> {
    let t = rtype.trim();
    if t.is_empty() || t.len() > 48 {
        bail!("rclone backend type must be between 1 and 48 characters");
    }
    validate_no_control_chars("rclone backend type", t)?;
    if !t
        .chars()
        .all(|c| c.is_ascii_alphanumeric() || c == '_' || c == '-' || c == ' ')
    {
        bail!("rclone backend type contains invalid characters");
    }
    Ok(())
}

pub fn validate_option_key(key: &str) -> Result<()> {
    if key.is_empty() || key.len() > 64 {
        bail!("option key must be between 1 and 64 characters");
    }
    if !key
        .chars()
        .all(|c| c.is_ascii_alphanumeric() || c == '_' || c == '-' || c == '.')
    {
        bail!("option key '{key}' contains invalid characters");
    }
    Ok(())
}

pub fn validate_account(account: &CloudAccount) -> Result<()> {
    validate_account_name(&account.name)?;
    validate_rclone_type(account.provider.rclone_type())?;
    validate_no_control_chars("remote subfolder/path", &account.remote_subdir)?;
    for (k, v) in &account.options {
        validate_option_key(k)?;
        validate_no_control_chars(&format!("option '{k}'"), v)?;
    }
    Ok(())
}

fn is_valid_single_bwrate(tok: &str) -> bool {
    if tok.eq_ignore_ascii_case("off") {
        return true;
    }
    let trimmed = tok.trim();
    if trimmed.is_empty() {
        return false;
    }
    let (num_part, suffix_part) = if let Some(last) = trimmed.chars().last()
        && last.is_ascii_alphabetic()
    {
        (&trimmed[..trimmed.len() - last.len_utf8()], &trimmed[trimmed.len() - last.len_utf8()..])
    } else {
        (trimmed, "")
    };
    if !suffix_part.is_empty() && !["b", "k", "m", "g", "t", "p"].contains(&suffix_part.to_ascii_lowercase().as_str()) {
        return false;
    }
    if num_part.is_empty() || num_part.starts_with('.') || num_part.ends_with('.') {
        return false;
    }
    let mut dots = 0usize;
    for ch in num_part.chars() {
        if ch == '.' {
            dots += 1;
            if dots > 1 {
                return false;
            }
        } else if !ch.is_ascii_digit() {
            return false;
        }
    }
    true
}

/// Validates an rclone `--bwlimit` specification (empty, `off`, single rate like `5M`, or `up:down` like `2M:500k`).
pub fn validate_bwlimit(raw: &str) -> Result<()> {
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed.eq_ignore_ascii_case("off") {
        return Ok(());
    }
    validate_no_control_chars("bwlimit", trimmed)?;
    let parts: Vec<&str> = trimmed.split(':').collect();
    if parts.len() > 2 || parts.iter().any(|p| !is_valid_single_bwrate(p.trim())) {
        bail!(
            "invalid bandwidth limit '{trimmed}' (expected e.g. '5M', '500k', '2M:500k', or 'off')"
        );
    }
    Ok(())
}

/// Validates the configured action when a cloud provider hits a transfer bandwidth quota.
pub fn validate_quota_limit_action(raw: &str) -> Result<()> {
    match raw.trim().to_ascii_lowercase().as_str() {
        "next_day" | "6h" | "12h" | "24h" | "off" => Ok(()),
        other => bail!(
            "invalid quota_limit_action '{other}' (expected next_day, 6h, 12h, 24h, or off)"
        ),
    }
}

/// Validates an optional `"HH:MM-HH:MM"` quiet-hours window (empty = disabled).
pub fn validate_quiet_hours_range(raw: &str) -> Result<()> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Ok(());
    }
    if crate::devices::parse_hhmm_range(trimmed).is_none() {
        bail!("invalid quiet hours range '{trimmed}' (expected e.g. '09:00-17:00' or '22:00-07:00')");
    }
    Ok(())
}

/// Validates a chunker `chunk_size` specification (integer + K/M/G suffix, between 64K and 16G).
pub fn validate_chunk_size(raw: &str) -> Result<()> {
    let trimmed = raw.trim();
    validate_no_control_chars("chunk_size", trimmed)?;
    if trimmed.is_empty() || trimmed.chars().any(char::is_whitespace) {
        bail!("invalid chunk size '{trimmed}' (expected e.g. '64M', '256M', '512M', '1G')");
    }
    let Some(last) = trimmed.chars().last() else {
        bail!("invalid chunk size '{trimmed}'");
    };
    if !last.is_ascii_alphabetic() {
        bail!("chunk size '{trimmed}' must end with K, M, or G (e.g. '256M', '1G')");
    }
    let num_str = &trimmed[..trimmed.len() - last.len_utf8()];
    let num: u64 = num_str
        .parse()
        .map_err(|_| anyhow::anyhow!("invalid chunk size number in '{trimmed}'"))?;
    let mult: u64 = match last.to_ascii_uppercase() {
        'K' => 1024,
        'M' => 1024 * 1024,
        'G' => 1024 * 1024 * 1024,
        _ => bail!("invalid chunk size suffix in '{trimmed}' (expected K, M, or G)"),
    };
    let bytes = num
        .checked_mul(mult)
        .ok_or_else(|| anyhow::anyhow!("chunk size '{trimmed}' overflows"))?;
    if !(64 * 1024..=16 * 1024 * 1024 * 1024).contains(&bytes) {
        bail!("chunk size must be between 64K and 16G (got '{trimmed}')");
    }
    Ok(())
}

/// Hashes a desktop lock PIN/password with Argon2id (16 MiB, t=2, p=1) and a random 128-bit salt.
pub fn hash_desktop_lock_pin(pin: &str) -> Result<String> {
    use argon2::{Algorithm, Argon2, Params, Version};
    use base64::Engine;
    use base64::engine::general_purpose::STANDARD as B64;
    use rand::RngCore;
    use zeroize::Zeroizing;

    let clean = pin.trim();
    if clean.len() < 4 {
        bail!("desktop lock PIN/password must be at least 4 characters");
    }
    let mut salt = [0u8; 16];
    rand::thread_rng().fill_bytes(&mut salt);
    let params = Params::new(16_384, 2, 1, Some(32))
        .map_err(|e| anyhow::anyhow!("Argon2id params error: {e}"))?;
    let argon2 = Argon2::new(Algorithm::Argon2id, Version::V0x13, params);
    let mut out = Zeroizing::new([0u8; 32]);
    argon2
        .hash_password_into(clean.as_bytes(), &salt, out.as_mut())
        .map_err(|e| anyhow::anyhow!("Argon2id hash failed: {e}"))?;
    Ok(format!("v1:{}:{}", B64.encode(salt), B64.encode(out.as_ref())))
}

/// Verifies a desktop lock PIN/password against a stored `v1:<salt_b64>:<hash_b64>` verifier
/// using constant-time comparison.
pub fn verify_desktop_lock_pin(pin: &str, stored: &str) -> bool {
    use argon2::{Algorithm, Argon2, Params, Version};
    use base64::Engine;
    use base64::engine::general_purpose::STANDARD as B64;
    use zeroize::Zeroizing;

    let mut parts = stored.trim().split(':');
    if parts.next() != Some("v1") {
        return false;
    }
    let (Some(salt_b64), Some(hash_b64), None) = (parts.next(), parts.next(), parts.next()) else {
        return false;
    };
    let (Ok(salt), Ok(expected)) = (B64.decode(salt_b64), B64.decode(hash_b64)) else {
        return false;
    };
    if salt.len() != 16 || expected.len() != 32 {
        return false;
    }
    let Ok(params) = Params::new(16_384, 2, 1, Some(32)) else {
        return false;
    };
    let argon2 = Argon2::new(Algorithm::Argon2id, Version::V0x13, params);
    let mut actual = Zeroizing::new([0u8; 32]);
    if argon2
        .hash_password_into(pin.trim().as_bytes(), &salt, actual.as_mut())
        .is_err()
    {
        return false;
    }
    let mut diff = 0u8;
    for (a, b) in actual.iter().zip(expected.iter()) {
        diff |= a ^ b;
    }
    diff == 0
}

/// Triggers a Panic Lock: zeroizes RAM master passphrase & KDF cache, writes `run/ui.lock`,
/// pauses daemon (or updates status.json), unmounts any active Smart Sync virtual drive, and stops WebDAV.
pub fn trigger_panic_lock(paths: &AppPaths) -> Result<()> {
    crate::pqcrypto::clear_ram_master_passphrase(paths);
    clear_config_kdf_cache();
    paths.ensure_dirs()?;
    let lock_flag = paths.runtime_dir.join("ui.lock");
    crate::write_private_atomic(&lock_flag, b"locked\n")
        .with_context(|| format!("failed to write {}", lock_flag.display()))?;

    if crate::ipc::send_request(paths, &crate::ipc::IpcRequest::Pause).is_err() {
        let mut st = crate::sync::SyncStatus::load(paths);
        st.paused = true;
        st.paused_until = None;
        st.state = crate::sync::SyncState::Paused;
        st.message = "Vault locked".to_string();
        let _ = st.save(paths);
    }

    if let Some((_, mp)) = crate::mount::active_mount_info(paths) {
        let _ = crate::mount::stop_smart_mount(paths, Path::new(&mp));
    }
    let _ = crate::mount::stop_webdav_gateway(paths);
    Ok(())
}

#[derive(Debug, Serialize, Deserialize)]
struct EncryptedConfigEnvelope {
    /// Non-secret sync_dir kept readable so Android VaultFileProvider can resolve paths.
    sync_dir: String,
    salt_b64: String,
    nonce_b64: String,
    ciphertext_b64: String,
}

#[derive(Debug, Serialize, Deserialize)]
struct EncryptedConfigEnvelopeV2 {
    /// Non-secret sync_dir kept readable so Android VaultFileProvider / Nautilus can resolve paths.
    sync_dir: String,
    kdf: String,
    cipher: String,
    salt_b64: String,
    aes_nonce_b64: String,
    xchacha_nonce_b64: String,
    ciphertext_b64: String,
}

type KdfCacheEntry = ([u8; 64], (zeroize::Zeroizing<[u8; 32]>, zeroize::Zeroizing<[u8; 32]>));
static CONFIG_KDF_CACHE: std::sync::OnceLock<std::sync::Mutex<Vec<KdfCacheEntry>>> =
    std::sync::OnceLock::new();

fn config_kdf_cache() -> &'static std::sync::Mutex<Vec<KdfCacheEntry>> {
    CONFIG_KDF_CACHE.get_or_init(|| std::sync::Mutex::new(Vec::new()))
}

/// Zeroizes and clears all cached `config.toml` KDF keys from process memory.
pub fn clear_config_kdf_cache() {
    if let Ok(mut guard) = config_kdf_cache().lock() {
        guard.clear();
    }
}

fn derive_config_key(pass: &str, salt: &[u8]) -> zeroize::Zeroizing<[u8; 32]> {
    use sha2::{Digest, Sha256};
    let mut h = Sha256::new();
    h.update(b"cryptbox-config-toml-v1:");
    h.update(salt);
    h.update(b":");
    h.update(pass.as_bytes());
    let out = h.finalize();
    let mut key = zeroize::Zeroizing::new([0u8; 32]);
    key.copy_from_slice(&out);
    key
}

fn derive_config_keys_v2(
    pass: &str,
    salt: &[u8],
    zero_trust: bool,
) -> Result<(crate::pqcrypto::LockedKey32, crate::pqcrypto::LockedKey32)> {
    use argon2::{Algorithm, Argon2, Params, Version};
    use sha2::{Digest, Sha512};

    let mode_tag: &[u8] = if zero_trust {
        b"cryptbox-config-zerotrust-v2"
    } else {
        b"cryptbox-config-enc-v2"
    };
    let mut ch = Sha512::new();
    ch.update(mode_tag);
    ch.update(salt);
    ch.update(pass.as_bytes());
    let ckey_out = ch.finalize();
    let mut ckey = [0u8; 64];
    ckey.copy_from_slice(&ckey_out);

    if let Ok(guard) = config_kdf_cache().lock()
        && let Some((_, (a, x))) = guard.iter().find(|(k, _)| *k == ckey)
    {
        return Ok((
            crate::pqcrypto::LockedKey32::from_bytes(**a),
            crate::pqcrypto::LockedKey32::from_bytes(**x),
        ));
    }

    let (m_cost, t_cost) = if zero_trust {
        (65_536u32, 3u32) // 64 MiB Argon2id for human-memorized master passphrase
    } else {
        (16_384u32, 2u32) // 16 MiB Argon2id for high-entropy keyring secret
    };
    let params = Params::new(m_cost, t_cost, 1, Some(32))
        .map_err(|e| anyhow::anyhow!("Argon2id config params error: {e}"))?;
    let argon2 = Argon2::new(Algorithm::Argon2id, Version::V0x13, params);
    let mut master = crate::pqcrypto::LockedKey32::zeroed();
    argon2
        .hash_password_into(pass.as_bytes(), salt, master.as_mut_bytes())
        .map_err(|e| anyhow::anyhow!("Argon2id config KDF failed: {e}"))?;
    let (aes_k, xc_k) = crate::pqcrypto::hkdf_sha512_dual_keys(salt, master.as_bytes(), mode_tag);

    if let Ok(mut guard) = config_kdf_cache().lock() {
        if guard.len() >= 16 {
            guard.remove(0);
        }
        guard.push((
            ckey,
            (
                zeroize::Zeroizing::new(*aes_k.as_bytes()),
                zeroize::Zeroizing::new(*xc_k.as_bytes()),
            ),
        ));
    }
    Ok((aes_k, xc_k))
}

/// Returns `true` if `config.toml` uses Zero-Trust RAM-Only Master Passphrase mode.
pub fn is_zero_trust_config(paths: &AppPaths) -> bool {
    fs::read_to_string(paths.config_toml())
        .is_ok_and(|s| s.starts_with(ZEROTRUST_CONFIG_HEADER_V2))
}

/// Returns `true` if `config.toml` is a Zero-Trust vault that currently has no unlock passphrase in RAM.
pub fn is_zero_trust_locked(paths: &AppPaths) -> bool {
    is_zero_trust_config(paths) && crate::pqcrypto::get_ram_master_passphrase(paths).is_none()
}

/// Enables Zero-Trust RAM-Only Master Passphrase mode: purges all stored keyring / `.config_key`
/// secrets from disk, stores the master passphrase strictly in RAM, and re-encrypts `config.toml`
/// + `rclone.conf` under `Argon2id (64 MiB) + XChaCha20-Poly1305 + AES-256-GCM`.
pub fn enable_zero_trust_mode(
    paths: &AppPaths,
    cfg: &mut AppConfig,
    master_pass: &str,
) -> Result<()> {
    let clean = master_pass.trim();
    if clean.len() < 12 {
        bail!("Zero-Trust Master Passphrase must be at least 12 characters");
    }
    crate::pqcrypto::set_ram_master_passphrase(paths, clean);
    crate::keyring::purge_stored_keys(paths);
    clear_config_kdf_cache();
    cfg.zero_trust_ram_only = true;
    cfg.encrypt_rclone_conf = true;
    cfg.save(paths)?;
    crate::rclone::write_rclone_config(paths, cfg)?;
    Ok(())
}

/// Disables Zero-Trust RAM-Only mode and returns to standard OS Keyring / `.config_key` V2 encryption.
pub fn disable_zero_trust_mode(paths: &AppPaths, cfg: &mut AppConfig) -> Result<()> {
    cfg.zero_trust_ram_only = false;
    cfg.encrypt_rclone_conf = true;
    crate::pqcrypto::clear_ram_master_passphrase(paths);
    clear_config_kdf_cache();
    cfg.save(paths)?;
    crate::rclone::write_rclone_config(paths, cfg)?;
    Ok(())
}

fn write_atomic_private(path: &Path, bytes: &[u8]) -> Result<()> {
    crate::write_private_atomic(path, bytes)
}

impl AppConfig {
    pub fn new_default(
        sync_dir: PathBuf,
        crypt_password_obscured: String,
        crypt_salt_obscured: String,
    ) -> Self {
        Self {
            sync_dir,
            poll_interval_secs: default_poll_interval(),
            debounce_secs: default_debounce(),
            union_create_policy: default_create_policy(),
            union_action_policy: default_action_policy(),
            union_search_policy: default_search_policy(),
            conflict_resolve: default_conflict_resolve(),
            crypt_filename_encryption: default_filename_encryption(),
            crypt_filename_encoding: default_filename_encoding(),
            crypt_directory_name_encryption: true,
            crypt_password_obscured,
            crypt_salt_obscured,
            bwlimit: String::new(),
            needs_resync: false,
            close_to_tray: false,
            lan_push_enabled: true,
            lan_push_port: default_lan_push_port(),
            push_relay_url: String::new(),
            encrypt_rclone_conf: true,
            integrity_manifest_enabled: true,
            mirror_folders: Vec::new(),
            auto_mirror_all: true,
            mirror_excluded_folders: Vec::new(),
            archive_only_folders: Vec::new(),
            gphotos_auto_import_remote: String::new(),
            versioning_enabled: true,
            version_retention_days: default_version_retention(),
            setup_completed: true,
            light_mode: false,
            theme_mode: default_theme_mode(),
            pause_on_battery: false,
            pause_on_metered: false,
            quiet_hours_bwlimit: String::new(),
            quiet_hours_range: String::new(),
            quota_limit_action: default_quota_limit_action(),
            lan_sync_enabled: true,
            lan_sync_port: default_lan_sync_port(),
            chunker_enabled: false,
            chunk_size: default_chunk_size(),
            desktop_lock_hash: String::new(),
            desktop_auto_lock_mins: 0,
            backup_folders: Vec::new(),
            webdav_bind_addr: default_webdav_addr(),
            webdav_user: default_webdav_user(),
            webdav_pass_obscured: String::new(),
            zero_trust_ram_only: false,
            auto_import_plain_root: false,
            accounts: Vec::new(),
            selective_excluded_folders: Vec::new(),
            exclude_patterns: default_excludes(),
        }
    }

    /// Strips machine-local settings when a profile is imported or paired onto another device,
    /// preventing unreachable local paths, duplicate backup/photo jobs, or RAM-only lockouts.
    pub fn sanitize_for_imported_device(&mut self) -> Vec<String> {
        let mut notices = Vec::new();
        self.selective_excluded_folders.clear();
        self.backup_folders.clear();
        self.gphotos_auto_import_remote.clear();
        self.desktop_lock_hash.clear();
        self.zero_trust_ram_only = false;
        self.needs_resync = false;

        for acc in &mut self.accounts {
            if acc.provider == AccountProvider::Local
                && acc.enabled
                && !std::path::Path::new(&acc.remote_subdir).exists()
            {
                acc.enabled = false;
                notices.push(format!(
                    "Disabled unreachable local folder account '{}' ({})",
                    acc.name, acc.remote_subdir
                ));
            }
        }
        notices
    }

    pub fn mirrors_active(&self) -> bool {
        self.enabled_accounts().len() >= 2
            && (self.auto_mirror_all || !self.mirror_folders.is_empty())
    }

    pub fn is_folder_mirrored(&self, rel_folder: &str) -> bool {
        let clean = rel_folder.trim().trim_matches('/');
        if clean.is_empty() || self.enabled_accounts().len() < 2 {
            return false;
        }
        if self
            .mirror_folders
            .iter()
            .any(|m| m.trim().trim_matches('/') == clean)
        {
            return true;
        }
        self.auto_mirror_all
            && !self
                .mirror_excluded_folders
                .iter()
                .any(|e| e.trim().trim_matches('/') == clean)
    }

    pub fn load(paths: &AppPaths) -> Result<Self> {
        let content = fs::read_to_string(paths.config_toml()).with_context(|| {
            format!(
                "CryptBox is not initialized (missing {}). Run `cryptbox init` first.",
                paths.config_toml().display()
            )
        })?;
        if let Some(rest) = content.strip_prefix(ZEROTRUST_CONFIG_HEADER_V2) {
            use base64::Engine;
            use base64::engine::general_purpose::STANDARD as B64;

            let pass = crate::pqcrypto::get_ram_master_passphrase(paths).context(
                "Zero-Trust vault is locked — enter your Master Passphrase to unlock in RAM (or set CRYPTBOX_MASTER_PASS)",
            )?;
            let env: EncryptedConfigEnvelopeV2 = toml::from_str(rest.trim_start())
                .context("failed to parse Zero-Trust V2 config envelope")?;
            let salt = B64.decode(&env.salt_b64).context("invalid config salt")?;
            let aes_nonce = B64.decode(&env.aes_nonce_b64).context("invalid AES nonce")?;
            let xc_nonce = B64
                .decode(&env.xchacha_nonce_b64)
                .context("invalid XChaCha nonce")?;
            let ct = B64
                .decode(&env.ciphertext_b64)
                .context("invalid config ciphertext")?;
            let (aes_k, xc_k) = derive_config_keys_v2(pass.as_str(), &salt, true)?;
            let pt = crate::pqcrypto::dual_decrypt(
                aes_k.as_bytes(),
                xc_k.as_bytes(),
                &aes_nonce,
                &xc_nonce,
                b"cryptbox-config-zerotrust-v2",
                &ct,
            )
            .map_err(|_| anyhow::anyhow!("Zero-Trust unlock failed — incorrect Master Passphrase"))?;
            let toml_str = std::str::from_utf8(pt.as_slice())
                .context("decrypted config.toml is not valid UTF-8")?;
            let cfg: Self =
                toml::from_str(toml_str).context("failed to parse decrypted config.toml")?;
            return Ok(cfg);
        }

        if let Some(rest) = content.strip_prefix(ENCRYPTED_CONFIG_HEADER_V2) {
            use base64::Engine;
            use base64::engine::general_purpose::STANDARD as B64;

            let sec = crate::keyring::lookup_config_pass(paths).context(
                "config.toml is encrypted, but no keyring key / .config_key was found (set CRYPTBOX_CONFIG_PASS or restore the keyring key)",
            )?;
            let env: EncryptedConfigEnvelopeV2 = toml::from_str(rest.trim_start())
                .context("failed to parse encrypted V2 config envelope")?;
            let salt = B64.decode(&env.salt_b64).context("invalid config salt")?;
            let aes_nonce = B64.decode(&env.aes_nonce_b64).context("invalid AES nonce")?;
            let xc_nonce = B64
                .decode(&env.xchacha_nonce_b64)
                .context("invalid XChaCha nonce")?;
            let ct = B64
                .decode(&env.ciphertext_b64)
                .context("invalid config ciphertext")?;
            let (aes_k, xc_k) = derive_config_keys_v2(sec.password.as_str(), &salt, false)?;
            let pt = match crate::pqcrypto::dual_decrypt(
                aes_k.as_bytes(),
                xc_k.as_bytes(),
                &aes_nonce,
                &xc_nonce,
                b"cryptbox-config-enc-v2",
                &ct,
            ) {
                Ok(bytes) => bytes,
                Err(_) => {
                    let local_sec = crate::keyring::lookup_local_keyfile_pass(paths)
                        .filter(|l| l.password.as_str() != sec.password.as_str());
                    if let Some(lsec) = local_sec {
                        let (la, lx) = derive_config_keys_v2(lsec.password.as_str(), &salt, false)?;
                        crate::pqcrypto::dual_decrypt(
                            la.as_bytes(),
                            lx.as_bytes(),
                            &aes_nonce,
                            &xc_nonce,
                            b"cryptbox-config-enc-v2",
                            &ct,
                        )
                        .map_err(|_| {
                            anyhow::anyhow!(
                                "failed to decrypt config.toml V2 — wrong keyring key or corrupted file"
                            )
                        })?
                    } else {
                        bail!(
                            "failed to decrypt config.toml V2 — wrong keyring key or corrupted file"
                        );
                    }
                }
            };
            let toml_str = std::str::from_utf8(pt.as_slice())
                .context("decrypted config.toml is not valid UTF-8")?;
            let cfg: Self =
                toml::from_str(toml_str).context("failed to parse decrypted config.toml")?;
            return Ok(cfg);
        }

        if let Some(rest) = content.strip_prefix(ENCRYPTED_CONFIG_HEADER) {
            use aes_gcm::aead::{Aead, KeyInit};
            use aes_gcm::{Aes256Gcm, Nonce};
            use base64::Engine;
            use base64::engine::general_purpose::STANDARD as B64;

            let sec = crate::keyring::lookup_config_pass(paths).context(
                "config.toml is encrypted, but no keyring key / .config_key was found (set CRYPTBOX_CONFIG_PASS or restore the keyring key)",
            )?;
            let env: EncryptedConfigEnvelope =
                toml::from_str(rest.trim_start()).context("failed to parse encrypted config envelope")?;
            let salt = B64.decode(&env.salt_b64).context("invalid config salt")?;
            let nonce_bytes = B64.decode(&env.nonce_b64).context("invalid config nonce")?;
            if nonce_bytes.len() != 12 {
                bail!("invalid config nonce length (expected 12 bytes)");
            }
            let ct = B64
                .decode(&env.ciphertext_b64)
                .context("invalid config ciphertext")?;
            let key = derive_config_key(sec.password.as_str(), &salt);
            let cipher = Aes256Gcm::new_from_slice(key.as_ref())
                .map_err(|_| anyhow::anyhow!("invalid config encryption key"))?;
            let nonce = Nonce::from_slice(&nonce_bytes);
            let pt = match cipher.decrypt(nonce, ct.as_ref()) {
                Ok(bytes) => zeroize::Zeroizing::new(bytes),
                Err(_) => {
                    // Fallback to local .config_key so a later keyring entry never locks out this profile.
                    let local_sec = crate::keyring::lookup_local_keyfile_pass(paths)
                        .filter(|l| l.password.as_str() != sec.password.as_str());
                    if let Some(lsec) = local_sec {
                        let lkey = derive_config_key(lsec.password.as_str(), &salt);
                        let lcipher = Aes256Gcm::new_from_slice(lkey.as_ref())
                            .map_err(|_| anyhow::anyhow!("invalid config encryption key"))?;
                        zeroize::Zeroizing::new(
                            lcipher.decrypt(nonce, ct.as_ref()).map_err(|_| {
                                anyhow::anyhow!(
                                    "failed to decrypt config.toml — wrong keyring key or corrupted file"
                                )
                            })?,
                        )
                    } else {
                        bail!(
                            "failed to decrypt config.toml — wrong keyring key or corrupted file"
                        );
                    }
                }
            };
            let toml_str = std::str::from_utf8(pt.as_slice())
                .context("decrypted config.toml is not valid UTF-8")?;
            let cfg: Self = toml::from_str(toml_str).context("failed to parse decrypted config.toml")?;
            return Ok(cfg);
        }

        let cfg: Self = toml::from_str(&content).context("failed to parse config.toml")?;
        Ok(cfg)
    }

    pub fn save(&self, paths: &AppPaths) -> Result<()> {
        paths.ensure_dirs()?;
        let toml_str = zeroize::Zeroizing::new(
            toml::to_string_pretty(self).context("failed to serialize config")?,
        );
        let path = paths.config_toml();

        if self.zero_trust_ram_only || self.encrypt_rclone_conf {
            use base64::Engine;
            use base64::engine::general_purpose::STANDARD as B64;
            use rand::RngCore;

            let (pass, header, mode_tag, kdf_label) = if self.zero_trust_ram_only {
                let mp = crate::pqcrypto::get_ram_master_passphrase(paths).context(
                    "Zero-Trust vault is locked — enter your Master Passphrase to save changes",
                )?;
                (
                    mp,
                    ZEROTRUST_CONFIG_HEADER_V2,
                    b"cryptbox-config-zerotrust-v2".as_slice(),
                    "argon2id-64m-t3-hkdf-sha512",
                )
            } else {
                let sec = crate::keyring::get_or_create_config_pass(paths)?;
                (
                    sec.password,
                    ENCRYPTED_CONFIG_HEADER_V2,
                    b"cryptbox-config-enc-v2".as_slice(),
                    "argon2id-16m-t2-hkdf-sha512",
                )
            };

            let mut salt = [0u8; 32];
            rand::thread_rng().fill_bytes(&mut salt);
            let (aes_k, xc_k) = derive_config_keys_v2(pass.as_str(), &salt, self.zero_trust_ram_only)?;
            let dct = crate::pqcrypto::dual_encrypt(
                aes_k.as_bytes(),
                xc_k.as_bytes(),
                mode_tag,
                toml_str.as_bytes(),
            )?;

            let env = EncryptedConfigEnvelopeV2 {
                sync_dir: self.sync_dir.to_string_lossy().to_string(),
                kdf: kdf_label.to_string(),
                cipher: "xchacha20poly1305+aes256gcm".to_string(),
                salt_b64: B64.encode(salt),
                aes_nonce_b64: B64.encode(dct.aes_nonce),
                xchacha_nonce_b64: B64.encode(dct.xchacha_nonce),
                ciphertext_b64: B64.encode(dct.ciphertext),
            };
            let serialized = format!(
                "{header}\n{}",
                toml::to_string_pretty(&env)
                    .context("failed to serialize encrypted V2 config envelope")?
            );
            write_atomic_private(&path, serialized.as_bytes())?;
        } else {
            write_atomic_private(&path, toml_str.as_bytes())?;
        }

        self.write_filter_file(paths)?;
        Ok(())
    }

    /// Normalizes and validates a relative folder path for per-machine Selective Folder Sync.
    pub fn normalize_selective_folder(raw: &str) -> Result<String> {
        let clean = raw.trim().replace('\\', "/");
        let clean = clean.trim_matches('/').to_string();
        if clean.is_empty() {
            bail!("selective folder path cannot be empty");
        }
        validate_no_control_chars("selective folder path", &clean)?;
        for comp in std::path::Path::new(&clean).components() {
            match comp {
                std::path::Component::Normal(seg) => {
                    let s = seg.to_string_lossy();
                    if s.is_empty() || s.starts_with(".cryptbox_") {
                        bail!("invalid selective folder path '{raw}'");
                    }
                }
                _ => bail!("invalid selective folder path '{raw}'"),
            }
        }
        Ok(clean)
    }

    /// Returns `true` if `rel_path` (or any parent folder of it) is excluded from local sync
    /// on this machine via `selective_excluded_folders` (or legacy `exclude_patterns`).
    pub fn is_folder_selectively_excluded(&self, rel_path: &str) -> bool {
        let rel = rel_path.trim().replace('\\', "/");
        let rel = rel.trim_matches('/');
        if rel.is_empty() {
            return false;
        }
        if self.selective_excluded_folders.iter().any(|f| {
            let f = f.trim().replace('\\', "/");
            let f = f.trim_matches('/');
            !f.is_empty() && (rel == f || rel.starts_with(&format!("{f}/")))
        }) {
            return true;
        }
        self.exclude_patterns.iter().any(|p| {
            let p = p.trim();
            let p_no_slash = p.trim_start_matches('/');
            if let Some(dir) = p_no_slash.strip_suffix("/**") {
                !dir.contains('*') && !dir.is_empty() && (rel == dir || rel.starts_with(&format!("{dir}/")))
            } else {
                false
            }
        })
    }

    /// Returns effective exclude patterns for the filesystem watcher (user excludes + anchored
    /// per-machine selective folder rules).
    pub fn effective_exclude_patterns(&self) -> Vec<String> {
        let mut out = self.exclude_patterns.clone();
        for f in &self.selective_excluded_folders {
            let clean = f.trim().replace('\\', "/");
            let clean = clean.trim_matches('/');
            if !clean.is_empty() {
                out.push(format!("/{clean}/**"));
            }
        }
        out
    }

    pub fn write_filter_file(&self, paths: &AppPaths) -> Result<()> {
        paths.ensure_dirs()?;
        let mut content = String::from("# Auto-generated by CryptBox\n");
        // Per-machine Selective Folder Sync exclusions (anchored with leading `/` so excluding
        // `folder3` never affects `folder1/folder3`).
        for folder in &self.selective_excluded_folders {
            let clean = folder.trim().replace('\\', "/");
            let clean = clean.trim_matches('/');
            if !clean.is_empty() {
                content.push_str("- /");
                content.push_str(clean);
                content.push_str("/**\n");
            }
        }
        // One-way archive-only folders are synced via `rclone copy` (local -> cloud)
        // and excluded from two-way bisync so local deletions never wipe cloud archives.
        for folder in &self.archive_only_folders {
            let clean = folder.trim().replace('\\', "/");
            let clean = clean.trim_matches('/');
            if !clean.is_empty() {
                content.push_str("- /");
                content.push_str(clean);
                content.push_str("/**\n");
            }
        }
        for pat in &self.exclude_patterns {
            let trimmed = pat.trim();
            if !trimmed.is_empty() && !trimmed.starts_with('#') {
                content.push_str("- ");
                content.push_str(trimmed);
                content.push('\n');
            }
        }
        // Keep out-of-band encrypted device registry, cloud trash, and PQ-signed manifest invisible to bisync (#33, #38, #45, #7).
        content.push_str("- /.cryptbox_devices.json\n");
        content.push_str("- /.cryptbox_trash/**\n");
        content.push_str("- /.cryptbox_manifest.json\n");
        content.push_str("- /.cryptbox_pool_config.json\n");
        let filter_path = paths.filter_file();
        crate::write_private_atomic(&filter_path, content.as_bytes())
            .context("failed to write filters.txt")?;
        Ok(())
    }

    pub fn enabled_accounts(&self) -> Vec<&CloudAccount> {
        self.accounts
            .iter()
            .filter(|a| a.enabled && a.is_pool_compatible())
            .collect()
    }

    pub fn add_account(&mut self, account: CloudAccount) -> Result<()> {
        validate_account(&account)?;
        if self.accounts.iter().any(|a| a.name == account.name) {
            bail!("an account named '{}' already exists", account.name);
        }
        self.accounts.push(account);
        Ok(())
    }

    pub fn update_account(&mut self, current_name: &str, updated: CloudAccount) -> Result<bool> {
        let idx = self
            .accounts
            .iter()
            .position(|a| a.name == current_name)
            .with_context(|| format!("no account named '{current_name}' found"))?;
        validate_account(&updated)?;
        if updated.name != current_name
            && self.accounts.iter().any(|a| a.name == updated.name)
        {
            bail!("an account named '{}' already exists", updated.name);
        }
        let upstream_changed = self.accounts[idx].name != updated.name
            || self.accounts[idx].upstream_spec() != updated.upstream_spec();
        self.accounts[idx] = updated;
        if upstream_changed {
            self.needs_resync = true;
        }
        Ok(upstream_changed)
    }

    pub fn remove_account(&mut self, name: &str) -> Result<CloudAccount> {
        let idx = self
            .accounts
            .iter()
            .position(|a| a.name == name)
            .with_context(|| format!("no account named '{name}' found"))?;
        let removed = self.accounts.remove(idx);
        self.needs_resync = true;
        Ok(removed)
    }
}
