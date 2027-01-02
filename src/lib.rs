pub mod bundle;
pub mod config;
pub mod daemon;
pub mod devices;
pub mod doctor;
#[cfg(feature = "desktop")]
pub mod file_dialog;
#[cfg(feature = "desktop")]
pub mod gui;
pub mod integrity;
pub mod ipc;
pub mod keyring;
pub mod lansync;
pub mod mount;
pub mod pairing;
pub mod photos;
pub mod pqcrypto;
pub mod push;
pub mod rclone;
pub mod share;
pub mod sync;
#[cfg(feature = "desktop")]
pub mod thumbnails;
#[cfg(feature = "desktop")]
pub mod tray;
pub mod update;
pub mod versions;

use anyhow::{Result, bail};
use config::{AppConfig, AppPaths};
use rand::Rng;
use rand::RngCore;
use rand::distributions::Alphanumeric;
use std::path::{Path, PathBuf};

/// Sets POSIX permissions on Unix systems; no-op on Windows/other platforms.
pub fn set_private_permissions(path: &Path, mode: u32) {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = std::fs::set_permissions(path, std::fs::Permissions::from_mode(mode));
    }
    #[cfg(not(unix))]
    {
        let _ = (path, mode);
    }
}

/// RAII guard that removes a temporary file on drop unless disarmed after a successful rename.
pub struct TempFileGuard(Option<PathBuf>);

impl TempFileGuard {
    pub fn new(path: PathBuf) -> Self {
        Self(Some(path))
    }

    pub fn disarm(&mut self) {
        self.0 = None;
    }
}

impl Drop for TempFileGuard {
    fn drop(&mut self) {
        if let Some(path) = self.0.take() {
            let _ = std::fs::remove_file(path);
        }
    }
}

/// Atomically writes `bytes` to `path` via a unique sibling temp file created with mode `0o600`
/// (eliminating the `0o644` -> `0o600` TOCTOU window on Unix).
pub fn write_private_atomic(path: &Path, bytes: &[u8]) -> Result<()> {
    use std::io::Write;
    let parent = path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    std::fs::create_dir_all(parent)?;
    let fname = path
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("file");
    let tmp = parent.join(format!(
        ".{fname}.{}.{}.tmp",
        std::process::id(),
        random_hex(6)
    ));
    let mut guard = TempFileGuard::new(tmp.clone());
    {
        let mut opts = std::fs::OpenOptions::new();
        opts.create_new(true).write(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            opts.mode(0o600);
        }
        let mut f = opts
            .open(&tmp)
            .map_err(|e| anyhow::anyhow!("failed to create {}: {e}", tmp.display()))?;
        f.write_all(bytes)?;
        let _ = f.sync_all();
    }
    std::fs::rename(&tmp, path)
        .map_err(|e| anyhow::anyhow!("failed to atomically replace {}: {e}", path.display()))?;
    guard.disarm();
    set_private_permissions(path, 0o600);
    Ok(())
}

/// Constant-time byte-slice equality check (prevents timing side-channels on token comparison).
pub fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0u8;
    for (x, y) in a.iter().zip(b.iter()) {
        diff |= x ^ y;
    }
    diff == 0
}

/// Reads a single newline-terminated line bounded to `max_bytes` (prevents unbounded OOM reads).
pub fn read_bounded_line<R: std::io::BufRead>(reader: &mut R, max_bytes: usize) -> Result<String> {
    use std::io::{BufRead, Read};
    let mut line = String::new();
    let n = reader
        .take((max_bytes as u64).saturating_add(1))
        .read_line(&mut line)?;
    if n > max_bytes || line.len() > max_bytes {
        bail!("input line exceeds maximum allowed size ({max_bytes} bytes)");
    }
    Ok(line)
}

/// Opens a folder in the OS file manager (xdg-open / explorer / open).
pub fn open_folder_in_file_manager(path: &Path) {
    #[cfg(target_os = "windows")]
    {
        let _ = std::process::Command::new("explorer").arg(path).spawn();
    }
    #[cfg(target_os = "macos")]
    {
        let _ = std::process::Command::new("open").arg(path).spawn();
    }
    #[cfg(all(unix, not(target_os = "macos"), not(target_os = "android")))]
    {
        let _ = std::process::Command::new("xdg-open").arg(path).spawn();
    }
    #[cfg(target_os = "android")]
    {
        let _ = path;
    }
}

/// Opens a file with the OS default application (`xdg-open` / `explorer` / `open`).
/// On Windows we invoke `explorer` directly rather than `cmd /C start` to avoid
/// `cmd.exe` metacharacter interpretation (`&`, `|`, `^`, `%`) in untrusted filenames.
pub fn open_file_in_os(path: &Path) {
    #[cfg(target_os = "windows")]
    {
        let _ = std::process::Command::new("explorer").arg(path).spawn();
    }
    #[cfg(target_os = "macos")]
    {
        let _ = std::process::Command::new("open").arg(path).spawn();
    }
    #[cfg(all(unix, not(target_os = "macos"), not(target_os = "android")))]
    {
        let _ = std::process::Command::new("xdg-open").arg(path).spawn();
    }
    #[cfg(target_os = "android")]
    {
        let _ = path;
    }
}

/// Sends a non-blocking OS desktop notification when supported (Linux / BSD `notify-send`).
pub fn send_desktop_notification(title: &str, body: &str) {
    #[cfg(any(
        target_os = "linux",
        target_os = "freebsd",
        target_os = "openbsd",
        target_os = "netbsd"
    ))]
    {
        if std::env::var_os("CRYPTBOX_HOME").is_some() {
            return;
        }
        let _ = std::process::Command::new("notify-send")
            .args(["-a", "CryptBox", "-i", "cryptbox", title, body])
            .spawn();
    }
    #[cfg(not(any(
        target_os = "linux",
        target_os = "freebsd",
        target_os = "openbsd",
        target_os = "netbsd"
    )))]
    {
        let _ = (title, body);
    }
}

/// Pins `sync_dir` into a GTK-3 bookmarks file (`~/.config/gtk-3.0/bookmarks`) so it appears
/// in GNOME Files (Nautilus) left sidebar, returning `Ok(true)` if newly added.
pub fn pin_gtk_bookmark_in_file(bookmarks_path: &Path, sync_dir: &Path) -> Result<bool> {
    let encoded = sync_dir
        .to_string_lossy()
        .replace('%', "%25")
        .replace(' ', "%20");
    let entry = format!("file://{encoded} CryptBox");
    let existing = std::fs::read_to_string(bookmarks_path).unwrap_or_default();
    if existing.lines().any(|l| l.starts_with(&format!("file://{encoded}"))) {
        return Ok(false);
    }
    if let Some(parent) = bookmarks_path.parent() {
        std::fs::create_dir_all(parent)?;
    }
    let mut updated = existing;
    if !updated.is_empty() && !updated.ends_with('\n') {
        updated.push('\n');
    }
    updated.push_str(&entry);
    updated.push('\n');
    std::fs::write(bookmarks_path, updated)?;
    Ok(true)
}

/// Pins `sync_dir` to GNOME Files (Nautilus) sidebar on Linux/BSD (no-op under `CRYPTBOX_HOME`).
pub fn pin_nautilus_bookmark(sync_dir: &Path) -> Result<bool> {
    #[cfg(any(
        target_os = "linux",
        target_os = "freebsd",
        target_os = "openbsd",
        target_os = "netbsd"
    ))]
    {
        if std::env::var_os("CRYPTBOX_HOME").is_some() {
            return Ok(false);
        }
        let Some(cfg_dir) = dirs::config_dir() else {
            return Ok(false);
        };
        pin_gtk_bookmark_in_file(&cfg_dir.join("gtk-3.0").join("bookmarks"), sync_dir)
    }
    #[cfg(not(any(
        target_os = "linux",
        target_os = "freebsd",
        target_os = "openbsd",
        target_os = "netbsd"
    )))]
    {
        let _ = sync_dir;
        Ok(false)
    }
}

/// Generates a cryptographically secure random ASCII string for rclone crypt password/salt.
pub fn generate_secret(len: usize) -> String {
    rand::thread_rng()
        .sample_iter(&Alphanumeric)
        .take(len)
        .map(char::from)
        .collect()
}

/// Generates random bytes encoded as hex (useful for unique IDs if needed).
pub fn random_hex(bytes: usize) -> String {
    let mut buf = vec![0u8; bytes];
    rand::thread_rng().fill_bytes(&mut buf);
    buf.iter().map(|b| format!("{b:02x}")).collect()
}

#[derive(Debug, Clone)]
pub struct VaultInitOptions {
    pub sync_dir: PathBuf,
    pub crypt_password: Option<String>,
    pub crypt_salt: Option<String>,
    pub filename_encryption: String,
    pub filename_encoding: String,
    pub directory_name_encryption: bool,
}

impl VaultInitOptions {
    pub fn with_defaults(sync_dir: PathBuf) -> Self {
        Self {
            sync_dir,
            crypt_password: None,
            crypt_salt: None,
            filename_encryption: "standard".to_string(),
            filename_encoding: "base32".to_string(),
            directory_name_encryption: true,
        }
    }
}

#[derive(Debug, Clone)]
pub struct InitVaultResult {
    pub config: AppConfig,
    pub recovery_password: String,
    pub recovery_salt: String,
}

/// Initializes a brand-new CryptBox vault with configurable encryption options and returns
/// the plaintext recovery password and salt so the user can back them up immediately.
pub fn init_vault_with_options(
    paths: &AppPaths,
    opts: VaultInitOptions,
) -> Result<InitVaultResult> {
    if !["standard", "obfuscate", "off"].contains(&opts.filename_encryption.as_str()) {
        bail!(
            "invalid filename encryption '{}' (expected standard, obfuscate, or off)",
            opts.filename_encryption
        );
    }
    if !["base32", "base64", "base32768"].contains(&opts.filename_encoding.as_str()) {
        bail!(
            "invalid filename encoding '{}' (expected base32, base64, or base32768)",
            opts.filename_encoding
        );
    }

    rclone::check_rclone_installed()?;
    paths.ensure_dirs()?;
    std::fs::create_dir_all(&opts.sync_dir)?;

    let raw_pw = opts
        .crypt_password
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| generate_secret(64));
    let raw_salt = opts
        .crypt_salt
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| generate_secret(64));

    let pw_obs = rclone::obscure_password(Some(paths), &raw_pw)?;
    let salt_obs = rclone::obscure_password(Some(paths), &raw_salt)?;

    let cfg = AppConfig {
        sync_dir: opts.sync_dir,
        poll_interval_secs: 60,
        debounce_secs: 3,
        union_create_policy: "mfs".to_string(),
        union_action_policy: "epall".to_string(),
        union_search_policy: "ff".to_string(),
        conflict_resolve: "newer".to_string(),
        crypt_filename_encryption: opts.filename_encryption,
        crypt_filename_encoding: opts.filename_encoding,
        crypt_directory_name_encryption: opts.directory_name_encryption,
        crypt_password_obscured: pw_obs,
        crypt_salt_obscured: salt_obs,
        bwlimit: String::new(),
        needs_resync: false,
        close_to_tray: false,
        lan_push_enabled: true,
        lan_push_port: config::DEFAULT_LAN_PUSH_PORT,
        push_relay_url: String::new(),
        encrypt_rclone_conf: true,
        integrity_manifest_enabled: true,
        mirror_folders: Vec::new(),
        auto_mirror_all: true,
        mirror_excluded_folders: Vec::new(),
        archive_only_folders: Vec::new(),
        gphotos_auto_import_remote: String::new(),
        versioning_enabled: true,
        version_retention_days: 30,
        setup_completed: true,
        light_mode: false,
        theme_mode: "system".to_string(),
        pause_on_battery: false,
        pause_on_metered: false,
        quiet_hours_bwlimit: String::new(),
        quiet_hours_range: String::new(),
        quota_limit_action: "6h".to_string(),
        lan_sync_enabled: true,
        lan_sync_port: config::DEFAULT_LAN_SYNC_PORT,
        chunker_enabled: false,
        chunk_size: "256M".to_string(),
        desktop_lock_hash: String::new(),
        desktop_auto_lock_mins: 0,
        backup_folders: Vec::new(),
        webdav_bind_addr: config::DEFAULT_WEBDAV_ADDR.to_string(),
        webdav_user: "cryptbox".to_string(),
        webdav_pass_obscured: String::new(),
        zero_trust_ram_only: false,
        auto_import_plain_root: false,
        accounts: Vec::new(),
        selective_excluded_folders: Vec::new(),
        exclude_patterns: config::default_excludes(),
    };

    cfg.save(paths)?;
    rclone::write_rclone_config(paths, &cfg)?;

    let mut status = sync::SyncStatus::load(paths);
    status.state = sync::SyncState::Idle;
    status.message = "Vault initialized — save your recovery kit & add cloud accounts".to_string();
    let _ = status.save(paths);

    sync::append_log(
        paths,
        &format!("Initialized CryptBox vault at {}", cfg.sync_dir.display()),
    );

    Ok(InitVaultResult {
        config: cfg,
        recovery_password: raw_pw,
        recovery_salt: raw_salt,
    })
}

/// Initializes a brand-new CryptBox vault with default encryption settings.
pub fn init_vault(
    paths: &AppPaths,
    sync_dir: PathBuf,
    crypt_password: Option<String>,
    crypt_salt: Option<String>,
) -> Result<AppConfig> {
    init_vault_with_options(
        paths,
        VaultInitOptions {
            sync_dir,
            crypt_password,
            crypt_salt,
            filename_encryption: "standard".to_string(),
            filename_encoding: "base32".to_string(),
            directory_name_encryption: true,
        },
    )
    .map(|r| r.config)
}

/// Produces a human-readable Recovery Kit text sheet containing everything needed to decrypt
/// pooled cloud files with CryptBox or plain `rclone` if every device is lost.
pub fn format_recovery_kit(cfg: &AppConfig, password: &str, salt: &str) -> String {
    let mut out = String::new();
    out.push_str("============================================================\n");
    out.push_str("                 CRYPTBOX VAULT RECOVERY KIT\n");
    out.push_str("  KEEP THIS FILE OFFLINE IN A PASSWORD MANAGER OR SAFE PLACE\n");
    out.push_str("============================================================\n\n");
    out.push_str("If you lose this password + salt, your encrypted cloud files\n");
    out.push_str("CANNOT be recovered by anyone.\n\n");
    out.push_str("Encryption Scheme (rclone crypt):\n");
    out.push_str("  - File contents       : XSalsa20 + Poly1305 (NaCl SecretBox)\n");
    out.push_str(&format!(
        "  - Filename encryption : {} (AES-256-EME)\n",
        cfg.crypt_filename_encryption
    ));
    out.push_str(&format!(
        "  - Filename encoding   : {}\n",
        cfg.crypt_filename_encoding
    ));
    out.push_str(&format!(
        "  - Directory encryption: {}\n",
        cfg.crypt_directory_name_encryption
    ));
    if cfg.chunker_enabled {
        out.push_str(&format!(
            "  - Large-file chunking : enabled (chunk_size = {}, hash_type = none)\n",
            cfg.chunk_size
        ));
    }
    out.push('\n');
    out.push_str("Vault Secret Keys:\n");
    out.push_str(&format!("  Vault Password (password) : {password}\n"));
    out.push_str(&format!("  Vault Salt (password2)    : {salt}\n\n"));
    out.push_str("Local Config Note:\n");
    out.push_str("  For unattended background syncing, local rclone.conf stores\n");
    out.push_str("  these keys with `rclone obscure` (obfuscation, not encryption)\n");
    out.push_str("  protected by OS user file permissions (chmod 600 on Unix).\n");
    out.push_str("  Exported `.cryptbox` bundles use Argon2id + AES-256-GCM.\n\n");
    if !cfg.accounts.is_empty() {
        out.push_str("Pooled Cloud Accounts:\n");
        for acc in &cfg.accounts {
            out.push_str(&format!(
                "  - {} [{}] -> {}\n",
                acc.name,
                acc.provider.display_name(),
                acc.upstream_spec()
            ));
        }
        out.push('\n');
    }
    out.push_str("Manual Recovery With Plain rclone:\n");
    out.push_str("  1. Configure each upstream remote and a `union` remote.\n");
    out.push_str("  2. Create a `crypt` remote pointing at `<union>:` using the\n");
    out.push_str("     Vault Password, Vault Salt, filename_encryption,\n");
    out.push_str("     filename_encoding, and directory_name_encryption above.\n");
    out.push_str("  3. Run `rclone copy <crypt>: ./recovered_files`.\n");
    out.push_str("============================================================\n");
    out
}
