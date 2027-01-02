use anyhow::{Context, Result, bail};
use clap::{Parser, Subcommand};
use cryptbox::config::{self, AccountProvider, AppConfig, AppPaths, CloudAccount};
use cryptbox::ipc::{self, IpcRequest, IpcResponse};
use cryptbox::sync::{self, ConflictChoice, SyncOptions, SyncStatus};
use cryptbox::{VaultInitOptions, bundle, daemon, gui, rclone, tray};
use std::collections::BTreeMap;
use std::path::PathBuf;

#[derive(Parser)]
#[command(
    name = "cryptbox",
    version,
    about = "Encrypted multi-account Dropbox-like cloud sync powered by rclone (union + crypt + bisync)"
)]
struct Cli {
    #[command(subcommand)]
    command: Option<Commands>,
}

#[derive(Subcommand)]
enum Commands {
    /// Launch the desktop GUI (default when no subcommand is given)
    Gui {
        /// Pre-select a file or folder in the Encrypted Sharing tab
        #[arg(long)]
        share: Option<PathBuf>,
        /// Open Version History & Cloud Trash filtered to a file or folder
        #[arg(long)]
        versions: Option<PathBuf>,
    },

    /// Launch the compact tray quick-status popover window
    Popover,

    /// Run the background file-watching & periodic sync daemon
    Daemon,

    /// Run the desktop system tray indicator
    Tray,

    /// Internal helper used during Debian packaging to export 32x32 tray PNG icons
    #[command(hide = true)]
    DumpTrayIcons { dir: PathBuf },

    /// Internal helper to regenerate light Cloud-Vault app PNG icons
    #[command(hide = true)]
    DumpAppIcons { dir: PathBuf },

    /// Initialize a new encrypted CryptBox vault
    Init {
        /// Local folder to keep synchronized (default: ~/CryptBox)
        #[arg(long)]
        dir: Option<PathBuf>,

        /// Custom encryption password (random 32-char key generated if omitted)
        #[arg(long)]
        password: Option<String>,

        /// Custom encryption salt (random 32-char salt generated if omitted)
        #[arg(long)]
        salt: Option<String>,

        /// Filename encryption mode: standard, obfuscate, or off
        #[arg(long, default_value = "standard")]
        filename_encryption: String,

        /// Filename encoding: base32, base64, or base32768
        #[arg(long, default_value = "base32")]
        filename_encoding: String,

        /// Disable directory name encryption
        #[arg(long)]
        no_dir_encryption: bool,

        /// Save the formatted Recovery Kit text sheet to a file
        #[arg(long)]
        save_recovery: Option<PathBuf>,
    },

    /// Manage pooled cloud storage accounts (MEGA, OAuth, Local, or any rclone backend)
    Account {
        #[command(subcommand)]
        action: AccountAction,
    },

    /// Run a bidirectional encrypted sync immediately
    Sync {
        /// Force a full resync (initializes or rebuilds bisync state)
        #[arg(long)]
        resync: bool,

        /// Bypass bisync safety abort checks (e.g. when many files were intentionally edited/deleted)
        #[arg(long)]
        force: bool,

        /// Preview changes without modifying any files
        #[arg(long)]
        dry_run: bool,
    },

    /// Pull existing cloud folders & files down into your local CryptBox folder (Cloud -> Local)
    Pull {
        /// Pull plain (unencrypted) files directly from a specific cloud account root instead of the encrypted vault
        #[arg(long)]
        raw_account: Option<String>,
    },

    /// Show current sync status, conflicts, daemon state, and recent logs
    Status {
        /// Number of recent log lines to print
        #[arg(long, default_value_t = 10)]
        logs: usize,
    },

    /// View or export the vault Recovery Kit (password, salt, cipher parameters)
    Recovery {
        /// Save recovery sheet to this text file instead of printing only to stdout
        #[arg(short, long)]
        out: Option<PathBuf>,
    },

    /// List or resolve rclone bisync conflict copies
    Conflicts {
        #[command(subcommand)]
        action: Option<ConflictAction>,
    },

    /// View, set, or clear the rclone bandwidth limit (e.g. 5M, 2M:500k, or off)
    Bwlimit {
        /// Limit string (omit to display current value; pass "off" to remove)
        limit: Option<String>,
    },

    /// Pause automatic syncing on the running daemon (optionally timed with --for-mins or --until-tomorrow)
    Pause {
        /// Automatically resume after this many minutes
        #[arg(long)]
        for_mins: Option<u64>,

        /// Automatically pause until next day (local 00:15 or +6h, ideal for free MEGA quotas)
        #[arg(long)]
        until_tomorrow: bool,
    },

    /// Resume automatic syncing on the running daemon
    Resume,

    /// Export an encrypted .cryptbox bundle to pair another device
    Export {
        /// Output file path (e.g. my-vault.cryptbox)
        #[arg(short, long)]
        out: PathBuf,

        /// Passphrase used to protect the exported bundle (Argon2id + AES-256-GCM)
        #[arg(short, long)]
        passphrase: String,
    },

    /// Import an encrypted .cryptbox bundle on a new device
    Import {
        /// Path to the .cryptbox bundle file
        #[arg(short, long)]
        file: PathBuf,

        /// Passphrase used when exporting the bundle
        #[arg(short, long)]
        passphrase: String,

        /// Override the local sync folder on this device
        #[arg(long)]
        dir: Option<PathBuf>,
    },

    /// Easy 10-second pairing (one-time LAN code/QR or cloud-bootstrapped profile)
    Pair {
        #[command(subcommand)]
        action: PairAction,
    },

    /// Verify local files against the HMAC-signed tamper/rollback integrity manifest
    Verify,

    /// Show security, encryption, keyring, and manifest status
    Security,

    /// Manage dual-account encrypted mirrors for critical folders (#17)
    Mirror {
        #[command(subcommand)]
        action: MirrorAction,
    },

    /// List, restore, or prune version history snapshots (#19)
    Versions {
        #[command(subcommand)]
        action: VersionsAction,
    },

    /// Create or open a 1-to-1 encrypted `.cbshare` file share (Argon2id + AES-256-GCM)
    Share {
        #[command(subcommand)]
        action: ShareAction,
    },

    /// Mount an on-demand Smart Sync virtual drive via rclone mount (#19)
    Mount {
        /// Local empty mountpoint folder
        dir: PathBuf,
    },

    /// Unmount an active Smart Sync virtual drive (#19)
    Unmount {
        /// Local mountpoint folder
        dir: PathBuf,
    },

    /// Panic-lock the desktop vault UI, pause syncing, and unmount virtual drives/WebDAV
    Lock,

    /// Manage the 1-click authenticated local/LAN WebDAV gateway
    Webdav {
        #[command(subcommand)]
        action: WebdavAction,
    },

    /// Run a lightweight zero-knowledge WAN Push Relay server (HTTP + NDJSON/SSE)
    RelayServer {
        /// Address and port to bind (default: 0.0.0.0:8787)
        #[arg(long, default_value = "0.0.0.0:8787")]
        bind: String,
    },

    /// Run self-diagnostics covering rclone, config encryption, permissions, daemon, locks, disk space, and manifest
    Doctor {
        /// Output diagnostic report as JSON
        #[arg(long)]
        json: bool,
    },

    /// Scan local vault for exact duplicate files using size + SHA-256
    Duplicates {
        /// Output duplicate groups as JSON
        #[arg(long)]
        json: bool,
    },

    /// Choose which encrypted vault folders sync locally on this machine (per-machine Selective Sync)
    Selective {
        #[command(subcommand)]
        action: SelectiveAction,
    },
}

#[derive(Subcommand)]
enum SelectiveAction {
    /// List vault folders and whether each is synced locally or cloud-only on this machine
    List,

    /// Keep one or more folders cloud-only on this machine (safely frees local disk space)
    Exclude {
        /// Folder path(s) relative to the sync folder (e.g. folder3 or Work/Archive)
        #[arg(required = true)]
        folders: Vec<String>,
        /// Keep existing local files on disk instead of removing them
        #[arg(long)]
        keep_local: bool,
        /// Do not run an immediate sync after updating selective rules
        #[arg(long)]
        no_sync: bool,
    },

    /// Re-enable local sync for one or more cloud-only folders on this machine
    Include {
        /// Folder path(s) relative to the sync folder
        #[arg(required = true)]
        folders: Vec<String>,
        /// Do not run an immediate sync after updating selective rules
        #[arg(long)]
        no_sync: bool,
    },

    /// Sync ONLY the specified top-level folder(s) locally on this machine (all others cloud-only)
    Only {
        /// Folder name(s) to keep synced locally (e.g. folder1 folder2)
        #[arg(required = true)]
        folders: Vec<String>,
        /// Keep existing local copies of excluded folders on disk
        #[arg(long)]
        keep_local: bool,
        /// Do not run an immediate sync after updating selective rules
        #[arg(long)]
        no_sync: bool,
    },
}

#[derive(Subcommand)]
enum WebdavAction {
    /// Start an authenticated `rclone serve webdav` gateway
    Start {
        /// Bind address (e.g. 127.0.0.1:8085 or 0.0.0.0:8085)
        #[arg(long)]
        addr: Option<String>,
        /// HTTP Basic Auth username
        #[arg(long)]
        user: Option<String>,
        /// HTTP Basic Auth password (min 8 chars; generated if omitted)
        #[arg(long)]
        pass: Option<String>,
    },
    /// Stop the running WebDAV gateway
    Stop,
    /// Show WebDAV gateway status
    Status,
}

#[derive(Subcommand)]
enum ShareAction {
    /// Encrypt a single file or folder (.tar.gz) into a password-protected `.cbshare` package
    Create {
        /// Source file or folder to share
        file: PathBuf,
        /// Output `.cbshare` path
        #[arg(short, long)]
        out: PathBuf,
        /// Passphrase protecting the share (min 8 chars)
        #[arg(short, long)]
        passphrase: String,
        /// Optional expiration in hours (omit for no expiry)
        #[arg(long)]
        expires_hours: Option<u64>,
    },
    /// Decrypt and extract a received `.cbshare` file or folder archive
    Open {
        /// Path to the `.cbshare` file
        file: PathBuf,
        /// Directory where the decrypted file/folder will be written
        #[arg(short, long, default_value = ".")]
        dir: PathBuf,
        /// Passphrase used when creating the share
        #[arg(short, long)]
        passphrase: String,
    },
    /// Create a zero-knowledge WebCrypto `.cbshare.html#key` share (supports files and folders)
    Web {
        /// Source file or folder to share
        path: PathBuf,
        /// Output `.cbshare.html` path (defaults to `<name>.cbshare.html` in current dir)
        #[arg(short, long)]
        out: Option<PathBuf>,
        /// Optional account name to upload to and generate a live link via `rclone link`
        #[arg(long)]
        upload_account: Option<String>,
        /// Optional extra passphrase (min 8 chars)
        #[arg(short, long)]
        passphrase: Option<String>,
        /// Optional expiration in hours
        #[arg(long)]
        expires_hours: Option<u64>,
    },
    /// Decrypt and extract a received `.cbshare.html` using its `#fragment` key
    OpenWeb {
        /// Path to the `.cbshare.html` file
        html: PathBuf,
        /// Fragment key after `#` in the share link
        #[arg(short, long)]
        key: String,
        /// Directory where the decrypted file/folder will be written
        #[arg(short, long, default_value = ".")]
        dir: PathBuf,
        /// Optional extra passphrase if the sender set one
        #[arg(short, long)]
        passphrase: Option<String>,
    },
    /// Show (or generate) this device's Post-Quantum share public key (`cbpq1:...`)
    Pubkey,
    /// Encrypt a file or folder directly to a recipient's PQ public key (no password needed!)
    CreatePq {
        /// Source file or folder to share
        path: PathBuf,
        /// Output `.cbshare` path
        #[arg(short, long)]
        out: PathBuf,
        /// Recipient public key starting with `cbpq1:`
        #[arg(short, long)]
        to: String,
        /// Optional expiration in hours
        #[arg(long)]
        expires_hours: Option<u64>,
    },
    /// Decrypt a passwordless PQ public-key `.cbshare` v3 using this device's private identity
    OpenPq {
        /// Path to the `.cbshare` v3 file
        file: PathBuf,
        /// Directory where the decrypted file/folder will be written
        #[arg(short, long, default_value = ".")]
        dir: PathBuf,
    },
}

#[derive(Subcommand)]
enum MirrorAction {
    /// List configured critical mirror folders
    List,
    /// Add a relative folder path to dual-account mirroring
    Add { folder: String },
    /// Remove a folder from dual-account mirroring
    Remove { folder: String },
    /// Restore a mirrored folder from replica 0 or 1
    Restore {
        folder: String,
        #[arg(long, default_value_t = 0)]
        replica: usize,
    },
}

#[derive(Subcommand)]
enum VersionsAction {
    /// List available local version snapshots
    List,
    /// List encrypted cloud-synced Trash snapshots (`cryptbox_vault:.cryptbox_trash`)
    CloudList,
    /// Restore a file from a local snapshot back into your sync folder
    Restore {
        snapshot: String,
        file: String,
    },
    /// Restore a file from an encrypted cloud Trash snapshot back into your sync folder
    CloudRestore {
        snapshot: String,
        file: String,
    },
    /// Rewind the vault to the state just before a target snapshot timestamp
    Rewind {
        snapshot: String,
        /// Include encrypted cloud Trash snapshots
        #[arg(long)]
        cloud: bool,
    },
    /// Delete expired version snapshots older than retention_days
    Prune,
}

#[derive(Subcommand)]
enum PairAction {
    /// Start a single-use LAN pairing host and display a 6-digit code + URI
    Send {
        /// Expiry timeout in seconds (default: 120)
        #[arg(long, default_value_t = 120)]
        ttl: u64,
    },

    /// Connect to a LAN pairing host (IP:PORT or cryptbox://pair?... URI)
    Receive {
        /// Host IP:PORT or full cryptbox://pair?... URI
        addr_or_uri: String,

        /// 6-digit pairing code (optional if passed inside URI)
        #[arg(long, default_value = "")]
        code: String,

        /// Override the local sync folder on this device
        #[arg(long)]
        dir: Option<PathBuf>,
    },

    /// Upload an encrypted .cryptbox-profile.enc backup to your primary cloud account
    CloudBackup {
        /// Master passphrase protecting the cloud bootstrap profile
        #[arg(short, long)]
        passphrase: String,
    },

    /// Download and decrypt .cryptbox-profile.enc from a single primary cloud account
    CloudRestore {
        /// Primary rclone backend type (e.g. mega, webdav, local)
        #[arg(long)]
        rclone_type: String,

        /// Subfolder inside the primary remote
        #[arg(long, default_value = "cryptbox_vault")]
        subdir: String,

        /// Primary remote options as KEY=VALUE (use *_plain=SECRET to auto-obscure)
        #[arg(long = "opt")]
        opts: Vec<String>,

        /// Master passphrase protecting the cloud bootstrap profile
        #[arg(short, long)]
        passphrase: String,

        /// Override the local sync folder on this device
        #[arg(long)]
        dir: Option<PathBuf>,
    },
}

#[derive(Subcommand)]
enum ConflictAction {
    /// List unresolved conflict files
    List,

    /// Resolve a specific conflict copy
    Resolve {
        /// Relative conflict file path inside your sync folder
        file: String,

        /// Resolution choice: original, conflict, or both
        #[arg(long)]
        keep: String,
    },
}

#[derive(Subcommand)]
enum AccountAction {
    /// Add a MEGA account to the encrypted storage pool
    AddMega {
        /// Short unique name (e.g. mega1, mega2)
        #[arg(long)]
        name: String,

        /// MEGA account email
        #[arg(long)]
        user: String,

        /// MEGA account password (stored obscured in isolated rclone.conf)
        #[arg(long)]
        pass: String,

        /// Optional MEGA 2FA one-time code
        #[arg(long)]
        two_fa: Option<String>,

        /// Remote folder inside MEGA for encrypted data
        #[arg(long, default_value = "cryptbox_vault")]
        subdir: String,
    },

    /// Add an OAuth cloud account (opens browser via `rclone authorize`)
    AddOauth {
        /// Short unique name (e.g. gdrive1, onedrive1)
        #[arg(long)]
        name: String,

        /// Provider: drive, onedrive, dropbox, pcloud, box, yandex, hidrive, zoho, jottacloud, putio, sharefile (or any OAuth backend supported by `rclone authorize`)
        #[arg(long)]
        provider: String,

        /// Remote folder for encrypted data
        #[arg(long, default_value = "cryptbox_vault")]
        subdir: String,
    },

    /// Add a local directory as a pooled storage backend (great for NAS mounts or testing)
    AddLocal {
        /// Short unique name (e.g. nas1, disk2)
        #[arg(long)]
        name: String,

        /// Absolute path to the backing folder
        #[arg(long)]
        path: PathBuf,
    },

    /// Add any rclone-supported cloud backend (drive, pcloud, b2, s3, webdav, etc.)
    AddCustom {
        /// Short unique name
        #[arg(long)]
        name: String,

        /// rclone backend type (e.g. pcloud, webdav, s3, b2, drive)
        #[arg(long)]
        rclone_type: String,

        /// Remote subfolder for encrypted data
        #[arg(long, default_value = "cryptbox_vault")]
        subdir: String,

        /// Backend options as KEY=VALUE (repeatable; use *_plain=SECRET e.g. pass_plain=, password_plain=, api_key_plain= to auto-obscure)
        #[arg(long = "opt")]
        opts: Vec<String>,
    },

    /// List configured cloud accounts
    List,

    /// Edit an existing account (rename, update email/password, subfolder, or options)
    Edit {
        /// Current account name
        name: String,

        /// New account name
        #[arg(long)]
        rename: Option<String>,

        /// Updated email / username
        #[arg(long)]
        user: Option<String>,

        /// Updated plaintext password (auto-obscured)
        #[arg(long)]
        pass: Option<String>,

        /// Updated remote subfolder or local backing directory
        #[arg(long)]
        subdir: Option<String>,

        /// Updated backend option as KEY=VALUE (repeatable; use *_plain=SECRET to auto-obscure)
        #[arg(long = "opt")]
        opts: Vec<String>,
    },

    /// Remove a cloud account from the pool (optionally migrate files & purge remote vault folder)
    Remove {
        name: String,

        /// Migrate encrypted vault files onto remaining enabled pool accounts before removing
        #[arg(long)]
        migrate: bool,

        /// Delete the encrypted vault folder on this remote after removal
        #[arg(long)]
        purge: bool,

        /// Skip safety prompt when removing an account that still stores encrypted files without --migrate
        #[arg(long)]
        force: bool,
    },

    /// Test connectivity to a configured account
    Test { name: String },

    /// Query storage quotas across all accounts and show combined pooled capacity
    Quota,

    /// Rebalance encrypted vault objects from near-full accounts to under-utilized accounts
    Rebalance {
        /// Usage percentage threshold above which an account is considered overfull
        #[arg(long, default_value_t = 85.0)]
        threshold: f64,

        /// Maximum number of encrypted objects to move in one pass
        #[arg(long, default_value_t = 25)]
        max_files: usize,
    },
}

fn notify_daemon_reload(paths: &AppPaths) {
    let _ = ipc::send_request(paths, &IpcRequest::ReloadConfig);
}

fn print_selective_report(report: &sync::SelectiveSyncReport) {
    if report.excluded_folders.is_empty() {
        println!("Selective sync: all vault folders sync locally on this machine.");
    } else {
        println!(
            "Cloud-only folders on this machine: {}",
            report.excluded_folders.join(", ")
        );
    }
    if !report.removed_local_folders.is_empty() {
        println!(
            "Freed local copies (kept safe in cloud): {}",
            report.removed_local_folders.join(", ")
        );
    }
    if !report.kept_unsynced_local_folders.is_empty() {
        println!(
            "Kept unsynced local folder(s) on disk (not yet in cloud): {}",
            report.kept_unsynced_local_folders.join(", ")
        );
    }
}

fn main() -> Result<()> {
    let _ = cryptbox::pqcrypto::harden_process_memory();
    let cli = Cli::parse();
    let paths = AppPaths::resolve()?;

    match cli.command.unwrap_or(Commands::Gui {
        share: None,
        versions: None,
    }) {
        Commands::Gui { share, versions } => gui::run_gui_with_opts(paths, share, versions),

        Commands::Popover => gui::run_popover(paths),

        Commands::Daemon => daemon::run_daemon(paths),

        Commands::Tray => tray::run_tray(paths),

        Commands::DumpTrayIcons { dir } => tray::dump_tray_icons_png(&dir),

        Commands::DumpAppIcons { dir } => tray::dump_app_icons_png(&dir),

        Commands::Init {
            dir,
            password,
            salt,
            filename_encryption,
            filename_encoding,
            no_dir_encryption,
            save_recovery,
        } => {
            let sync_dir = dir.unwrap_or_else(config::default_sync_dir);
            let res = cryptbox::init_vault_with_options(
                &paths,
                VaultInitOptions {
                    sync_dir,
                    crypt_password: password,
                    crypt_salt: salt,
                    filename_encryption,
                    filename_encoding,
                    directory_name_encryption: !no_dir_encryption,
                },
            )?;
            let kit = cryptbox::format_recovery_kit(
                &res.config,
                &res.recovery_password,
                &res.recovery_salt,
            );
            println!("CryptBox vault initialized!");
            println!("  Sync folder : {}", res.config.sync_dir.display());
            println!("  Config      : {}", paths.config_toml().display());
            println!("  rclone conf : {}", paths.rclone_conf().display());
            println!(
                "  Encryption  : XSalsa20/Poly1305 contents | filename={} ({}) | dir_enc={}",
                res.config.crypt_filename_encryption,
                res.config.crypt_filename_encoding,
                res.config.crypt_directory_name_encryption
            );
            if let Some(out_path) = save_recovery {
                std::fs::write(&out_path, &kit)
                    .with_context(|| format!("failed to write {}", out_path.display()))?;
                cryptbox::set_private_permissions(&out_path, 0o600);
                println!("  Recovery Kit: saved to {}", out_path.display());
            } else {
                println!("\n{kit}");
            }
            println!("Next: add one or more cloud accounts, e.g.:");
            println!("  cryptbox account add-mega --name mega1 --user you@example.com --pass '***'");
            Ok(())
        }

        Commands::Account { action } => handle_account(&paths, action),

        Commands::Sync {
            resync,
            force,
            dry_run,
        } => {
            let cfg = AppConfig::load(&paths)?;
            let res = sync::run_sync(
                &paths,
                &cfg,
                SyncOptions {
                    force_resync: resync,
                    force,
                    dry_run,
                },
            )?;
            println!(
                "Sync finished in {} ms (resync={}).",
                res.duration_ms, res.used_resync
            );
            let conflicts = sync::scan_conflicts(&cfg.sync_dir);
            if !conflicts.is_empty() {
                println!(
                    "Warning: {} unresolved conflict(s) detected. Run `cryptbox conflicts` to review.",
                    conflicts.len()
                );
            }
            Ok(())
        }

        Commands::Pull { raw_account } => {
            let cfg = AppConfig::load(&paths)?;
            if let Some(acc) = raw_account {
                let dest = sync::pull_plain_account_to_local(&paths, &cfg, &acc, true)?;
                notify_daemon_reload(&paths);
                println!("Pulled plain files from '{acc}' into {}", dest.display());
            } else {
                let res = sync::pull_vault_from_cloud(&paths, &cfg)?;
                notify_daemon_reload(&paths);
                println!(
                    "Pulled encrypted cloud vault locally into {} ({} ms).",
                    cfg.sync_dir.display(),
                    res.duration_ms
                );
            }
            Ok(())
        }

        Commands::Status { logs } => {
            let status = SyncStatus::load(&paths);
            let daemon_up = ipc::is_daemon_running(&paths);
            println!("CryptBox Status");
            println!("  State      : {} ({})", status.state.label(), status.message);
            println!(
                "  Daemon     : {}",
                if daemon_up { "Running" } else { "Stopped" }
            );
            if let Ok(cfg) = AppConfig::load(&paths) {
                println!("  Sync Dir   : {}", cfg.sync_dir.display());
                println!(
                    "  Accounts   : {} enabled / {} total",
                    cfg.enabled_accounts().len(),
                    cfg.accounts.len()
                );
                println!(
                    "  Encryption : XSalsa20/Poly1305 | filename={} ({}) | dir_enc={}",
                    cfg.crypt_filename_encryption,
                    cfg.crypt_filename_encoding,
                    cfg.crypt_directory_name_encryption
                );
                println!(
                    "  Union Mode : create_policy={} | bwlimit={}",
                    cfg.union_create_policy,
                    if cfg.bwlimit.trim().is_empty() {
                        "unlimited"
                    } else {
                        cfg.bwlimit.trim()
                    }
                );
                if cfg.needs_resync {
                    println!("  Notice     : Filter settings changed — next sync will auto-resync.");
                }
                let conflicts = sync::scan_conflicts(&cfg.sync_dir);
                if !conflicts.is_empty() {
                    println!("  Conflicts  : {} unresolved (run `cryptbox conflicts`)", conflicts.len());
                }
            }
            if let Some(ts) = status.last_sync_at {
                println!("  Last Sync  : {}", ts.format("%Y-%m-%d %H:%M:%S UTC"));
            }
            println!("  Total Syncs: {}", status.total_syncs);
            if let Some(err) = status.last_error {
                println!("  Last Error : {err}");
            }

            if logs > 0 {
                let recent = sync::read_recent_logs(&paths, logs);
                if !recent.is_empty() {
                    println!("\nRecent Logs:");
                    for line in recent {
                        println!("  {line}");
                    }
                }
            }
            Ok(())
        }

        Commands::Recovery { out } => {
            let cfg = AppConfig::load(&paths)?;
            let pw = rclone::reveal_password(Some(&paths), &cfg.crypt_password_obscured)?;
            let salt = rclone::reveal_password(Some(&paths), &cfg.crypt_salt_obscured)?;
            let kit = cryptbox::format_recovery_kit(&cfg, &pw, &salt);
            if let Some(out_path) = out {
                std::fs::write(&out_path, &kit)
                    .with_context(|| format!("failed to write {}", out_path.display()))?;
                cryptbox::set_private_permissions(&out_path, 0o600);
                println!("Saved Recovery Kit to {}", out_path.display());
            } else {
                print!("{kit}");
            }
            Ok(())
        }

        Commands::Conflicts { action } => {
            let cfg = AppConfig::load(&paths)?;
            match action.unwrap_or(ConflictAction::List) {
                ConflictAction::List => {
                    let items = sync::scan_conflicts(&cfg.sync_dir);
                    if items.is_empty() {
                        println!("No unresolved conflict files.");
                        return Ok(());
                    }
                    println!("{:<40} {:<40} SIZE", "CONFLICT COPY", "ORIGINAL FILE");
                    for item in &items {
                        println!(
                            "{:<40} {:<40} {}",
                            item.conflict_rel_path,
                            item.original_rel_path,
                            rclone::format_bytes(item.size_bytes)
                        );
                    }
                    Ok(())
                }
                ConflictAction::Resolve { file, keep } => {
                    let choice = match keep.to_lowercase().as_str() {
                        "original" => ConflictChoice::KeepOriginal,
                        "conflict" => ConflictChoice::KeepConflict,
                        "both" => ConflictChoice::KeepBoth,
                        other => bail!(
                            "invalid --keep value '{other}' (expected original, conflict, or both)"
                        ),
                    };
                    sync::resolve_conflict(&cfg.sync_dir, &file, choice)?;
                    let mut st = SyncStatus::load(&paths);
                    st.conflicts = sync::scan_conflicts(&cfg.sync_dir);
                    let _ = st.save(&paths);
                    println!("Resolved conflict '{file}' (keep={keep}).");
                    Ok(())
                }
            }
        }

        Commands::Bwlimit { limit } => {
            let mut cfg = AppConfig::load(&paths)?;
            if let Some(val) = limit {
                let normalized = if val.eq_ignore_ascii_case("off") || val.trim().is_empty() {
                    String::new()
                } else {
                    val.trim().to_string()
                };
                config::validate_bwlimit(&normalized)?;
                cfg.bwlimit = normalized.clone();
                cfg.save(&paths)?;
                notify_daemon_reload(&paths);
                if normalized.is_empty() {
                    println!("Bandwidth limit cleared (unlimited).");
                } else {
                    println!("Bandwidth limit set to '{normalized}'.");
                }
            } else if cfg.bwlimit.trim().is_empty() {
                println!("Bandwidth limit: unlimited");
            } else {
                println!("Bandwidth limit: {}", cfg.bwlimit.trim());
            }
            Ok(())
        }

        Commands::Pause {
            for_mins,
            until_tomorrow,
        } => {
            if until_tomorrow {
                let until = sync::pause_until_tomorrow(&paths)?;
                let local_str = chrono::DateTime::<chrono::Local>::from(until)
                    .format("%b %d at %H:%M")
                    .to_string();
                println!("Paused automatic sync until {local_str} (local time).");
                return Ok(());
            }
            let req = match for_mins {
                Some(m) => IpcRequest::PauseFor {
                    seconds: m.saturating_mul(60),
                },
                None => IpcRequest::Pause,
            };
            match ipc::send_request(&paths, &req) {
                Ok(IpcResponse::Ok { message, .. }) => {
                    println!("Daemon: {message}");
                    Ok(())
                }
                Ok(IpcResponse::Err { error }) => bail!("daemon error: {error}"),
                Err(e) => bail!("could not pause daemon: {e}"),
            }
        }

        Commands::Resume => match ipc::send_request(&paths, &IpcRequest::Resume) {
            Ok(IpcResponse::Ok { message, .. }) => {
                println!("Daemon: {message}");
                Ok(())
            }
            Ok(IpcResponse::Err { error }) => bail!("daemon error: {error}"),
            Err(e) => bail!("could not resume daemon: {e}"),
        },

        Commands::Export { out, passphrase } => {
            bundle::export_bundle(&paths, &passphrase, &out)?;
            println!("Exported encrypted profile bundle to {}", out.display());
            println!("Copy it to another device and run:");
            println!("  cryptbox import --file {} --passphrase '***'", out.display());
            Ok(())
        }

        Commands::Import {
            file,
            passphrase,
            dir,
        } => {
            let cfg = bundle::import_bundle(&file, &passphrase, &paths, dir)?;
            notify_daemon_reload(&paths);
            println!("Imported CryptBox profile successfully!");
            println!("  Sync Dir : {}", cfg.sync_dir.display());
            println!("  Accounts : {} pooled remote(s)", cfg.accounts.len());
            println!("\nRun `cryptbox sync` to pull your encrypted files onto this device.");
            Ok(())
        }

        Commands::Pair { action } => match action {
            PairAction::Send { ttl } => {
                let handle = cryptbox::pairing::start_pairing_server(paths, None, ttl)?;
                println!("CryptBox LAN Pairing Ready (expires in {ttl}s, single-use):");
                println!("  Address : {}", handle.info.addr);
                println!("  Code    : {}", handle.info.code);
                println!("  URI/QR  : {}", handle.info.qr_uri);
                println!("\nRun on your other device:");
                println!("  cryptbox pair receive '{}'", handle.info.qr_uri);
                println!("\nWaiting for peer...");
                while !handle.is_redeemed() && !handle.is_expired() && handle.failed_attempts() < 3 {
                    std::thread::sleep(std::time::Duration::from_millis(250));
                }
                if handle.is_redeemed() {
                    println!("Paired successfully!");
                    Ok(())
                } else if handle.failed_attempts() >= 3 {
                    bail!("pairing locked out after 3 failed code attempts");
                } else {
                    bail!("pairing session expired");
                }
            }
            PairAction::Receive {
                addr_or_uri,
                code,
                dir,
            } => {
                let cfg = cryptbox::pairing::receive_pairing(&addr_or_uri, &code, &paths, dir)?;
                notify_daemon_reload(&paths);
                println!("Device paired successfully!");
                println!("  Sync Dir : {}", cfg.sync_dir.display());
                println!("  Accounts : {} pooled remote(s)", cfg.accounts.len());
                println!("Run `cryptbox sync` to pull your encrypted files.");
                Ok(())
            }
            PairAction::CloudBackup { passphrase } => {
                let cfg = AppConfig::load(&paths)?;
                let dest = cryptbox::pairing::push_cloud_profile(&paths, &cfg, &passphrase)?;
                println!("Uploaded encrypted bootstrap profile to {dest}");
                Ok(())
            }
            PairAction::CloudRestore {
                rclone_type,
                subdir,
                opts,
                passphrase,
                dir,
            } => {
                let mut options = BTreeMap::new();
                for kv in opts {
                    let Some((k, v)) = kv.split_once('=') else {
                        bail!("invalid --opt '{kv}', expected KEY=VALUE");
                    };
                    if let Some(real_key) = k.strip_suffix("_plain") {
                        options.insert(
                            real_key.to_string(),
                            rclone::obscure_password(Some(&paths), v)?,
                        );
                    } else {
                        options.insert(k.to_string(), v.to_string());
                    }
                }
                let cfg = cryptbox::pairing::pull_cloud_profile(
                    &paths,
                    &rclone_type,
                    options,
                    &subdir,
                    &passphrase,
                    dir,
                )?;
                notify_daemon_reload(&paths);
                println!(
                    "Restored encrypted vault ({} accounts) to {}!",
                    cfg.accounts.len(),
                    cfg.sync_dir.display()
                );
                Ok(())
            }
        },

        Commands::Verify => {
            let cfg = AppConfig::load(&paths)?;
            let (count, warnings) = cryptbox::integrity::verify_manifest_readonly(&paths, &cfg)?;
            if warnings.is_empty() {
                println!("Integrity OK — HMAC signature valid across {count} tracked file(s).");
                Ok(())
            } else {
                for w in &warnings {
                    println!("WARNING: {w}");
                }
                bail!("integrity verification reported {} warning(s)", warnings.len());
            }
        }

        Commands::Doctor { json } => {
            let report = cryptbox::doctor::run_doctor(&paths);
            if json {
                println!("{}", serde_json::to_string_pretty(&report)?);
            } else {
                print!("{}", cryptbox::doctor::format_report_text(&report));
            }
            if report.fail_count > 0 {
                bail!("doctor reported {} failure(s)", report.fail_count);
            }
            Ok(())
        }

        Commands::Duplicates { json } => {
            let groups = cryptbox::integrity::find_duplicate_files(&paths)?;
            if json {
                println!("{}", serde_json::to_string_pretty(&groups)?);
            } else if groups.is_empty() {
                println!("No duplicate files found.");
            } else {
                let total_wasted: u64 = groups.iter().map(|g| g.wasted_bytes).sum();
                println!(
                    "Found {} duplicate group(s) ({} reclaimable):",
                    groups.len(),
                    rclone::format_bytes(total_wasted)
                );
                for g in &groups {
                    println!(
                        "  {} each ({} reclaimable, sha256={}):",
                        rclone::format_bytes(g.size_bytes),
                        rclone::format_bytes(g.wasted_bytes),
                        &g.sha256[..12.min(g.sha256.len())]
                    );
                    for p in &g.paths {
                        println!("    - {p}");
                    }
                }
            }
            Ok(())
        }

        Commands::Security => {
            let hard = cryptbox::pqcrypto::harden_process_memory();
            let cfg = AppConfig::load(&paths)?;
            let conf_enc = cryptbox::keyring::is_rclone_conf_encrypted(&paths);
            let toml_enc = cryptbox::keyring::is_config_toml_encrypted(&paths);
            let zt = cryptbox::config::is_zero_trust_config(&paths);
            let backend = cryptbox::keyring::active_backend_label(&paths);
            println!("CryptBox v{} — Post-Quantum CNSA-2.0 Security Audit", env!("CARGO_PKG_VERSION"));
            println!("  Cloud Vault Cipher    : XSalsa20/Poly1305 (256-bit) | AES-256-EME filenames");
            println!(
                "  config.toml Protection: {} ({})",
                if zt {
                    "ZERO-TRUST RAM-ONLY (Argon2id 64 MiB + XChaCha20-Poly1305 + AES-256-GCM)"
                } else if toml_enc {
                    "ENCRYPTED V2 (Argon2id + HKDF-SHA512 + Dual-Cipher)"
                } else {
                    "NO (plaintext)"
                },
                backend
            );
            println!(
                "  rclone.conf Locked    : {} ({})",
                if conf_enc { "YES (RCLONE_ENCRYPT_V0)" } else { "NO (obscure only)" },
                backend
            );
            println!(
                "  Device Pairing (QR)   : STRICT ML-KEM-1024 + X25519 + HKDF-SHA512 + Dual-Cipher (downgrade blocked)"
            );
            println!(
                "  P2P LAN Sync          : {} (ephemeral ML-KEM-1024 + X25519 PFS, HKDF-SHA512)",
                if cfg.lan_sync_enabled { "Enabled" } else { "Disabled" }
            );
            println!(
                "  LAN Push Sync         : {} (canonical HKDF-SHA512, port {})",
                if cfg.lan_push_enabled { "Enabled" } else { "Disabled" },
                cfg.lan_push_port
            );
            println!(
                "  .cryptbox Bundles     : v3 (Argon2id 128 MiB + HKDF-SHA512 + XChaCha20-Poly1305 + AES-256-GCM)"
            );
            println!(
                "  .cbshare File Shares  : v2 (128 MiB Argon2id Dual-Cipher) + v3 (ML-KEM-1024 pubkey) + 600k SHA-512 Web"
            );
            println!(
                "  Integrity Manifest    : {}",
                if cfg.integrity_manifest_enabled {
                    "Enabled (SHA-512 + HMAC-SHA512 + Ed25519 + FIPS 204 ML-DSA-87, cloud-synced)"
                } else {
                    "Disabled"
                }
            );
            println!(
                "  Process Memory Guard  : dumpable_off={} | core_dumps_off={} | mlock={}",
                hard.dumpable_cleared, hard.core_dumps_disabled, hard.mlock_supported
            );
            Ok(())
        }

        Commands::Mirror { action } => {
            let mut cfg = AppConfig::load(&paths)?;
            match action {
                MirrorAction::List => {
                    if cfg.mirror_folders.is_empty() {
                        println!("No critical mirror folders configured.");
                    } else {
                        for f in &cfg.mirror_folders {
                            println!("  - {f}");
                        }
                    }
                    Ok(())
                }
                MirrorAction::Add { folder } => {
                    let clean = folder.trim().trim_matches('/').to_string();
                    if clean.is_empty() || clean.contains("..") {
                        bail!("invalid folder path '{folder}'");
                    }
                    if !cfg.mirror_folders.contains(&clean) {
                        cfg.mirror_folders.push(clean.clone());
                        cfg.save(&paths)?;
                        rclone::write_rclone_config(&paths, &cfg)?;
                        notify_daemon_reload(&paths);
                    }
                    println!("Added critical mirror folder '{clean}'.");
                    Ok(())
                }
                MirrorAction::Remove { folder } => {
                    let clean = folder.trim().trim_matches('/');
                    cfg.mirror_folders.retain(|f| f != clean);
                    cfg.save(&paths)?;
                    rclone::write_rclone_config(&paths, &cfg)?;
                    notify_daemon_reload(&paths);
                    println!("Removed critical mirror folder '{clean}'.");
                    Ok(())
                }
                MirrorAction::Restore { folder, replica } => {
                    sync::restore_critical_mirror(&paths, &cfg, &folder, replica)?;
                    println!("Restored '{folder}' from encrypted mirror replica {replica}.");
                    Ok(())
                }
            }
        }

        Commands::Versions { action } => {
            let cfg = AppConfig::load(&paths)?;
            match action {
                VersionsAction::List => {
                    let items = cryptbox::versions::list_versions(&paths);
                    if items.is_empty() {
                        println!("No saved version snapshots yet.");
                    } else {
                        println!("{:<18} {:<44} SIZE", "SNAPSHOT", "FILE");
                        for v in items {
                            println!(
                                "{:<18} {:<44} {}",
                                v.id,
                                v.rel_path,
                                rclone::format_bytes(v.size_bytes)
                            );
                        }
                    }
                    Ok(())
                }
                VersionsAction::CloudList => {
                    let items = cryptbox::versions::list_cloud_versions(&paths, &cfg)?;
                    if items.is_empty() {
                        println!("No encrypted cloud Trash snapshots found.");
                    } else {
                        println!("{:<18} {:<44} SIZE", "SNAPSHOT", "FILE");
                        for v in items {
                            println!(
                                "{:<18} {:<44} {}",
                                v.id,
                                v.rel_path,
                                rclone::format_bytes(v.size_bytes)
                            );
                        }
                    }
                    Ok(())
                }
                VersionsAction::Restore { snapshot, file } => {
                    let dest =
                        cryptbox::versions::restore_version(&paths, &cfg.sync_dir, &snapshot, &file)?;
                    println!("Restored {snapshot}/{file} -> {}", dest.display());
                    Ok(())
                }
                VersionsAction::CloudRestore { snapshot, file } => {
                    let dest = cryptbox::versions::restore_cloud_version(
                        &paths, &cfg, &snapshot, &file,
                    )?;
                    println!("Restored from cloud trash {snapshot}/{file} -> {}", dest.display());
                    Ok(())
                }
                VersionsAction::Rewind { snapshot, cloud } => {
                    let count = cryptbox::versions::rewind_vault_to_snapshot(
                        &paths, &cfg, &snapshot, cloud,
                    )?;
                    println!("Rewound {count} file(s) to before snapshot '{snapshot}'.");
                    Ok(())
                }
                VersionsAction::Prune => {
                    let removed =
                        cryptbox::versions::prune_old_versions(&paths, cfg.version_retention_days);
                    println!("Pruned {removed} expired snapshot folder(s).");
                    Ok(())
                }
            }
        }

        Commands::Share { action } => match action {
            ShareAction::Create {
                file,
                out,
                passphrase,
                expires_hours,
            } => {
                let bytes = cryptbox::share::create_share(&file, &out, &passphrase, expires_hours)?;
                println!(
                    "Created encrypted share {} ({} bytes, Argon2id 64MiB + AES-256-GCM).",
                    out.display(),
                    bytes
                );
                Ok(())
            }
            ShareAction::Open {
                file,
                dir,
                passphrase,
            } => {
                let opened = cryptbox::share::open_share(&file, &dir, &passphrase)?;
                println!(
                    "Decrypted '{}' ({} bytes) to {}",
                    opened.filename,
                    opened.size_bytes,
                    opened.output_path.display()
                );
                Ok(())
            }
            ShareAction::Web {
                path,
                out,
                upload_account,
                passphrase,
                expires_hours,
            } => {
                let out_html = out.unwrap_or_else(|| {
                    let base = path
                        .file_name()
                        .and_then(|n| n.to_str())
                        .unwrap_or("shared");
                    PathBuf::from(format!("{base}.cbshare.html"))
                });
                let created = cryptbox::share::create_web_share(
                    &path,
                    &out_html,
                    None,
                    passphrase.as_deref(),
                    expires_hours,
                )?;
                let final_url = if let Some(acc) = upload_account {
                    let cfg = AppConfig::load(&paths)?;
                    cryptbox::share::publish_web_share_to_account(
                        &paths,
                        &cfg,
                        &acc,
                        &created.html_path,
                        &created.fragment_key,
                    )?
                } else {
                    created.share_url
                };
                println!("Created zero-knowledge web share ({} bytes):", created.size_bytes);
                println!("  HTML : {}", created.html_path.display());
                println!("  Link : {final_url}");
                Ok(())
            }
            ShareAction::OpenWeb {
                html,
                key,
                dir,
                passphrase,
            } => {
                let opened = cryptbox::share::open_web_share_html(
                    &html,
                    &key,
                    passphrase.as_deref(),
                    &dir,
                )?;
                println!(
                    "Decrypted '{}' ({} bytes) to {}",
                    opened.filename,
                    opened.size_bytes,
                    opened.output_path.display()
                );
                Ok(())
            }
            ShareAction::Pubkey => {
                let info = cryptbox::share::get_or_create_pq_share_identity(&paths)?;
                println!("CryptBox Post-Quantum Share Identity (ML-KEM-1024 + X25519)");
                println!("  Fingerprint : {}", info.fingerprint_hex);
                println!("  Public Key  : {}", info.public_key);
                Ok(())
            }
            ShareAction::CreatePq {
                path,
                out,
                to,
                expires_hours,
            } => {
                let bytes = cryptbox::share::create_pq_share(&path, &out, &to, expires_hours)?;
                println!(
                    "Created passwordless PQ public-key share {} ({} bytes, ML-KEM-1024 + Dual-Cipher).",
                    out.display(),
                    bytes
                );
                Ok(())
            }
            ShareAction::OpenPq { file, dir } => {
                let opened = cryptbox::share::open_pq_share(&paths, &file, &dir)?;
                println!(
                    "Decrypted PQ share '{}' ({} bytes) to {}",
                    opened.filename,
                    opened.size_bytes,
                    opened.output_path.display()
                );
                Ok(())
            }
        },

        Commands::Mount { dir } => {
            let cfg = AppConfig::load(&paths)?;
            let pid = cryptbox::mount::start_smart_mount(&paths, &cfg, &dir)?;
            println!("Mounted Smart Sync virtual drive at {} (pid={pid}).", dir.display());
            Ok(())
        }

        Commands::Unmount { dir } => {
            cryptbox::mount::stop_smart_mount(&paths, &dir)?;
            println!("Unmounted Smart Sync drive at {}.", dir.display());
            Ok(())
        }

        Commands::Lock => {
            config::trigger_panic_lock(&paths)?;
            println!("Vault locked (UI signaled, sync paused, active mounts/WebDAV stopped).");
            Ok(())
        }

        Commands::RelayServer { bind } => cryptbox::push::run_relay_server_blocking(&bind),

        Commands::Webdav { action } => match action {
            WebdavAction::Start { addr, user, pass } => {
                let cfg = AppConfig::load(&paths)?;
                let bind = addr.unwrap_or_else(|| cfg.webdav_bind_addr.clone());
                let username = user.unwrap_or_else(|| cfg.webdav_user.clone());
                let password = pass.unwrap_or_else(|| cryptbox::generate_secret(20));
                let (pid, url) =
                    cryptbox::mount::start_webdav_gateway(&paths, &cfg, &bind, &username, &password)?;
                println!("WebDAV gateway started (pid={pid})");
                println!("  URL      : {url}");
                println!("  Username : {username}");
                println!("  Password : {password}");
                Ok(())
            }
            WebdavAction::Stop => {
                cryptbox::mount::stop_webdav_gateway(&paths)?;
                println!("WebDAV gateway stopped.");
                Ok(())
            }
            WebdavAction::Status => {
                if let Some((pid, url, user)) = cryptbox::mount::active_webdav_info(&paths) {
                    println!("WebDAV gateway running (pid={pid}): {url} (user={user})");
                } else {
                    println!("WebDAV gateway is not running.");
                }
                Ok(())
            }
        },

        Commands::Selective { action } => {
            let mut cfg = AppConfig::load(&paths)?;
            match action {
                SelectiveAction::List => {
                    let folders = rclone::list_vault_folders_depth(&paths, &cfg, 2)?;
                    if folders.is_empty() {
                        println!("No folders found yet in local vault or cloud.");
                        return Ok(());
                    }
                    for f in &folders {
                        let tag = if cfg.is_folder_selectively_excluded(f) {
                            "[CLOUD-ONLY]"
                        } else {
                            "[SYNCED]    "
                        };
                        println!("  {tag} {f}");
                    }
                    Ok(())
                }
                SelectiveAction::Exclude {
                    folders,
                    keep_local,
                    no_sync,
                } => {
                    let mut next = cfg.selective_excluded_folders.clone();
                    for f in &folders {
                        let norm = AppConfig::normalize_selective_folder(f)?;
                        if !next.contains(&norm) {
                            next.push(norm);
                        }
                    }
                    let report = sync::apply_selective_sync_folders(
                        &paths,
                        &mut cfg,
                        next,
                        !keep_local,
                    )?;
                    print_selective_report(&report);
                    if !no_sync && !cfg.enabled_accounts().is_empty() {
                        let res = sync::run_sync(
                            &paths,
                            &cfg,
                            SyncOptions {
                                force_resync: true,
                                ..Default::default()
                            },
                        )?;
                        println!("Synced in {} ms.", res.duration_ms);
                    }
                    Ok(())
                }
                SelectiveAction::Include { folders, no_sync } => {
                    let mut next = cfg.selective_excluded_folders.clone();
                    for f in &folders {
                        let norm = AppConfig::normalize_selective_folder(f)?;
                        next.retain(|x| x.trim().trim_matches('/') != norm);
                    }
                    let report =
                        sync::apply_selective_sync_folders(&paths, &mut cfg, next, false)?;
                    print_selective_report(&report);
                    if !no_sync && !cfg.enabled_accounts().is_empty() {
                        let res = sync::run_sync(
                            &paths,
                            &cfg,
                            SyncOptions {
                                force_resync: true,
                                ..Default::default()
                            },
                        )?;
                        println!("Synced in {} ms.", res.duration_ms);
                    }
                    Ok(())
                }
                SelectiveAction::Only {
                    folders,
                    keep_local,
                    no_sync,
                } => {
                    let report =
                        sync::sync_only_folders(&paths, &mut cfg, &folders, !keep_local)?;
                    print_selective_report(&report);
                    if !no_sync && !cfg.enabled_accounts().is_empty() {
                        let res = sync::run_sync(
                            &paths,
                            &cfg,
                            SyncOptions {
                                force_resync: true,
                                ..Default::default()
                            },
                        )?;
                        println!("Synced in {} ms.", res.duration_ms);
                    }
                    Ok(())
                }
            }
        }
    }
}

fn handle_account(paths: &AppPaths, action: AccountAction) -> Result<()> {
    match action {
        AccountAction::AddMega {
            name,
            user,
            pass,
            two_fa,
            subdir,
        } => {
            let mut cfg = AppConfig::load(paths)?;
            let obscured = rclone::obscure_password(Some(paths), &pass)?;
            let mut options = BTreeMap::new();
            options.insert("user".to_string(), user);
            options.insert("pass".to_string(), obscured);
            if let Some(code) = two_fa.filter(|s| !s.trim().is_empty()) {
                options.insert("2fa".to_string(), code.trim().to_string());
            }

            cfg.add_account(CloudAccount {
                name: name.clone(),
                provider: AccountProvider::Mega,
                enabled: true,
                remote_subdir: subdir,
                options,
            })?;
            cfg.save(paths)?;
            rclone::write_rclone_config(paths, &cfg)?;
            notify_daemon_reload(paths);
            println!(
                "Added MEGA account '{}' to encrypted union pool ({} total).",
                name,
                cfg.accounts.len()
            );
            Ok(())
        }

        AccountAction::AddOauth {
            name,
            provider,
            subdir,
        } => {
            let mut cfg = AppConfig::load(paths)?;
            config::validate_account_name(&name)?;
            let backend = provider.trim().to_lowercase();
            println!("Opening browser to authorize '{backend}'...");
            let token = rclone::authorize_oauth(Some(paths), &backend)?;
            let mut options = BTreeMap::new();
            options.insert("token".to_string(), token);
            cfg.add_account(CloudAccount {
                name: name.clone(),
                provider: AccountProvider::Generic(backend.clone()),
                enabled: true,
                remote_subdir: subdir,
                options,
            })?;
            cfg.save(paths)?;
            rclone::write_rclone_config(paths, &cfg)?;
            notify_daemon_reload(paths);
            println!(
                "Authorized and added {backend} account '{name}' ({} total).",
                cfg.accounts.len()
            );
            Ok(())
        }

        AccountAction::AddLocal { name, path } => {
            let mut cfg = AppConfig::load(paths)?;
            std::fs::create_dir_all(&path)
                .with_context(|| format!("failed to create {}", path.display()))?;
            let abs = std::fs::canonicalize(&path).unwrap_or(path);
            cfg.add_account(CloudAccount {
                name: name.clone(),
                provider: AccountProvider::Local,
                enabled: true,
                remote_subdir: abs.to_string_lossy().to_string(),
                options: BTreeMap::new(),
            })?;
            cfg.save(paths)?;
            rclone::write_rclone_config(paths, &cfg)?;
            notify_daemon_reload(paths);
            println!(
                "Added Local backing remote '{}' -> {} ({} total).",
                name,
                abs.display(),
                cfg.accounts.len()
            );
            Ok(())
        }

        AccountAction::AddCustom {
            name,
            rclone_type,
            subdir,
            opts,
        } => {
            let mut cfg = AppConfig::load(paths)?;
            let mut options = BTreeMap::new();
            for kv in opts {
                let Some((k, v)) = kv.split_once('=') else {
                    bail!("invalid --opt '{}', expected KEY=VALUE", kv);
                };
                if let Some(real_key) = k.strip_suffix("_plain") {
                    options.insert(
                        real_key.to_string(),
                        rclone::obscure_password(Some(paths), v)?,
                    );
                } else {
                    options.insert(k.to_string(), v.to_string());
                }
            }
            cfg.add_account(CloudAccount {
                name: name.clone(),
                provider: AccountProvider::Generic(rclone_type.clone()),
                enabled: true,
                remote_subdir: subdir,
                options,
            })?;
            cfg.save(paths)?;
            rclone::write_rclone_config(paths, &cfg)?;
            notify_daemon_reload(paths);
            println!(
                "Added {} account '{}' to encrypted union pool ({} total).",
                rclone_type,
                name,
                cfg.accounts.len()
            );
            Ok(())
        }

        AccountAction::List => {
            let cfg = AppConfig::load(paths)?;
            if cfg.accounts.is_empty() {
                println!("No cloud accounts configured yet.");
                return Ok(());
            }
            println!(
                "{:<16} {:<14} {:<9} UPSTREAM",
                "NAME", "PROVIDER", "ENABLED"
            );
            for acc in &cfg.accounts {
                println!(
                    "{:<16} {:<14} {:<9} {}",
                    acc.name,
                    acc.provider.display_name(),
                    if acc.enabled { "yes" } else { "no" },
                    acc.upstream_spec()
                );
            }
            Ok(())
        }

        AccountAction::Edit {
            name,
            rename,
            user,
            pass,
            subdir,
            opts,
        } => {
            let mut cfg = AppConfig::load(paths)?;
            let mut updated = cfg
                .accounts
                .iter()
                .find(|a| a.name == name)
                .cloned()
                .with_context(|| format!("account '{name}' not found"))?;
            if let Some(rn) = rename {
                updated.name = rn.trim().to_string();
            }
            if let Some(sd) = subdir {
                if updated.provider == AccountProvider::Local {
                    let p = PathBuf::from(sd.trim());
                    std::fs::create_dir_all(&p)?;
                    updated.remote_subdir = std::fs::canonicalize(&p)
                        .unwrap_or(p)
                        .to_string_lossy()
                        .to_string();
                } else {
                    updated.remote_subdir = sd.trim().to_string();
                }
            }
            if let Some(u) = user {
                updated.options.insert("user".to_string(), u.trim().to_string());
            }
            if let Some(p) = pass {
                let obs = rclone::obscure_password(Some(paths), &p)?;
                updated.options.insert("pass".to_string(), obs);
            }
            for kv in opts {
                let Some((k, v)) = kv.split_once('=') else {
                    bail!("invalid --opt '{kv}', expected KEY=VALUE");
                };
                if let Some(real_key) = k.strip_suffix("_plain") {
                    updated
                        .options
                        .insert(real_key.to_string(), rclone::obscure_password(Some(paths), v)?);
                } else {
                    updated.options.insert(k.to_string(), v.to_string());
                }
            }
            let new_name = updated.name.clone();
            let changed = cfg.update_account(&name, updated)?;
            if changed {
                let _ = sync::reset_bisync_state(paths);
            }
            cfg.save(paths)?;
            rclone::write_rclone_config(paths, &cfg)?;
            notify_daemon_reload(paths);
            println!("Updated account '{new_name}'.");
            Ok(())
        }

        AccountAction::Remove {
            name,
            migrate,
            purge,
            force,
        } => {
            let mut cfg = AppConfig::load(paths)?;
            if !migrate && !force {
                rclone::write_rclone_config(paths, &cfg)?;
                match rclone::query_account_vault_usage(paths, &cfg, &name) {
                    Ok((cnt, bytes)) if cnt > 0 => {
                        bail!(
                            "account '{name}' still stores {cnt} encrypted file(s) ({}). Pass `--migrate` to move them to other accounts first, or `--force` to remove anyway.",
                            rclone::format_bytes(bytes)
                        );
                    }
                    Err(e) => {
                        bail!(
                            "could not verify whether account '{name}' still stores encrypted files ({e}). Pass `--migrate` or `--force` to proceed."
                        );
                    }
                    Ok(_) => {}
                }
            }
            let report = rclone::evacuate_and_remove_account(paths, &mut cfg, &name, migrate, purge)?;
            notify_daemon_reload(paths);
            println!("Removed account '{}'.", report.removed_name);
            if report.migrated_files > 0 {
                println!(
                    "  Migrated : {} file(s) ({})",
                    report.migrated_files,
                    rclone::format_bytes(report.migrated_bytes)
                );
            }
            if report.purged_remote {
                println!("  Purged   : remote encrypted vault folder deleted.");
            }
            if !migrate {
                println!("  Note     : without --migrate, files stored on that account are no longer in the pool.");
            }
            Ok(())
        }

        AccountAction::Test { name } => {
            let cfg = AppConfig::load(paths)?;
            let acc = cfg
                .accounts
                .iter()
                .find(|a| a.name == name)
                .with_context(|| format!("account '{}' not found", name))?;
            rclone::write_rclone_config(paths, &cfg)?;
            rclone::test_account(paths, acc)?;
            println!("Connection OK for '{}' ({}).", acc.name, acc.upstream_spec());
            Ok(())
        }

        AccountAction::Quota => {
            let cfg = AppConfig::load(paths)?;
            rclone::write_rclone_config(paths, &cfg)?;
            let pool = rclone::query_pool_quota(paths, &cfg);
            if pool.accounts.is_empty() {
                println!("No accounts configured.");
                return Ok(());
            }
            println!(
                "{:<16} {:<12} {:<12} {:<12} {:<12}",
                "ACCOUNT", "PROVIDER", "USED", "FREE", "TOTAL"
            );
            for q in &pool.accounts {
                if let Some(err) = &q.error {
                    println!(
                        "{:<16} {:<12} error: {}",
                        q.name, q.provider, err
                    );
                } else {
                    println!(
                        "{:<16} {:<12} {:<12} {:<12} {:<12}",
                        q.name,
                        q.provider,
                        q.used_bytes.map(rclone::format_bytes).unwrap_or("-".into()),
                        q.free_bytes.map(rclone::format_bytes).unwrap_or("-".into()),
                        q.total_bytes.map(rclone::format_bytes).unwrap_or("-".into()),
                    );
                }
            }
            if pool.known_count > 0 {
                println!("{}", "-".repeat(68));
                println!(
                    "{:<16} {:<12} {:<12} {:<12} {:<12}",
                    "COMBINED POOL",
                    format!("{} acct(s)", pool.known_count),
                    rclone::format_bytes(pool.used_bytes),
                    rclone::format_bytes(pool.free_bytes),
                    rclone::format_bytes(pool.total_bytes),
                );
            }
            Ok(())
        }

        AccountAction::Rebalance {
            threshold,
            max_files,
        } => {
            let cfg = AppConfig::load(paths)?;
            let report = rclone::rebalance_pool(paths, &cfg, threshold, max_files)?;
            if report.moved_files == 0 {
                println!("Pool is already balanced (no accounts above {threshold:.0}% with free target capacity).");
            } else {
                println!(
                    "Rebalanced {} encrypted object(s) ({}) from [{}] to [{}].",
                    report.moved_files,
                    rclone::format_bytes(report.moved_bytes),
                    report.source_accounts.join(", "),
                    report.target_accounts.join(", "),
                );
            }
            Ok(())
        }
    }
}
