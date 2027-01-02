use cryptbox::bundle;
use cryptbox::config::{AccountProvider, AppConfig, AppPaths, CloudAccount};
use cryptbox::ipc::{self, IpcRequest, IpcResponse};
use cryptbox::rclone;
use cryptbox::sync::{self, ConflictChoice, SyncOptions};
use cryptbox::VaultInitOptions;
use std::collections::BTreeMap;
use std::fs;
use std::path::Path;
use std::thread;
use std::time::Duration;
use tempfile::TempDir;

fn walk_all_files(root: &Path, out: &mut Vec<std::path::PathBuf>) {
    if let Ok(entries) = fs::read_dir(root) {
        for entry in entries.flatten() {
            let p = entry.path();
            if p.is_dir() {
                walk_all_files(&p, out);
            } else {
                out.push(p);
            }
        }
    }
}

#[test]
fn test_rclone_union_crypt_rendering() {
    let tmp = TempDir::new().unwrap();
    let paths = AppPaths::from_root(tmp.path());
    let init = cryptbox::init_vault_with_options(
        &paths,
        VaultInitOptions {
            sync_dir: tmp.path().join("sync"),
            crypt_password: Some("secret123".into()),
            crypt_salt: Some("salt456".into()),
            filename_encryption: "standard".into(),
            filename_encoding: "base64".into(),
            directory_name_encryption: true,
        },
    )
    .unwrap();
    assert_eq!(init.recovery_password, "secret123");
    assert_eq!(init.recovery_salt, "salt456");

    let mut cfg = init.config;
    let mut mega_opts = BTreeMap::new();
    mega_opts.insert("user".into(), "alice@example.com".into());
    mega_opts.insert("pass".into(), "obscured_pw".into());
    mega_opts.insert("2fa".into(), "123456".into());

    cfg.add_account(CloudAccount {
        name: "mega1".into(),
        provider: AccountProvider::Mega,
        enabled: true,
        remote_subdir: "cryptbox_vault".into(),
        options: mega_opts.clone(),
    })
    .unwrap();
    cfg.add_account(CloudAccount {
        name: "mega2".into(),
        provider: AccountProvider::Mega,
        enabled: true,
        remote_subdir: "cryptbox_vault".into(),
        options: mega_opts,
    })
    .unwrap();

    let rendered = rclone::render_rclone_config(&cfg);
    assert!(rendered.contains("[mega1]\ntype = mega"));
    assert!(rendered.contains("2fa = 123456"));
    assert!(rendered.contains("[mega2]\ntype = mega"));
    assert!(rendered.contains(
        "[cryptbox_pool]\ntype = union\nupstreams = mega1:cryptbox_vault mega2:cryptbox_vault"
    ));
    assert!(rendered.contains("[cryptbox_vault]\ntype = crypt\nremote = cryptbox_pool:"));
    assert!(rendered.contains("filename_encryption = standard"));
    assert!(rendered.contains("filename_encoding = base64"));
    assert!(rendered.contains("directory_name_encryption = true"));

    // Verify recovery reveal & sheet formatting
    let revealed_pw = rclone::reveal_password(Some(&paths), &cfg.crypt_password_obscured).unwrap();
    let revealed_salt = rclone::reveal_password(Some(&paths), &cfg.crypt_salt_obscured).unwrap();
    assert_eq!(revealed_pw, "secret123");
    assert_eq!(revealed_salt, "salt456");

    let kit = cryptbox::format_recovery_kit(&cfg, &revealed_pw, &revealed_salt);
    assert!(kit.contains("XSalsa20 + Poly1305"));
    assert!(kit.contains("AES-256-EME"));
    assert!(kit.contains("secret123"));
    assert!(kit.contains("salt456"));
    assert!(kit.contains("base64"));
}

#[test]
fn test_conflict_scan_and_resolution() {
    let tmp = TempDir::new().unwrap();
    let dir = tmp.path();

    // Case 1: KeepOriginal
    fs::write(dir.join("doc.txt"), "local").unwrap();
    fs::write(dir.join("doc.conflict1.txt"), "cloud").unwrap();
    let items = sync::scan_conflicts(dir);
    assert_eq!(items.len(), 1);
    assert_eq!(items[0].original_rel_path, "doc.txt");
    sync::resolve_conflict(dir, "doc.conflict1.txt", ConflictChoice::KeepOriginal).unwrap();
    assert_eq!(fs::read_to_string(dir.join("doc.txt")).unwrap(), "local");
    assert!(!dir.join("doc.conflict1.txt").exists());

    // Case 2: KeepConflict (nested dir, trailing .conflictN)
    fs::create_dir_all(dir.join("sub")).unwrap();
    fs::write(dir.join("sub/notes.md"), "old").unwrap();
    fs::write(dir.join("sub/notes.md.conflict2"), "newer").unwrap();
    let items2 = sync::scan_conflicts(dir);
    assert_eq!(items2.len(), 1);
    assert_eq!(items2[0].conflict_rel_path, "sub/notes.md.conflict2");
    assert_eq!(items2[0].original_rel_path, "sub/notes.md");
    sync::resolve_conflict(dir, "sub/notes.md.conflict2", ConflictChoice::KeepConflict).unwrap();
    assert_eq!(fs::read_to_string(dir.join("sub/notes.md")).unwrap(), "newer");
    assert!(!dir.join("sub/notes.md.conflict2").exists());

    // Case 3: KeepBoth
    fs::write(dir.join("img.png"), "a").unwrap();
    fs::write(dir.join("img.conflict1.png"), "b").unwrap();
    sync::resolve_conflict(dir, "img.conflict1.png", ConflictChoice::KeepBoth).unwrap();
    assert!(sync::scan_conflicts(dir).is_empty());
    assert!(dir.join("img.png").exists());
    assert!(dir.join("img.kept-1.png").exists());

    // Reject path traversal
    assert!(sync::resolve_conflict(dir, "../escape.conflict1", ConflictChoice::KeepOriginal).is_err());
}

#[test]
fn test_e2e_encrypted_pooled_multi_device_sync() {
    let tmp = TempDir::new().unwrap();

    let cloud1 = tmp.path().join("cloud_account_1");
    let cloud2 = tmp.path().join("cloud_account_2");
    fs::create_dir_all(&cloud1).unwrap();
    fs::create_dir_all(&cloud2).unwrap();

    let dev_a_paths = AppPaths::from_root(&tmp.path().join("device_a"));
    let dev_a_sync = tmp.path().join("device_a_folder");
    let mut cfg_a = cryptbox::init_vault(&dev_a_paths, dev_a_sync.clone(), None, None).unwrap();

    cfg_a
        .add_account(CloudAccount {
            name: "pool1".into(),
            provider: AccountProvider::Local,
            enabled: true,
            remote_subdir: cloud1.to_string_lossy().to_string(),
            options: BTreeMap::new(),
        })
        .unwrap();
    cfg_a
        .add_account(CloudAccount {
            name: "pool2".into(),
            provider: AccountProvider::Local,
            enabled: true,
            remote_subdir: cloud2.to_string_lossy().to_string(),
            options: BTreeMap::new(),
        })
        .unwrap();
    cfg_a.bwlimit = "50M".to_string();
    cfg_a.save(&dev_a_paths).unwrap();
    rclone::write_rclone_config(&dev_a_paths, &cfg_a).unwrap();

    fs::create_dir_all(dev_a_sync.join("finance")).unwrap();
    let secret_payload = "TOP_SECRET_BANK_NOTES_987654321";
    fs::write(dev_a_sync.join("finance/passwords.txt"), secret_payload).unwrap();
    fs::write(dev_a_sync.join("readme.md"), "hello from device A").unwrap();

    let res_a1 = sync::run_sync(&dev_a_paths, &cfg_a, SyncOptions::default()).unwrap();
    assert!(res_a1.used_resync, "first sync should auto-resync");

    let mut cloud_files = Vec::new();
    walk_all_files(&cloud1, &mut cloud_files);
    walk_all_files(&cloud2, &mut cloud_files);
    assert!(
        cloud_files.len() >= 2,
        "expected >= 2 encrypted files across pooled clouds, got {}",
        cloud_files.len()
    );
    for f in &cloud_files {
        let path_str = f.to_string_lossy();
        assert!(!path_str.contains("passwords.txt"), "filename leaked in cloud: {path_str}");
        assert!(!path_str.contains("finance"), "directory name leaked in cloud: {path_str}");
        assert!(!path_str.contains("readme.md"), "filename leaked in cloud: {path_str}");
        let raw = fs::read(f).unwrap();
        let raw_str = String::from_utf8_lossy(&raw);
        assert!(
            !raw_str.contains(secret_payload),
            "plaintext file content leaked in cloud!"
        );
    }

    // Export encrypted multi-device bundle & verify wrong passphrase fails
    let bundle_path = tmp.path().join("vault.cryptbox");
    bundle::export_bundle(&dev_a_paths, "super-secret-passphrase", &bundle_path).unwrap();

    let dev_b_paths = AppPaths::from_root(&tmp.path().join("device_b"));
    let dev_b_sync = tmp.path().join("device_b_folder");
    assert!(
        bundle::import_bundle(
            &bundle_path,
            "wrong-passphrase",
            &dev_b_paths,
            Some(dev_b_sync.clone())
        )
        .is_err(),
        "wrong passphrase must be rejected"
    );

    let cfg_b = bundle::import_bundle(
        &bundle_path,
        "super-secret-passphrase",
        &dev_b_paths,
        Some(dev_b_sync.clone()),
    )
    .unwrap();
    assert_eq!(cfg_b.accounts.len(), 2);
    assert_eq!(cfg_b.bwlimit, "50M");

    let res_b1 = sync::run_sync(&dev_b_paths, &cfg_b, SyncOptions::default()).unwrap();
    assert!(res_b1.used_resync);
    assert_eq!(
        fs::read_to_string(dev_b_sync.join("finance/passwords.txt")).unwrap(),
        secret_payload
    );
    assert_eq!(
        fs::read_to_string(dev_b_sync.join("readme.md")).unwrap(),
        "hello from device A"
    );

    // Verify needs_resync triggers automatic resync and clears flag afterward
    let mut cfg_a_reload = AppConfig::load(&dev_a_paths).unwrap();
    cfg_a_reload.needs_resync = true;
    cfg_a_reload.save(&dev_a_paths).unwrap();

    fs::write(dev_b_sync.join("from_device_b.txt"), "synced back from B").unwrap();
    let res_b2 = sync::run_sync(&dev_b_paths, &cfg_b, SyncOptions::default()).unwrap();
    assert!(!res_b2.used_resync, "subsequent sync should be incremental bisync");

    let res_a2 = sync::run_sync(&dev_a_paths, &cfg_a_reload, SyncOptions::default()).unwrap();
    assert!(res_a2.used_resync, "needs_resync flag should trigger resync");
    let cfg_a_after = AppConfig::load(&dev_a_paths).unwrap();
    assert!(!cfg_a_after.needs_resync, "needs_resync should clear after successful sync");
    assert_eq!(
        fs::read_to_string(dev_a_sync.join("from_device_b.txt")).unwrap(),
        "synced back from B"
    );

    let quota = rclone::query_pool_quota(&dev_a_paths, &cfg_a_after);
    assert_eq!(quota.accounts.len(), 2);
}

#[test]
fn test_watcher_exclude_patterns() {
    let root = Path::new("/tmp/syncroot");
    let patterns = cryptbox::config::default_excludes();

    assert!(cryptbox::daemon::is_excluded_path(
        root,
        Path::new("/tmp/syncroot/notes.txt.swp"),
        &patterns
    ));
    assert!(cryptbox::daemon::is_excluded_path(
        root,
        Path::new("/tmp/syncroot/sub/file.tmp"),
        &patterns
    ));
    assert!(cryptbox::daemon::is_excluded_path(
        root,
        Path::new("/tmp/syncroot/doc~"),
        &patterns
    ));
    assert!(cryptbox::daemon::is_excluded_path(
        root,
        Path::new("/tmp/syncroot/.Trash-1000/files/deleted.txt"),
        &patterns
    ));
    assert!(cryptbox::daemon::is_excluded_path(
        root,
        Path::new("/tmp/syncroot/download.part"),
        &patterns
    ));
    assert!(!cryptbox::daemon::is_excluded_path(
        root,
        Path::new("/tmp/syncroot/docs/report.pdf"),
        &patterns
    ));
    assert!(!cryptbox::daemon::is_excluded_path(
        root,
        Path::new("/tmp/syncroot/photos/trip.jpg"),
        &patterns
    ));
}

#[test]
fn test_daemon_ipc_lifecycle() {
    let tmp = TempDir::new().unwrap();
    let paths = AppPaths::from_root(tmp.path());
    let sync_dir = tmp.path().join("sync");
    cryptbox::init_vault(&paths, sync_dir, None, None).unwrap();

    let daemon_paths = paths.clone();
    let handle = thread::spawn(move || {
        let _ = cryptbox::daemon::run_daemon(daemon_paths);
    });

    let mut ready = false;
    for _ in 0..30 {
        if ipc::is_daemon_running(&paths) {
            ready = true;
            break;
        }
        thread::sleep(Duration::from_millis(100));
    }
    assert!(ready, "daemon IPC socket did not start in time");

    assert!(matches!(
        ipc::send_request(&paths, &IpcRequest::Pause).unwrap(),
        IpcResponse::Ok { .. }
    ));
    let st = sync::SyncStatus::load(&paths);
    assert!(st.paused);

    assert!(matches!(
        ipc::send_request(&paths, &IpcRequest::Resume).unwrap(),
        IpcResponse::Ok { .. }
    ));
    let st2 = sync::SyncStatus::load(&paths);
    assert!(!st2.paused);

    assert!(matches!(
        ipc::send_request(&paths, &IpcRequest::Shutdown).unwrap(),
        IpcResponse::Ok { .. }
    ));
    handle.join().unwrap();
}

#[test]
fn test_single_account_and_spaces_sync() {
    let tmp = TempDir::new().unwrap();
    let paths = AppPaths::from_root(&tmp.path().join("single"));
    let sync_dir = tmp.path().join("my sync folder");
    let c1 = tmp.path().join("cloud one with spaces");
    let c2 = tmp.path().join("cloud two with spaces");
    fs::create_dir_all(&c1).unwrap();
    fs::create_dir_all(&c2).unwrap();

    // 1. Single-account vault must bypass union (#5)
    let mut cfg = cryptbox::init_vault(&paths, sync_dir.clone(), None, None).unwrap();
    cfg.add_account(CloudAccount {
        name: "solo".into(),
        provider: AccountProvider::Local,
        enabled: true,
        remote_subdir: c1.to_string_lossy().to_string(),
        options: BTreeMap::new(),
    })
    .unwrap();
    cfg.save(&paths).unwrap();
    let rendered_one = rclone::render_rclone_config(&cfg);
    assert!(
        !rendered_one.contains("[cryptbox_pool]"),
        "single account must bypass union"
    );
    fs::write(sync_dir.join("only.txt"), "v1").unwrap();
    sync::run_sync(&paths, &cfg, SyncOptions::default()).unwrap();

    // 2. Small-vault edit auto-recovers with --force; deleting 1 of 2 files syncs cleanly;
    //    deleting the very last file triggers a clear empty-directory safety message (#7).
    fs::write(sync_dir.join("only.txt"), "v2 edited").unwrap();
    sync::run_sync(&paths, &cfg, SyncOptions::default()).unwrap();
    fs::write(sync_dir.join("keep.txt"), "keep me").unwrap();
    sync::run_sync(&paths, &cfg, SyncOptions::default()).unwrap();
    fs::remove_file(sync_dir.join("only.txt")).unwrap();
    sync::run_sync(&paths, &cfg, SyncOptions::default()).unwrap();
    fs::remove_file(sync_dir.join("keep.txt")).unwrap();
    let err = sync::run_sync(&paths, &cfg, SyncOptions::default())
        .unwrap_err()
        .to_string();
    assert!(
        err.to_ascii_lowercase().contains("empty"),
        "expected clear empty-directory message, got: {err}"
    );

    // 3. Multi-account paths with spaces must be quoted in union upstreams (#6)
    cfg.add_account(CloudAccount {
        name: "second".into(),
        provider: AccountProvider::Local,
        enabled: true,
        remote_subdir: c2.to_string_lossy().to_string(),
        options: BTreeMap::new(),
    })
    .unwrap();
    cfg.needs_resync = true;
    cfg.save(&paths).unwrap();
    let rendered_two = rclone::render_rclone_config(&cfg);
    assert!(rendered_two.contains("[cryptbox_pool]"));
    assert!(rendered_two.contains("\"solo:"));
    assert!(rendered_two.contains("\"second:"));
    fs::write(sync_dir.join("spaced.txt"), "works with spaces").unwrap();
    sync::run_sync(&paths, &cfg, SyncOptions::default()).unwrap();
}

#[test]
fn test_reimport_bundle_resets_bisync_state() {
    let tmp = TempDir::new().unwrap();
    let c_a = tmp.path().join("cloud_a");
    let c_b = tmp.path().join("cloud_b");
    fs::create_dir_all(&c_a).unwrap();
    fs::create_dir_all(&c_b).unwrap();

    let pa = AppPaths::from_root(&tmp.path().join("pa"));
    let sa = tmp.path().join("sa");
    let mut cfg_a = cryptbox::init_vault(&pa, sa.clone(), None, None).unwrap();
    cfg_a
        .add_account(CloudAccount {
            name: "a1".into(),
            provider: AccountProvider::Local,
            enabled: true,
            remote_subdir: c_a.to_string_lossy().to_string(),
            options: BTreeMap::new(),
        })
        .unwrap();
    cfg_a.save(&pa).unwrap();
    fs::write(sa.join("from_a.txt"), "hello A").unwrap();
    sync::run_sync(&pa, &cfg_a, SyncOptions::default()).unwrap();
    let bpath = tmp.path().join("a.cryptbox");
    bundle::export_bundle(&pa, "passphrase123", &bpath).unwrap();

    let pb = AppPaths::from_root(&tmp.path().join("pb"));
    let sb = tmp.path().join("sb");
    let mut cfg_b = cryptbox::init_vault(&pb, sb.clone(), None, None).unwrap();
    cfg_b
        .add_account(CloudAccount {
            name: "b1".into(),
            provider: AccountProvider::Local,
            enabled: true,
            remote_subdir: c_b.to_string_lossy().to_string(),
            options: BTreeMap::new(),
        })
        .unwrap();
    cfg_b.save(&pb).unwrap();
    fs::write(sb.join("old_b.txt"), "old").unwrap();
    sync::run_sync(&pb, &cfg_b, SyncOptions::default()).unwrap();

    // Re-importing A's bundle onto already-synced B must clear stale listings & resync (#8)
    let sb_new = tmp.path().join("sb_new");
    let cfg_reimported =
        bundle::import_bundle(&bpath, "passphrase123", &pb, Some(sb_new.clone())).unwrap();
    let res = sync::run_sync(&pb, &cfg_reimported, SyncOptions::default()).unwrap();
    assert!(res.used_resync);
    assert_eq!(
        fs::read_to_string(sb_new.join("from_a.txt")).unwrap(),
        "hello A"
    );
    let res2 = sync::run_sync(&pb, &cfg_reimported, SyncOptions::default()).unwrap();
    assert!(!res2.used_resync, "second sync after re-import should be incremental");
}

#[test]
fn test_input_validation_injection_and_bwlimit() {
    let tmp = TempDir::new().unwrap();
    let paths = AppPaths::from_root(tmp.path());
    let mut cfg = cryptbox::init_vault(&paths, tmp.path().join("sync"), None, None).unwrap();

    // Reject INI newline injection (#9)
    let mut bad_opts = BTreeMap::new();
    bad_opts.insert("url".into(), "https://ok\n[evil]\ntype=local".into());
    assert!(
        cfg.add_account(CloudAccount {
            name: "bad1".into(),
            provider: AccountProvider::Generic("webdav".into()),
            enabled: true,
            remote_subdir: "cryptbox_vault".into(),
            options: bad_opts,
        })
        .is_err()
    );
    assert!(
        cfg.add_account(CloudAccount {
            name: "bad2".into(),
            provider: AccountProvider::Generic("webdav\n[evil]".into()),
            enabled: true,
            remote_subdir: "cryptbox_vault".into(),
            options: BTreeMap::new(),
        })
        .is_err()
    );

    // Validate bwlimit (#10)
    assert!(cryptbox::config::validate_bwlimit("").is_ok());
    assert!(cryptbox::config::validate_bwlimit("off").is_ok());
    assert!(cryptbox::config::validate_bwlimit("5M").is_ok());
    assert!(cryptbox::config::validate_bwlimit("2M:500k").is_ok());
    assert!(cryptbox::config::validate_bwlimit("1.5G:off").is_ok());
    assert!(cryptbox::config::validate_bwlimit("not-a-rate!!").is_err());
    assert!(cryptbox::config::validate_bwlimit("5X").is_err());
    assert!(cryptbox::config::validate_bwlimit("1M:2M:3M").is_err());
}

#[test]
fn test_lan_push_authenticated_and_replay_protection() {
    let tmp = TempDir::new().unwrap();
    let paths = AppPaths::from_root(tmp.path());
    let cfg = cryptbox::init_vault(&paths, tmp.path().join("sync"), None, None).unwrap();

    let (vault_id, hmac_key, topic) = cryptbox::push::derive_push_keys(&cfg);
    assert!(topic.starts_with("cb-"));

    let mut seen = std::collections::HashSet::new();
    let pkt = cryptbox::push::sign_packet(&vault_id, &hmac_key, "devA");
    // Self-sender ignored
    assert!(!cryptbox::push::verify_packet(
        &pkt, &vault_id, &hmac_key, "devA", &mut seen
    ));
    // Valid peer accepted once
    assert!(cryptbox::push::verify_packet(
        &pkt, &vault_id, &hmac_key, "devB", &mut seen
    ));
    // Replay rejected
    assert!(!cryptbox::push::verify_packet(
        &pkt, &vault_id, &hmac_key, "devB", &mut seen
    ));

    // Tampered HMAC rejected
    let mut forged = cryptbox::push::sign_packet(&vault_id, &hmac_key, "devA");
    forged.hmac_hex = "00".repeat(32);
    assert!(!cryptbox::push::verify_packet(
        &forged, &vault_id, &hmac_key, "devB", &mut seen
    ));

    // Stale timestamp rejected
    let old_pkt = cryptbox::push::sign_packet_at(&vault_id, &hmac_key, "devA", 1_000_000);
    assert!(!cryptbox::push::verify_packet(
        &old_pkt, &vault_id, &hmac_key, "devB", &mut seen
    ));

    // End-to-end loopback UDP listener wakeup
    let port = 47_955u16;
    let stop = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
    let woke = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
    let woke_c = woke.clone();
    let mut cfg_udp = cfg.clone();
    cfg_udp.lan_push_port = port;
    let listener = cryptbox::push::start_lan_listener(
        port,
        cfg_udp.clone(),
        "devB".into(),
        stop.clone(),
        move || woke_c.store(true, std::sync::atomic::Ordering::SeqCst),
    );
    if let Ok(handle) = listener {
        thread::sleep(Duration::from_millis(80));
        cryptbox::push::broadcast_lan_ping(&cfg_udp, "devA", Some(&format!("127.0.0.1:{port}")))
            .unwrap();
        for _ in 0..20 {
            if woke.load(std::sync::atomic::Ordering::SeqCst) {
                break;
            }
            thread::sleep(Duration::from_millis(50));
        }
        stop.store(true, std::sync::atomic::Ordering::SeqCst);
        let _ = handle.join();
        assert!(woke.load(std::sync::atomic::Ordering::SeqCst), "UDP LAN push ping did not wake peer");
    }
}

#[test]
fn test_encrypted_rclone_conf_keyring_roundtrip() {
    let tmp = TempDir::new().unwrap();
    let paths = AppPaths::from_root(tmp.path());
    let sync_dir = tmp.path().join("sync");
    let c1 = tmp.path().join("cloud1");
    fs::create_dir_all(&c1).unwrap();

    // Brand-new vault encrypts rclone.conf natively (RCLONE_ENCRYPT_V0)
    let mut cfg = cryptbox::init_vault(&paths, sync_dir.clone(), None, None).unwrap();
    assert!(cfg.encrypt_rclone_conf);
    cfg.add_account(CloudAccount {
        name: "enc1".into(),
        provider: AccountProvider::Local,
        enabled: true,
        remote_subdir: c1.to_string_lossy().to_string(),
        options: BTreeMap::new(),
    })
    .unwrap();
    cfg.save(&paths).unwrap();
    rclone::write_rclone_config(&paths, &cfg).unwrap();

    let raw_conf = fs::read_to_string(paths.rclone_conf()).unwrap();
    assert!(
        raw_conf.contains("RCLONE_ENCRYPT_V0"),
        "expected encrypted rclone.conf"
    );
    assert!(
        !raw_conf.contains("enc1"),
        "account names should not appear in plaintext in encrypted rclone.conf"
    );

    // #20: config.toml secrets must also be encrypted with AES-256-GCM
    let raw_toml = fs::read_to_string(paths.config_toml()).unwrap();
    assert!(
        raw_toml.starts_with(cryptbox::config::ENCRYPTED_CONFIG_HEADER_V2),
        "expected encrypted config.toml V2 envelope"
    );
    assert!(
        raw_toml.contains("xchacha20poly1305+aes256gcm"),
        "expected dual-cipher config.toml V2 envelope"
    );
    assert!(
        !raw_toml.contains("crypt_password_obscured"),
        "vault key fields must not appear in plaintext in config.toml"
    );
    assert!(
        !raw_toml.contains("enc1"),
        "account names must not appear in plaintext in config.toml"
    );

    // Direct rclone call WITHOUT RCLONE_CONFIG_PASS must fail
    let fail_out = std::process::Command::new(rclone::rclone_bin())
        .args(["listremotes", "--ask-password=false", "--config"])
        .arg(paths.rclone_conf())
        .env_remove("RCLONE_CONFIG_PASS")
        .output()
        .unwrap();
    assert!(!fail_out.status.success(), "reading encrypted rclone.conf without key must fail");

    // CryptBox sync using keyring lookup must succeed seamlessly
    fs::write(sync_dir.join("secret.txt"), "top secret encrypted conf test").unwrap();
    sync::run_sync(&paths, &cfg, SyncOptions::default()).unwrap();

    // #20: Deleting .config_key / .config_key.dpapi must strictly block loading config.toml (no silent re-encryption!)
    let key_plain = paths.config_dir.join(".config_key");
    let key_dpapi = paths.config_dir.join(".config_key.dpapi");
    assert!(
        key_plain.is_file() || key_dpapi.is_file(),
        "expected local .config_key or .config_key.dpapi to exist before deletion"
    );
    cryptbox::keyring::purge_stored_keys(&paths);
    assert!(
        AppConfig::load(&paths).is_err(),
        "AppConfig::load must fail when keyring key / .config_key is missing"
    );
}

#[test]
fn test_easy_lan_pairing_and_cloud_bootstrap() {
    let tmp = TempDir::new().unwrap();
    let c1 = tmp.path().join("cloud1");
    fs::create_dir_all(&c1).unwrap();

    let pa = AppPaths::from_root(&tmp.path().join("host"));
    let sa = tmp.path().join("host_sync");
    let mut cfg_a = cryptbox::init_vault(&pa, sa, None, None).unwrap();
    cfg_a
        .add_account(CloudAccount {
            name: "p1".into(),
            provider: AccountProvider::Local,
            enabled: true,
            remote_subdir: c1.to_string_lossy().to_string(),
            options: BTreeMap::new(),
        })
        .unwrap();
    cfg_a.save(&pa).unwrap();
    rclone::write_rclone_config(&pa, &cfg_a).unwrap();

    // 1. Start pairing server on loopback
    let handle = cryptbox::pairing::start_pairing_server(pa.clone(), Some("127.0.0.1"), 30).unwrap();
    let (parsed_addr, parsed_code) =
        cryptbox::pairing::parse_pairing_uri(&handle.info.qr_uri).unwrap();
    assert_eq!(parsed_addr, handle.info.addr);
    assert_eq!(parsed_code, handle.info.code);

    let (qr_sz, qr_mods) = cryptbox::pairing::render_qr_matrix(&handle.info.qr_uri).unwrap();
    assert!(qr_sz >= 21 && qr_mods.len() == qr_sz * qr_sz);

    // 2. Wrong code must be rejected
    let pb = AppPaths::from_root(&tmp.path().join("peer"));
    let wrong_code = if handle.info.code == "000-000" {
        "999-999"
    } else {
        "000-000"
    };
    assert!(
        cryptbox::pairing::receive_pairing(&handle.info.addr, wrong_code, &pb, None).is_err(),
        "wrong pairing code must be rejected"
    );
    assert_eq!(handle.failed_attempts(), 1);

    // 3. Valid URI pairs cleanly
    let sb = tmp.path().join("peer_sync");
    let cfg_b = cryptbox::pairing::receive_pairing(&handle.info.qr_uri, "", &pb, Some(sb.clone()))
        .unwrap();
    assert_eq!(cfg_b.accounts.len(), 1);
    assert!(handle.is_redeemed());

    // 4. Replay after single-use redemption fails
    thread::sleep(Duration::from_millis(150));
    let pc = AppPaths::from_root(&tmp.path().join("replay"));
    assert!(cryptbox::pairing::receive_pairing(&handle.info.qr_uri, "", &pc, None).is_err());

    // 5. Cloud-bootstrapped encrypted profile backup & restore
    let dest =
        cryptbox::pairing::push_cloud_profile(&pa, &cfg_a, "master-cloud-pass-99").unwrap();
    assert!(dest.ends_with(".cryptbox-profile.enc"));
    let pd = AppPaths::from_root(&tmp.path().join("cloud_restore"));
    let sd = tmp.path().join("cloud_restore_sync");
    let cfg_d = cryptbox::pairing::pull_cloud_profile(
        &pd,
        "local",
        BTreeMap::new(),
        &c1.to_string_lossy(),
        "master-cloud-pass-99",
        Some(sd),
    )
    .unwrap();
    assert_eq!(cfg_d.accounts.len(), 1);

    // #21: pull_cloud_profile must reject INI newline injection BEFORE running rclone
    let mut bad_opts = BTreeMap::new();
    bad_opts.insert("url".into(), "https://ok\n[evil]\ntype=local".into());
    assert!(
        cryptbox::pairing::pull_cloud_profile(
            &pd,
            "webdav",
            bad_opts,
            "vault",
            "master-cloud-pass-99",
            None,
        )
        .is_err(),
        "pull_cloud_profile must reject newline injection options"
    );
}

#[test]
fn test_relay_sse_subscriber_receives_verified_push() {
    use std::io::Write;
    use std::net::TcpListener;
    use std::sync::Arc;
    use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};

    let tmp = TempDir::new().unwrap();
    let paths = AppPaths::from_root(tmp.path());
    let mut cfg = cryptbox::init_vault(&paths, tmp.path().join("sync"), None, None).unwrap();
    let (vault_id, hmac_key, topic) = cryptbox::push::derive_push_keys(&cfg);

    let forged = cryptbox::push::PushPacket {
        v: 1,
        vault_id: vault_id.clone(),
        sender_id: "peerB".into(),
        ts_unix: chrono::Utc::now().timestamp(),
        nonce: "deadbeef".into(),
        hmac_hex: "00".repeat(32),
        lan_sync_port: None,
    };
    let self_pkt = cryptbox::push::sign_packet(&vault_id, &hmac_key, "devA");
    let valid = cryptbox::push::sign_packet(&vault_id, &hmac_key, "peerB");
    let ntfy_wrapped = serde_json::json!({
        "event": "message",
        "topic": topic,
        "message": serde_json::to_string(&valid).unwrap()
    });
    let body = format!(
        "{}\n{}\n{}\n{}\n",
        serde_json::to_string(&forged).unwrap(),
        serde_json::to_string(&self_pkt).unwrap(),
        ntfy_wrapped,
        ntfy_wrapped // duplicate replay — must be ignored!
    );

    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    let stop_srv = Arc::new(AtomicBool::new(false));
    let stop_srv_c = stop_srv.clone();
    let srv = thread::spawn(move || {
        if let Ok((mut stream, _)) = listener.accept() {
            let _ = stream.set_read_timeout(Some(Duration::from_secs(2)));
            let resp = format!(
                "HTTP/1.1 200 OK\r\nContent-Type: application/x-ndjson\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                body.len(),
                body
            );
            let _ = stream.write_all(resp.as_bytes());
            let _ = stream.flush();
            while !stop_srv_c.load(Ordering::SeqCst) {
                thread::sleep(Duration::from_millis(50));
            }
        }
    });

    cfg.push_relay_url = format!("http://127.0.0.1:{port}");
    let stop = Arc::new(AtomicBool::new(false));
    let hits = Arc::new(AtomicUsize::new(0));
    let hits_c = hits.clone();
    let sub = cryptbox::push::start_relay_listener(cfg, "devA".into(), stop.clone(), move || {
        hits_c.fetch_add(1, Ordering::SeqCst);
    })
    .unwrap();

    for _ in 0..30 {
        if hits.load(Ordering::SeqCst) >= 1 {
            break;
        }
        thread::sleep(Duration::from_millis(100));
    }
    // Wait a moment to ensure duplicate replay does not increment hits
    thread::sleep(Duration::from_millis(200));
    stop.store(true, Ordering::SeqCst);
    stop_srv.store(true, Ordering::SeqCst);
    let _ = sub.join();
    let _ = srv.join();

    assert_eq!(hits.load(Ordering::SeqCst), 1, "relay subscriber must wake exactly once for the valid non-replayed push");
}

#[test]
fn test_critical_folder_dual_account_mirror_survives_account_loss() {
    let tmp = TempDir::new().unwrap();
    let paths = AppPaths::from_root(&tmp.path().join("mirror_dev"));
    let sync_dir = tmp.path().join("sync");
    let c1 = tmp.path().join("cloud1");
    let c2 = tmp.path().join("cloud2");
    fs::create_dir_all(&c1).unwrap();
    fs::create_dir_all(&c2).unwrap();

    let mut cfg = cryptbox::init_vault(&paths, sync_dir.clone(), None, None).unwrap();
    cfg.add_account(CloudAccount {
        name: "m1".into(),
        provider: AccountProvider::Local,
        enabled: true,
        remote_subdir: c1.to_string_lossy().to_string(),
        options: BTreeMap::new(),
    })
    .unwrap();
    cfg.add_account(CloudAccount {
        name: "m2".into(),
        provider: AccountProvider::Local,
        enabled: true,
        remote_subdir: c2.to_string_lossy().to_string(),
        options: BTreeMap::new(),
    })
    .unwrap();
    cfg.mirror_folders = vec!["Important".to_string()];
    cfg.save(&paths).unwrap();

    fs::create_dir_all(sync_dir.join("Important")).unwrap();
    fs::write(sync_dir.join("Important/taxes.txt"), "CRITICAL_TAX_RECORD_2026").unwrap();

    sync::run_sync(&paths, &cfg, SyncOptions::default()).unwrap();
    let rendered = rclone::render_rclone_config(&cfg);
    assert!(rendered.contains("[cryptbox_mirror_0]"));
    assert!(rendered.contains("[cryptbox_mirror_1]"));

    // Simulate total loss of cloud account #1 and local file
    fs::remove_dir_all(&c1).unwrap();
    fs::create_dir_all(&c1).unwrap();
    fs::remove_file(sync_dir.join("Important/taxes.txt")).unwrap();

    // Restore from replica 1 (stored encrypted on surviving cloud account #2!)
    sync::restore_critical_mirror(&paths, &cfg, "Important", 1).unwrap();
    assert_eq!(
        fs::read_to_string(sync_dir.join("Important/taxes.txt")).unwrap(),
        "CRITICAL_TAX_RECORD_2026"
    );
}

#[test]
fn test_json_progress_parser_and_timed_pause_auto_resume() {
    let line = r#"{"level":"notice","msg":"stats","stats":{"bytes":524288,"totalBytes":1048576,"speed":262144.0,"eta":2,"transferring":[{"name":"video.mp4"}]}}"#;
    let prog = sync::parse_rclone_stats_json(line).unwrap();
    assert_eq!(prog.bytes_done, 524_288);
    assert_eq!(prog.bytes_total, 1_048_576);
    assert_eq!(prog.current_file, "video.mp4");
    assert_eq!(prog.eta_secs, Some(2));
    assert!((prog.percent - 50.0).abs() < 0.1);

    // Timed pause auto-resume via daemon IPC
    let tmp = TempDir::new().unwrap();
    let paths = AppPaths::from_root(tmp.path());
    cryptbox::init_vault(&paths, tmp.path().join("sync"), None, None).unwrap();

    let daemon_paths = paths.clone();
    let handle = thread::spawn(move || {
        let _ = cryptbox::daemon::run_daemon(daemon_paths);
    });
    for _ in 0..30 {
        if ipc::is_daemon_running(&paths) {
            break;
        }
        thread::sleep(Duration::from_millis(100));
    }
    ipc::send_request(&paths, &IpcRequest::PauseFor { seconds: 1 }).unwrap();
    assert!(sync::SyncStatus::load(&paths).paused);
    thread::sleep(Duration::from_millis(1500));
    assert!(!sync::SyncStatus::load(&paths).paused, "daemon must auto-resume after timed pause");
    let _ = ipc::send_request(&paths, &IpcRequest::Shutdown);
    let _ = handle.join();
}

#[test]
fn test_version_history_backup_restore_and_prune() {
    let tmp = TempDir::new().unwrap();
    let paths = AppPaths::from_root(tmp.path());
    let sync_dir = tmp.path().join("sync");
    let c1 = tmp.path().join("cloud1");
    fs::create_dir_all(&c1).unwrap();

    let mut cfg = cryptbox::init_vault(&paths, sync_dir.clone(), None, None).unwrap();
    cfg.add_account(CloudAccount {
        name: "v1".into(),
        provider: AccountProvider::Local,
        enabled: true,
        remote_subdir: c1.to_string_lossy().to_string(),
        options: BTreeMap::new(),
    })
    .unwrap();
    cfg.save(&paths).unwrap();

    // Seed 2 files so deleting 1 is not an empty-dir abort
    fs::write(sync_dir.join("keep.txt"), "stay").unwrap();
    fs::write(sync_dir.join("notes.txt"), "version-old").unwrap();
    sync::run_sync(&paths, &cfg, SyncOptions::default()).unwrap();

    // Simulate a saved snapshot and verify list + restore + traversal protection + prune
    let snap_dir = paths.versions_dir().join("20200101-000000");
    fs::create_dir_all(&snap_dir).unwrap();
    fs::write(snap_dir.join("notes.txt"), "version-old").unwrap();

    let list = cryptbox::versions::list_versions(&paths);
    assert_eq!(list.len(), 1);
    assert_eq!(list[0].rel_path, "notes.txt");

    // Path traversal rejected
    assert!(cryptbox::versions::restore_version(&paths, &sync_dir, "../escape", "a").is_err());
    assert!(cryptbox::versions::restore_version(&paths, &sync_dir, "20200101-000000", "../a").is_err());

    fs::write(sync_dir.join("notes.txt"), "version-new").unwrap();
    cryptbox::versions::restore_version(&paths, &sync_dir, "20200101-000000", "notes.txt").unwrap();
    assert_eq!(fs::read_to_string(sync_dir.join("notes.txt")).unwrap(), "version-old");

    let pruned = cryptbox::versions::prune_old_versions(&paths, 30);
    assert_eq!(pruned, 1);
    assert!(cryptbox::versions::list_versions(&paths).is_empty());

    // Mount support check returns either Ok or clear dependency error (never panics)
    let _ = cryptbox::mount::check_mount_support();
}

#[test]
fn test_integrity_manifest_detects_tamper_and_rollback() {
    let tmp = TempDir::new().unwrap();
    let paths = AppPaths::from_root(tmp.path());
    let sync_dir = tmp.path().join("sync");
    let cfg = cryptbox::init_vault(&paths, sync_dir.clone(), None, None).unwrap();

    let file = sync_dir.join("doc.txt");
    fs::write(&file, "version-2-newer").unwrap();
    let w0 = cryptbox::integrity::verify_and_update_manifest(&paths, &cfg).unwrap();
    assert!(w0.is_empty());

    // Simulate rollback: write older content AND older mtime
    fs::write(&file, "version-1-older").unwrap();
    std::fs::OpenOptions::new()
        .write(true)
        .open(&file)
        .unwrap()
        .set_modified(std::time::UNIX_EPOCH + std::time::Duration::from_secs(1_577_836_800))
        .unwrap();
    let (_cnt, w_ro) = cryptbox::integrity::verify_manifest_readonly(&paths, &cfg).unwrap();
    assert!(
        w_ro.iter().any(|w| w.to_ascii_lowercase().contains("rollback")),
        "expected rollback warning, got: {w_ro:?}"
    );

    // Simulate manifest tampering
    let mp = cryptbox::integrity::manifest_path(&paths);
    let tampered = fs::read_to_string(&mp).unwrap().replace("doc.txt", "evil.txt");
    fs::write(&mp, tampered).unwrap();
    let (_cnt2, w_tamper) = cryptbox::integrity::verify_manifest_readonly(&paths, &cfg).unwrap();
    assert!(
        w_tamper.iter().any(|w| w.contains("INVALID")),
        "expected HMAC invalid warning, got: {w_tamper:?}"
    );
}

#[test]
fn test_setup_completed_persistence_and_legacy_default() {
    let tmp = TempDir::new().unwrap();
    let paths = AppPaths::from_root(tmp.path());
    let sync_dir = tmp.path().join("sync");
    let mut cfg = cryptbox::init_vault(&paths, sync_dir, None, None).unwrap();
    assert!(cfg.setup_completed, "new vault should default setup_completed to true for CLI/legacy callers");

    // Legacy config JSON without `setup_completed` field must deserialize with `setup_completed = true`
    let mut val = serde_json::to_value(&cfg).unwrap();
    val.as_object_mut().unwrap().remove("setup_completed");
    let legacy: cryptbox::config::AppConfig = serde_json::from_value(val).unwrap();
    assert!(legacy.setup_completed);

    // Persisting `setup_completed = false` (encrypted config.toml envelope enabled by default)
    cfg.encrypt_rclone_conf = true;
    cfg.setup_completed = false;
    cfg.save(&paths).unwrap();
    assert!(cryptbox::keyring::is_config_toml_encrypted(&paths));
    let reloaded_incomplete = cryptbox::config::AppConfig::load(&paths).unwrap();
    assert!(!reloaded_incomplete.setup_completed);

    // Flipping back to `setup_completed = true` persists cleanly
    let mut done = reloaded_incomplete;
    done.setup_completed = true;
    done.save(&paths).unwrap();
    let reloaded_done = cryptbox::config::AppConfig::load(&paths).unwrap();
    assert!(reloaded_done.setup_completed);
}

#[test]
fn test_light_mode_and_gtk_bookmark_helper() {
    let tmp = TempDir::new().unwrap();
    let paths = AppPaths::from_root(tmp.path());
    let sync_dir = tmp.path().join("My CryptBox");
    let mut cfg = cryptbox::init_vault(&paths, sync_dir.clone(), None, None).unwrap();
    assert!(!cfg.light_mode, "default theme should be dark mode");

    cfg.light_mode = true;
    cfg.save(&paths).unwrap();
    let reloaded = cryptbox::config::AppConfig::load(&paths).unwrap();
    assert!(reloaded.light_mode);

    let bookmarks = tmp.path().join("gtk-3.0").join("bookmarks");
    let added1 = cryptbox::pin_gtk_bookmark_in_file(&bookmarks, &sync_dir).unwrap();
    assert!(added1, "first bookmark pin should succeed");
    let added2 = cryptbox::pin_gtk_bookmark_in_file(&bookmarks, &sync_dir).unwrap();
    assert!(!added2, "second pin should be idempotent");
    let contents = fs::read_to_string(&bookmarks).unwrap();
    assert!(contents.contains("My%20CryptBox CryptBox"));
}

#[test]
fn test_post_quantum_encrypted_share_and_transfer_queue() {
    let tmp = TempDir::new().unwrap();
    let src = tmp.path().join("secret-contract.txt");
    fs::write(&src, "Top secret quantum-resistant contract payload 2026").unwrap();

    let share_path = tmp.path().join("contract.cbshare");
    let sz = cryptbox::share::create_share(&src, &share_path, "CorrectHorseBattery99!", Some(24))
        .unwrap();
    assert!(sz > 0);

    // Wrong passphrase must fail
    let out_bad = tmp.path().join("out_bad");
    assert!(cryptbox::share::open_share(&share_path, &out_bad, "wrong-passphrase").is_err());

    // Correct passphrase decrypts & verifies SHA-256
    let out_ok = tmp.path().join("out_ok");
    let opened =
        cryptbox::share::open_share(&share_path, &out_ok, "CorrectHorseBattery99!").unwrap();
    assert_eq!(opened.filename, "secret-contract.txt");
    assert_eq!(
        fs::read_to_string(&opened.output_path).unwrap(),
        "Top secret quantum-resistant contract payload 2026"
    );

    // Multi-file transfer queue parsing from rclone --use-json-log
    let sample = r#"{"level":"info","msg":"Transferred","stats":{"bytes":5120,"totalBytes":10240,"speed":2048,"eta":3,"transferring":[{"name":"a.pdf","bytes":4096,"size":4096,"percentage":100,"speedAvg":1024,"eta":0},{"name":"b.mp4","bytes":1024,"size":6144,"percentage":16.7,"speedAvg":1024,"eta":5}]}}"#;
    let prog = cryptbox::sync::parse_rclone_stats_json(sample).unwrap();
    assert_eq!(prog.active_transfers.len(), 2);
    assert_eq!(prog.active_transfers[0].name, "a.pdf");
    assert_eq!(prog.active_transfers[1].name, "b.mp4");
}

#[test]
fn test_system_rclone_discovery_and_multi_vault_profiles() {
    // 1. Parse an existing system rclone.conf with multiple cloud providers
    let ini = r#"
[mega_primary]
type = mega
user = alice@example.com
pass = obscured_pw

[gdrive_work]
type = drive
scope = drive
token = {"access_token":"tok"}

[cryptbox_pool]
type = union
upstreams = mega_primary:

[cryptbox_vault]
type = crypt
remote = cryptbox_pool:
"#;
    let parsed = rclone::parse_rclone_ini(ini);
    assert_eq!(parsed.len(), 2, "must skip internal cryptbox_pool & cryptbox_vault");
    assert_eq!(parsed[0].name, "mega_primary");
    assert_eq!(parsed[0].display_provider, "MEGA");
    assert_eq!(parsed[1].name, "gdrive_work");
    assert_eq!(parsed[1].display_provider, "Google Drive");

    // Also verify JSON output from `rclone config dump` (used for encrypted rclone.conf)
    let dump_json = br#"{"mega_enc":{"type":"mega","user":"bob@example.com"},"cryptbox_vault":{"type":"crypt"}}"#;
    let dumped = rclone::parse_rclone_dump_json(dump_json).unwrap();
    assert_eq!(dumped.len(), 1);
    assert_eq!(dumped[0].name, "mega_enc");
    assert_eq!(dumped[0].display_provider, "MEGA");
    assert!(!dumped[0].is_virtual);

    // 1b. Virtual wrapper classification & adopting an existing `clouds_encrypted` crypt+union vault
    let existing_ini = r#"
[mega1]
type = mega
user = u1@example.com
pass = p1

[mega2]
type = mega
user = u2@example.com
pass = p2

[clouds_union]
type = union
upstreams = mega1:enc mega2:enc
create_policy = mfs

[clouds_encrypted]
type = crypt
remote = clouds_union:
password = obscured_master_pw
password2 = obscured_master_salt
filename_encryption = standard
"#;
    let all = rclone::parse_rclone_ini(existing_ini);
    assert_eq!(all.iter().filter(|r| !r.is_virtual).count(), 2);
    assert_eq!(all.iter().filter(|r| r.is_virtual).count(), 2);
    let crypt_rem = all.iter().find(|r| r.name == "clouds_encrypted").unwrap();
    assert!(crypt_rem.is_virtual);
    let adopted =
        rclone::adopt_existing_crypt_remote(&all, crypt_rem, std::path::PathBuf::from("/tmp/adopted"))
            .unwrap();
    assert_eq!(adopted.accounts.len(), 2);
    assert_eq!(adopted.accounts[0].remote_subdir, "enc");
    assert_eq!(adopted.crypt_password_obscured, "obscured_master_pw");
    assert_eq!(adopted.crypt_salt_obscured, "obscured_master_salt");
    assert!(adopted.needs_resync);

    let acc = rclone::system_remote_to_account(&parsed[1]);
    assert_eq!(acc.name, "gdrive_work");
    assert_eq!(acc.provider, AccountProvider::Generic("drive".to_string()));
    assert_eq!(acc.options.get("scope").map(String::as_str), Some("drive"));

    // 2. Profile validation & quota caching roundtrip
    assert!(cryptbox::config::validate_profile_name("work-2026").is_ok());
    assert!(cryptbox::config::validate_profile_name("../bad").is_err());

    let tmp = TempDir::new().unwrap();
    let paths = AppPaths::from_root(tmp.path());
    paths.ensure_dirs().unwrap();
    let pool = rclone::PoolQuota {
        accounts: vec![],
        total_bytes: 20_000_000_000,
        used_bytes: 5_000_000_000,
        free_bytes: 15_000_000_000,
        known_count: 2,
    };
    rclone::save_quota_cache(&paths, &pool);
    let loaded = rclone::load_quota_cache(&paths).unwrap();
    assert_eq!(loaded.total_bytes, 20_000_000_000);
    assert_eq!(loaded.free_bytes, 15_000_000_000);
    assert_eq!(loaded.known_count, 2);
}

#[test]
fn test_cryptbox_photos_timeline_memories_and_favorites() {
    use chrono::{TimeZone, Utc};
    let tmp = TempDir::new().unwrap();
    let sync_dir = tmp.path().join("CryptBox");
    fs::create_dir_all(sync_dir.join("Photos/Camera/2025/12")).unwrap();
    fs::create_dir_all(sync_dir.join("Photos/Screenshots/2026/12")).unwrap();
    fs::create_dir_all(sync_dir.join("Photos/WhatsApp/2024/12")).unwrap();

    fs::write(
        sync_dir.join("Photos/Camera/2025/12/IMG_20251227_100000.jpg"),
        b"fake-jpg-1yr",
    )
    .unwrap();
    fs::write(
        sync_dir.join("Photos/WhatsApp/2024/12/VID_20241226_180000.mp4"),
        b"fake-mp4-2yr",
    )
    .unwrap();
    fs::write(
        sync_dir.join("Photos/Screenshots/2026/12/Screenshot_2026-12-27.png"),
        b"fake-png-today",
    )
    .unwrap();

    let items = cryptbox::photos::scan_vault_photos(&sync_dir);
    assert_eq!(items.len(), 3);

    // Favorites persistence
    let fav = cryptbox::photos::PhotoMetadataStore::toggle_favorite(
        &sync_dir,
        "Photos/Camera/2025/12/IMG_20251227_100000.jpg",
    )
    .unwrap();
    assert!(fav);
    let items2 = cryptbox::photos::scan_vault_photos(&sync_dir);
    let favs = cryptbox::photos::filter_photos(&items2, "", true, false);
    assert_eq!(favs.len(), 1);
    assert_eq!(favs[0].source_album, "Camera");

    let vids = cryptbox::photos::filter_photos(&items2, "whatsapp", false, true);
    assert_eq!(vids.len(), 1);

    // "On This Day" Memories for Dec 27, 2026 -> 1 yr ago (2025-12-27) and 2 yrs ago (2024-12-26)
    let today = Utc.with_ymd_and_hms(2026, 12, 27, 12, 0, 0).unwrap();
    let memories = cryptbox::photos::build_memories(&items2, today);
    assert_eq!(memories.len(), 2);
    assert_eq!(memories[0].years_ago, 1);
    assert_eq!(memories[1].years_ago, 2);

    // Month grouping
    let months = cryptbox::photos::group_by_month(&items2);
    assert_eq!(months.len(), 3);
}

#[test]
fn test_atomic_config_save_defaults_and_keyfile_fallback() {
    let tmp = TempDir::new().unwrap();
    let paths = AppPaths::from_root(tmp.path());
    paths.ensure_dirs().unwrap();

    // 1. `.tmp_*` staging files excluded by default
    let defaults = cryptbox::config::default_excludes();
    assert!(defaults.iter().any(|p| p == ".tmp_*"));

    // 2. Missing `encrypt_rclone_conf` field deserializes to `true`
    let cfg = cryptbox::config::AppConfig::new_default(
        tmp.path().join("Vault"),
        "obs_pw".to_string(),
        "obs_salt".to_string(),
    );
    let mut val = serde_json::to_value(&cfg).unwrap();
    val.as_object_mut().unwrap().remove("encrypt_rclone_conf");
    let legacy: cryptbox::config::AppConfig = serde_json::from_value(val).unwrap();
    assert!(legacy.encrypt_rclone_conf);

    // 3. Atomic save leaves no `.toml.tmp` file behind
    cfg.save(&paths).unwrap();
    assert!(paths.config_toml().exists());
    assert!(!paths.config_toml().with_extension("toml.tmp").exists());

    // 4. Local keyfile fallback succeeds in an isolated subprocess even when `CRYPTBOX_CONFIG_PASS` differs
    // (using a child process avoids mutating process-global env vars while parallel E2E tests run).
    let local_kf = cryptbox::keyring::lookup_local_keyfile_pass(&paths).unwrap();
    assert!(!local_kf.password.is_empty());
    let out = std::process::Command::new(env!("CARGO_BIN_EXE_cryptbox"))
        .arg("status")
        .env("CRYPTBOX_HOME", tmp.path())
        .env("CRYPTBOX_PROFILE", "default")
        .env("CRYPTBOX_CONFIG_PASS", "wrong-other-profile-key-123456")
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "cryptbox status failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let stdout = String::from_utf8_lossy(&out.stdout);
    let expected_line = format!("Sync Dir   : {}", cfg.sync_dir.display());
    assert!(
        stdout.contains(&expected_line),
        "load must fall back to local keyfile when CRYPTBOX_CONFIG_PASS differs; got: {stdout}"
    );
}

#[test]
fn test_exif_binary_parser_index_and_camera_location_search() {
    let tmp = TempDir::new().unwrap();
    let sync_dir = tmp.path().join("Vault");
    let cam_dir = sync_dir.join("Photos/Camera/2025/07");
    std::fs::create_dir_all(&cam_dir).unwrap();

    // Build a minimal valid little-endian TIFF stream with Make, Model, DateTimeOriginal, dims & GPS (Tirana, AL)
    let mut tiff = Vec::new();
    tiff.extend_from_slice(b"II\x2a\x00"); // Little-endian TIFF header
    tiff.extend_from_slice(&8u32.to_le_bytes()); // IFD0 offset = 8

    // Pre-allocate IFD0: 2 byte count + 6 entries * 12 + 4 next_ifd = 78 bytes -> data starts at 8 + 78 = 86
    let ifd0_count: u16 = 6;
    let ifd0_size = 2 + (ifd0_count as usize) * 12 + 4;
    let exif_ifd_off = 8 + ifd0_size; // 86
    let exif_count: u16 = 3;
    let exif_ifd_size = 2 + (exif_count as usize) * 12 + 4; // 42
    let gps_ifd_off = exif_ifd_off + exif_ifd_size; // 128
    let gps_count: u16 = 4;
    let gps_ifd_size = 2 + (gps_count as usize) * 12 + 4; // 54
    let mut data_area = Vec::new();
    let data_base = gps_ifd_off + gps_ifd_size; // 182

    let push_bytes = |area: &mut Vec<u8>, bytes: &[u8]| -> u32 {
        let off = (data_base + area.len()) as u32;
        area.extend_from_slice(bytes);
        off
    };

    let make = b"Apple\0";
    let make_off = push_bytes(&mut data_area, make);
    let model = b"iPhone 16 Pro\0";
    let model_off = push_bytes(&mut data_area, model);
    let dto = b"2025:07:14 18:30:00\0";
    let dto_off = push_bytes(&mut data_area, dto);
    // Tirana, AL: 41° 19' 39" N, 19° 49' 7" E
    let lat_off = (data_base + data_area.len()) as u32;
    for (n, d) in [(41u32, 1u32), (19, 1), (39, 1)] {
        data_area.extend_from_slice(&n.to_le_bytes());
        data_area.extend_from_slice(&d.to_le_bytes());
    }
    let lon_off = (data_base + data_area.len()) as u32;
    for (n, d) in [(19u32, 1u32), (49, 1), (7, 1)] {
        data_area.extend_from_slice(&n.to_le_bytes());
        data_area.extend_from_slice(&d.to_le_bytes());
    }

    let push_entry = |buf: &mut Vec<u8>, tag: u16, typ: u16, cnt: u32, val: [u8; 4]| {
        buf.extend_from_slice(&tag.to_le_bytes());
        buf.extend_from_slice(&typ.to_le_bytes());
        buf.extend_from_slice(&cnt.to_le_bytes());
        buf.extend_from_slice(&val);
    };

    // IFD0
    tiff.extend_from_slice(&ifd0_count.to_le_bytes());
    push_entry(&mut tiff, 0x0100, 4, 1, 4032u32.to_le_bytes());
    push_entry(&mut tiff, 0x0101, 4, 1, 3024u32.to_le_bytes());
    push_entry(&mut tiff, 0x010F, 2, make.len() as u32, make_off.to_le_bytes());
    push_entry(&mut tiff, 0x0110, 2, model.len() as u32, model_off.to_le_bytes());
    push_entry(&mut tiff, 0x8769, 4, 1, (exif_ifd_off as u32).to_le_bytes());
    push_entry(&mut tiff, 0x8825, 4, 1, (gps_ifd_off as u32).to_le_bytes());
    tiff.extend_from_slice(&0u32.to_le_bytes());

    // ExifIFD
    tiff.extend_from_slice(&exif_count.to_le_bytes());
    push_entry(&mut tiff, 0x9003, 2, dto.len() as u32, dto_off.to_le_bytes());
    push_entry(&mut tiff, 0xA002, 4, 1, 4032u32.to_le_bytes());
    push_entry(&mut tiff, 0xA003, 4, 1, 3024u32.to_le_bytes());
    tiff.extend_from_slice(&0u32.to_le_bytes());

    // GPSIFD
    tiff.extend_from_slice(&gps_count.to_le_bytes());
    push_entry(&mut tiff, 0x0001, 2, 2, *b"N\0\0\0");
    push_entry(&mut tiff, 0x0002, 5, 3, lat_off.to_le_bytes());
    push_entry(&mut tiff, 0x0003, 2, 2, *b"E\0\0\0");
    push_entry(&mut tiff, 0x0004, 5, 3, lon_off.to_le_bytes());
    tiff.extend_from_slice(&0u32.to_le_bytes());

    tiff.extend_from_slice(&data_area);

    // Wrap TIFF in a JPEG APP1 segment
    let mut jpeg = vec![0xFF, 0xD8, 0xFF, 0xE1];
    let seg_len = (2 + 6 + tiff.len()) as u16;
    jpeg.extend_from_slice(&seg_len.to_be_bytes());
    jpeg.extend_from_slice(b"Exif\0\0");
    jpeg.extend_from_slice(&tiff);
    jpeg.extend_from_slice(&[0xFF, 0xD9]);

    let info = cryptbox::photos::parse_exif_from_bytes(&jpeg);
    assert_eq!(info.camera.as_deref(), Some("Apple iPhone 16 Pro"));
    assert_eq!(info.width, Some(4032));
    assert_eq!(info.height, Some(3024));
    assert_eq!(info.location.as_deref(), Some("Tirana, AL"));
    assert!(info.taken_at.unwrap().to_rfc3339().starts_with("2025-07-14T18:30:00"));

    // Write file, scan, verify index cache written and camera/location/4k search works
    std::fs::write(cam_dir.join("sunset.jpg"), &jpeg).unwrap();
    let scanned = cryptbox::photos::scan_vault_photos(&sync_dir);
    assert_eq!(scanned.len(), 1);
    assert!(sync_dir.join(cryptbox::photos::PHOTOS_INDEX_FILE).exists());

    assert_eq!(cryptbox::photos::filter_photos(&scanned, "iphone", false, false).len(), 1);
    assert_eq!(cryptbox::photos::filter_photos(&scanned, "tirana", false, false).len(), 1);
    assert_eq!(cryptbox::photos::filter_photos(&scanned, "4k", false, false).len(), 1);
    assert_eq!(cryptbox::photos::filter_photos(&scanned, "pixel", false, false).len(), 0);

    // Malformed bytes never panic
    assert_eq!(
        cryptbox::photos::parse_exif_from_bytes(&[0xFF, 0xD8, 0xFF, 0xE1, 0xFF, 0xFF]),
        cryptbox::photos::ExifInfo::default()
    );
}

#[test]
fn test_zero_knowledge_web_share_link_roundtrip_passphrase_and_expiry() {
    let tmp = TempDir::new().unwrap();
    let src = tmp.path().join("contract.txt");
    let secret_body = b"Zero-knowledge web share payload 2026!";
    std::fs::write(&src, secret_body).unwrap();

    // 1. Key-only #fragment link
    let out_html = tmp.path().join("contract.cbshare.html");
    let created = cryptbox::share::create_web_share(
        &src,
        &out_html,
        Some("https://share.example.com/dl"),
        None,
        Some(24),
    )
    .unwrap();
    assert!(created.share_url.starts_with("https://share.example.com/dl/contract.cbshare.html#"));
    let html_text = std::fs::read_to_string(&out_html).unwrap();
    // Decryption key must NEVER appear inside the HTML document
    assert!(!html_text.contains(&created.fragment_key));

    let extract_dir = tmp.path().join("out1");
    let opened = cryptbox::share::open_web_share_html(&out_html, &created.fragment_key, None, &extract_dir).unwrap();
    assert_eq!(std::fs::read(&opened.output_path).unwrap(), secret_body);
    assert!(cryptbox::share::open_web_share_html(&out_html, "AAAA", None, &extract_dir).is_err());

    // 2. Fragment key + extra PBKDF2 passphrase
    let out_pw_html = tmp.path().join("secret.cbshare.html");
    let created_pw = cryptbox::share::create_web_share(
        &src,
        &out_pw_html,
        None,
        Some("StrongPass!99"),
        None,
    )
    .unwrap();
    assert!(cryptbox::share::open_web_share_html(&out_pw_html, &created_pw.fragment_key, None, &extract_dir).is_err());
    assert!(cryptbox::share::open_web_share_html(&out_pw_html, &created_pw.fragment_key, Some("WrongPass!99"), &extract_dir).is_err());
    let opened_pw = cryptbox::share::open_web_share_html(
        &out_pw_html,
        &created_pw.fragment_key,
        Some("StrongPass!99"),
        &tmp.path().join("out2"),
    )
    .unwrap();
    assert_eq!(std::fs::read(&opened_pw.output_path).unwrap(), secret_body);
}

#[cfg(feature = "desktop")]
#[test]
fn test_encrypted_thumbnail_cache_roundtrip() {
    let tmp = TempDir::new().unwrap();
    let paths = AppPaths::from_root(tmp.path());
    paths.ensure_dirs().unwrap();

    // Generate a tiny valid 8x6 PNG via `png` crate
    let img_path = tmp.path().join("sample.png");
    {
        let file = std::fs::File::create(&img_path).unwrap();
        let mut enc = png::Encoder::new(file, 8, 6);
        enc.set_color(png::ColorType::Rgba);
        enc.set_depth(png::BitDepth::Eight);
        let mut writer = enc.write_header().unwrap();
        let pixels = vec![129u8; 8 * 6 * 4];
        writer.write_image_data(&pixels).unwrap();
    }

    let key = cryptbox::thumbnails::thumb_cache_key("sample.png", 100, 12345);
    let (w1, h1, rgba1) = cryptbox::thumbnails::load_or_generate_thumbnail(&paths, &img_path, &key).unwrap();
    assert_eq!((w1, h1), (8, 6));
    assert_eq!(rgba1.len(), 8 * 6 * 4);

    let enc_file = paths.data_dir.join("thumbs").join(format!("{key}.enc"));
    assert!(enc_file.exists());
    let raw_enc = std::fs::read(&enc_file).unwrap();
    assert!(raw_enc.starts_with(b"CBTH1"));

    // Delete source image — cache hit must still succeed from encrypted `.enc` file
    std::fs::remove_file(&img_path).unwrap();
    let (w2, h2, rgba2) = cryptbox::thumbnails::load_or_generate_thumbnail(&paths, &img_path, &key).unwrap();
    assert_eq!((w2, h2), (8, 6));
    assert_eq!(rgba2, rgba1);
}

#[test]
fn test_trash_and_version_history_restore_all_and_empty_trash() {
    let tmp = TempDir::new().unwrap();
    let paths = AppPaths::from_root(tmp.path());
    paths.ensure_dirs().unwrap();
    let sync_dir = tmp.path().join("Vault");
    std::fs::create_dir_all(&sync_dir).unwrap();

    // Active file (overwritten version) + deleted file (in Trash)
    std::fs::write(sync_dir.join("alive.txt"), b"new-content").unwrap();
    let snap1 = paths.versions_dir().join("20261220-100000");
    let snap2 = paths.versions_dir().join("20261225-120000");
    std::fs::create_dir_all(&snap1).unwrap();
    std::fs::create_dir_all(&snap2).unwrap();
    std::fs::write(snap1.join("alive.txt"), b"old-content").unwrap();
    std::fs::write(snap1.join("gone.txt"), b"older-gone").unwrap();
    std::fs::write(snap2.join("gone.txt"), b"newest-gone").unwrap();

    let items = cryptbox::versions::list_versions_for_vault(&paths, Some(&sync_dir));
    assert_eq!(items.len(), 3);
    assert!(items.iter().any(|v| v.rel_path == "gone.txt" && v.is_deleted));
    assert!(items.iter().any(|v| v.rel_path == "alive.txt" && !v.is_deleted));

    // Restore All Deleted picks newest snapshot (`newest-gone`)
    let (restored, _) = cryptbox::versions::restore_all_deleted(&paths, &sync_dir).unwrap();
    assert_eq!(restored, 1);
    assert_eq!(std::fs::read(sync_dir.join("gone.txt")).unwrap(), b"newest-gone");

    // Delete single snapshot item
    let reclaimed_one = cryptbox::versions::delete_version_item(&paths, "20261220-100000", "alive.txt").unwrap();
    assert_eq!(reclaimed_one, b"old-content".len() as u64);

    // Empty Trash removes remaining snapshots and reports reclaimed bytes
    let (removed, reclaimed_all) = cryptbox::versions::empty_trash(&paths).unwrap();
    assert_eq!(removed, 2);
    assert!(reclaimed_all > 0);
    assert!(cryptbox::versions::list_versions(&paths).is_empty());
}

#[test]
fn test_device_registry_revocation_key_rotation_and_power_policy() {
    let tmp = TempDir::new().unwrap();
    let paths = AppPaths::from_root(tmp.path());
    paths.ensure_dirs().unwrap();
    let sync_dir = tmp.path().join("Vault");
    std::fs::create_dir_all(&sync_dir).unwrap();

    // 1. Device heartbeat, revocation & removal
    let rec = cryptbox::devices::DeviceRegistry::record_heartbeat(&paths).unwrap();
    assert!(!cryptbox::devices::DeviceRegistry::is_this_device_revoked(&paths));
    cryptbox::devices::DeviceRegistry::set_device_revoked(&paths, &rec.device_id, true).unwrap();
    assert!(cryptbox::devices::DeviceRegistry::is_this_device_revoked(&paths));
    cryptbox::devices::DeviceRegistry::set_device_revoked(&paths, &rec.device_id, false).unwrap();
    assert!(!cryptbox::devices::DeviceRegistry::is_this_device_revoked(&paths));

    // 2. Rotated subdir progression
    assert_eq!(cryptbox::devices::next_rotated_subdir("cryptbox_vault"), "cryptbox_vault_r2");
    assert_eq!(cryptbox::devices::next_rotated_subdir("cryptbox_vault_r2"), "cryptbox_vault_r3");

    // 3. Key rotation migrates encrypted data and prunes revoked devices
    let local_backing = tmp.path().join("local_cloud");
    std::fs::create_dir_all(&local_backing).unwrap();
    let mut cfg = cryptbox::init_vault(&paths, sync_dir.clone(), None, None).unwrap();
    let old_pw = cfg.crypt_password_obscured.clone();
    cfg.add_account(cryptbox::config::CloudAccount {
        name: "local1".to_string(),
        provider: cryptbox::config::AccountProvider::Local,
        enabled: true,
        remote_subdir: local_backing.to_string_lossy().to_string(),
        options: Default::default(),
    })
    .unwrap();
    cfg.save(&paths).unwrap();
    let (new_pw_plain, _new_salt_plain) =
        cryptbox::devices::rotate_vault_keys(&paths, &mut cfg, None, None).unwrap();
    assert!(!new_pw_plain.is_empty());
    assert_ne!(cfg.crypt_password_obscured, old_pw);
    assert!(cfg.accounts[0].remote_subdir.ends_with("_r2"));

    // 4. Laptop power, metered network, and quiet-hours bandwidth scheduling
    cfg.pause_on_battery = true;
    cfg.pause_on_metered = true;
    cfg.bwlimit = "5M".to_string();
    cfg.quiet_hours_bwlimit = "500k".to_string();
    cfg.quiet_hours_range = "22:00-07:00".to_string();

    assert!(matches!(
        cryptbox::devices::evaluate_power_policy(&cfg, true, false, 12 * 60),
        cryptbox::devices::PowerPolicyDecision::AutoPause { .. }
    ));
    assert!(matches!(
        cryptbox::devices::evaluate_power_policy(&cfg, false, true, 12 * 60),
        cryptbox::devices::PowerPolicyDecision::AutoPause { .. }
    ));
    assert_eq!(
        cryptbox::devices::evaluate_power_policy(&cfg, false, false, 23 * 60),
        cryptbox::devices::PowerPolicyDecision::Allow {
            effective_bwlimit: Some("500k".to_string())
        }
    );
    assert_eq!(
        cryptbox::devices::evaluate_power_policy(&cfg, false, false, 12 * 60),
        cryptbox::devices::PowerPolicyDecision::Allow {
            effective_bwlimit: Some("5M".to_string())
        }
    );
}

#[test]
fn test_mega_bandwidth_quota_detection_failover_and_pause_until_next_day() {
    use chrono::TimeZone;

    let mega1 = CloudAccount {
        name: "mega1".to_string(),
        provider: AccountProvider::Mega,
        enabled: true,
        remote_subdir: "cryptbox_vault".to_string(),
        options: BTreeMap::new(),
    };
    let mega2 = CloudAccount {
        name: "mega2".to_string(),
        provider: AccountProvider::Mega,
        enabled: true,
        remote_subdir: "cryptbox_vault".to_string(),
        options: BTreeMap::new(),
    };
    let accounts = vec![mega1.clone(), mega2.clone()];

    // 1. Detects MEGA 509, Transfer quota exceeded, API_EOVERQUOTA (per-account), and Drive rate limit
    let j_509 = r#"{"level":"error","msg":"Failed to copy: 509 Bandwidth Limit Exceeded"}"#;
    let h1 = sync::detect_bandwidth_quota_error(j_509, &accounts).unwrap();
    assert_eq!(h1.provider_hint, "MEGA");
    assert!(sync::is_hard_bandwidth_quota_line(j_509));

    let j_acc = r#"{"level":"error","msg":"mega1: Transfer quota exceeded (API_EOVERQUOTA)"}"#;
    let h2 = sync::detect_bandwidth_quota_error(j_acc, &accounts).unwrap();
    assert_eq!(h2.account_hint.as_deref(), Some("mega1"));
    assert_eq!(h2.provider_hint, "MEGA");

    let plain_gdrive = "2026/12/28 10:00:00 ERROR : googleapi: Error 403: User rate limit exceeded, userRateLimitExceeded";
    let h3 = sync::detect_bandwidth_quota_error(plain_gdrive, &accounts).unwrap();
    assert_eq!(h3.provider_hint, "Google Drive");

    // 2. Zero false positives on user filenames matching quota text
    let normal_file = r#"{"level":"info","msg":"Copied (new)","object":"509 Bandwidth Limit Exceeded.pdf"}"#;
    assert!(sync::detect_bandwidth_quota_error(normal_file, &accounts).is_none());
    assert!(!sync::is_hard_bandwidth_quota_line(normal_file));

    // 3. Cooldown timestamp math (UTC+1 offset = +3600s)
    let daytime = chrono::Utc.with_ymd_and_hms(2026, 12, 28, 9, 0, 0).unwrap(); // 10:00 local
    let r_next = sync::compute_quota_resume_time_with_offset(daytime, 3600, "next_day").unwrap();
    // Next local day 00:15 (+01:00) == 2026-12-28 23:15 UTC
    assert_eq!(r_next, chrono::Utc.with_ymd_and_hms(2026, 12, 28, 23, 15, 0).unwrap());

    let late_night = chrono::Utc.with_ymd_and_hms(2026, 12, 28, 22, 30, 0).unwrap(); // 23:30 local
    let r_late = sync::compute_quota_resume_time_with_offset(late_night, 3600, "next_day").unwrap();
    // Must enforce minimum +6h window -> 2026-12-29 04:30 UTC
    assert_eq!(r_late, late_night + chrono::Duration::hours(6));

    assert_eq!(
        sync::compute_quota_resume_time_with_offset(daytime, 0, "6h").unwrap(),
        daytime + chrono::Duration::hours(6)
    );
    assert_eq!(
        sync::compute_quota_resume_time_with_offset(daytime, 0, "12h").unwrap(),
        daytime + chrono::Duration::hours(12)
    );
    assert_eq!(
        sync::compute_quota_resume_time_with_offset(daytime, 0, "24h").unwrap(),
        daytime + chrono::Duration::hours(24)
    );
    assert!(sync::compute_quota_resume_time_with_offset(daytime, 0, "off").is_none());

    // 4. `:nc` failover in rclone union keeps at least 1 writable account
    let mut cfg = AppConfig::new_default(
        std::path::PathBuf::from("/tmp/vault"),
        "obs_pw".to_string(),
        "obs_salt".to_string(),
    );
    cfg.add_account(mega1).unwrap();
    cfg.add_account(mega2).unwrap();

    let mut nc_one = std::collections::BTreeSet::new();
    nc_one.insert("mega1".to_string());
    let rendered_one = rclone::render_rclone_config_with_cooldowns(&cfg, &nc_one);
    assert!(rendered_one.contains("mega1:cryptbox_vault:nc"));
    assert!(!rendered_one.contains("mega2:cryptbox_vault:nc"));

    let mut nc_all = std::collections::BTreeSet::new();
    nc_all.insert("mega1".to_string());
    nc_all.insert("mega2".to_string());
    let rendered_all = rclone::render_rclone_config_with_cooldowns(&cfg, &nc_all);
    assert!(!rendered_all.contains(":nc"), "must never leave zero writable union upstreams");

    // 5. pause_until_tomorrow and clear_pause_and_cooldowns persist cleanly
    let tmp = TempDir::new().unwrap();
    let paths = AppPaths::from_root(tmp.path());
    paths.ensure_dirs().unwrap();
    let resume_at = sync::pause_until_tomorrow(&paths).unwrap();
    let st = sync::SyncStatus::load(&paths);
    assert!(st.paused);
    assert_eq!(st.paused_until, Some(resume_at));
    assert_eq!(st.state, sync::SyncState::Paused);

    sync::clear_pause_and_cooldowns(&paths).unwrap();
    let st2 = sync::SyncStatus::load(&paths);
    assert!(!st2.paused);
    assert!(st2.paused_until.is_none());
    assert!(st2.quota_limited_banner.is_none());
}

#[test]
fn test_account_inline_edit_and_safe_evacuate_migrate_purge_remove() {
    let tmp = TempDir::new().unwrap();
    let paths = AppPaths::from_root(tmp.path());
    let sync_dir = tmp.path().join("VaultA");
    let sync_dir_restore = tmp.path().join("VaultRestore");
    let c1 = tmp.path().join("cloud1");
    let c2 = tmp.path().join("cloud2");
    fs::create_dir_all(&c1).unwrap();
    fs::create_dir_all(&c2).unwrap();

    let mut cfg = cryptbox::init_vault(&paths, sync_dir.clone(), None, None).unwrap();
    cfg.add_account(CloudAccount {
        name: "acc1".to_string(),
        provider: AccountProvider::Local,
        enabled: true,
        remote_subdir: c1.to_string_lossy().to_string(),
        options: BTreeMap::new(),
    })
    .unwrap();
    cfg.add_account(CloudAccount {
        name: "acc2".to_string(),
        provider: AccountProvider::Local,
        enabled: true,
        remote_subdir: c2.to_string_lossy().to_string(),
        options: BTreeMap::new(),
    })
    .unwrap();
    cfg.save(&paths).unwrap();

    // Put a couple of real encrypted files directly on acc2 via a temporary crypt remote (and one via normal sync)
    fs::write(sync_dir.join("alpha.txt"), b"alpha-secret-payload").unwrap();
    fs::write(sync_dir.join("beta.bin"), vec![42u8; 4096]).unwrap();
    sync::run_sync(&paths, &cfg, SyncOptions::default()).unwrap();

    // Ensure acc2 definitely holds encrypted vault files by moving one encrypted file from c1 -> c2 if needed
    let c1_entries: Vec<_> = fs::read_dir(&c1).unwrap().flatten().collect();
    if fs::read_dir(&c2).unwrap().next().is_none()
        && let Some(first) = c1_entries.first()
    {
        fs::rename(first.path(), c2.join(first.file_name())).unwrap();
    }

    let (cnt_c2, bytes_c2) = rclone::query_account_vault_usage(&paths, &cfg, "acc2").unwrap();
    assert!(cnt_c2 > 0 && bytes_c2 > 0, "expected encrypted files on acc2");

    // 1. Inline edit (rename acc1 -> acc1_main and attach email metadata)
    let mut edited = cfg.accounts.iter().find(|a| a.name == "acc1").unwrap().clone();
    edited.name = "acc1_main".to_string();
    edited.options.insert("user".to_string(), "me@example.com".to_string());
    let changed = cfg.update_account("acc1", edited).unwrap();
    assert!(changed);
    assert!(cfg.needs_resync);
    cfg.save(&paths).unwrap();
    rclone::write_rclone_config(&paths, &cfg).unwrap();

    // 2. Evacuate acc2 -> acc1_main AND purge acc2 backing folder
    let report = rclone::evacuate_and_remove_account(&paths, &mut cfg, "acc2", true, true).unwrap();
    assert_eq!(report.removed_name, "acc2");
    assert_eq!(report.migrated_files, cnt_c2);
    assert!(report.purged_remote);
    assert!(!c2.exists(), "purged backing folder should be removed");
    assert_eq!(cfg.accounts.len(), 1);
    assert_eq!(cfg.accounts[0].name, "acc1_main");

    // 3. Cannot evacuate last remaining account when it holds files
    let last_err = rclone::evacuate_and_remove_account(&paths, &mut cfg, "acc1_main", true, false);
    assert!(last_err.is_err());
    assert_eq!(cfg.accounts.len(), 1, "account must remain intact on refused evacuation");

    // 4. Restore into a fresh folder using ONLY acc1_main -> every file decrypts byte-for-byte
    let tmp_restore = TempDir::new().unwrap();
    let paths_r = AppPaths::from_root(tmp_restore.path());
    fs::create_dir_all(&sync_dir_restore).unwrap();
    let mut cfg_r = cfg.clone();
    cfg_r.sync_dir = sync_dir_restore.clone();
    cfg_r.needs_resync = true;
    cfg_r.save(&paths_r).unwrap();
    sync::run_sync(&paths_r, &cfg_r, SyncOptions { force_resync: true, ..Default::default() }).unwrap();
    assert_eq!(fs::read(sync_dir_restore.join("alpha.txt")).unwrap(), b"alpha-secret-payload");
    assert_eq!(fs::read(sync_dir_restore.join("beta.bin")).unwrap(), vec![42u8; 4096]);
}

#[test]
fn test_encrypted_p2p_lan_sync_zero_cloud_download() {
    use std::sync::Arc;
    use std::sync::atomic::{AtomicBool, Ordering};

    let tmp_a = TempDir::new().unwrap();
    let tmp_b = TempDir::new().unwrap();
    let tmp_c = TempDir::new().unwrap();
    let paths_a = AppPaths::from_root(tmp_a.path());
    let paths_b = AppPaths::from_root(tmp_b.path());
    let paths_c = AppPaths::from_root(tmp_c.path());

    let sync_a = tmp_a.path().join("sync");
    let sync_b = tmp_b.path().join("sync");
    let sync_c = tmp_c.path().join("sync");
    fs::create_dir_all(&sync_a).unwrap();
    fs::create_dir_all(&sync_b).unwrap();
    fs::create_dir_all(&sync_c).unwrap();

    let cfg_a = cryptbox::init_vault(
        &paths_a,
        sync_a.clone(),
        Some("lan-sync-shared-pw-123456".to_string()),
        Some("lan-sync-shared-salt-654321".to_string()),
    )
    .unwrap();
    let cfg_b = cryptbox::init_vault(
        &paths_b,
        sync_b.clone(),
        Some("lan-sync-shared-pw-123456".to_string()),
        Some("lan-sync-shared-salt-654321".to_string()),
    )
    .unwrap();
    let cfg_wrong = cryptbox::init_vault(
        &paths_c,
        sync_c.clone(),
        Some("completely-different-key-999999".to_string()),
        Some("completely-different-salt-999999".to_string()),
    )
    .unwrap();

    fs::write(sync_a.join("photo.bin"), vec![0xABu8; 700_000]).unwrap();
    fs::create_dir_all(sync_a.join("docs")).unwrap();
    fs::write(sync_a.join("docs/notes.txt"), b"encrypted-over-lan").unwrap();
    fs::write(sync_a.join("deleted_locally.txt"), b"should-not-resurrect").unwrap();

    // Mark deleted_locally.txt in peer B's bisync baseline so LAN sync must NOT resurrect it.
    fs::create_dir_all(paths_b.bisync_workdir()).unwrap();
    fs::write(
        paths_b.bisync_workdir().join("test.lst"),
        "- 123 2026-01-01T00:00:00Z \"deleted_locally.txt\"\n",
    )
    .unwrap();

    let stop = Arc::new(AtomicBool::new(false));
    let (addr, handle) =
        cryptbox::lansync::start_lan_sync_server("127.0.0.1:0", cfg_a, stop.clone()).unwrap();

    // Wrong-key peer must be rejected by AES-256-GCM AEAD authentication.
    assert!(cryptbox::lansync::pull_from_lan_peer(&paths_c, &cfg_wrong, addr).is_err());

    // Matching-key peer pulls multi-chunk file + nested file, skips baseline-deleted file.
    let pulled = cryptbox::lansync::pull_from_lan_peer(&paths_b, &cfg_b, addr).unwrap();
    assert_eq!(pulled, 2);
    assert_eq!(fs::read(sync_b.join("photo.bin")).unwrap(), vec![0xABu8; 700_000]);
    assert_eq!(fs::read(sync_b.join("docs/notes.txt")).unwrap(), b"encrypted-over-lan");
    assert!(!sync_b.join("deleted_locally.txt").exists());

    // Verify PushPacket with lan_sync_port verifies cleanly and keeps backward compatibility.
    let (vid, hkey, _) = cryptbox::push::derive_push_keys(&cfg_b);
    let pkt = cryptbox::push::sign_packet_with_sync_port(&vid, &hkey, "senderA", Some(addr.port()));
    let mut seen = std::collections::HashSet::new();
    assert!(cryptbox::push::verify_packet(&pkt, &vid, &hkey, "senderB", &mut seen));
    assert_eq!(pkt.lan_sync_port, Some(addr.port()));

    stop.store(true, Ordering::SeqCst);
    let _ = handle.join();
}

#[test]
fn test_chunker_splits_large_file_across_union_pool() {
    let tmp = TempDir::new().unwrap();
    let paths = AppPaths::from_root(tmp.path());
    let sync_dir = tmp.path().join("sync");
    let sync_dir2 = tmp.path().join("sync_restore");
    let c1 = tmp.path().join("cloud1");
    let c2 = tmp.path().join("cloud2");
    fs::create_dir_all(&sync_dir).unwrap();
    fs::create_dir_all(&sync_dir2).unwrap();
    fs::create_dir_all(&c1).unwrap();
    fs::create_dir_all(&c2).unwrap();

    cryptbox::config::validate_chunk_size("64K").unwrap();
    cryptbox::config::validate_chunk_size("256M").unwrap();
    assert!(cryptbox::config::validate_chunk_size("10").is_err());
    assert!(cryptbox::config::validate_chunk_size("10K").is_err());

    let mut cfg = cryptbox::init_vault(&paths, sync_dir.clone(), None, None).unwrap();
    cfg.chunker_enabled = true;
    cfg.chunk_size = "64K".to_string();
    cfg.add_account(CloudAccount {
        name: "u1".to_string(),
        provider: AccountProvider::Local,
        enabled: true,
        remote_subdir: c1.to_string_lossy().to_string(),
        options: BTreeMap::new(),
    })
    .unwrap();
    cfg.add_account(CloudAccount {
        name: "u2".to_string(),
        provider: AccountProvider::Local,
        enabled: true,
        remote_subdir: c2.to_string_lossy().to_string(),
        options: BTreeMap::new(),
    })
    .unwrap();
    cfg.save(&paths).unwrap();

    let rendered = rclone::render_rclone_config(&cfg);
    assert!(rendered.contains("[cryptbox_vault_raw]"));
    assert!(rendered.contains("type = chunker"));
    assert!(rendered.contains("chunk_size = 64K"));

    let mut payload = vec![0u8; 200_000];
    for (i, b) in payload.iter_mut().enumerate() {
        *b = (i % 251) as u8;
    }
    fs::write(sync_dir.join("large.bin"), &payload).unwrap();
    sync::run_sync(&paths, &cfg, SyncOptions::default()).unwrap();

    let total_chunks = fs::read_dir(&c1).unwrap().count() + fs::read_dir(&c2).unwrap().count();
    assert!(total_chunks >= 4, "expected >=4 encrypted chunk/meta objects, got {total_chunks}");

    // Restore into a second vault folder with chunker enabled and verify byte-exact reconstruction.
    let tmp2 = TempDir::new().unwrap();
    let paths2 = AppPaths::from_root(tmp2.path());
    let mut cfg2 = cfg.clone();
    cfg2.sync_dir = sync_dir2.clone();
    cfg2.needs_resync = true;
    cfg2.save(&paths2).unwrap();
    sync::run_sync(&paths2, &cfg2, SyncOptions { force_resync: true, ..Default::default() }).unwrap();
    assert_eq!(fs::read(sync_dir2.join("large.bin")).unwrap(), payload);
}

#[test]
fn test_cloud_trash_and_point_in_time_vault_rewind() {
    let tmp = TempDir::new().unwrap();
    let paths = AppPaths::from_root(tmp.path());
    let sync_dir = tmp.path().join("sync");
    let c1 = tmp.path().join("cloud1");
    fs::create_dir_all(&sync_dir).unwrap();
    fs::create_dir_all(&c1).unwrap();

    let mut cfg = cryptbox::init_vault(&paths, sync_dir.clone(), None, None).unwrap();
    cfg.versioning_enabled = true;
    cfg.add_account(CloudAccount {
        name: "c1".to_string(),
        provider: AccountProvider::Local,
        enabled: true,
        remote_subdir: c1.to_string_lossy().to_string(),
        options: BTreeMap::new(),
    })
    .unwrap();
    cfg.save(&paths).unwrap();

    let filter = fs::read_to_string(paths.filter_file()).unwrap();
    assert!(filter.contains("- /.cryptbox_trash/**"));

    fs::write(sync_dir.join("report.txt"), b"clean-v1-report").unwrap();
    sync::run_sync(&paths, &cfg, SyncOptions::default()).unwrap();

    // Overwrite report.txt -> triggers --backup-dir1 AND --backup-dir2 (.cryptbox_trash).
    std::thread::sleep(std::time::Duration::from_millis(1200));
    fs::write(sync_dir.join("report.txt"), b"corrupted-v2-ransom").unwrap();
    sync::run_sync(&paths, &cfg, SyncOptions::default()).unwrap();

    let cloud_snaps = cryptbox::versions::list_cloud_versions(&paths, &cfg).unwrap();
    assert!(
        cloud_snaps.iter().any(|s| s.rel_path == "report.txt" && s.from_cloud),
        "expected report.txt snapshot inside encrypted cloud trash"
    );

    // Simulate a second device that has no local versions/ dir — restore from cloud trash!
    let _ = cryptbox::versions::empty_trash(&paths).unwrap();
    assert!(cryptbox::versions::list_versions(&paths).is_empty());

    let snap_id = cloud_snaps
        .iter()
        .find(|s| s.rel_path == "report.txt")
        .unwrap()
        .id
        .clone();
    let rewound =
        cryptbox::versions::rewind_vault_to_snapshot(&paths, &cfg, &snap_id, true).unwrap();
    assert_eq!(rewound, 1);
    assert_eq!(fs::read(sync_dir.join("report.txt")).unwrap(), b"clean-v1-report");

    cryptbox::versions::empty_cloud_trash(&paths, &cfg).unwrap();
    assert!(cryptbox::versions::list_cloud_versions(&paths, &cfg).unwrap().is_empty());
}

#[test]
fn test_folder_share_and_web_share_cloud_publish() {
    let tmp = TempDir::new().unwrap();
    let paths = AppPaths::from_root(tmp.path());
    let sync_dir = tmp.path().join("sync");
    let src_folder = tmp.path().join("ProjectX");
    let nested = src_folder.join("sub");
    let local_cloud = tmp.path().join("local_cloud");
    let out_dir_cb = tmp.path().join("extract_cb");
    let out_dir_web = tmp.path().join("extract_web");
    fs::create_dir_all(&sync_dir).unwrap();
    fs::create_dir_all(&nested).unwrap();
    fs::create_dir_all(&local_cloud).unwrap();

    fs::write(src_folder.join("readme.txt"), b"hello-folder-share").unwrap();
    fs::write(nested.join("data.csv"), b"a,b\n1,2\n").unwrap();

    // 1. .cbshare folder bundle roundtrip
    let cb_path = tmp.path().join("ProjectX.cbshare");
    cryptbox::share::create_share(&src_folder, &cb_path, "strong-passphrase-99", Some(24)).unwrap();
    let opened = cryptbox::share::open_share(&cb_path, &out_dir_cb, "strong-passphrase-99").unwrap();
    assert!(opened.filename.ends_with(".tar.gz"));
    assert_eq!(
        fs::read(out_dir_cb.join("ProjectX/readme.txt")).unwrap(),
        b"hello-folder-share"
    );
    assert_eq!(
        fs::read(out_dir_cb.join("ProjectX/sub/data.csv")).unwrap(),
        b"a,b\n1,2\n"
    );

    // 2. .cbshare.html#key folder bundle + publish_web_share_to_account (Local backend)
    let html_path = tmp.path().join("ProjectX.cbshare.html");
    let created =
        cryptbox::share::create_web_share(&src_folder, &html_path, None, None, Some(24)).unwrap();
    let opened_web =
        cryptbox::share::open_web_share_html(&created.html_path, &created.fragment_key, None, &out_dir_web)
            .unwrap();
    assert!(opened_web.output_path.is_dir());
    assert_eq!(
        fs::read(out_dir_web.join("ProjectX/sub/data.csv")).unwrap(),
        b"a,b\n1,2\n"
    );

    let mut cfg = cryptbox::init_vault(&paths, sync_dir, None, None).unwrap();
    cfg.add_account(CloudAccount {
        name: "local1".to_string(),
        provider: AccountProvider::Local,
        enabled: true,
        remote_subdir: local_cloud.to_string_lossy().to_string(),
        options: BTreeMap::new(),
    })
    .unwrap();
    let published_url = cryptbox::share::publish_web_share_to_account(
        &paths,
        &cfg,
        "local1",
        &created.html_path,
        &created.fragment_key,
    )
    .unwrap();
    assert!(published_url.ends_with(&format!("#{}", created.fragment_key)));
    assert!(local_cloud.join("cryptbox_shares/ProjectX.cbshare.html").is_file());
}

#[test]
fn test_desktop_app_pin_lock_and_panic_lock() {
    let tmp = TempDir::new().unwrap();
    let paths = AppPaths::from_root(tmp.path());
    let sync_dir = tmp.path().join("sync");
    fs::create_dir_all(&sync_dir).unwrap();

    assert!(cryptbox::config::hash_desktop_lock_pin("12").is_err());
    let hash = cryptbox::config::hash_desktop_lock_pin("482910").unwrap();
    assert!(hash.starts_with("v1:"));
    assert!(cryptbox::config::verify_desktop_lock_pin("482910", &hash));
    assert!(!cryptbox::config::verify_desktop_lock_pin("482911", &hash));
    assert!(!cryptbox::config::verify_desktop_lock_pin("482910", "invalid"));

    let _cfg = cryptbox::init_vault(&paths, sync_dir, None, None).unwrap();
    cryptbox::config::trigger_panic_lock(&paths).unwrap();
    assert!(paths.runtime_dir.join("ui.lock").is_file());
    let st = sync::SyncStatus::load(&paths);
    assert!(st.paused);
    assert_eq!(st.state, sync::SyncState::Paused);
}

#[test]
fn test_external_folder_backup_and_webdav_gateway() {
    let tmp = TempDir::new().unwrap();
    let paths = AppPaths::from_root(tmp.path());
    let sync_dir = tmp.path().join("sync");
    let ext_docs = tmp.path().join("Documents");
    let local_cloud = tmp.path().join("cloud1");
    fs::create_dir_all(&sync_dir).unwrap();
    fs::create_dir_all(&ext_docs).unwrap();
    fs::create_dir_all(&local_cloud).unwrap();

    fs::write(ext_docs.join("tax.txt"), b"2026-tax-return").unwrap();
    fs::write(ext_docs.join("old.txt"), b"delete-me").unwrap();

    // Reject overlapping backup folder inside sync_dir.
    let nested_bad = sync_dir.join("inside");
    fs::create_dir_all(&nested_bad).unwrap();
    assert!(sync::validate_backup_folder(&sync_dir, &nested_bad).is_err());
    assert!(sync::validate_backup_folder(&sync_dir, &sync_dir).is_err());

    let mut cfg = cryptbox::init_vault(&paths, sync_dir.clone(), None, None).unwrap();
    cfg.backup_folders = vec![ext_docs.to_string_lossy().to_string()];
    cfg.add_account(CloudAccount {
        name: "c1".to_string(),
        provider: AccountProvider::Local,
        enabled: true,
        remote_subdir: local_cloud.to_string_lossy().to_string(),
        options: BTreeMap::new(),
    })
    .unwrap();
    cfg.save(&paths).unwrap();

    let n1 = sync::stage_external_backups(&paths, &cfg).unwrap();
    assert_eq!(n1, 2);
    assert_eq!(
        fs::read(sync_dir.join("Backups/Documents/tax.txt")).unwrap(),
        b"2026-tax-return"
    );

    // Removing a file from external folder prunes it from Backups/Documents/.
    fs::remove_file(ext_docs.join("old.txt")).unwrap();
    let n2 = sync::stage_external_backups(&paths, &cfg).unwrap();
    assert_eq!(n2, 1);
    assert!(!sync_dir.join("Backups/Documents/old.txt").exists());

    // Start & stop authenticated WebDAV gateway (random high port).
    let sock = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let port = sock.local_addr().unwrap().port();
    drop(sock);
    let addr = format!("127.0.0.1:{port}");
    assert!(
        cryptbox::mount::start_webdav_gateway(&paths, &cfg, &addr, "alice", "short").is_err(),
        "short password must be rejected"
    );
    let (pid, url) =
        cryptbox::mount::start_webdav_gateway(&paths, &cfg, &addr, "alice", "super-secret-webdav-pw")
            .unwrap();
    assert!(pid > 0);
    assert!(url.contains(&port.to_string()));
    std::thread::sleep(std::time::Duration::from_millis(600));
    let info = cryptbox::mount::active_webdav_info(&paths);
    assert!(info.is_some(), "expected running WebDAV gateway info");
    cryptbox::mount::stop_webdav_gateway(&paths).unwrap();
    std::thread::sleep(std::time::Duration::from_millis(200));
    assert!(cryptbox::mount::active_webdav_info(&paths).is_none());
}

#[test]
fn test_lansync_pq_ml_kem_1024_forward_secrecy_and_tamper_reject() {
    use std::io::{Read, Write};
    use std::net::{TcpListener, TcpStream};
    use std::sync::Arc;
    use std::sync::atomic::{AtomicBool, Ordering};

    let tmp_a = TempDir::new().unwrap();
    let tmp_b = TempDir::new().unwrap();
    let paths_a = AppPaths::from_root(tmp_a.path());
    let paths_b = AppPaths::from_root(tmp_b.path());
    let sync_a = tmp_a.path().join("sync");
    let sync_b = tmp_b.path().join("sync");
    fs::create_dir_all(&sync_a).unwrap();
    fs::create_dir_all(&sync_b).unwrap();

    let cfg_a = cryptbox::init_vault(
        &paths_a,
        sync_a.clone(),
        Some("pq-pfs-shared-vault-pw-999".to_string()),
        Some("pq-pfs-shared-salt-888".to_string()),
    )
    .unwrap();
    let cfg_b = cryptbox::init_vault(
        &paths_b,
        sync_b.clone(),
        Some("pq-pfs-shared-vault-pw-999".to_string()),
        Some("pq-pfs-shared-salt-888".to_string()),
    )
    .unwrap();

    // Even with independent rclone obscure IVs, canonical HKDF-SHA512 derivation matches!
    assert_ne!(cfg_a.crypt_password_obscured, cfg_b.crypt_password_obscured);
    let (vid_a, k_a) = cryptbox::lansync::derive_lan_sync_key(&cfg_a);
    let (vid_b, k_b) = cryptbox::lansync::derive_lan_sync_key(&cfg_b);
    assert_eq!(vid_a, vid_b);
    assert_eq!(k_a.as_bytes(), k_b.as_bytes());

    fs::write(sync_a.join("pfs_secret.txt"), b"ml-kem-1024-forward-secret").unwrap();
    let stop = Arc::new(AtomicBool::new(false));
    let (addr, handle) =
        cryptbox::lansync::start_lan_sync_server("127.0.0.1:0", cfg_a, stop.clone()).unwrap();

    // Valid peer transfers over ephemeral ML-KEM-1024 + X25519 session keys.
    assert_eq!(cryptbox::lansync::pull_from_lan_peer(&paths_b, &cfg_b, addr).unwrap(), 1);
    assert_eq!(
        fs::read(sync_b.join("pfs_secret.txt")).unwrap(),
        b"ml-kem-1024-forward-secret"
    );
    stop.store(true, Ordering::SeqCst);
    let _ = handle.join();

    // Forged ServerHello MAC must be rejected immediately before encapsulating.
    let fake_listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let fake_addr = fake_listener.local_addr().unwrap();
    let fake_srv = thread::spawn(move || {
        if let Ok((mut s, _)) = fake_listener.accept() {
            let mut garbage = vec![0x42u8; 32 + 1568 + 32 + 64];
            let _ = s.write_all(&garbage);
            let _ = s.flush();
            let mut buf = [0u8; 16];
            let _ = s.read(&mut buf);
            garbage.clear();
        }
    });
    let err = cryptbox::lansync::pull_from_lan_peer(&paths_b, &cfg_b, fake_addr);
    assert!(err.is_err(), "forged ServerHello must be rejected");
    let _ = fake_srv.join();
    let _ = TcpStream::connect_timeout(&fake_addr, Duration::from_millis(50));
}

#[test]
fn test_pairing_blocks_classical_x25519_downgrade_attack() {
    use std::io::{BufRead, BufReader, Write};
    use std::net::{TcpListener, TcpStream};

    let tmp = TempDir::new().unwrap();
    let pa = AppPaths::from_root(&tmp.path().join("host"));
    let pb = AppPaths::from_root(&tmp.path().join("client"));
    let sa = tmp.path().join("host_sync");
    fs::create_dir_all(&sa).unwrap();
    let _cfg_a = cryptbox::init_vault(&pa, sa, None, None).unwrap();

    // 1. Server must reject classical AUTH downgrade attempt.
    let handle = cryptbox::pairing::start_pairing_server(pa.clone(), Some("127.0.0.1"), 30).unwrap();
    let mut raw_client = TcpStream::connect(&handle.info.addr).unwrap();
    let mut reader = BufReader::new(raw_client.try_clone().unwrap());
    let mut hello = String::new();
    reader.read_line(&mut hello).unwrap();
    assert!(hello.starts_with("HELLO_PQ "), "server must send HELLO_PQ");

    raw_client.write_all(b"AUTH AAAA deadbeef\n").unwrap();
    raw_client.flush().unwrap();
    let mut reply = String::new();
    reader.read_line(&mut reply).unwrap();
    assert!(
        reply.contains("downgrade blocked"),
        "expected downgrade rejection, got: {reply}"
    );
    assert!(!handle.is_redeemed());

    // 2. Client must reject classical HELLO downgrade from rogue MITM host.
    let rogue = TcpListener::bind("127.0.0.1:0").unwrap();
    let rogue_addr = rogue.local_addr().unwrap();
    let rogue_t = thread::spawn(move || {
        if let Ok((mut s, _)) = rogue.accept() {
            let _ = s.write_all(b"HELLO AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA= AAAAAAAAAAAAAAAAAAAAAA==\n");
            let _ = s.flush();
        }
    });
    let err = cryptbox::pairing::receive_pairing(&rogue_addr.to_string(), "123-456", &pb, None);
    assert!(
        err.is_err() && err.unwrap_err().to_string().contains("downgrade"),
        "client must reject classical HELLO downgrade"
    );
    let _ = rogue_t.join();

    // 3. Legitimate ML-KEM-1024 + X25519 + Dual-Cipher pairing still succeeds!
    let sb = tmp.path().join("client_sync");
    let paired = cryptbox::pairing::receive_pairing(&handle.info.qr_uri, "", &pb, Some(sb)).unwrap();
    assert!(paired.setup_completed);
    assert!(handle.is_redeemed());
}

#[test]
fn test_pq_public_key_cbshare_ml_kem_1024_and_dual_cipher_bundle_v3() {
    let tmp = TempDir::new().unwrap();
    let paths_alice = AppPaths::from_root(&tmp.path().join("alice"));
    let paths_bob = AppPaths::from_root(&tmp.path().join("bob"));
    let paths_eve = AppPaths::from_root(&tmp.path().join("eve"));
    let sa = tmp.path().join("sa");
    fs::create_dir_all(&sa).unwrap();
    let _ = cryptbox::init_vault(&paths_alice, sa.clone(), None, None).unwrap();

    // Bob and Eve generate independent ML-KEM-1024 + X25519 share identities.
    let bob_id = cryptbox::share::get_or_create_pq_share_identity(&paths_bob).unwrap();
    let _eve_id = cryptbox::share::get_or_create_pq_share_identity(&paths_eve).unwrap();
    assert!(bob_id.public_key.starts_with(cryptbox::share::PQ_PUBKEY_PREFIX));
    assert_eq!(bob_id.fingerprint_hex.len(), 19); // XXXX-XXXX-XXXX-XXXX

    // Alice encrypts a folder directly to Bob's PQ public key (NO password!)
    let folder = tmp.path().join("SecretDocs");
    fs::create_dir_all(&folder).unwrap();
    fs::write(folder.join("plan.txt"), b"quantum-safe-folder-payload").unwrap();
    let pq_file = tmp.path().join("SecretDocs.pq.cbshare");
    cryptbox::share::create_pq_share(&folder, &pq_file, &bob_id.public_key, Some(24)).unwrap();
    assert!(cryptbox::share::is_pq_share_file(&pq_file));

    // Eve CANNOT decrypt Bob's share.
    assert!(
        cryptbox::share::open_pq_share(&paths_eve, &pq_file, &tmp.path().join("eve_out")).is_err()
    );
    // Password open_share cleanly directs users to open-pq.
    assert!(
        cryptbox::share::open_share(&pq_file, &tmp.path().join("pw_out"), "anything123").is_err()
    );

    // Bob decrypts passwordlessly!
    let bob_out = tmp.path().join("bob_out");
    let opened = cryptbox::share::open_pq_share(&paths_bob, &pq_file, &bob_out).unwrap();
    assert!(opened.output_path.is_dir());
    assert_eq!(
        fs::read(bob_out.join("SecretDocs/plan.txt")).unwrap(),
        b"quantum-safe-folder-payload"
    );

    // Verify .cryptbox v3 bundle uses 128 MiB Argon2id + Dual-Cipher and roundtrips.
    let bundle_bytes = bundle::export_bundle_bytes(&paths_alice, "super-pq-bundle-pw-99").unwrap();
    let bundle_json: serde_json::Value = serde_json::from_slice(&bundle_bytes).unwrap();
    assert_eq!(bundle_json["version"], 3);
    assert_eq!(bundle_json["cipher"], "xchacha20poly1305+aes256gcm");
    assert_eq!(bundle_json["kdf"], "argon2id-128m-t3-hkdf-sha512");

    let paths_restored = AppPaths::from_root(&tmp.path().join("restored"));
    let restored = bundle::import_bundle_bytes(
        &bundle_bytes,
        "super-pq-bundle-pw-99",
        &paths_restored,
        Some(tmp.path().join("restored_sync")),
    )
    .unwrap();
    assert!(restored.setup_completed);

    // Verify Web Share uses 600,000 PBKDF2-HMAC-SHA512 iterations + SHA-512 integrity.
    let f = tmp.path().join("web_secret.txt");
    fs::write(&f, b"web-sha512-600k").unwrap();
    let html = tmp.path().join("web_secret.cbshare.html");
    let created =
        cryptbox::share::create_web_share(&f, &html, None, Some("extra-pw-1234"), Some(24)).unwrap();
    let html_txt = fs::read_to_string(&created.html_path).unwrap();
    assert!(html_txt.contains("\"pbkdf2_iters\":600000"));
    assert!(html_txt.contains("\"kdf_hash\":\"SHA-512\""));
    let out_web = tmp.path().join("web_out");
    let opened_w = cryptbox::share::open_web_share_html(
        &created.html_path,
        &created.fragment_key,
        Some("extra-pw-1234"),
        &out_web,
    )
    .unwrap();
    assert_eq!(fs::read(opened_w.output_path).unwrap(), b"web-sha512-600k");
}

#[test]
fn test_ml_dsa_87_ed25519_hybrid_signed_cloud_manifest_detects_tamper() {
    let tmp = TempDir::new().unwrap();
    let paths = AppPaths::from_root(tmp.path());
    let sync_dir = tmp.path().join("sync");
    let c1 = tmp.path().join("cloud1");
    fs::create_dir_all(&sync_dir).unwrap();
    fs::create_dir_all(&c1).unwrap();

    let mut cfg = cryptbox::init_vault(&paths, sync_dir.clone(), None, None).unwrap();
    cfg.add_account(CloudAccount {
        name: "c1".to_string(),
        provider: AccountProvider::Local,
        enabled: true,
        remote_subdir: c1.to_string_lossy().to_string(),
        options: BTreeMap::new(),
    })
    .unwrap();
    cfg.save(&paths).unwrap();

    let filter = fs::read_to_string(paths.filter_file()).unwrap();
    assert!(filter.contains("- /.cryptbox_manifest.json"));

    fs::write(sync_dir.join("contract.pdf"), b"signed-by-ml-dsa-87").unwrap();
    sync::run_sync(&paths, &cfg, SyncOptions::default()).unwrap();

    let mp = cryptbox::integrity::manifest_path(&paths);
    let raw = fs::read_to_string(&mp).unwrap();
    let mut manifest: cryptbox::integrity::SignedManifest = serde_json::from_str(&raw).unwrap();
    assert_eq!(manifest.version, 2);
    assert!(manifest.sequence >= 1);
    assert!(!manifest.entries["contract.pdf"].sha512.is_empty());
    assert!(!manifest.ed25519_sig_hex.is_empty());
    assert!(!manifest.ml_dsa_87_sig_b64.is_empty());

    // Read-only verification succeeds with zero warnings.
    let (_cnt, w_ok) = cryptbox::integrity::verify_manifest_readonly(&paths, &cfg).unwrap();
    assert!(w_ok.is_empty(), "expected clean manifest verify, got: {w_ok:?}");

    // Tamper ONLY the ML-DSA-87 post-quantum signature (HMAC-SHA512 & Ed25519 stay intact!).
    let mut chars: Vec<char> = manifest.ml_dsa_87_sig_b64.chars().collect();
    chars[4] = if chars[4] == 'A' { 'B' } else { 'A' };
    manifest.ml_dsa_87_sig_b64 = chars.into_iter().collect();
    fs::write(&mp, serde_json::to_string_pretty(&manifest).unwrap()).unwrap();

    let (_cnt2, w_bad) = cryptbox::integrity::verify_manifest_readonly(&paths, &cfg).unwrap();
    assert!(
        w_bad.iter().any(|w| w.contains("ML-DSA-87")),
        "expected ML-DSA-87 verification failure, got: {w_bad:?}"
    );
}

#[test]
fn test_zero_trust_ram_only_master_passphrase_and_argon2id_config_v2() {
    let tmp = TempDir::new().unwrap();
    let paths = AppPaths::from_root(tmp.path());
    let sync_dir = tmp.path().join("sync");
    let c1 = tmp.path().join("cloud1");
    fs::create_dir_all(&sync_dir).unwrap();
    fs::create_dir_all(&c1).unwrap();

    let mut cfg = cryptbox::init_vault(&paths, sync_dir.clone(), None, None).unwrap();
    cfg.add_account(CloudAccount {
        name: "c1".to_string(),
        provider: AccountProvider::Local,
        enabled: true,
        remote_subdir: c1.to_string_lossy().to_string(),
        options: BTreeMap::new(),
    })
    .unwrap();
    cfg.save(&paths).unwrap();

    // Standard mode writes V2 Dual-Cipher config.toml
    let raw_v2 = fs::read_to_string(paths.config_toml()).unwrap();
    assert!(raw_v2.starts_with(cryptbox::config::ENCRYPTED_CONFIG_HEADER_V2));

    // Switch to Zero-Trust RAM-Only Master Passphrase mode
    assert!(cryptbox::config::enable_zero_trust_mode(&paths, &mut cfg, "short").is_err());
    cryptbox::config::enable_zero_trust_mode(&paths, &mut cfg, "ZeroTrust-RAM-Master-2026!").unwrap();

    assert!(cryptbox::config::is_zero_trust_config(&paths));
    assert!(!paths.config_dir.join(".config_key").exists(), ".config_key must be purged!");
    let raw_zt = fs::read_to_string(paths.config_toml()).unwrap();
    assert!(raw_zt.starts_with(cryptbox::config::ZEROTRUST_CONFIG_HEADER_V2));

    // Panic lock clears RAM passphrase -> vault is completely locked on disk!
    cryptbox::config::trigger_panic_lock(&paths).unwrap();
    assert!(cryptbox::config::is_zero_trust_locked(&paths));
    assert!(AppConfig::load(&paths).is_err());

    // Wrong passphrase fails to unlock.
    cryptbox::pqcrypto::set_ram_master_passphrase(&paths, "Wrong-Master-Passphrase!");
    assert!(AppConfig::load(&paths).is_err());

    // Correct passphrase unlocks strictly in RAM and encrypted sync works cleanly.
    cryptbox::pqcrypto::set_ram_master_passphrase(&paths, "ZeroTrust-RAM-Master-2026!");
    let unlocked = AppConfig::load(&paths).unwrap();
    assert!(unlocked.zero_trust_ram_only);
    fs::write(sync_dir.join("zt.txt"), b"zero-trust-verified").unwrap();
    sync::run_sync(&paths, &unlocked, SyncOptions::default()).unwrap();

    // Clean up RAM state so other tests aren't affected.
    cryptbox::pqcrypto::clear_ram_master_passphrase(&paths);
    cryptbox::config::clear_config_kdf_cache();
}

#[test]
fn test_process_memory_hardening_locked_keys_and_pq_stretching() {
    let hard = cryptbox::pqcrypto::harden_process_memory();
    #[cfg(target_os = "linux")]
    {
        assert!(hard.core_dumps_disabled, "RLIMIT_CORE should be 0 on Linux");
        assert!(hard.dumpable_cleared, "PR_SET_DUMPABLE should be 0 on Linux");
    }
    let _ = hard;

    // LockedKey32 + Dual-Cipher tamper rejection on BOTH layers.
    let (aes_k, xc_k) = cryptbox::pqcrypto::hkdf_sha512_dual_keys(
        b"salt-domain",
        b"ikm-material",
        b"test-dual",
    );
    let mut dct = cryptbox::pqcrypto::dual_encrypt(
        aes_k.as_bytes(),
        xc_k.as_bytes(),
        b"aad-v1",
        b"top-secret-payload",
    )
    .unwrap();
    let ok_pt = cryptbox::pqcrypto::dual_decrypt(
        aes_k.as_bytes(),
        xc_k.as_bytes(),
        &dct.aes_nonce,
        &dct.xchacha_nonce,
        b"aad-v1",
        &dct.ciphertext,
    )
    .unwrap();
    assert_eq!(ok_pt.as_slice(), b"top-secret-payload");

    // Flipping outer ciphertext fails XChaCha20-Poly1305.
    dct.ciphertext[0] ^= 0xFF;
    assert!(
        cryptbox::pqcrypto::dual_decrypt(
            aes_k.as_bytes(),
            xc_k.as_bytes(),
            &dct.aes_nonce,
            &dct.xchacha_nonce,
            b"aad-v1",
            &dct.ciphertext,
        )
        .is_err()
    );
    dct.ciphertext[0] ^= 0xFF;
    // Wrong AAD fails authentication.
    assert!(
        cryptbox::pqcrypto::dual_decrypt(
            aes_k.as_bytes(),
            xc_k.as_bytes(),
            &dct.aes_nonce,
            &dct.xchacha_nonce,
            b"wrong-aad",
            &dct.ciphertext,
        )
        .is_err()
    );

    // Entropy estimator + 128 MiB Argon2id passphrase stretching.
    let weak_e = cryptbox::pqcrypto::estimate_password_entropy_bits("aaaaaaaa");
    let strong_e = cryptbox::pqcrypto::estimate_password_entropy_bits("Tr0ub4dor&3!Correct-Horse-99");
    assert!(strong_e > weak_e * 3.0);

    let (pw1, s1) = cryptbox::pqcrypto::stretch_custom_passphrase_pq("MyStrongPass!99", "custom-salt").unwrap();
    let (pw2, s2) = cryptbox::pqcrypto::stretch_custom_passphrase_pq("MyStrongPass!99", "custom-salt").unwrap();
    assert_eq!(pw1.as_str(), pw2.as_str());
    assert_eq!(s1.as_str(), s2.as_str());
    assert_ne!(pw1.as_str(), s1.as_str());
    assert!(pw1.len() >= 43);
}

#[test]
fn test_cloud_vault_browser_adopt_nested_and_raw_account_import() {
    let tmp = TempDir::new().unwrap();
    let paths_a = AppPaths::from_root(&tmp.path().join("dev_a"));
    let paths_b = AppPaths::from_root(&tmp.path().join("dev_b"));
    let sync_a = tmp.path().join("sync_a");
    let sync_b = tmp.path().join("sync_b");
    let c1 = tmp.path().join("cloud1");
    let plain_root = tmp.path().join("raw_account_root");
    fs::create_dir_all(&sync_a).unwrap();
    fs::create_dir_all(&sync_b).unwrap();
    fs::create_dir_all(&c1).unwrap();
    fs::create_dir_all(&plain_root).unwrap();

    // 1. Upload encrypted files (root + nested subfolder) from Device A
    let mut cfg_a = cryptbox::init_vault(
        &paths_a,
        sync_a.clone(),
        Some("cloud-browse-pw-123456".to_string()),
        Some("cloud-browse-salt-654321".to_string()),
    )
    .unwrap();
    cfg_a
        .add_account(CloudAccount {
            name: "acc1".to_string(),
            provider: AccountProvider::Local,
            enabled: true,
            remote_subdir: c1.to_string_lossy().to_string(),
            options: BTreeMap::new(),
        })
        .unwrap();
    cfg_a.save(&paths_a).unwrap();

    fs::create_dir_all(sync_a.join("Movies")).unwrap();
    fs::write(sync_a.join("hello.txt"), b"root-cloud-file").unwrap();
    fs::write(sync_a.join("Movies/clip.mp4"), b"encrypted-movie-bytes").unwrap();
    sync::run_sync(&paths_a, &cfg_a, SyncOptions::default()).unwrap();

    // 2. Connect Device B with EMPTY local sync_dir (no bisync yet!) -> live cloud listing works immediately
    let mut cfg_b = cryptbox::init_vault(
        &paths_b,
        sync_b.clone(),
        Some("cloud-browse-pw-123456".to_string()),
        Some("cloud-browse-salt-654321".to_string()),
    )
    .unwrap();
    cfg_b
        .add_account(CloudAccount {
            name: "acc1".to_string(),
            provider: AccountProvider::Local,
            enabled: true,
            remote_subdir: c1.to_string_lossy().to_string(),
            options: BTreeMap::new(),
        })
        .unwrap();
    cfg_b.save(&paths_b).unwrap();
    rclone::write_rclone_config(&paths_b, &cfg_b).unwrap();

    let root_entries = rclone::list_cloud_vault_dir(&paths_b, &cfg_b, "").unwrap();
    assert!(root_entries.iter().any(|e| e.name == "Movies" && e.is_dir));
    assert!(root_entries.iter().any(|e| e.name == "hello.txt" && !e.is_dir));
    assert!(
        !root_entries.iter().any(|e| e.name.starts_with(".cryptbox_")),
        "internal .cryptbox_* files must be hidden from Files browser"
    );

    let movie_entries = rclone::list_cloud_vault_dir(&paths_b, &cfg_b, "Movies").unwrap();
    assert_eq!(movie_entries.len(), 1);
    assert_eq!(movie_entries[0].rel_path, "Movies/clip.mp4");

    // On-demand download of single nested cloud file works before bisync
    let dl = rclone::download_cloud_vault_item(&paths_b, &cfg_b, "Movies/clip.mp4", false).unwrap();
    assert_eq!(fs::read(dl).unwrap(), b"encrypted-movie-bytes");

    // 3. Test hardened adopt_existing_crypt_remote (`:nc`/`:ro` suffixes + `alias` wrapper + matching check)
    let ini = format!(
        "[m1]\ntype = mega\nuser = one@example.com\npass = obs1\n\
         [m2]\ntype = mega\nuser = two@example.com\npass = obs2\n\
         [my_union]\ntype = union\nupstreams = m1:vault_sub:nc m2:vault_sub:ro\n\
         [my_alias]\ntype = alias\nremote = my_union:\n\
         [clouds_encrypted]\ntype = crypt\nremote = my_alias:\npassword = {}\n",
        cfg_a.crypt_password_obscured
    );
    let parsed = rclone::parse_rclone_ini(&ini);
    let crypt_rem = parsed.iter().find(|r| r.name == "clouds_encrypted").unwrap();
    assert!(rclone::crypt_remote_matches_config(Some(&paths_b), crypt_rem, &cfg_b));
    let adopted = rclone::adopt_existing_crypt_remote(&parsed, crypt_rem, sync_b.clone()).unwrap();
    assert_eq!(adopted.accounts.len(), 2);
    assert_eq!(adopted.accounts[0].remote_subdir, "vault_sub");
    assert_eq!(adopted.accounts[1].remote_subdir, "vault_sub");

    // Non-matching crypt remote must report false
    let other_pw = rclone::obscure_password(Some(&paths_b), "completely-different-vault").unwrap();
    let other_ini = format!("[other]\ntype = crypt\nremote = m1:\npassword = {other_pw}\n");
    let other_parsed = rclone::parse_rclone_ini(&other_ini);
    assert!(!rclone::crypt_remote_matches_config(
        Some(&paths_b),
        &other_parsed[0],
        &cfg_b
    ));

    // 4. Raw account browser & plain file import into sync_dir/Imported_<acc>/
    fs::write(plain_root.join("legacy_plain.txt"), b"unencrypted-existing-file").unwrap();
    cfg_b
        .add_account(CloudAccount {
            name: "raw_disk".to_string(),
            provider: AccountProvider::Local,
            enabled: true,
            remote_subdir: plain_root.to_string_lossy().to_string(),
            options: BTreeMap::new(),
        })
        .unwrap();
    cfg_b.save(&paths_b).unwrap();

    let raw_entries = rclone::list_raw_account_dir(&paths_b, &cfg_b, "raw_disk", "").unwrap();
    assert!(raw_entries.iter().any(|e| e.name == "legacy_plain.txt"));
    let imported =
        rclone::import_raw_account_item(&paths_b, &cfg_b, "raw_disk", "legacy_plain.txt", false)
            .unwrap();
    assert_eq!(
        imported,
        sync_b.join("Imported_raw_disk/legacy_plain.txt")
    );
    assert_eq!(fs::read(imported).unwrap(), b"unencrypted-existing-file");
}

#[test]
fn test_google_photos_excluded_from_crypt_pool_clean_about_and_sync_error_persisted() {
    let tmp = TempDir::new().unwrap();
    let paths_a = AppPaths::from_root(&tmp.path().join("dev_a"));
    let paths_b = AppPaths::from_root(&tmp.path().join("dev_b"));
    let paths_err = AppPaths::from_root(&tmp.path().join("dev_err"));
    let sync_a = tmp.path().join("sync_a");
    let sync_b = tmp.path().join("sync_b");
    let sync_err = tmp.path().join("sync_err");
    let cloud1 = tmp.path().join("cloud1");
    fs::create_dir_all(&sync_a).unwrap();
    fs::create_dir_all(&sync_b).unwrap();
    fs::create_dir_all(&sync_err).unwrap();
    fs::create_dir_all(&cloud1).unwrap();

    // 1. parse_rclone_ini & system_remote_to_account mark `google photos` as incompatible & import-only
    let ini = "[gphotos]\ntype = google photos\ntoken = {\"access_token\":\"fake\"}\n";
    let parsed = rclone::parse_rclone_ini(ini);
    assert_eq!(parsed.len(), 1);
    assert!(parsed[0].is_pool_incompatible);
    let gp_acc = rclone::system_remote_to_account(&parsed[0]);
    assert!(!gp_acc.enabled);
    assert_eq!(gp_acc.remote_subdir, "");
    assert!(!gp_acc.is_pool_compatible());

    // 2. clean_rclone_stderr & is_about_unsupported_message handle the exact Google Photos NOTICE
    let notice = "2026/12/28 12:33:05 NOTICE: Failed to about: Google Photos path \"\" doesn't support about";
    assert!(rclone::is_about_unsupported_message(notice));
    assert_eq!(
        rclone::clean_rclone_stderr(notice),
        "Google Photos path \"\" doesn't support about"
    );

    // 3. Even if an upgraded config has `google photos` enabled=true, enabled_accounts() excludes it
    //    so sync::run_sync() succeeds and populates an empty local folder despite an empty 0-file .lst baseline!
    let mut cfg_a = cryptbox::init_vault(
        &paths_a,
        sync_a.clone(),
        Some("gp-test-pw-123456".to_string()),
        Some("gp-test-salt-654321".to_string()),
    )
    .unwrap();
    cfg_a
        .add_account(CloudAccount {
            name: "pool1".to_string(),
            provider: AccountProvider::Local,
            enabled: true,
            remote_subdir: cloud1.to_string_lossy().to_string(),
            options: BTreeMap::new(),
        })
        .unwrap();
    cfg_a.save(&paths_a).unwrap();
    fs::create_dir_all(sync_a.join("Docs")).unwrap();
    fs::write(sync_a.join("Docs/hello.txt"), b"cloud-data").unwrap();
    sync::run_sync(&paths_a, &cfg_a, SyncOptions::default()).unwrap();

    let mut cfg_b = cryptbox::init_vault(
        &paths_b,
        sync_b.clone(),
        Some("gp-test-pw-123456".to_string()),
        Some("gp-test-salt-654321".to_string()),
    )
    .unwrap();
    cfg_b
        .add_account(CloudAccount {
            name: "pool1".to_string(),
            provider: AccountProvider::Local,
            enabled: true,
            remote_subdir: cloud1.to_string_lossy().to_string(),
            options: BTreeMap::new(),
        })
        .unwrap();
    let mut forced_gp = gp_acc.clone();
    forced_gp.enabled = true; // Simulate legacy v1.0.0/v1.0.1 upgraded config
    cfg_b.add_account(forced_gp.clone()).unwrap();
    cfg_b.save(&paths_b).unwrap();
    rclone::write_rclone_config(&paths_b, &cfg_b).unwrap();

    assert_eq!(cfg_b.enabled_accounts().len(), 1);
    assert_eq!(cfg_b.enabled_accounts()[0].name, "pool1");

    // Seed an empty 0-entry .lst baseline file while sync_b is empty
    fs::create_dir_all(paths_b.bisync_workdir()).unwrap();
    fs::write(
        paths_b.bisync_workdir().join("empty.path1.lst"),
        "// bisync listing file version 1\n",
    )
    .unwrap();

    let res = sync::run_sync(&paths_b, &cfg_b, SyncOptions::default()).unwrap();
    assert!(res.used_resync, "empty local dir + empty baseline should auto-resync");
    assert_eq!(
        fs::read_to_string(sync_b.join("Docs/hello.txt")).unwrap(),
        "cloud-data"
    );

    // 4. query_account_quota on google photos reports quota_unsupported without red error
    let gp_quota = rclone::query_account_quota(&paths_b, &forced_gp);
    assert!(gp_quota.quota_unsupported);
    assert!(gp_quota.error.is_none());

    // 5. Pre-bisync failure (e.g. ensure_remote_dirs failing on a bad remote) persists SyncState::Error
    let mut cfg_err = cryptbox::init_vault(
        &paths_err,
        sync_err.clone(),
        Some("err-test-pw-123456".to_string()),
        Some("err-test-salt-654321".to_string()),
    )
    .unwrap();
    cfg_err
        .add_account(CloudAccount {
            name: "bad_sftp".to_string(),
            provider: AccountProvider::Generic("sftp".to_string()),
            enabled: true,
            remote_subdir: "CryptBoxVault".to_string(),
            options: BTreeMap::from([("host".to_string(), "127.0.0.1".to_string()), ("port".to_string(), "1".to_string())]),
        })
        .unwrap();
    cfg_err.save(&paths_err).unwrap();
    assert!(sync::run_sync(&paths_err, &cfg_err, SyncOptions::default()).is_err());
    let st_err = sync::SyncStatus::load(&paths_err);
    assert_eq!(st_err.state, sync::SyncState::Error);
    assert!(st_err.last_error.is_some());
    let logs = sync::read_recent_logs(&paths_err, 10);
    assert!(logs.iter().any(|l| l.contains("Sync FAILED:")));
}

#[test]
fn test_light_app_icon_and_tray_icon_sdf_rendering() {
    use cryptbox::sync::SyncState;
    use cryptbox::tray;

    // App icon at 64x64 and 256x256
    for sz in [64usize, 256usize] {
        let rgba = tray::render_app_icon_rgba_sized(sz);
        assert_eq!(rgba.len(), sz * sz * 4);

        // Outer squircle corner should be transparent
        assert_eq!(rgba[3], 0, "top-left corner must be transparent at {sz}px");

        // Interior Blue-Violet gradient tile pixel (inside squircle, outside shield stroke)
        let tx = sz / 5;
        let ty = sz / 5;
        let ti = (ty * sz + tx) * 4;
        assert!(rgba[ti + 3] == 255, "tile interior should be opaque");
        assert!(
            rgba[ti + 2] > 170 && rgba[ti] < 140,
            "tile should be Blue-Violet gradient ({}, {}, {})",
            rgba[ti],
            rgba[ti + 1],
            rgba[ti + 2]
        );

        // White ShieldCheck vector stroke must be crisp and opaque
        assert!(
            rgba.chunks(4)
                .any(|px| px[3] == 255 && px[0] > 235 && px[1] > 235 && px[2] > 235),
            "app icon must contain crisp white ShieldCheck stroke pixels"
        );
    }

    // Tray icons at 24x24 and 32x32 produce distinct valid images for each sync state
    for sz in [24usize, 32usize] {
        let idle = tray::render_state_rgba_sized(SyncState::Idle, sz);
        let syncing = tray::render_state_rgba_sized(SyncState::Syncing, sz);
        let paused = tray::render_state_rgba_sized(SyncState::Paused, sz);
        let err = tray::render_state_rgba_sized(SyncState::Error, sz);
        for buf in [&idle, &syncing, &paused, &err] {
            assert_eq!(buf.len(), sz * sz * 4);
            assert!(buf.chunks(4).any(|px| px[3] > 200));
            assert!(buf.chunks(4).any(|px| px[3] == 0));
        }
        assert_ne!(idle, syncing);
        assert_ne!(idle, paused);
        assert_ne!(idle, err);

        // Clean white cloud body above keyhole across all states
        let cx = (sz as f32 * 0.46) as usize;
        let cy = (sz as f32 * 0.34) as usize;
        let ci = (cy * sz + cx) * 4;
        assert!(
            idle[ci] > 220 && idle[ci + 1] > 220 && idle[ci + 2] > 220,
            "Idle cloud should be clean neutral white ({}, {}, {})",
            idle[ci],
            idle[ci + 1],
            idle[ci + 2]
        );

        // Bottom-right status badge: none when Idle, spinning blue when Syncing,
        // amber when Paused, red when Error
        let bx = (sz as f32 * (23.5 / 32.0)) as usize;
        let by = (sz as f32 * (28.0 / 32.0)) as usize;
        let bi = (by * sz + bx) * 4;
        assert_eq!(idle[bi + 3], 0, "Idle tray icon should have no status circle badge");
        assert!(syncing[bi + 2] > 180 && syncing[bi] < 120, "Syncing badge should be royal blue");
        assert!(paused[bi] > 200 && paused[bi + 1] > 120 && paused[bi + 2] < 80, "Paused badge should be amber");
        assert!(err[bi] > 200 && err[bi + 1] < 120, "Error badge should be red");

        // Spinning sync animation produces distinct rotation frames
        let p0 = tray::render_state_rgba_sized_phase(SyncState::Syncing, sz, 0);
        let p1 = tray::render_state_rgba_sized_phase(SyncState::Syncing, sz, 1);
        let p2 = tray::render_state_rgba_sized_phase(SyncState::Syncing, sz, 2);
        assert_ne!(p0, p1);
        assert_ne!(p1, p2);
    }

    // dump_tray_icons_png emits all 4 pulsing syncing frames for GNOME hicolor theme
    let tmp = TempDir::new().unwrap();
    tray::dump_tray_icons_png(tmp.path()).unwrap();
    for name in [
        "cryptbox-tray-idle.png",
        "cryptbox-tray-syncing.png",
        "cryptbox-tray-syncing-0.png",
        "cryptbox-tray-syncing-1.png",
        "cryptbox-tray-syncing-2.png",
        "cryptbox-tray-syncing-3.png",
        "cryptbox-tray-paused.png",
        "cryptbox-tray-error.png",
    ] {
        assert!(tmp.path().join(name).is_file(), "missing tray PNG {name}");
    }
}

#[test]
fn test_pull_cloud_vault_and_raw_account_folders_to_local() {
    let tmp = TempDir::new().unwrap();
    let paths_a = AppPaths::from_root(&tmp.path().join("dev_a"));
    let paths_b = AppPaths::from_root(&tmp.path().join("dev_b"));
    let sync_a = tmp.path().join("sync_a");
    let sync_b = tmp.path().join("sync_b");
    let sync_plain = tmp.path().join("sync_plain");
    let cloud1 = tmp.path().join("cloud1");
    let plain_root = tmp.path().join("plain_root");
    fs::create_dir_all(&sync_a).unwrap();
    fs::create_dir_all(&sync_b).unwrap();
    fs::create_dir_all(&sync_plain).unwrap();
    fs::create_dir_all(&cloud1).unwrap();
    fs::create_dir_all(&plain_root).unwrap();

    // 1. Seed encrypted vault on cloud1 via Device A (nested folders + empty folder)
    let mut cfg_a = cryptbox::init_vault(
        &paths_a,
        sync_a.clone(),
        Some("pull-vault-pw-123456".to_string()),
        Some("pull-vault-salt-654321".to_string()),
    )
    .unwrap();
    cfg_a
        .add_account(CloudAccount {
            name: "pool1".to_string(),
            provider: AccountProvider::Local,
            enabled: true,
            remote_subdir: cloud1.to_string_lossy().to_string(),
            options: BTreeMap::new(),
        })
        .unwrap();
    cfg_a.save(&paths_a).unwrap();
    fs::create_dir_all(sync_a.join("Projects/Alpha")).unwrap();
    fs::create_dir_all(sync_a.join("EmptyFolder")).unwrap();
    fs::write(sync_a.join("Projects/Alpha/plan.txt"), b"vault-pull-payload").unwrap();
    fs::write(sync_a.join("top.txt"), b"top-payload").unwrap();
    sync::run_sync(&paths_a, &cfg_a, SyncOptions::default()).unwrap();

    // 2. Pull encrypted vault into completely empty Device B folder
    let mut cfg_b = cryptbox::init_vault(
        &paths_b,
        sync_b.clone(),
        Some("pull-vault-pw-123456".to_string()),
        Some("pull-vault-salt-654321".to_string()),
    )
    .unwrap();
    cfg_b
        .add_account(CloudAccount {
            name: "pool1".to_string(),
            provider: AccountProvider::Local,
            enabled: true,
            remote_subdir: cloud1.to_string_lossy().to_string(),
            options: BTreeMap::new(),
        })
        .unwrap();
    cfg_b.save(&paths_b).unwrap();

    let pull_res = sync::pull_vault_from_cloud(&paths_b, &cfg_b).unwrap();
    assert!(pull_res.used_resync);
    assert_eq!(
        fs::read_to_string(sync_b.join("Projects/Alpha/plan.txt")).unwrap(),
        "vault-pull-payload"
    );
    assert_eq!(fs::read_to_string(sync_b.join("top.txt")).unwrap(), "top-payload");
    assert!(sync_b.join("EmptyFolder").is_dir());

    // Subsequent two-way sync runs cleanly after pull
    let cfg_b_after = AppConfig::load(&paths_b).unwrap();
    assert!(cfg_b_after.needs_resync);
    sync::run_sync(&paths_b, &cfg_b_after, SyncOptions::default()).unwrap();
    assert!(!AppConfig::load(&paths_b).unwrap().needs_resync);

    // 3. Plain account pull copies existing folders/files into sync_dir while skipping CryptBoxVault/**
    fs::create_dir_all(plain_root.join("Photos/2025")).unwrap();
    fs::create_dir_all(plain_root.join("CryptBoxVault")).unwrap();
    fs::write(plain_root.join("Photos/2025/trip.jpg"), b"plain-photo").unwrap();
    fs::write(plain_root.join("notes.md"), b"plain-note").unwrap();
    fs::write(plain_root.join("CryptBoxVault/cipher_blob"), b"do-not-copy").unwrap();

    let paths_p = AppPaths::from_root(&tmp.path().join("dev_plain"));
    let mut cfg_p = cryptbox::init_vault(
        &paths_p,
        sync_plain.clone(),
        Some("plain-pull-pw-123456".to_string()),
        Some("plain-pull-salt-654321".to_string()),
    )
    .unwrap();
    cfg_p
        .add_account(CloudAccount {
            name: "existing_mega".to_string(),
            provider: AccountProvider::Local,
            enabled: true,
            remote_subdir: plain_root.to_string_lossy().to_string(),
            options: BTreeMap::new(),
        })
        .unwrap();
    cfg_p
        .add_account(CloudAccount {
            name: "root_crypt_mega".to_string(),
            provider: AccountProvider::Mega,
            enabled: true,
            remote_subdir: "".to_string(),
            options: BTreeMap::from([("user".to_string(), "u@example.com".to_string())]),
        })
        .unwrap();
    cfg_p.save(&paths_p).unwrap();

    // Safety guard: refuse raw pull from root-ciphertext account
    assert!(sync::pull_plain_account_to_local(&paths_p, &cfg_p, "root_crypt_mega", true).is_err());

    let dest = sync::pull_plain_account_to_local(&paths_p, &cfg_p, "existing_mega", true).unwrap();
    assert_eq!(dest, sync_plain);
    assert_eq!(
        fs::read_to_string(sync_plain.join("Photos/2025/trip.jpg")).unwrap(),
        "plain-photo"
    );
    assert_eq!(fs::read_to_string(sync_plain.join("notes.md")).unwrap(), "plain-note");
    assert!(!sync_plain.join("CryptBoxVault").exists());
}

#[test]
fn test_block_raw_ciphertext_pull_and_clean_local_ciphertext() {
    let tmp = TempDir::new().unwrap();
    let sync_dir = tmp.path().join("sync_local");
    let raw_cipher_root = tmp.path().join("raw_cipher_cloud");
    fs::create_dir_all(&sync_dir).unwrap();
    fs::create_dir_all(&raw_cipher_root).unwrap();

    // 1. Heuristic + magic-header detection checks
    assert!(rclone::looks_like_rclone_crypt_name(
        "0q3v5k8p9m2n4b7c6d1f0a2e4g"
    ));
    assert!(!rclone::looks_like_rclone_crypt_name("Documents"));
    assert!(!rclone::looks_like_rclone_crypt_name("IMG_20260101_123456.jpg"));
    assert!(!rclone::looks_like_rclone_crypt_name("internationalization"));

    let cipher_name = "0q3v5k8p9m2n4b7c6d1f0a2e4g";
    let cipher_file = raw_cipher_root.join(cipher_name);
    fs::write(&cipher_file, b"RCLONE\x00\x00fake-encrypted-payload-bytes").unwrap();
    assert!(rclone::is_rclone_crypt_file(&cipher_file));

    // Also test a plain-named file that still holds RCLONE\x00\x00 ciphertext (e.g. filename_encryption=off)
    let plain_named_cipher = raw_cipher_root.join("report.pdf.bin");
    fs::write(
        &plain_named_cipher,
        b"RCLONE\x00\x00encrypted-without-name-enc",
    )
    .unwrap();
    assert!(rclone::is_rclone_crypt_file(&plain_named_cipher));

    // 2. pull_plain_account_to_local and import_raw_account_item MUST refuse ciphertext
    let paths = AppPaths::from_root(&tmp.path().join("dev_guard"));
    let mut cfg = cryptbox::init_vault(
        &paths,
        sync_dir.clone(),
        Some("guard-test-pw-123456".to_string()),
        Some("guard-test-salt-654321".to_string()),
    )
    .unwrap();
    cfg.add_account(CloudAccount {
        name: "mega_backing_crypt".to_string(),
        provider: AccountProvider::Local,
        enabled: true,
        remote_subdir: raw_cipher_root.to_string_lossy().to_string(),
        options: BTreeMap::new(),
    })
    .unwrap();
    cfg.save(&paths).unwrap();

    let pull_err = sync::pull_plain_account_to_local(&paths, &cfg, "mega_backing_crypt", true);
    assert!(
        pull_err.is_err(),
        "raw pull must block accounts containing rclone ciphertext"
    );
    let import_name_err =
        rclone::import_raw_account_item(&paths, &cfg, "mega_backing_crypt", cipher_name, false);
    assert!(
        import_name_err.is_err(),
        "raw import must block rclone ciphertext filename"
    );
    let import_magic_err = rclone::import_raw_account_item(
        &paths,
        &cfg,
        "mega_backing_crypt",
        "report.pdf.bin",
        false,
    );
    assert!(
        import_magic_err.is_err(),
        "raw import must block RCLONE magic-header ciphertext and remove accidental copy"
    );
    assert!(!sync_dir.join("Imported_mega_backing_crypt/report.pdf.bin").exists());

    // 3. find_crypt_remote_wrapping_account detects mega1 inside union -> crypt
    let rclone_json = br#"{
        "mega1": {"type": "mega", "user": "a@example.com"},
        "clouds": {"type": "union", "upstreams": "mega1: mega2:"},
        "clouds_encrypted": {"type": "crypt", "remote": "clouds:", "password": "abc"}
    }"#;
    let parsed = rclone::parse_rclone_dump_json(rclone_json).unwrap();
    let wrapped = rclone::find_crypt_remote_wrapping_account(&parsed, "mega1");
    assert_eq!(wrapped.map(|r| r.name.as_str()), Some("clouds_encrypted"));
    assert!(rclone::find_crypt_remote_wrapping_account(&parsed, "unrelated_drive").is_none());

    // 4. Local ciphertext scanner & 1-click cleaner removes ONLY RCLONE\x00\x00 files
    let ok_file = sync_dir.join("readable.txt");
    let bad_dir = sync_dir.join(cipher_name);
    fs::create_dir_all(&bad_dir).unwrap();
    let bad_file = bad_dir.join("1a2b3c4d5e6f7g8h9i0j1k2l3m");
    fs::write(&ok_file, b"hello plaintext").unwrap();
    fs::write(&bad_file, b"RCLONE\x00\x00accidental-local-cipher").unwrap();

    let found = rclone::scan_local_rclone_ciphertext(&sync_dir, 100);
    assert_eq!(found.len(), 1);
    let removed = rclone::remove_local_ciphertext_files(&sync_dir).unwrap();
    assert_eq!(removed, 1);
    assert!(ok_file.is_file(), "plaintext file must remain untouched");
    assert!(!bad_file.exists(), "ciphertext file must be removed");
    assert!(!bad_dir.exists(), "empty ciphertext directory must be cleaned");
}

#[test]
fn test_automatic_cloud_to_local_hydration() {
    let tmp = TempDir::new().unwrap();

    // --- Scenario 1: Encrypted vault full + local empty -> plain run_sync auto-hydrates ---
    let cloud_root = tmp.path().join("cloud_vault_store");
    let sync_a = tmp.path().join("sync_a");
    let sync_b = tmp.path().join("sync_b");
    fs::create_dir_all(&cloud_root).unwrap();
    fs::create_dir_all(&sync_a).unwrap();
    fs::create_dir_all(&sync_b).unwrap();

    let paths_a = AppPaths::from_root(&tmp.path().join("dev_a"));
    let mut cfg_a = cryptbox::init_vault(
        &paths_a,
        sync_a.clone(),
        Some("auto-hydrate-pw-123456".to_string()),
        Some("auto-hydrate-salt-654321".to_string()),
    )
    .unwrap();
    cfg_a
        .add_account(CloudAccount {
            name: "cloud_store".to_string(),
            provider: AccountProvider::Local,
            enabled: true,
            remote_subdir: cloud_root.to_string_lossy().to_string(),
            options: BTreeMap::new(),
        })
        .unwrap();
    cfg_a.save(&paths_a).unwrap();

    fs::create_dir_all(sync_a.join("Projects")).unwrap();
    fs::write(sync_a.join("Projects/readme.md"), b"hello dropbox style").unwrap();
    fs::write(sync_a.join("welcome.txt"), b"decrypted automatically").unwrap();
    sync::run_sync(&paths_a, &cfg_a, SyncOptions::default()).unwrap();

    // Device B shares the exact same vault config & keys, with a completely EMPTY local folder.
    let paths_b = AppPaths::from_root(&tmp.path().join("dev_b"));
    let mut cfg_b = cfg_a.clone();
    cfg_b.sync_dir = sync_b.clone();
    cfg_b.needs_resync = false;
    cfg_b.save(&paths_b).unwrap();

    assert_eq!(sync::count_local_plaintext_files(&sync_b, 5), 0);
    // Plain run_sync (no pull button, no --resync) MUST automatically hydrate local files!
    sync::run_sync(&paths_b, &cfg_b, SyncOptions::default()).unwrap();
    assert_eq!(
        fs::read_to_string(sync_b.join("Projects/readme.md")).unwrap(),
        "hello dropbox style"
    );
    assert_eq!(
        fs::read_to_string(sync_b.join("welcome.txt")).unwrap(),
        "decrypted automatically"
    );
    assert_eq!(sync::count_local_plaintext_files(&sync_b, 5), 2);

    // --- Scenario 2: Accidental RCLONE\x00\x00 ciphertext + empty dummy vault + unadopted clouds_encrypted ---
    let sync_c = tmp.path().join("sync_c");
    let dummy_cloud = tmp.path().join("dummy_cloud");
    fs::create_dir_all(&sync_c).unwrap();
    fs::create_dir_all(&dummy_cloud).unwrap();
    let bad_cipher_file = sync_c.join("0q3v5k8p9m2n4b7c6d1f0a2e4g");
    fs::write(&bad_cipher_file, b"RCLONE\x00\x00accidental-ciphertext").unwrap();
    assert_eq!(sync::count_local_plaintext_files(&sync_c, 5), 0);

    let paths_c = AppPaths::from_root(&tmp.path().join("dev_c"));
    let mut cfg_c = cryptbox::init_vault(
        &paths_c,
        sync_c.clone(),
        Some("different-dummy-pw-99999".to_string()),
        Some("different-dummy-salt-999".to_string()),
    )
    .unwrap();
    cfg_c
        .add_account(CloudAccount {
            name: "empty_dummy".to_string(),
            provider: AccountProvider::Local,
            enabled: true,
            remote_subdir: dummy_cloud.to_string_lossy().to_string(),
            options: BTreeMap::new(),
        })
        .unwrap();
    cfg_c.save(&paths_c).unwrap();

    // Write a simulated system rclone.conf containing `clouds_encrypted` pointing at `cloud_root`.
    let sys_rclone_conf = tmp.path().join("system_rclone.conf");
    let sys_ini = format!(
        "[cloud_store]\ntype = local\n\n[clouds]\ntype = alias\nremote = cloud_store:{}\n\n[clouds_encrypted]\ntype = crypt\nremote = clouds:\npassword = {}\npassword2 = {}\n",
        cloud_root.display(),
        cfg_a.crypt_password_obscured,
        cfg_a.crypt_salt_obscured,
    );
    fs::write(&sys_rclone_conf, sys_ini).unwrap();

    let hydrated = sync::auto_hydrate_empty_local_with_system_conf(
        &paths_c,
        &mut cfg_c,
        Some(&sys_rclone_conf),
    )
    .unwrap();
    assert!(hydrated, "must auto-clean ciphertext, adopt clouds_encrypted, and hydrate");
    assert!(!bad_cipher_file.exists(), "accidental ciphertext must be removed");
    assert_eq!(
        fs::read_to_string(sync_c.join("Projects/readme.md")).unwrap(),
        "hello dropbox style"
    );
    assert_eq!(
        fs::read_to_string(sync_c.join("welcome.txt")).unwrap(),
        "decrypted automatically"
    );
    assert_eq!(cfg_c.crypt_password_obscured, cfg_a.crypt_password_obscured);
    // Subsequent bisync completes cleanly
    sync::run_sync(&paths_c, &cfg_c, SyncOptions::default()).unwrap();
    assert!(!AppConfig::load(&paths_c).unwrap().needs_resync);

    // --- Scenario 3: Plain cloud account (alias) with existing plain files while vault & local are empty ---
    let plain_cloud = tmp.path().join("plain_alias_cloud");
    let sync_d = tmp.path().join("sync_d");
    fs::create_dir_all(plain_cloud.join("Docs")).unwrap();
    fs::create_dir_all(&sync_d).unwrap();
    fs::write(plain_cloud.join("Docs/budget.csv"), b"item,cost\ncloud,0\n").unwrap();
    fs::write(plain_cloud.join("todo.txt"), b"buy milk").unwrap();

    let paths_d = AppPaths::from_root(&tmp.path().join("dev_d"));
    let mut cfg_d = cryptbox::init_vault(
        &paths_d,
        sync_d.clone(),
        Some("plain-auto-pw-123456".to_string()),
        Some("plain-auto-salt-654321".to_string()),
    )
    .unwrap();
    cfg_d
        .add_account(CloudAccount {
            name: "plain_alias".to_string(),
            provider: AccountProvider::Generic("alias".to_string()),
            enabled: true,
            remote_subdir: "cryptbox_vault".to_string(),
            options: BTreeMap::from([(
                "remote".to_string(),
                plain_cloud.to_string_lossy().to_string(),
            )]),
        })
        .unwrap();
    cfg_d.save(&paths_d).unwrap();

    // Default auto_import_plain_root == false must NOT auto-pull unencrypted root files.
    assert!(!cfg_d.auto_import_plain_root);
    let pulled_default = sync::auto_hydrate_empty_local_with_system_conf(
        &paths_d,
        &mut cfg_d,
        None,
    )
    .unwrap();
    assert!(!pulled_default, "default config must not auto-pull unencrypted root files");
    assert!(!sync_d.join("todo.txt").exists());

    // Opt-in auto_import_plain_root == true pulls and encrypts into vault
    cfg_d.auto_import_plain_root = true;
    cfg_d.save(&paths_d).unwrap();
    sync::run_sync(&paths_d, &cfg_d, SyncOptions::default()).unwrap();
    assert_eq!(
        fs::read_to_string(sync_d.join("Docs/budget.csv")).unwrap(),
        "item,cost\ncloud,0\n"
    );
    assert_eq!(fs::read_to_string(sync_d.join("todo.txt")).unwrap(), "buy milk");
    // Also verify they were encrypted into the vault subdir
    assert!(plain_cloud.join("cryptbox_vault").is_dir());
}

#[test]
fn test_rclone_version_parsing_and_binary_selection() {
    assert_eq!(
        rclone::parse_rclone_version_tuple("rclone v1.73.5\n- os/version: debian 13"),
        Some((1, 73, 5))
    );
    assert_eq!(
        rclone::parse_rclone_version_tuple("rclone v1.60.1-DEV\n- os/version: debian 13"),
        Some((1, 60, 1))
    );
    assert_eq!(
        rclone::parse_rclone_version_tuple("rclone v1.66.0"),
        Some((1, 66, 0))
    );
    assert_eq!(rclone::parse_rclone_version_tuple("not a version"), None);

    // Ensure rclone_bin() selects modern rclone rather than Debian's older v1.60.1-DEV
    let ver = rclone::detected_rclone_version();
    assert!(
        ver >= (1, 66, 0),
        "expected rclone >= 1.66.0 to be selected, got {ver:?} ({})",
        rclone::rclone_bin().display()
    );
}

#[test]
fn test_per_machine_selective_folder_sync_and_safe_local_cleanup() {
    let tmp = TempDir::new().unwrap();
    let cloud_root = tmp.path().join("cloud_sel");
    let sync_m1 = tmp.path().join("sync_m1");
    let sync_m2 = tmp.path().join("sync_m2");
    fs::create_dir_all(&cloud_root).unwrap();
    fs::create_dir_all(&sync_m1).unwrap();
    fs::create_dir_all(&sync_m2).unwrap();

    // Machine 2 creates folder1, folder1/folder3 (same-name nested!), folder2, and top-level folder3
    let paths_m2 = AppPaths::from_root(&tmp.path().join("dev_m2"));
    let mut cfg_m2 = cryptbox::init_vault(
        &paths_m2,
        sync_m2.clone(),
        Some("selective-pw-2026!!".to_string()),
        Some("selective-salt-2026".to_string()),
    )
    .unwrap();
    cfg_m2
        .add_account(CloudAccount {
            name: "cloud_sel".to_string(),
            provider: AccountProvider::Local,
            enabled: true,
            remote_subdir: cloud_root.to_string_lossy().to_string(),
            options: BTreeMap::new(),
        })
        .unwrap();
    cfg_m2.selective_excluded_folders = vec!["only_on_m2_excl".to_string()];
    cfg_m2.save(&paths_m2).unwrap();

    fs::create_dir_all(sync_m2.join("folder1/folder3")).unwrap();
    fs::create_dir_all(sync_m2.join("folder2")).unwrap();
    fs::create_dir_all(sync_m2.join("folder3")).unwrap();
    fs::write(sync_m2.join("folder1/a.txt"), b"m2-folder1-v1").unwrap();
    fs::write(sync_m2.join("folder1/folder3/nested.txt"), b"keep-nested-folder3").unwrap();
    fs::write(sync_m2.join("folder2/b.txt"), b"m2-folder2-v1").unwrap();
    fs::write(sync_m2.join("folder3/c.txt"), b"m2-folder3-v1").unwrap();
    sync::run_sync(&paths_m2, &cfg_m2, SyncOptions::default()).unwrap();

    // Machine 1 imports .cryptbox bundle — selective exclusions MUST NOT carry over across machines
    let bundle_bytes = bundle::export_bundle_bytes(&paths_m2, "sel-bundle-pw-2026").unwrap();
    let paths_m1 = AppPaths::from_root(&tmp.path().join("dev_m1"));
    let mut cfg_m1 = bundle::import_bundle_bytes(
        &bundle_bytes,
        "sel-bundle-pw-2026",
        &paths_m1,
        Some(sync_m1.clone()),
    )
    .unwrap();
    assert!(
        cfg_m1.selective_excluded_folders.is_empty(),
        "selective_excluded_folders must be strictly per-machine"
    );

    // Machine 1 chooses ONLY folder1 and folder2 (folder3 stays Cloud-Only)
    let r1 = sync::sync_only_folders(
        &paths_m1,
        &mut cfg_m1,
        &["folder1".to_string(), "folder2".to_string()],
        true,
    )
    .unwrap();
    assert_eq!(r1.excluded_folders, vec!["folder3".to_string()]);
    assert!(cfg_m1.is_folder_selectively_excluded("folder3"));
    assert!(!cfg_m1.is_folder_selectively_excluded("folder1/folder3"));
    assert!(cryptbox::daemon::is_excluded_path(
        &sync_m1,
        &sync_m1.join("folder3"),
        &cfg_m1.effective_exclude_patterns()
    ));
    assert!(cryptbox::daemon::is_excluded_path(
        &sync_m1,
        &sync_m1.join("folder3/c.txt"),
        &cfg_m1.effective_exclude_patterns()
    ));
    assert!(!cryptbox::daemon::is_excluded_path(
        &sync_m1,
        &sync_m1.join("folder1/folder3/nested.txt"),
        &cfg_m1.effective_exclude_patterns()
    ));

    sync::run_sync(&paths_m1, &cfg_m1, SyncOptions::default()).unwrap();
    assert_eq!(fs::read_to_string(sync_m1.join("folder1/a.txt")).unwrap(), "m2-folder1-v1");
    assert_eq!(
        fs::read_to_string(sync_m1.join("folder1/folder3/nested.txt")).unwrap(),
        "keep-nested-folder3"
    );
    assert_eq!(fs::read_to_string(sync_m1.join("folder2/b.txt")).unwrap(), "m2-folder2-v1");
    assert!(!sync_m1.join("folder3").exists(), "folder3 must stay cloud-only on Machine 1");

    // Both machines edit concurrently: folder1/a.txt syncs to M2, folder3/c.txt stays untouched on M2 & absent on M1
    fs::write(sync_m2.join("folder3/c.txt"), b"m2-folder3-v2").unwrap();
    fs::write(sync_m1.join("folder1/a.txt"), b"m1-folder1-v2").unwrap();
    sync::run_sync(&paths_m1, &AppConfig::load(&paths_m1).unwrap(), SyncOptions::default()).unwrap();
    sync::run_sync(&paths_m2, &AppConfig::load(&paths_m2).unwrap(), SyncOptions::default()).unwrap();
    assert_eq!(fs::read_to_string(sync_m2.join("folder1/a.txt")).unwrap(), "m1-folder1-v2");
    assert_eq!(fs::read_to_string(sync_m2.join("folder3/c.txt")).unwrap(), "m2-folder3-v2");
    assert!(!sync_m1.join("folder3").exists());

    // Safety guard: excluding an unsynced local-only folder MUST NOT delete its local files
    fs::create_dir_all(sync_m1.join("local_only")).unwrap();
    fs::write(sync_m1.join("local_only/draft.txt"), b"unsynced-draft").unwrap();
    let mut cfg_m1 = AppConfig::load(&paths_m1).unwrap();
    let r_unsynced = sync::set_folder_selective_sync(&paths_m1, &mut cfg_m1, "local_only", false, true).unwrap();
    assert_eq!(r_unsynced.kept_unsynced_local_folders, vec!["local_only".to_string()]);
    assert_eq!(
        fs::read_to_string(sync_m1.join("local_only/draft.txt")).unwrap(),
        "unsynced-draft"
    );

    // Excluding synced folder2 safely deletes local copy on M1 while keeping cloud & M2 intact
    let r_excl2 = sync::set_folder_selective_sync(&paths_m1, &mut cfg_m1, "folder2", false, true).unwrap();
    assert_eq!(r_excl2.removed_local_folders, vec!["folder2".to_string()]);
    assert!(!sync_m1.join("folder2").exists());
    sync::run_sync(&paths_m1, &cfg_m1, SyncOptions::default()).unwrap();
    sync::run_sync(&paths_m2, &AppConfig::load(&paths_m2).unwrap(), SyncOptions::default()).unwrap();
    assert_eq!(fs::read_to_string(sync_m2.join("folder2/b.txt")).unwrap(), "m2-folder2-v1");

    // Re-including folder3 downloads Machine 2's latest edit cleanly
    let mut cfg_m1 = AppConfig::load(&paths_m1).unwrap();
    sync::set_folder_selective_sync(&paths_m1, &mut cfg_m1, "folder3", true, false).unwrap();
    sync::run_sync(&paths_m1, &cfg_m1, SyncOptions::default()).unwrap();
    assert_eq!(fs::read_to_string(sync_m1.join("folder3/c.txt")).unwrap(), "m2-folder3-v2");
}

#[test]
fn test_security_stability_hardening_regression() {
    let tmp = TempDir::new().unwrap();

    // 1. Pure-Rust rclone obscure/reveal interoperates cleanly with real rclone binary
    for sample in [
        "",
        "short",
        "Tricky!@#$%^&*()_+-=[]{}|;':\",./<>?",
        "unicode-🔐-café-naïve-日本語",
        "multi-block-secret-0123456789abcdef-0123456789abcdef-0123456789abcdef-end!",
    ] {
        let rust_obs = rclone::obscure_password(None, sample).unwrap();
        let rust_rev = rclone::reveal_password(None, &rust_obs).unwrap();
        assert_eq!(rust_rev, sample);
        if !sample.is_empty() {
            let cli_rev = std::process::Command::new(rclone::rclone_bin())
                .args(["reveal", "--", &rust_obs])
                .output()
                .unwrap();
            assert!(cli_rev.status.success(), "rclone reveal failed for sample len {}", sample.len());
            assert_eq!(String::from_utf8_lossy(&cli_rev.stdout).trim_end_matches('\n'), sample);

            let cli_obs = std::process::Command::new(rclone::rclone_bin())
                .args(["obscure", "--", sample])
                .output()
                .unwrap();
            assert!(cli_obs.status.success());
            let cli_obs_str = String::from_utf8_lossy(&cli_obs.stdout).trim().to_string();
            assert_eq!(rclone::reveal_password(None, &cli_obs_str).unwrap(), sample);
        }
    }

    // 2. write_private_atomic sets 0o600 and leaves zero temp files
    let secret_file = tmp.path().join("atomic_secret.bin");
    cryptbox::write_private_atomic(&secret_file, b"top-secret-bytes").unwrap();
    assert_eq!(fs::read(&secret_file).unwrap(), b"top-secret-bytes");
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = fs::metadata(&secret_file).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o600, "write_private_atomic must produce 0o600");
    }
    let tmp_leftovers: Vec<_> = fs::read_dir(tmp.path())
        .unwrap()
        .flatten()
        .filter(|e| e.file_name().to_string_lossy().ends_with(".tmp"))
        .collect();
    assert!(tmp_leftovers.is_empty(), "leftover temp files found: {tmp_leftovers:?}");

    // 3. constant_time_eq + read_bounded_line
    assert!(cryptbox::constant_time_eq(b"abcdef", b"abcdef"));
    assert!(!cryptbox::constant_time_eq(b"abcdef", b"abcdeg"));
    assert!(!cryptbox::constant_time_eq(b"abc", b"abcd"));
    let mut ok_reader = std::io::Cursor::new(b"hello world\n".to_vec());
    assert_eq!(cryptbox::read_bounded_line(&mut ok_reader, 64).unwrap(), "hello world\n");
    let mut big_reader = std::io::Cursor::new(vec![b'A'; 128]);
    assert!(cryptbox::read_bounded_line(&mut big_reader, 32).is_err());

    // 4. Malformed legacy bundle nonce returns Err instead of panicking
    let bad_bundle = serde_json::json!({
        "version": 2,
        "kdf": "argon2id",
        "cipher": "aes-256-gcm",
        "salt_b64": "AAAAAAAAAAAAAAAAAAAAAA==",
        "nonce_b64": "AAAA",
        "ciphertext_b64": "AAAA"
    });
    let bad_paths = AppPaths::from_root(&tmp.path().join("bad_bundle_dev"));
    assert!(
        bundle::import_bundle_bytes(
            bad_bundle.to_string().as_bytes(),
            "password1234",
            &bad_paths,
            None,
        )
        .is_err()
    );

    // 5. LAN pairing clears per-machine selective_excluded_folders
    let p_host = AppPaths::from_root(&tmp.path().join("pair_host"));
    let host_dir = tmp.path().join("pair_host_sync");
    let mut cfg_host = cryptbox::init_vault(
        &p_host,
        host_dir,
        Some("pair-hardening-pw-12345".to_string()),
        Some("pair-hardening-salt-54321".to_string()),
    )
    .unwrap();
    cfg_host.selective_excluded_folders = vec!["Archive".to_string()];
    cfg_host.save(&p_host).unwrap();
    let srv = cryptbox::pairing::start_pairing_server(p_host.clone(), Some("127.0.0.1"), 30).unwrap();
    let p_guest = AppPaths::from_root(&tmp.path().join("pair_guest"));
    let cfg_guest = cryptbox::pairing::receive_pairing(
        &srv.info.addr,
        &srv.info.code,
        &p_guest,
        Some(tmp.path().join("pair_guest_sync")),
    )
    .unwrap();
    assert!(
        cfg_guest.selective_excluded_folders.is_empty(),
        "receive_pairing must clear selective_excluded_folders"
    );

    // 6. Symlink loop inside sync_dir must NOT overflow scan_conflicts or integrity manifest
    let sync_loop = tmp.path().join("loop_sync");
    fs::create_dir_all(sync_loop.join("sub")).unwrap();
    fs::write(sync_loop.join("sub/doc.txt"), b"safe-content").unwrap();
    #[cfg(unix)]
    {
        let _ = std::os::unix::fs::symlink(&sync_loop, sync_loop.join("sub/back_to_root"));
    }
    let loop_paths = AppPaths::from_root(&tmp.path().join("loop_dev"));
    let loop_cfg = cryptbox::init_vault(
        &loop_paths,
        sync_loop.clone(),
        Some("loop-test-pw-123456".to_string()),
        Some("loop-test-salt-654321".to_string()),
    )
    .unwrap();
    assert!(sync::scan_conflicts(&sync_loop).is_empty());
    assert_eq!(sync::count_local_plaintext_files(&sync_loop, 50), 1);
    let w1 = cryptbox::integrity::verify_and_update_manifest(&loop_paths, &loop_cfg).unwrap();
    assert!(w1.is_empty());
    // Second run reuses verified manifest digests incrementally without warnings
    let w2 = cryptbox::integrity::verify_and_update_manifest(&loop_paths, &loop_cfg).unwrap();
    assert!(w2.is_empty());
    let (tracked, w3) = cryptbox::integrity::verify_manifest_readonly(&loop_paths, &loop_cfg).unwrap();
    assert_eq!(tracked, 1);
    assert!(w3.is_empty());

    // 7. UTF-8 log rotation preserves valid UTF-8 and never wipes the log
    let log_paths = AppPaths::from_root(&tmp.path().join("log_dev"));
    log_paths.ensure_dirs().unwrap();
    let utf8_line = "café-🔒-sync-entry-0123456789abcdef-0123456789abcdef-0123456789abcdef\n";
    let huge_log = utf8_line.repeat(16_000);
    assert!(huge_log.len() > 1_024 * 1_024);
    fs::write(log_paths.sync_log(), huge_log.as_bytes()).unwrap();
    sync::append_log(&log_paths, "final-entry");
    let rotated = fs::read_to_string(log_paths.sync_log()).unwrap();
    assert!(rotated.contains("final-entry"));
    assert!(rotated.contains("café-🔒-sync-entry"), "UTF-8 log rotation must not wipe log");
    assert!(rotated.len() < 700_000);

    // 8. SyncStatus::update atomic read-modify-write across concurrent threads
    let st_paths = AppPaths::from_root(&tmp.path().join("status_dev"));
    st_paths.ensure_dirs().unwrap();
    let handles: Vec<_> = (0..8)
        .map(|_| {
            let p = st_paths.clone();
            std::thread::spawn(move || {
                for _ in 0..10 {
                    sync::SyncStatus::update(&p, |st| {
                        st.total_syncs += 1;
                    })
                    .unwrap();
                }
            })
        })
        .collect();
    for h in handles {
        h.join().unwrap();
    }
    assert_eq!(sync::SyncStatus::load(&st_paths).total_syncs, 80);
}

#[test]
fn test_lansync_binary_chunk_framing_and_legacy_fallback() {
    // 1. Exact 24-byte header + raw payload overhead (zero base64 inflation)
    let sample_payload = vec![0xA5u8; 4096];
    let encoded = cryptbox::lansync::encode_binary_chunk_frame(1_700_000_000, 10_000, true, &sample_payload);
    assert_eq!(
        encoded.len(),
        cryptbox::lansync::BIN_CHUNK_HEADER_LEN + sample_payload.len()
    );
    let (mt, total, eof, decoded) = cryptbox::lansync::decode_binary_chunk_frame(&encoded).unwrap();
    assert_eq!(mt, 1_700_000_000);
    assert_eq!(total, 10_000);
    assert!(eof);
    assert_eq!(decoded, sample_payload.as_slice());
    assert!(cryptbox::lansync::decode_binary_chunk_frame(&encoded[..10]).is_err());

    // 2. End-to-end encrypted P2P LAN Sync of a >1.5 MiB multi-chunk binary file
    let tmp = TempDir::new().unwrap();
    let paths_a = AppPaths::from_root(&tmp.path().join("lan_bin_a"));
    let paths_b = AppPaths::from_root(&tmp.path().join("lan_bin_b"));
    let dir_a = tmp.path().join("dir_a");
    let dir_b = tmp.path().join("dir_b");
    fs::create_dir_all(&dir_a).unwrap();
    fs::create_dir_all(&dir_b).unwrap();

    let mut cfg_a = cryptbox::init_vault(
        &paths_a,
        dir_a.clone(),
        Some("lan-bin-test-pw-123456".to_string()),
        Some("lan-bin-test-salt-654321".to_string()),
    )
    .unwrap();
    cfg_a.lan_sync_enabled = true;
    cfg_a.save(&paths_a).unwrap();

    let mut cfg_b = cfg_a.clone();
    cfg_b.sync_dir = dir_b.clone();
    cfg_b.save(&paths_b).unwrap();

    let big_data: Vec<u8> = (0..(1_600 * 1024))
        .map(|i| ((i * 31 + 17) & 0xFF) as u8)
        .collect();
    fs::write(dir_a.join("large_binary.bin"), &big_data).unwrap();

    let stop = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
    let (addr, handle) =
        cryptbox::lansync::start_lan_sync_server("127.0.0.1:0", cfg_a, stop.clone()).unwrap();
    let pulled = cryptbox::lansync::pull_from_lan_peer(&paths_b, &cfg_b, addr).unwrap();
    stop.store(true, std::sync::atomic::Ordering::SeqCst);
    let _ = handle.join();

    assert_eq!(pulled, 1);
    assert_eq!(fs::read(dir_b.join("large_binary.bin")).unwrap(), big_data);
}

#[test]
fn test_doctor_diagnostics_report_and_permissions() {
    let tmp = TempDir::new().unwrap();
    let paths = AppPaths::from_root(&tmp.path().join("doctor_dev"));
    let sync_dir = tmp.path().join("doctor_sync");
    let _cfg = cryptbox::init_vault(
        &paths,
        sync_dir,
        Some("doctor-test-pw-123456".to_string()),
        Some("doctor-test-salt-654321".to_string()),
    )
    .unwrap();

    let report = cryptbox::doctor::run_doctor(&paths);
    assert_eq!(
        report.fail_count,
        0,
        "fresh initialized vault should have 0 failures:\n{}",
        cryptbox::doctor::format_report_text(&report)
    );
    let json = serde_json::to_string(&report).unwrap();
    assert!(json.contains("rclone_binary"));
    assert!(json.contains("secret_permissions"));
    assert!(cryptbox::doctor::format_report_text(&report).contains("Summary:"));

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(paths.config_toml(), fs::Permissions::from_mode(0o644)).unwrap();
        let bad = cryptbox::doctor::run_doctor(&paths);
        let perm_chk = bad
            .checks
            .iter()
            .find(|c| c.id == "secret_permissions")
            .unwrap();
        assert_eq!(perm_chk.severity, cryptbox::doctor::CheckSeverity::Fail);
    }
}

#[test]
fn test_daemon_reload_config_refreshes_lan_listeners_and_sd_notify() {
    let tmp = TempDir::new().unwrap();

    // 1. Verify pure-Rust sd_notify delivers real Unix datagrams
    #[cfg(unix)]
    {
        use std::os::unix::net::UnixDatagram;
        let notify_sock_path = tmp.path().join("notify.sock");
        let recv_sock = UnixDatagram::bind(&notify_sock_path).unwrap();
        recv_sock
            .set_read_timeout(Some(std::time::Duration::from_secs(2)))
            .unwrap();
        assert!(cryptbox::daemon::send_sd_notify_to(
            notify_sock_path.to_str().unwrap(),
            "READY=1"
        ));
        let mut buf = [0u8; 64];
        let n = recv_sock.recv(&mut buf).unwrap();
        assert_eq!(&buf[..n], b"READY=1");
        assert!(cryptbox::daemon::send_sd_notify_to(
            notify_sock_path.to_str().unwrap(),
            "WATCHDOG=1"
        ));
        let n2 = recv_sock.recv(&mut buf).unwrap();
        assert_eq!(&buf[..n2], b"WATCHDOG=1");
    }

    // 2. Pick two free ephemeral ports for LAN sync listener rebind verification
    let free_port = || {
        let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        l.local_addr().unwrap().port()
    };
    let port_a = free_port();
    let mut port_b = free_port();
    while port_b == port_a {
        port_b = free_port();
    }
    let push_port = free_port();

    let paths = AppPaths::from_root(&tmp.path().join("reload_dev"));
    let sync_dir = tmp.path().join("reload_sync");
    let mut cfg = cryptbox::init_vault(
        &paths,
        sync_dir,
        Some("reload-test-pw-123456".to_string()),
        Some("reload-test-salt-654321".to_string()),
    )
    .unwrap();
    cfg.lan_push_enabled = true;
    cfg.lan_push_port = push_port;
    cfg.lan_sync_enabled = true;
    cfg.lan_sync_port = port_a;
    cfg.save(&paths).unwrap();

    let d_paths = paths.clone();
    let daemon_thread = std::thread::spawn(move || {
        let _ = cryptbox::daemon::run_daemon(d_paths);
    });

    // Wait for daemon IPC & port A listener
    let mut up = false;
    for _ in 0..30 {
        if cryptbox::ipc::is_daemon_running(&paths)
            && std::net::TcpStream::connect(("127.0.0.1", port_a)).is_ok()
        {
            up = true;
            break;
        }
        std::thread::sleep(std::time::Duration::from_millis(100));
    }
    assert!(up, "daemon failed to bind initial LAN sync port {port_a}");

    // Switch LAN sync port to port B and issue ReloadConfig
    cfg.lan_sync_port = port_b;
    cfg.save(&paths).unwrap();
    let resp = cryptbox::ipc::send_request(&paths, &cryptbox::ipc::IpcRequest::ReloadConfig).unwrap();
    assert!(matches!(resp, cryptbox::ipc::IpcResponse::Ok { .. }));

    let mut rebound = false;
    for _ in 0..25 {
        if std::net::TcpStream::connect(("127.0.0.1", port_b)).is_ok() {
            rebound = true;
            break;
        }
        std::thread::sleep(std::time::Duration::from_millis(100));
    }
    assert!(rebound, "ReloadConfig did not rebind LAN sync server to port {port_b}");
    assert!(
        std::net::TcpStream::connect_timeout(
            &std::net::SocketAddr::from(([127, 0, 0, 1], port_a)),
            std::time::Duration::from_millis(250),
        )
        .is_err(),
        "old LAN sync port {port_a} should be closed after ReloadConfig"
    );

    let _ = cryptbox::ipc::send_request(&paths, &cryptbox::ipc::IpcRequest::Shutdown);
    let _ = daemon_thread.join();
}

#[test]
fn test_builtin_wan_push_relay_server_e2e() {
    use std::io::{Read, Write};
    use std::net::TcpStream;
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::sync::Arc;

    let mut server = cryptbox::push::start_relay_server("127.0.0.1:0").unwrap();
    let addr = server.addr;
    let base_url = format!("http://{addr}");

    // 1. /health returns 200 OK JSON
    let mut s = TcpStream::connect(addr).unwrap();
    s.write_all(b"GET /health HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n")
        .unwrap();
    let mut resp = String::new();
    s.read_to_string(&mut resp).unwrap();
    assert!(resp.starts_with("HTTP/1.1 200 OK"));
    assert!(resp.contains("\"service\":\"cryptbox-relay\""));

    // 2. Reject invalid topic, oversized body (>2048 -> 413), and stale timestamp (>60s -> 400)
    let mut s_bad = TcpStream::connect(addr).unwrap();
    s_bad
        .write_all(
            b"POST /bad!topic HTTP/1.1\r\nHost: localhost\r\nContent-Length: 2\r\nConnection: close\r\n\r\n{}",
        )
        .unwrap();
    let mut bad_resp = String::new();
    let _ = s_bad.read_to_string(&mut bad_resp);
    assert!(bad_resp.starts_with("HTTP/1.1 400 Bad Request"));

    let mut s_big = TcpStream::connect(addr).unwrap();
    s_big
        .write_all(
            b"POST /cb-validtopic123 HTTP/1.1\r\nHost: localhost\r\nContent-Length: 4096\r\nConnection: close\r\n\r\n",
        )
        .unwrap();
    let mut big_resp = String::new();
    s_big.read_to_string(&mut big_resp).unwrap();
    assert!(big_resp.starts_with("HTTP/1.1 413 Payload Too Large"));

    let stale_pkt = cryptbox::push::sign_packet_at(
        "vid12345",
        &[7u8; 32],
        "senderA",
        chrono::Utc::now().timestamp() - 120,
    );
    let stale_body = serde_json::to_string(&stale_pkt).unwrap();
    let mut s_stale = TcpStream::connect(addr).unwrap();
    s_stale
        .write_all(
            format!(
                "POST /cb-validtopic123 HTTP/1.1\r\nHost: localhost\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{stale_body}",
                stale_body.len()
            )
            .as_bytes(),
        )
        .unwrap();
    let mut stale_resp = String::new();
    s_stale.read_to_string(&mut stale_resp).unwrap();
    assert!(stale_resp.starts_with("HTTP/1.1 400 Bad Request"));

    // 3. End-to-end verified wakeup delivery between Device A and Device B
    let tmp = TempDir::new().unwrap();
    let pa = AppPaths::from_root(&tmp.path().join("relay_a"));
    let sync_a = tmp.path().join("sync_a");
    fs::create_dir_all(&sync_a).unwrap();
    let mut cfg = cryptbox::init_vault(
        &pa,
        sync_a,
        Some("relay-test-pw-123456".to_string()),
        Some("relay-test-salt-654321".to_string()),
    )
    .unwrap();
    cfg.push_relay_url = base_url;

    let stop = Arc::new(AtomicBool::new(false));
    let woken = Arc::new(AtomicBool::new(false));
    let woken_c = woken.clone();
    let sub = cryptbox::push::start_relay_listener(
        cfg.clone(),
        "device-b".to_string(),
        stop.clone(),
        move || {
            woken_c.store(true, Ordering::SeqCst);
        },
    )
    .unwrap();

    // Give curl subscriber time to attach (Windows curl.exe startup can exceed 350ms)
    let mut received = false;
    for attempt in 0..60 {
        if attempt == 3 {
            cryptbox::push::publish_relay_ping(&cfg, "device-a").unwrap();
        } else if attempt > 3 && attempt % 5 == 0 {
            let _ = cryptbox::push::publish_relay_ping(&cfg, "device-a");
        }
        if woken.load(Ordering::SeqCst) {
            received = true;
            break;
        }
        std::thread::sleep(std::time::Duration::from_millis(100));
    }
    stop.store(true, Ordering::SeqCst);
    let _ = sub.join();
    server.stop();
    assert!(received, "Device B did not receive verified wakeup from built-in relay server");
}

#[test]
fn test_nautilus_selective_filters_and_gui_intent_file() {
    let py_status = std::process::Command::new("python3")
        .args(["-m", "py_compile", "packaging/cryptbox_nautilus.py"])
        .status()
        .unwrap();
    assert!(py_status.success(), "cryptbox_nautilus.py must compile cleanly");

    let tmp = TempDir::new().unwrap();
    let paths = AppPaths::from_root(&tmp.path().join("intent_prof"));
    let intent = cryptbox::gui::GuiIntent {
        share: Some(std::path::PathBuf::from("/tmp/example/report.pdf")),
        versions: Some(std::path::PathBuf::from("/tmp/example/notes.md")),
    };
    cryptbox::gui::write_gui_intent(&paths, &intent).unwrap();
    let intent_path = paths.runtime_dir.join("gui_intent.json");
    assert!(intent_path.is_file());
    let loaded: cryptbox::gui::GuiIntent =
        serde_json::from_slice(&fs::read(&intent_path).unwrap()).unwrap();
    assert_eq!(loaded.share, intent.share);
    assert_eq!(loaded.versions, intent.versions);

    // Confirm selective exclude writes `- /<folder>/**` format read by Nautilus extension
    let mut cfg = AppConfig::new_default(
        tmp.path().join("sync"),
        "obs_pw".to_string(),
        "obs_salt".to_string(),
    );
    cfg.selective_excluded_folders = vec!["Archive/2024".to_string()];
    cfg.write_filter_file(&paths).unwrap();
    let filters = fs::read_to_string(paths.filter_file()).unwrap();
    assert!(filters.contains("- /Archive/2024/**"));
}

#[test]
fn test_manifest_noop_does_not_bump_sequence_or_false_rollback() {
    let tmp = TempDir::new().unwrap();
    let paths = AppPaths::from_root(&tmp.path().join("prof"));
    let sync_dir = tmp.path().join("sync");
    let cloud_dir = tmp.path().join("cloud");
    fs::create_dir_all(&sync_dir).unwrap();
    fs::create_dir_all(&cloud_dir).unwrap();

    let mut cfg = cryptbox::init_vault(
        &paths,
        sync_dir.clone(),
        Some("manifest-noop-pw-12345".to_string()),
        Some("manifest-noop-salt-54321".to_string()),
    )
    .unwrap();
    cfg.add_account(CloudAccount {
        name: "local_cloud".to_string(),
        provider: AccountProvider::Local,
        enabled: true,
        remote_subdir: cloud_dir.to_string_lossy().to_string(),
        options: BTreeMap::new(),
    })
    .unwrap();
    cfg.save(&paths).unwrap();
    cryptbox::rclone::write_rclone_config(&paths, &cfg).unwrap();

    fs::write(sync_dir.join("hello.txt"), b"v1").unwrap();
    let w1 = cryptbox::integrity::verify_and_update_manifest(&paths, &cfg).unwrap();
    assert!(w1.is_empty(), "unexpected initial warnings: {w1:?}");
    let mp = cryptbox::integrity::manifest_path(&paths);
    let m1: cryptbox::integrity::SignedManifest =
        serde_json::from_slice(&fs::read(&mp).unwrap()).unwrap();
    assert_eq!(m1.sequence, 1);

    // Unchanged entries must not bump sequence or trigger rollback warnings
    for _ in 0..2 {
        let wn = cryptbox::integrity::verify_and_update_manifest(&paths, &cfg).unwrap();
        assert!(wn.is_empty(), "unexpected noop warnings: {wn:?}");
        let mn: cryptbox::integrity::SignedManifest =
            serde_json::from_slice(&fs::read(&mp).unwrap()).unwrap();
        assert_eq!(mn.sequence, 1);
    }

    // Modifying a file bumps sequence to 2
    fs::write(sync_dir.join("hello.txt"), b"v2-updated").unwrap();
    let w2 = cryptbox::integrity::verify_and_update_manifest(&paths, &cfg).unwrap();
    assert!(w2.is_empty(), "unexpected update warnings: {w2:?}");
    let m2: cryptbox::integrity::SignedManifest =
        serde_json::from_slice(&fs::read(&mp).unwrap()).unwrap();
    assert_eq!(m2.sequence, 2);
}

#[test]
fn test_auto_hydrate_does_not_overwrite_configured_accounts() {
    let tmp = TempDir::new().unwrap();

    // Create an unrelated non-empty encrypted remote in a simulated system rclone.conf
    let other_cloud = tmp.path().join("other_cloud");
    let other_sync = tmp.path().join("other_sync");
    fs::create_dir_all(&other_cloud).unwrap();
    fs::create_dir_all(&other_sync).unwrap();
    let other_paths = AppPaths::from_root(&tmp.path().join("other_prof"));
    let mut other_cfg = cryptbox::init_vault(
        &other_paths,
        other_sync.clone(),
        Some("other-remote-pw-123456".to_string()),
        Some("other-remote-salt-654321".to_string()),
    )
    .unwrap();
    other_cfg
        .add_account(CloudAccount {
            name: "other_store".to_string(),
            provider: AccountProvider::Local,
            enabled: true,
            remote_subdir: other_cloud.to_string_lossy().to_string(),
            options: BTreeMap::new(),
        })
        .unwrap();
    other_cfg.save(&other_paths).unwrap();
    fs::write(other_sync.join("secret.txt"), b"unrelated remote").unwrap();
    sync::run_sync(&other_paths, &other_cfg, SyncOptions::default()).unwrap();

    let sys_rclone_conf = tmp.path().join("sys_rclone.conf");
    let sys_ini = format!(
        "[other_store]\ntype = local\n\n[other_crypt]\ntype = crypt\nremote = other_store:{}\npassword = {}\npassword2 = {}\n",
        other_cloud.display(),
        other_cfg.crypt_password_obscured,
        other_cfg.crypt_salt_obscured,
    );
    fs::write(&sys_rclone_conf, sys_ini).unwrap();

    // User already has an enabled account configured, with an empty sync_dir and no accidental ciphertext
    let my_paths = AppPaths::from_root(&tmp.path().join("my_prof"));
    let my_sync = tmp.path().join("my_sync");
    let my_cloud = tmp.path().join("my_cloud");
    fs::create_dir_all(&my_sync).unwrap();
    fs::create_dir_all(&my_cloud).unwrap();
    let mut my_cfg = cryptbox::init_vault(
        &my_paths,
        my_sync,
        Some("my-vault-pw-123456".to_string()),
        Some("my-vault-salt-654321".to_string()),
    )
    .unwrap();
    my_cfg
        .add_account(CloudAccount {
            name: "my_primary".to_string(),
            provider: AccountProvider::Local,
            enabled: true,
            remote_subdir: my_cloud.to_string_lossy().to_string(),
            options: BTreeMap::new(),
        })
        .unwrap();
    my_cfg.save(&my_paths).unwrap();

    let hydrated = sync::auto_hydrate_empty_local_with_system_conf(
        &my_paths,
        &mut my_cfg,
        Some(&sys_rclone_conf),
    )
    .unwrap();
    assert!(!hydrated);
    assert_eq!(my_cfg.accounts.len(), 1);
    assert_eq!(my_cfg.accounts[0].name, "my_primary");
}

#[test]
fn test_auto_mirror_all_by_default_and_space_guard() {
    let tmp = TempDir::new().unwrap();
    let paths = AppPaths::from_root(&tmp.path().join("prof"));
    let sync_dir = tmp.path().join("sync");
    let acc1_dir = tmp.path().join("acc1");
    let acc2_dir = tmp.path().join("acc2");
    fs::create_dir_all(sync_dir.join("Docs")).unwrap();
    fs::create_dir_all(sync_dir.join("Excluded")).unwrap();
    fs::create_dir_all(&acc1_dir).unwrap();
    fs::create_dir_all(&acc2_dir).unwrap();
    fs::write(sync_dir.join("Docs/report.txt"), b"important report").unwrap();
    fs::write(sync_dir.join("Excluded/temp.bin"), b"skip me").unwrap();

    let mut cfg = cryptbox::init_vault(
        &paths,
        sync_dir.clone(),
        Some("auto-mirror-pw-12345".to_string()),
        Some("auto-mirror-salt-54321".to_string()),
    )
    .unwrap();
    assert!(cfg.auto_mirror_all, "auto_mirror_all must default to true");
    cfg.add_account(CloudAccount {
        name: "acc1".to_string(),
        provider: AccountProvider::Local,
        enabled: true,
        remote_subdir: acc1_dir.to_string_lossy().to_string(),
        options: BTreeMap::new(),
    })
    .unwrap();
    cfg.add_account(CloudAccount {
        name: "acc2".to_string(),
        provider: AccountProvider::Local,
        enabled: true,
        remote_subdir: acc2_dir.to_string_lossy().to_string(),
        options: BTreeMap::new(),
    })
    .unwrap();
    cfg.mirror_excluded_folders = vec!["Excluded".to_string()];
    cfg.save(&paths).unwrap();

    assert!(cfg.is_folder_mirrored("Docs"));
    assert!(!cfg.is_folder_mirrored("Excluded"));

    sync::run_sync(&paths, &cfg, SyncOptions::default()).unwrap();

    // Docs must be mirrored to both accounts' cryptbox_mirrors, Excluded must not.
    let m1_docs = acc1_dir.join("cryptbox_mirrors");
    let m2_docs = acc2_dir.join("cryptbox_mirrors");
    assert!(m1_docs.is_dir(), "acc1 must have cryptbox_mirrors");
    assert!(m2_docs.is_dir(), "acc2 must have cryptbox_mirrors");
    // Only 1 mirrored top-level encrypted directory (Docs), not 2 (Excluded).
    let count1 = fs::read_dir(&m1_docs).unwrap().count();
    let count2 = fs::read_dir(&m2_docs).unwrap().count();
    assert_eq!(count1, 1);
    assert_eq!(count2, 1);

    // Space guard: if acc2 has only 100 bytes free (< 10% of 10 MB), auto-mirror must skip.
    let low_quota = cryptbox::rclone::PoolQuota {
        accounts: vec![
            cryptbox::rclone::AccountQuota {
                name: "acc1".to_string(),
                provider: "Local".to_string(),
                enabled: true,
                total_bytes: Some(10_000_000),
                used_bytes: Some(1_000_000),
                free_bytes: Some(9_000_000),
                error: None,
                quota_unsupported: false,
            },
            cryptbox::rclone::AccountQuota {
                name: "acc2".to_string(),
                provider: "Local".to_string(),
                enabled: true,
                total_bytes: Some(10_000_000),
                used_bytes: Some(9_999_900),
                free_bytes: Some(100),
                error: None,
                quota_unsupported: false,
            },
        ],
        total_bytes: 20_000_000,
        used_bytes: 10_999_900,
        free_bytes: 9_000_100,
        known_count: 2,
    };
    fs::write(
        paths.quota_cache_json(),
        serde_json::to_string(&low_quota).unwrap(),
    )
    .unwrap();
    let mirrored = sync::sync_critical_mirrors(&paths, &cfg).unwrap();
    assert_eq!(mirrored, 0, "auto 2x Mirror must skip when replica space is low");
}

#[test]
fn test_smart_virtual_remote_detection_and_preferred_merged_crypt() {
    let tmp = TempDir::new().unwrap();
    let conf = tmp.path().join("rclone.conf");
    let ini = "\
[acc_a]
type = local

[acc_b]
type = local

[acc_c]
type = local

[single_crypt]
type = crypt
remote = acc_a:crypt

[clouds]
type = union
upstreams = acc_a: acc_b: acc_c:

[clouds_encrypted]
type = crypt
remote = clouds:
";
    fs::write(&conf, ini).unwrap();

    let cryptbox::rclone::SystemRcloneScan::Found { remotes } =
        cryptbox::rclone::discover_rclone_remotes_at_path(&conf, false, None).unwrap()
    else {
        panic!("expected SystemRcloneScan::Found");
    };

    let clouds_enc = remotes.iter().find(|r| r.name == "clouds_encrypted").unwrap();
    let summary = cryptbox::rclone::describe_virtual_remote(&remotes, clouds_enc).unwrap();
    assert!(summary.is_merged_pool);
    assert_eq!(summary.union_name.as_deref(), Some("clouds"));
    assert_eq!(summary.backing_accounts, vec!["acc_a", "acc_b", "acc_c"]);
    assert!(summary.format_detail().contains("Merges 3 accounts via 'clouds'"));

    let preferred = cryptbox::rclone::preferred_crypt_remote(&remotes, |_| true).unwrap();
    assert_eq!(preferred.name, "clouds_encrypted");
}

#[test]
fn test_photos_scans_photo_video_and_vault_root_folders() {
    let tmp = TempDir::new().unwrap();
    let sync_dir = tmp.path().join("CryptBox");
    fs::create_dir_all(sync_dir.join("Photos")).unwrap();
    fs::create_dir_all(sync_dir.join("Photo")).unwrap();
    fs::create_dir_all(sync_dir.join("Video")).unwrap();
    fs::create_dir_all(sync_dir.join("Trips")).unwrap();

    fs::write(sync_dir.join("Photos/a.jpg"), b"jpg-a").unwrap();
    fs::write(sync_dir.join("Photo/b.jpg"), b"jpg-b").unwrap();
    fs::write(sync_dir.join("Video/c.mp4"), b"mp4-c").unwrap();
    fs::write(sync_dir.join("Trips/d.png"), b"png-d").unwrap();

    let items = cryptbox::photos::scan_vault_photos(&sync_dir);
    assert_eq!(items.len(), 4, "expected all 4 vault media files without duplicates");
}

#[test]
fn test_adaptive_poll_duplicates_archive_only_inotify_and_rebalance() {
    // 1. Adaptive idle polling backoff
    assert_eq!(cryptbox::daemon::compute_adaptive_poll_secs(30, 0), 30);
    assert_eq!(cryptbox::daemon::compute_adaptive_poll_secs(30, 1), 60);
    assert_eq!(cryptbox::daemon::compute_adaptive_poll_secs(30, 2), 120);
    assert_eq!(cryptbox::daemon::compute_adaptive_poll_secs(30, 5), 480);
    assert_eq!(cryptbox::daemon::compute_adaptive_poll_secs(100, 5), 1500);

    let tmp = TempDir::new().unwrap();
    let paths = AppPaths::from_root(tmp.path());
    let sync_dir = tmp.path().join("CryptBox");
    let pool_dir = tmp.path().join("cloud_local_a");
    fs::create_dir_all(&pool_dir).unwrap();

    let init = cryptbox::init_vault_with_options(
        &paths,
        VaultInitOptions {
            sync_dir: sync_dir.clone(),
            crypt_password: Some("test-pass-12345".into()),
            crypt_salt: Some("test-salt-12345".into()),
            filename_encryption: "standard".into(),
            filename_encoding: "base32".into(),
            directory_name_encryption: true,
        },
    )
    .unwrap();
    let mut cfg = init.config;

    // 2. Rate-limit guard
    assert_eq!(cryptbox::sync::recommended_tpslimit(&cfg), None);
    cfg.accounts.push(CloudAccount {
        name: "onedrive_test".into(),
        provider: AccountProvider::Generic("onedrive".into()),
        enabled: true,
        options: Default::default(),
        remote_subdir: "vault".into(),
    });
    assert_eq!(cryptbox::sync::recommended_tpslimit(&cfg), Some("4"));
    cfg.accounts.clear();

    // Replace with a local backend for offline rclone tests
    cfg.accounts.push(CloudAccount {
        name: "local1".into(),
        provider: AccountProvider::Local,
        enabled: true,
        options: [(
            "path".to_string(),
            pool_dir.to_string_lossy().to_string(),
        )]
        .into_iter()
        .collect(),
        remote_subdir: "vault".into(),
    });
    cfg.archive_only_folders = vec!["ColdArchive".into()];
    cfg.save(&paths).unwrap();
    cryptbox::rclone::write_rclone_config(&paths, &cfg).unwrap();
    cfg.write_filter_file(&paths).unwrap();

    let filter_txt = fs::read_to_string(paths.filter_file()).unwrap();
    assert!(
        filter_txt.contains("- /ColdArchive/**"),
        "archive-only folder must be excluded from bisync filter: {filter_txt}"
    );

    // 3. One-way archival copy + dry-run preview
    fs::create_dir_all(sync_dir.join("ColdArchive")).unwrap();
    fs::write(sync_dir.join("ColdArchive/keep.txt"), b"archive-payload").unwrap();
    if rclone::rclone_command(Some(&paths))
        .arg("version")
        .output()
        .is_ok_and(|o| o.status.success())
    {
        let copied = cryptbox::sync::sync_archive_only_folders(&paths, &cfg).unwrap();
        assert_eq!(copied, 1);
        let preview = cryptbox::sync::preview_sync_changes(&paths, &cfg).unwrap();
        let _ = preview.raw_summary;
    }

    // 4. Instant local duplicate finder
    let payload = b"identical-content-block-1234567890";
    fs::create_dir_all(sync_dir.join("sub")).unwrap();
    fs::write(sync_dir.join("a.bin"), payload).unwrap();
    fs::write(sync_dir.join("sub/b.bin"), payload).unwrap();
    fs::write(sync_dir.join("c.bin"), b"unique-content").unwrap();

    let dups = cryptbox::integrity::find_duplicate_files_in_dir(&sync_dir).unwrap();
    assert_eq!(dups.len(), 1);
    assert_eq!(dups[0].paths, vec!["a.bin".to_string(), "sub/b.bin".to_string()]);
    assert_eq!(dups[0].wasted_bytes, payload.len() as u64);

    // 5. Doctor includes Linux inotify watch-limit check
    let report = cryptbox::doctor::run_doctor(&paths);
    assert!(
        report.checks.iter().any(|c| c.id == "inotify_watches"),
        "expected inotify_watches check in doctor report"
    );

    // 6. Pool rebalancing returns cleanly
    let rebal = cryptbox::rclone::rebalance_pool(&paths, &cfg, 85.0, 10).unwrap();
    assert_eq!(rebal.moved_files, 0);
}

#[test]
fn test_stale_bisync_lock_pruning_and_clean_json_error() {
    let tmp = TempDir::new().unwrap();
    let paths = AppPaths::from_root(tmp.path());
    paths.ensure_dirs().unwrap();
    fs::create_dir_all(paths.bisync_workdir()).unwrap();

    let lck = paths.bisync_workdir().join("home_test..cryptbox_vault_.lck");
    fs::write(
        &lck,
        r#"{"Session":"/tmp/test","PID":"99999999","TimeRenewed":"2026-12-30T09:00:00Z"}"#,
    )
    .unwrap();
    assert!(lck.exists());

    let pruned = sync::prune_stale_bisync_locks(&paths);
    assert_eq!(pruned, 1);
    assert!(!lck.exists(), "dead-PID .lck file should be pruned");

    let raw_json = r#"{"time":"2026-12-30T09:24:16+01:00","level":"notice","msg":"Failed to bisync: \u001b[31mprior lock file found\u001b[0m"}"#;
    let cleaned = sync::format_rclone_error_line(raw_json);
    assert_eq!(cleaned, "Failed to bisync: prior lock file found");
}

#[test]
fn test_one_way_archive_preserves_cloud_copy_after_local_delete() {
    let tmp = TempDir::new().unwrap();
    let paths = AppPaths::from_root(tmp.path());
    let sync_dir = tmp.path().join("vault");
    let pool_a = tmp.path().join("pool_a");
    fs::create_dir_all(&pool_a).unwrap();

    let init = cryptbox::init_vault_with_options(
        &paths,
        VaultInitOptions {
            sync_dir: sync_dir.clone(),
            crypt_password: Some("ArchivePass123456!".into()),
            crypt_salt: Some("ArchiveSalt123456!".into()),
            filename_encryption: "standard".into(),
            filename_encoding: "base32".into(),
            directory_name_encryption: true,
        },
    )
    .unwrap();
    let mut cfg = init.config;
    cfg.add_account(CloudAccount {
        name: "local_a".into(),
        provider: AccountProvider::Local,
        enabled: true,
        remote_subdir: "vault".into(),
        options: [("path".to_string(), pool_a.to_string_lossy().to_string())]
            .into_iter()
            .collect(),
    })
    .unwrap();
    cfg.archive_only_folders = vec!["ColdArchive".into()];
    cfg.save(&paths).unwrap();
    rclone::write_rclone_config(&paths, &cfg).unwrap();

    fs::create_dir_all(sync_dir.join("ColdArchive")).unwrap();
    fs::create_dir_all(sync_dir.join("Regular")).unwrap();
    fs::write(sync_dir.join("ColdArchive/keep.txt"), b"must-stay-in-cloud").unwrap();
    fs::write(sync_dir.join("Regular/hello.txt"), b"hello").unwrap();

    sync::run_sync(
        &paths,
        &cfg,
        SyncOptions {
            force_resync: true,
            ..Default::default()
        },
    )
    .unwrap();

    let cloud_before = rclone::list_cloud_vault_dir(&paths, &cfg, "ColdArchive").unwrap();
    assert!(
        cloud_before.iter().any(|e| e.name == "keep.txt"),
        "archived file must be uploaded to cloud"
    );

    // Delete locally and re-sync: cloud copy in ColdArchive must remain intact
    fs::remove_file(sync_dir.join("ColdArchive/keep.txt")).unwrap();
    sync::run_sync(&paths, &cfg, SyncOptions::default()).unwrap();

    let cloud_after = rclone::list_cloud_vault_dir(&paths, &cfg, "ColdArchive").unwrap();
    assert!(
        cloud_after.iter().any(|e| e.name == "keep.txt"),
        "one-way archive must preserve cloud file after local deletion"
    );
}

#[test]
fn test_noop_sync_skips_redundant_2x_mirror_and_tracks_timestamp() {
    let tmp = TempDir::new().unwrap();
    let paths = AppPaths::from_root(tmp.path());
    let sync_dir = tmp.path().join("vault");
    let pool_a = tmp.path().join("pool_a");
    let pool_b = tmp.path().join("pool_b");
    fs::create_dir_all(&pool_a).unwrap();
    fs::create_dir_all(&pool_b).unwrap();

    let init = cryptbox::init_vault_with_options(
        &paths,
        VaultInitOptions {
            sync_dir: sync_dir.clone(),
            crypt_password: Some("MirrorSkipPass123!".into()),
            crypt_salt: Some("MirrorSkipSalt123!".into()),
            filename_encryption: "standard".into(),
            filename_encoding: "base32".into(),
            directory_name_encryption: true,
        },
    )
    .unwrap();
    let mut cfg = init.config;
    for (name, dir) in [("local_a", &pool_a), ("local_b", &pool_b)] {
        cfg.add_account(CloudAccount {
            name: name.into(),
            provider: AccountProvider::Local,
            enabled: true,
            remote_subdir: "vault".into(),
            options: [("path".to_string(), dir.to_string_lossy().to_string())]
                .into_iter()
                .collect(),
        })
        .unwrap();
    }
    cfg.save(&paths).unwrap();
    rclone::write_rclone_config(&paths, &cfg).unwrap();

    fs::create_dir_all(sync_dir.join("CriticalDocs")).unwrap();
    fs::write(sync_dir.join("CriticalDocs/secret.txt"), b"mirrored").unwrap();

    sync::run_sync(
        &paths,
        &cfg,
        SyncOptions {
            force_resync: true,
            ..Default::default()
        },
    )
    .unwrap();
    let st1 = sync::SyncStatus::load(&paths);
    let first_mirror_ts = st1
        .last_mirror_sync_at
        .expect("initial resync should record last_mirror_sync_at");

    std::thread::sleep(Duration::from_millis(20));
    sync::run_sync(&paths, &cfg, SyncOptions::default()).unwrap();
    let st2 = sync::SyncStatus::load(&paths);
    assert_eq!(
        st2.last_mirror_sync_at,
        Some(first_mirror_ts),
        "no-op sync within 6h must skip redundant 2x mirror run and keep last_mirror_sync_at"
    );
}

#[test]
fn test_tray_single_instance_lock_and_default_6h_quota_action() {
    let default_cfg = AppConfig::new_default(
        std::path::PathBuf::from("/tmp/vault"),
        "pw".into(),
        "salt".into(),
    );
    assert_eq!(default_cfg.quota_limit_action, "6h");

    let tmp = TempDir::new().unwrap();
    let paths = AppPaths::from_root(tmp.path());
    let init = cryptbox::init_vault_with_options(
        &paths,
        VaultInitOptions {
            sync_dir: tmp.path().join("vault"),
            crypt_password: Some("TrayLockPass12345!".into()),
            crypt_salt: Some("TrayLockSalt12345!".into()),
            filename_encryption: "standard".into(),
            filename_encoding: "base32".into(),
            directory_name_encryption: true,
        },
    )
    .unwrap();
    assert_eq!(init.config.quota_limit_action, "6h");

    // Hold tray.lock exclusively and verify run_tray exits immediately with Ok(())
    use fs2::FileExt;
    paths.ensure_dirs().unwrap();
    let lock_f = fs::OpenOptions::new()
        .create(true)
        .write(true)
        .truncate(false)
        .open(paths.data_dir.join("tray.lock"))
        .unwrap();
    lock_f.try_lock_exclusive().unwrap();
    cryptbox::tray::run_tray(paths).expect("duplicate tray launch should exit cleanly with Ok");
}

#[test]
fn test_doctor_detects_orphaned_bisync_lock_and_clears_after_prune() {
    use cryptbox::doctor::{self, CheckSeverity};

    let tmp = TempDir::new().unwrap();
    let paths = AppPaths::from_root(tmp.path());
    paths.ensure_dirs().unwrap();
    fs::create_dir_all(paths.bisync_workdir()).unwrap();

    let lck = paths.bisync_workdir().join("stale_test..cryptbox_vault_.lck");
    fs::write(&lck, r#"{"PID":"99999999"}"#).unwrap();

    let rep_warn = doctor::run_doctor(&paths);
    let lock_chk = rep_warn
        .checks
        .iter()
        .find(|c| c.id == "stale_locks")
        .unwrap();
    assert_eq!(lock_chk.severity, CheckSeverity::Warn);
    assert!(lock_chk.detail.contains("orphaned bisync .lck"));

    assert_eq!(sync::prune_stale_bisync_locks(&paths), 1);
    let rep_ok = doctor::run_doctor(&paths);
    let lock_chk_ok = rep_ok
        .checks
        .iter()
        .find(|c| c.id == "stale_locks")
        .unwrap();
    assert_eq!(lock_chk_ok.severity, CheckSeverity::Ok);
}

#[test]
fn test_pool_rebalance_guards_and_empty_moves() {
    let tmp = TempDir::new().unwrap();
    let paths = AppPaths::from_root(tmp.path());
    let pool_a = tmp.path().join("pool_a");
    let pool_b = tmp.path().join("pool_b");
    fs::create_dir_all(&pool_a).unwrap();
    fs::create_dir_all(&pool_b).unwrap();

    let init = cryptbox::init_vault_with_options(
        &paths,
        VaultInitOptions {
            sync_dir: tmp.path().join("vault"),
            crypt_password: Some("RebalPass1234567!".into()),
            crypt_salt: Some("RebalSalt1234567!".into()),
            filename_encryption: "standard".into(),
            filename_encoding: "base32".into(),
            directory_name_encryption: true,
        },
    )
    .unwrap();
    let mut cfg = init.config;
    cfg.add_account(CloudAccount {
        name: "local_a".into(),
        provider: AccountProvider::Local,
        enabled: true,
        remote_subdir: "vault".into(),
        options: [("path".to_string(), pool_a.to_string_lossy().to_string())]
            .into_iter()
            .collect(),
    })
    .unwrap();

    // 1-account pool returns 0 moves
    let rep_one = rclone::rebalance_pool(&paths, &cfg, 85.0, 10).unwrap();
    assert_eq!(rep_one.moved_files, 0);

    cfg.add_account(CloudAccount {
        name: "local_b".into(),
        provider: AccountProvider::Local,
        enabled: true,
        remote_subdir: "vault".into(),
        options: [("path".to_string(), pool_b.to_string_lossy().to_string())]
            .into_iter()
            .collect(),
    })
    .unwrap();

    // max_files == 0 returns 0 moves
    let rep_zero = rclone::rebalance_pool(&paths, &cfg, 85.0, 0).unwrap();
    assert_eq!(rep_zero.moved_files, 0);

    // Balanced pool returns 0 moves
    let rep_bal = rclone::rebalance_pool(&paths, &cfg, 85.0, 10).unwrap();
    assert_eq!(rep_bal.moved_files, 0);
}

#[test]
fn test_unicode_and_spaces_filenames_roundtrip_and_duplicates() {
    let tmp = TempDir::new().unwrap();
    let paths = AppPaths::from_root(tmp.path());
    let sync_dir = tmp.path().join("vault");
    let pool_a = tmp.path().join("pool_a");
    fs::create_dir_all(&pool_a).unwrap();

    let init = cryptbox::init_vault_with_options(
        &paths,
        VaultInitOptions {
            sync_dir: sync_dir.clone(),
            crypt_password: Some("UnicodePass123456!".into()),
            crypt_salt: Some("UnicodeSalt123456!".into()),
            filename_encryption: "standard".into(),
            filename_encoding: "base32".into(),
            directory_name_encryption: true,
        },
    )
    .unwrap();
    let mut cfg = init.config;
    cfg.add_account(CloudAccount {
        name: "local_a".into(),
        provider: AccountProvider::Local,
        enabled: true,
        remote_subdir: "vault".into(),
        options: [("path".to_string(), pool_a.to_string_lossy().to_string())]
            .into_iter()
            .collect(),
    })
    .unwrap();
    cfg.save(&paths).unwrap();
    rclone::write_rclone_config(&paths, &cfg).unwrap();

    let payload = b"unicode-encrypted-payload-12345";
    fs::create_dir_all(sync_dir.join("Projets Été")).unwrap();
    fs::create_dir_all(sync_dir.join("日本語")).unwrap();
    fs::write(sync_dir.join("Projets Été/Rapport Final (v2).txt"), payload).unwrap();
    fs::write(sync_dir.join("日本語/メモ.txt"), payload).unwrap();

    sync::run_sync(
        &paths,
        &cfg,
        SyncOptions {
            force_resync: true,
            ..Default::default()
        },
    )
    .unwrap();

    let listed = rclone::list_cloud_vault_dir(&paths, &cfg, "Projets Été").unwrap();
    assert!(listed.iter().any(|e| e.name == "Rapport Final (v2).txt"));

    let dups = cryptbox::integrity::find_duplicate_files_in_dir(&sync_dir).unwrap();
    assert_eq!(dups.len(), 1);
    assert_eq!(
        dups[0].paths,
        vec![
            "Projets Été/Rapport Final (v2).txt".to_string(),
            "日本語/メモ.txt".to_string()
        ]
    );
}

#[test]
fn test_adaptive_poll_clamping_and_tpslimit_provider_precedence() {
    assert_eq!(cryptbox::daemon::compute_adaptive_poll_secs(0, 0), 10);
    assert_eq!(cryptbox::daemon::compute_adaptive_poll_secs(5, 2), 40);

    let mut cfg = AppConfig::new_default(
        std::path::PathBuf::from("/tmp/vault"),
        "pw".into(),
        "salt".into(),
    );
    assert_eq!(sync::recommended_tpslimit(&cfg), None);

    // Disabled OneDrive account must not throttle
    cfg.accounts.push(CloudAccount {
        name: "od_off".into(),
        provider: AccountProvider::Generic("onedrive".into()),
        enabled: false,
        remote_subdir: "vault".into(),
        options: Default::default(),
    });
    assert_eq!(sync::recommended_tpslimit(&cfg), None);

    // MEGA + Local -> 8
    cfg.accounts.push(CloudAccount {
        name: "mega1".into(),
        provider: AccountProvider::Mega,
        enabled: true,
        remote_subdir: "vault".into(),
        options: Default::default(),
    });
    cfg.accounts.push(CloudAccount {
        name: "local1".into(),
        provider: AccountProvider::Local,
        enabled: true,
        remote_subdir: "vault".into(),
        options: Default::default(),
    });
    assert_eq!(sync::recommended_tpslimit(&cfg), Some("8"));

    // Enabling OneDrive tightens to 4
    cfg.accounts[0].enabled = true;
    assert_eq!(sync::recommended_tpslimit(&cfg), Some("4"));
}

#[test]
fn test_format_rclone_error_line_handles_plain_ansi_and_json() {
    let json_line = r#"{"level":"error","msg":"  \u001b[31mFailed\u001b[0m\n  to   sync \u001b[1;33mfile\u001b[0m  "}"#;
    assert_eq!(sync::format_rclone_error_line(json_line), "Failed to sync file");

    let plain = "2026/12/31 09:00:00 ERROR : network timeout";
    assert_eq!(sync::format_rclone_error_line(plain), plain);
}

#[test]
fn test_prune_stale_bisync_locks_keeps_live_pid_and_ignores_non_lck() {
    let tmp = TempDir::new().unwrap();
    let paths = AppPaths::from_root(tmp.path());
    paths.ensure_dirs().unwrap();
    fs::create_dir_all(paths.bisync_workdir()).unwrap();

    let live_pid = std::process::id();
    let live_lck = paths.bisync_workdir().join("live.lck");
    let dead_lck = paths.bisync_workdir().join("dead.lck");
    let lst_file = paths.bisync_workdir().join("baseline.lst");

    fs::write(&live_lck, format!(r#"{{"PID":"{live_pid}"}}"#)).unwrap();
    fs::write(&dead_lck, r#"{"PID":"99999999"}"#).unwrap();
    fs::write(&lst_file, b"keep-listing").unwrap();

    let pruned = sync::prune_stale_bisync_locks(&paths);
    assert_eq!(pruned, 1);
    assert!(live_lck.exists(), "live PID .lck must not be deleted");
    assert!(!dead_lck.exists(), "dead PID .lck must be pruned");
    assert!(lst_file.exists(), "non-.lck files must never be touched");
}

#[test]
fn test_selective_and_archive_filter_file_generation_and_normalization() {
    let tmp = TempDir::new().unwrap();
    let paths = AppPaths::from_root(tmp.path());
    paths.ensure_dirs().unwrap();

    let mut cfg = AppConfig::new_default(tmp.path().join("vault"), "pw".into(), "salt".into());
    cfg.selective_excluded_folders = vec![r"\Media\Raw\".into(), "/Temp/".into()];
    cfg.archive_only_folders = vec![r"/Cold\Archive/".into()];
    cfg.write_filter_file(&paths).unwrap();

    let txt = fs::read_to_string(paths.filter_file()).unwrap();
    assert!(txt.contains("- /Media/Raw/**\n"), "filter missing normalized selective rule: {txt}");
    assert!(txt.contains("- /Temp/**\n"), "filter missing /Temp/**: {txt}");
    assert!(txt.contains("- /Cold/Archive/**\n"), "filter missing normalized archive rule: {txt}");
}

#[test]
fn test_live_daemon_process_fs_event_auto_sync_and_clean_shutdown() {
    use std::process::{Child, Command, Stdio};

    struct ChildGuard(Option<Child>);
    impl Drop for ChildGuard {
        fn drop(&mut self) {
            if let Some(mut c) = self.0.take() {
                let _ = c.kill();
                let _ = c.wait();
            }
        }
    }

    let tmp = TempDir::new().unwrap();
    let paths = AppPaths::from_root(tmp.path());
    let sync_dir = tmp.path().join("vault");
    let pool_a = tmp.path().join("pool_a");
    fs::create_dir_all(&pool_a).unwrap();

    let init = cryptbox::init_vault_with_options(
        &paths,
        VaultInitOptions {
            sync_dir: sync_dir.clone(),
            crypt_password: Some("LiveDaemonPass123!".into()),
            crypt_salt: Some("LiveDaemonSalt123!".into()),
            filename_encryption: "standard".into(),
            filename_encoding: "base32".into(),
            directory_name_encryption: true,
        },
    )
    .unwrap();
    let mut cfg = init.config;
    cfg.debounce_secs = 1;
    cfg.poll_interval_secs = 300;
    cfg.lan_push_enabled = false;
    cfg.lan_sync_enabled = false;
    cfg.add_account(CloudAccount {
        name: "local_a".into(),
        provider: AccountProvider::Local,
        enabled: true,
        remote_subdir: "vault".into(),
        options: [("path".to_string(), pool_a.to_string_lossy().to_string())]
            .into_iter()
            .collect(),
    })
    .unwrap();
    cfg.save(&paths).unwrap();
    rclone::write_rclone_config(&paths, &cfg).unwrap();

    fs::write(sync_dir.join("seed.txt"), b"seed").unwrap();
    sync::run_sync(
        &paths,
        &cfg,
        SyncOptions {
            force_resync: true,
            ..Default::default()
        },
    )
    .unwrap();

    let bin = env!("CARGO_BIN_EXE_cryptbox");
    let child = Command::new(bin)
        .arg("daemon")
        .env("CRYPTBOX_HOME", tmp.path())
        .env("CRYPTBOX_PROFILE", "default")
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .expect("failed to spawn live cryptbox daemon process");
    let mut guard = ChildGuard(Some(child));

    // Wait for daemon IPC readiness
    let mut ready = false;
    for _ in 0..40 {
        if let Ok(IpcResponse::Ok { message, .. }) = ipc::send_request(&paths, &IpcRequest::Ping)
            && message.starts_with("pong:")
        {
            ready = true;
            break;
        }
        thread::sleep(Duration::from_millis(150));
    }
    assert!(ready, "live daemon did not respond to IPC Ping in time");

    // Trigger a real OS filesystem event while poll_interval_secs=300
    fs::write(sync_dir.join("live_event.txt"), b"synced-via-fs-event").unwrap();

    let mut synced_via_event = false;
    for _ in 0..60 {
        if let Ok(items) = rclone::list_cloud_vault_dir(&paths, &cfg, "")
            && items.iter().any(|e| e.name == "live_event.txt")
        {
            synced_via_event = true;
            break;
        }
        thread::sleep(Duration::from_millis(250));
    }
    assert!(
        synced_via_event,
        "live daemon did not sync live_event.txt via OS filesystem watcher"
    );

    // Clean IPC shutdown
    let resp = ipc::send_request(&paths, &IpcRequest::Shutdown).unwrap();
    assert!(matches!(resp, IpcResponse::Ok { .. }));
    let mut child = guard.0.take().unwrap();
    let exit = child.wait().unwrap();
    assert!(exit.success(), "daemon should exit cleanly on Shutdown");

    let leftover_lcks = fs::read_dir(paths.bisync_workdir())
        .map(|rd| {
            rd.flatten()
                .filter(|e| e.path().extension().and_then(|x| x.to_str()) == Some("lck"))
                .count()
        })
        .unwrap_or(0);
    assert_eq!(leftover_lcks, 0, "no bisync .lck files should remain after clean shutdown");
}

#[test]
fn test_live_cli_subprocesses_doctor_duplicates_verify_and_status() {
    use std::process::Command;

    let tmp = TempDir::new().unwrap();
    let paths = AppPaths::from_root(tmp.path());
    let sync_dir = tmp.path().join("vault");
    let pool_a = tmp.path().join("pool_a");
    fs::create_dir_all(&pool_a).unwrap();

    let init = cryptbox::init_vault_with_options(
        &paths,
        VaultInitOptions {
            sync_dir: sync_dir.clone(),
            crypt_password: Some("CliProcPass123456!".into()),
            crypt_salt: Some("CliProcSalt123456!".into()),
            filename_encryption: "standard".into(),
            filename_encoding: "base32".into(),
            directory_name_encryption: true,
        },
    )
    .unwrap();
    let mut cfg = init.config;
    cfg.add_account(CloudAccount {
        name: "local_a".into(),
        provider: AccountProvider::Local,
        enabled: true,
        remote_subdir: "vault".into(),
        options: [("path".to_string(), pool_a.to_string_lossy().to_string())]
            .into_iter()
            .collect(),
    })
    .unwrap();
    cfg.save(&paths).unwrap();
    rclone::write_rclone_config(&paths, &cfg).unwrap();

    let dup_bytes = b"live-cli-duplicate-payload-987654321";
    fs::create_dir_all(sync_dir.join("sub")).unwrap();
    fs::write(sync_dir.join("alpha.bin"), dup_bytes).unwrap();
    fs::write(sync_dir.join("sub/beta.bin"), dup_bytes).unwrap();
    sync::run_sync(
        &paths,
        &cfg,
        SyncOptions {
            force_resync: true,
            ..Default::default()
        },
    )
    .unwrap();

    let bin = env!("CARGO_BIN_EXE_cryptbox");
    let run_cli = |args: &[&str]| {
        let out = Command::new(bin)
            .args(args)
            .env("CRYPTBOX_HOME", tmp.path())
            .env("CRYPTBOX_PROFILE", "default")
            .output()
            .unwrap();
        assert!(
            out.status.success(),
            "CLI `cryptbox {}` failed: {}",
            args.join(" "),
            String::from_utf8_lossy(&out.stderr)
        );
        String::from_utf8_lossy(&out.stdout).to_string()
    };

    let status_out = run_cli(&["status"]);
    assert!(status_out.contains("Accounts   : 1 enabled / 1 total"));

    let doc_json: serde_json::Value = serde_json::from_str(&run_cli(&["doctor", "--json"])).unwrap();
    assert_eq!(doc_json["fail_count"], 0);

    let dups_json: serde_json::Value =
        serde_json::from_str(&run_cli(&["duplicates", "--json"])).unwrap();
    assert_eq!(dups_json.as_array().unwrap().len(), 1);
    assert_eq!(
        dups_json[0]["paths"],
        serde_json::json!(["alpha.bin", "sub/beta.bin"])
    );

    let verify_out = run_cli(&["verify"]);
    assert!(verify_out.contains("Integrity OK"));

    let sec_out = run_cli(&["security"]);
    assert!(sec_out.contains("XSalsa20/Poly1305"));
}

#[test]
fn test_cli_account_remove_blocks_unmigrated_files_without_force() {
    use std::process::Command;

    let tmp = TempDir::new().unwrap();
    let paths = AppPaths::from_root(tmp.path());
    let sync_dir = tmp.path().join("vault");
    let pool_a = tmp.path().join("pool_a");
    fs::create_dir_all(&pool_a).unwrap();

    let init = cryptbox::init_vault_with_options(
        &paths,
        VaultInitOptions {
            sync_dir: sync_dir.clone(),
            crypt_password: Some("RemoveGuardPass12!".into()),
            crypt_salt: Some("RemoveGuardSalt12!".into()),
            filename_encryption: "standard".into(),
            filename_encoding: "base32".into(),
            directory_name_encryption: true,
        },
    )
    .unwrap();
    let mut cfg = init.config;
    cfg.add_account(CloudAccount {
        name: "local_a".into(),
        provider: AccountProvider::Local,
        enabled: true,
        remote_subdir: "vault".into(),
        options: [("path".to_string(), pool_a.to_string_lossy().to_string())]
            .into_iter()
            .collect(),
    })
    .unwrap();
    cfg.save(&paths).unwrap();
    rclone::write_rclone_config(&paths, &cfg).unwrap();

    fs::write(sync_dir.join("important.txt"), b"do-not-orphan").unwrap();
    sync::run_sync(
        &paths,
        &cfg,
        SyncOptions {
            force_resync: true,
            ..Default::default()
        },
    )
    .unwrap();

    let bin = env!("CARGO_BIN_EXE_cryptbox");
    // Without --migrate or --force, removing an account with files must be blocked
    let blocked = Command::new(bin)
        .args(["account", "remove", "local_a"])
        .env("CRYPTBOX_HOME", tmp.path())
        .env("CRYPTBOX_PROFILE", "default")
        .output()
        .unwrap();
    assert!(!blocked.status.success(), "remove without --migrate/--force should fail when files exist");
    let err_txt = String::from_utf8_lossy(&blocked.stderr);
    assert!(
        err_txt.contains("--migrate") && err_txt.contains("--force"),
        "expected safety hint mentioning --migrate and --force, got: {err_txt}"
    );

    // With --force, removal succeeds
    let forced = Command::new(bin)
        .args(["account", "remove", "local_a", "--force"])
        .env("CRYPTBOX_HOME", tmp.path())
        .env("CRYPTBOX_PROFILE", "default")
        .output()
        .unwrap();
    assert!(
        forced.status.success(),
        "remove with --force should succeed: {}",
        String::from_utf8_lossy(&forced.stderr)
    );
}

#[test]
fn test_multidevice_selective_manifest_throttle_and_lansync_exclusions() {
    use std::sync::Arc;
    use std::sync::atomic::{AtomicBool, Ordering};

    let tmp = TempDir::new().unwrap();
    let cloud_root = tmp.path().join("cloud");
    let sync_a = tmp.path().join("sync_a");
    let sync_b = tmp.path().join("sync_b");
    fs::create_dir_all(&cloud_root).unwrap();
    fs::create_dir_all(sync_a.join("Work")).unwrap();
    fs::create_dir_all(sync_a.join("Movies")).unwrap();
    fs::create_dir_all(&sync_b).unwrap();
    fs::write(sync_a.join("Work/plan.txt"), b"full vault file").unwrap();
    fs::write(sync_a.join("Movies/big.bin"), b"excluded movie bytes").unwrap();

    let paths_a = AppPaths::from_root(&tmp.path().join("dev_a"));
    let mut cfg_a = cryptbox::init_vault(
        &paths_a,
        sync_a.clone(),
        Some("multi-pw-123456".to_string()),
        Some("multi-salt-654321".to_string()),
    )
    .unwrap();
    cfg_a
        .add_account(CloudAccount {
            name: "cloud_store".to_string(),
            provider: AccountProvider::Local,
            remote_subdir: cloud_root.to_string_lossy().to_string(),
            enabled: true,
            options: BTreeMap::new(),
        })
        .unwrap();
    cfg_a.save(&paths_a).unwrap();

    // 1. Full sync on Device A uploads global cloud manifest and sets last_registry_sync_at
    sync::run_sync(&paths_a, &cfg_a, SyncOptions::default()).unwrap();
    let st1 = sync::SyncStatus::load(&paths_a);
    let reg_ts1 = st1.last_registry_sync_at.expect("initial sync records last_registry_sync_at");
    let cloud_manifest_out = rclone::rclone_command(Some(&paths_a))
        .args(["cat", &format!("cryptbox_vault:{}", cryptbox::integrity::CLOUD_MANIFEST_FILE), "--ask-password=false", "--config"])
        .arg(paths_a.rclone_conf())
        .output()
        .unwrap();
    assert!(cloud_manifest_out.status.success());
    let cloud_m1: cryptbox::integrity::SignedManifest =
        serde_json::from_slice(&cloud_manifest_out.stdout).unwrap();
    assert!(cloud_m1.entries.contains_key("Work/plan.txt"));
    assert!(cloud_m1.entries.contains_key("Movies/big.bin"));

    // 2. Immediate idle sync skips redundant registry upload (last_registry_sync_at unchanged)
    std::thread::sleep(std::time::Duration::from_millis(20));
    sync::run_sync(&paths_a, &cfg_a, SyncOptions::default()).unwrap();
    let st2 = sync::SyncStatus::load(&paths_a);
    assert_eq!(
        st2.last_registry_sync_at,
        Some(reg_ts1),
        "idle sync within 15m must skip redundant cloud registry upload"
    );

    // 3. Partial selective-sync Device B must NOT overwrite global cloud manifest
    let paths_b = AppPaths::from_root(&tmp.path().join("dev_b"));
    let mut cfg_b = cfg_a.clone();
    cfg_b.sync_dir = sync_b.clone();
    cfg_b.selective_excluded_folders = vec!["Movies".to_string()];
    cfg_b.needs_resync = false;
    cfg_b.save(&paths_b).unwrap();
    fs::create_dir_all(sync_b.join("Work")).unwrap();
    fs::write(sync_b.join("Work/plan.txt"), b"full vault file").unwrap();

    cryptbox::integrity::verify_and_update_manifest(&paths_b, &cfg_b).unwrap();
    let cloud_manifest_after = rclone::rclone_command(Some(&paths_a))
        .args(["cat", &format!("cryptbox_vault:{}", cryptbox::integrity::CLOUD_MANIFEST_FILE), "--ask-password=false", "--config"])
        .arg(paths_a.rclone_conf())
        .output()
        .unwrap();
    let cloud_m2: cryptbox::integrity::SignedManifest =
        serde_json::from_slice(&cloud_manifest_after.stdout).unwrap();
    assert!(
        cloud_m2.entries.contains_key("Movies/big.bin"),
        "partial selective-sync device must not overwrite cloud manifest"
    );

    // 4. LAN Sync pull_from_lan_peer must respect selective_excluded_folders
    let stop = Arc::new(AtomicBool::new(false));
    let (peer_addr, handle) =
        cryptbox::lansync::start_lan_sync_server("127.0.0.1:0", cfg_a.clone(), stop.clone())
            .unwrap();
    fs::write(sync_a.join("Work/notes.txt"), b"lan synced note").unwrap();
    let pulled = cryptbox::lansync::pull_from_lan_peer(&paths_b, &cfg_b, peer_addr).unwrap();
    assert_eq!(pulled, 1, "only non-excluded Work/notes.txt should be pulled");
    assert!(sync_b.join("Work/notes.txt").is_file());
    assert!(!sync_b.join("Movies/big.bin").exists());
    stop.store(true, Ordering::SeqCst);
    let _ = handle.join();
}

#[test]
fn test_signed_cloud_pool_config_sync_and_tamper_reject() {
    let tmp = TempDir::new().unwrap();
    let cloud_root = tmp.path().join("cloud_vault");
    let alias_remote = tmp.path().join("alias_remote_1");
    let dev_b_local = tmp.path().join("dev_b_local");
    fs::create_dir_all(&cloud_root).unwrap();
    fs::create_dir_all(&alias_remote).unwrap();
    fs::create_dir_all(&dev_b_local).unwrap();

    let paths_a = AppPaths::from_root(&tmp.path().join("dev_a"));
    let mut cfg_a = cryptbox::init_vault(
        &paths_a,
        tmp.path().join("sync_a"),
        Some("pool-sync-pw-123456".to_string()),
        Some("pool-sync-salt-654321".to_string()),
    )
    .unwrap();
    cfg_a
        .add_account(CloudAccount {
            name: "cloud_store".to_string(),
            provider: AccountProvider::Local,
            remote_subdir: cloud_root.to_string_lossy().to_string(),
            enabled: true,
            options: BTreeMap::new(),
        })
        .unwrap();
    cfg_a
        .add_account(CloudAccount {
            name: "remote_cloud_1".to_string(),
            provider: AccountProvider::Generic("alias".to_string()),
            remote_subdir: "cryptbox_vault".to_string(),
            enabled: true,
            options: BTreeMap::from([(
                "remote".to_string(),
                alias_remote.to_string_lossy().to_string(),
            )]),
        })
        .unwrap();
    cfg_a.save(&paths_a).unwrap();
    rclone::write_rclone_config(&paths_a, &cfg_a).unwrap();

    cryptbox::devices::publish_pool_config_to_cloud(&paths_a, &cfg_a).unwrap();

    // Device B shares vault keys + cloud_store + its own machine-local account
    let paths_b = AppPaths::from_root(&tmp.path().join("dev_b"));
    let mut cfg_b = cryptbox::init_vault(
        &paths_b,
        tmp.path().join("sync_b"),
        Some("pool-sync-pw-123456".to_string()),
        Some("pool-sync-salt-654321".to_string()),
    )
    .unwrap();
    cfg_b
        .add_account(CloudAccount {
            name: "cloud_store".to_string(),
            provider: AccountProvider::Local,
            remote_subdir: cloud_root.to_string_lossy().to_string(),
            enabled: true,
            options: BTreeMap::new(),
        })
        .unwrap();
    cfg_b
        .add_account(CloudAccount {
            name: "dev_b_nas".to_string(),
            provider: AccountProvider::Local,
            remote_subdir: dev_b_local.to_string_lossy().to_string(),
            enabled: true,
            options: BTreeMap::new(),
        })
        .unwrap();
    cfg_b.save(&paths_b).unwrap();
    rclone::write_rclone_config(&paths_b, &cfg_b).unwrap();

    let upd = cryptbox::devices::check_cloud_pool_update(&paths_b, &cfg_b)
        .unwrap()
        .expect("Device B must detect remote_cloud_1 update");
    assert_eq!(upd.added_accounts, vec!["remote_cloud_1".to_string()]);
    assert!(upd.removed_accounts.is_empty());

    let applied = cryptbox::devices::apply_cloud_pool_update(&paths_b, &mut cfg_b, &upd).unwrap();
    assert_eq!(applied, 1);
    assert!(cfg_b.accounts.iter().any(|a| a.name == "remote_cloud_1"));
    assert!(cfg_b.accounts.iter().any(|a| a.name == "dev_b_nas"));
    assert!(
        cryptbox::devices::check_cloud_pool_update(&paths_b, &cfg_b)
            .unwrap()
            .is_none()
    );

    // Tampered .cryptbox_pool_config.json must be rejected
    let forged = serde_json::json!({
        "version": 1,
        "updated_at": chrono::Utc::now(),
        "origin_device_id": "attacker",
        "origin_hostname": "evil",
        "accounts": [],
        "hmac_sha512_hex": "00".repeat(64)
    });
    let tmp_forged = tmp.path().join("forged_pool.json");
    fs::write(&tmp_forged, serde_json::to_vec(&forged).unwrap()).unwrap();
    let up = rclone::rclone_command(Some(&paths_a))
        .arg("copyto")
        .arg(&tmp_forged)
        .arg(format!("cryptbox_vault:{}", cryptbox::devices::POOL_CONFIG_CLOUD_FILE))
        .args(["--ask-password=false", "--config"])
        .arg(paths_a.rclone_conf())
        .output()
        .unwrap();
    assert!(up.status.success());
    assert!(
        cryptbox::devices::check_cloud_pool_update(&paths_b, &cfg_b).is_err(),
        "tampered pool config signature must be rejected"
    );
}
