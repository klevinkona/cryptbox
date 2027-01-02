use cryptbox::config::{AccountProvider, AppPaths, CloudAccount};
use cryptbox::pairing;
use cryptbox::rclone;
use cryptbox::sync::{self, SyncOptions};
use std::collections::BTreeMap;
use std::fs;
use tempfile::TempDir;

#[test]
fn test_receive_pairing_sanitizes_machine_local_and_zero_trust_fields() {
    let tmp = TempDir::new().unwrap();
    let cloud_ok = tmp.path().join("cloud_ok");
    fs::create_dir_all(&cloud_ok).unwrap();

    let paths_a = AppPaths::from_root(&tmp.path().join("dev_a"));
    let sync_a = tmp.path().join("sync_a");
    let mut cfg_a = cryptbox::init_vault(
        &paths_a,
        sync_a,
        Some("pair-pw-123456".to_string()),
        Some("pair-salt-654321".to_string()),
    )
    .unwrap();
    cfg_a.selective_excluded_folders = vec!["Movies".to_string()];
    cfg_a.backup_folders = vec!["/nonexistent/pc/docs".to_string()];
    cfg_a.gphotos_auto_import_remote = "gphotos_src".to_string();
    cfg_a.desktop_lock_hash = "deadbeef".to_string();
    cfg_a.needs_resync = true;
    cfg_a
        .add_account(CloudAccount {
            name: "pc_nas".to_string(),
            provider: AccountProvider::Local,
            remote_subdir: "/definitely/missing/nas/path_99999".to_string(),
            enabled: true,
            options: BTreeMap::new(),
        })
        .unwrap();
    cfg_a
        .add_account(CloudAccount {
            name: "shared_local".to_string(),
            provider: AccountProvider::Local,
            remote_subdir: cloud_ok.to_string_lossy().to_string(),
            enabled: true,
            options: BTreeMap::new(),
        })
        .unwrap();
    cfg_a.save(&paths_a).unwrap();

    let handle = pairing::start_pairing_server(paths_a, Some("127.0.0.1"), 30).unwrap();
    let paths_b = AppPaths::from_root(&tmp.path().join("dev_b"));
    let sync_b = tmp.path().join("sync_b");
    let imported = pairing::receive_pairing(
        &handle.info.addr.to_string(),
        &handle.info.code,
        &paths_b,
        Some(sync_b.clone()),
    )
    .unwrap();
    handle.cancel();

    assert_eq!(imported.sync_dir, sync_b);
    assert!(imported.selective_excluded_folders.is_empty());
    assert!(imported.backup_folders.is_empty());
    assert!(imported.gphotos_auto_import_remote.is_empty());
    assert!(imported.desktop_lock_hash.is_empty());
    assert!(!imported.zero_trust_ram_only);
    assert!(!imported.needs_resync);
    assert!(!imported.accounts[0].enabled);
    assert!(imported.accounts[1].enabled);
}

#[test]
fn test_cloud_on_demand_list_download_and_traversal_rejection() {
    let tmp = TempDir::new().unwrap();
    let cloud_root = tmp.path().join("cloud");
    let sync_a = tmp.path().join("sync_a");
    let sync_b = tmp.path().join("sync_b");
    fs::create_dir_all(&cloud_root).unwrap();
    fs::create_dir_all(sync_a.join("BigVideos")).unwrap();
    fs::create_dir_all(&sync_b).unwrap();

    let clip_bytes = b"ON_DEMAND_VIDEO_CLIP_BYTES_1234567890";
    fs::write(sync_a.join("readme.txt"), b"hello cloud browser").unwrap();
    fs::write(sync_a.join("BigVideos/clip.bin"), clip_bytes).unwrap();

    let paths_a = AppPaths::from_root(&tmp.path().join("dev_a"));
    let mut cfg_a = cryptbox::init_vault(
        &paths_a,
        sync_a,
        Some("ondemand-pw-123".to_string()),
        Some("ondemand-salt-321".to_string()),
    )
    .unwrap();
    cfg_a
        .add_account(CloudAccount {
            name: "cloud1".to_string(),
            provider: AccountProvider::Local,
            remote_subdir: cloud_root.to_string_lossy().to_string(),
            enabled: true,
            options: BTreeMap::new(),
        })
        .unwrap();
    cfg_a.save(&paths_a).unwrap();
    rclone::write_rclone_config(&paths_a, &cfg_a).unwrap();
    sync::run_sync(&paths_a, &cfg_a, SyncOptions::default()).unwrap();

    let paths_b = AppPaths::from_root(&tmp.path().join("dev_b"));
    let mut cfg_b = cfg_a;
    cfg_b.sync_dir = sync_b.clone();
    cfg_b.selective_excluded_folders = vec!["BigVideos".to_string()];
    cfg_b.save(&paths_b).unwrap();
    rclone::write_rclone_config(&paths_b, &cfg_b).unwrap();

    let root_entries = rclone::list_cloud_vault_dir(&paths_b, &cfg_b, "").unwrap();
    assert!(
        root_entries
            .iter()
            .any(|e| e.name == "readme.txt" && !e.is_dir),
        "expected readme.txt in root cloud listing: {root_entries:?}"
    );
    assert!(
        root_entries
            .iter()
            .any(|e| e.name == "BigVideos" && e.is_dir),
        "expected BigVideos dir in root cloud listing: {root_entries:?}"
    );

    let video_entries = rclone::list_cloud_vault_dir(&paths_b, &cfg_b, "BigVideos").unwrap();
    assert!(
        video_entries
            .iter()
            .any(|e| e.name == "clip.bin" && !e.is_dir),
        "expected BigVideos/clip.bin even when BigVideos is selective-excluded: {video_entries:?}"
    );

    let downloaded =
        rclone::download_cloud_vault_item(&paths_b, &cfg_b, "BigVideos/clip.bin", false).unwrap();
    assert_eq!(downloaded, sync_b.join("BigVideos/clip.bin"));
    assert_eq!(fs::read(&downloaded).unwrap(), clip_bytes);

    assert!(rclone::list_cloud_vault_dir(&paths_b, &cfg_b, "../escape").is_err());
    assert!(rclone::list_cloud_vault_dir(&paths_b, &cfg_b, "bad\0path").is_err());
    assert!(rclone::download_cloud_vault_item(&paths_b, &cfg_b, "", false).is_err());
    assert!(rclone::download_cloud_vault_item(&paths_b, &cfg_b, "../escape", false).is_err());
    assert!(
        rclone::download_cloud_vault_item(&paths_b, &cfg_b, "BigVideos/../../escape", false)
            .is_err()
    );
    assert!(rclone::download_cloud_vault_item(&paths_b, &cfg_b, "./readme.txt", false).is_err());
}

#[test]
fn test_auto_import_plain_root_defaults_false_and_skips_plain_root_files() {
    let tmp = TempDir::new().unwrap();
    let cloud_root = tmp.path().join("plain_cloud_root");
    fs::create_dir_all(&cloud_root).unwrap();
    fs::write(cloud_root.join("existing_plain.txt"), b"plain root data").unwrap();

    let paths_a = AppPaths::from_root(&tmp.path().join("dev_a"));
    let sync_a = tmp.path().join("sync_a");
    fs::create_dir_all(&sync_a).unwrap();
    let mut cfg_a = cryptbox::init_vault(
        &paths_a,
        sync_a.clone(),
        Some("plain-pw-123".to_string()),
        Some("plain-salt-321".to_string()),
    )
    .unwrap();
    assert!(!cfg_a.auto_import_plain_root);
    cfg_a
        .add_account(CloudAccount {
            name: "cloud1".to_string(),
            provider: AccountProvider::Local,
            remote_subdir: cloud_root.to_string_lossy().to_string(),
            enabled: true,
            options: BTreeMap::new(),
        })
        .unwrap();
    cfg_a.save(&paths_a).unwrap();
    rclone::write_rclone_config(&paths_a, &cfg_a).unwrap();

    sync::run_sync(&paths_a, &cfg_a, SyncOptions::default()).unwrap();
    assert!(
        !sync_a.join("existing_plain.txt").exists(),
        "default auto_import_plain_root=false must not auto-pull plain root files"
    );
}
