use cryptbox::bundle;
use cryptbox::config::{self, AccountProvider, AppConfig, AppPaths, CloudAccount};
use cryptbox::rclone;
use cryptbox::sync::{self, ConflictChoice, SyncOptions, SyncStatus};
use cryptbox::{VaultInitOptions, format_recovery_kit};
use jni::JNIEnv;
use jni::objects::{JByteArray, JClass, JString};
use jni::sys::{JNI_TRUE, jboolean, jint, jstring};
use serde::Serialize;
use std::collections::BTreeMap;
use std::path::PathBuf;
use std::sync::OnceLock;

static APP_PATHS: OnceLock<AppPaths> = OnceLock::new();

fn paths() -> AppPaths {
    APP_PATHS
        .get()
        .cloned()
        .or_else(|| AppPaths::resolve().ok())
        .unwrap_or_else(|| AppPaths::from_root(&PathBuf::from("/data/local/tmp/cryptbox")))
}

fn get_str(env: &mut JNIEnv, s: &JString) -> String {
    env.get_string(s)
        .map(|js| js.into())
        .unwrap_or_default()
}

fn to_jstring(env: &mut JNIEnv, s: &str) -> jstring {
    env.new_string(s)
        .map(|js| js.into_raw())
        .unwrap_or(std::ptr::null_mut())
}

fn ok_json(extra: serde_json::Value) -> String {
    let mut map = match extra {
        serde_json::Value::Object(m) => m,
        _ => serde_json::Map::new(),
    };
    map.insert("ok".to_string(), serde_json::Value::Bool(true));
    serde_json::Value::Object(map).to_string()
}

fn err_json(msg: impl ToString) -> String {
    serde_json::json!({
        "ok": false,
        "error": msg.to_string()
    })
    .to_string()
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct StatePayload {
    initialized: bool,
    sync_dir: String,
    rclone_version: String,
    status: SyncStatus,
    accounts: Vec<AccountSummary>,
    logs: Vec<String>,
    union_policy: String,
    bwlimit: String,
    needs_resync: bool,
    poll_interval_secs: u64,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct AccountSummary {
    name: String,
    provider: String,
    enabled: bool,
    upstream: String,
}

#[unsafe(no_mangle)]
pub extern "system" fn Java_com_cryptbox_app_CryptBoxBridge_nativeInitEnv(
    mut env: JNIEnv,
    _class: JClass,
    home_dir: JString,
    rclone_bin: JString,
) {
    let home = get_str(&mut env, &home_dir);
    let rclone = get_str(&mut env, &rclone_bin);
    let _ = cryptbox::pqcrypto::harden_process_memory();

    if !home.is_empty() {
        let p = AppPaths::from_root(&PathBuf::from(&home));
        let _ = p.ensure_dirs();
        unsafe {
            std::env::set_var("CRYPTBOX_HOME", &home);
            std::env::set_var("HOME", p.data_dir.as_os_str());
            std::env::set_var("TMPDIR", p.tmp_dir().as_os_str());
            std::env::set_var("XDG_CACHE_HOME", p.data_dir.join("cache").as_os_str());
            std::env::set_var("XDG_CONFIG_HOME", p.config_dir.as_os_str());
        }
        let _ = APP_PATHS.set(p);
    }

    if !rclone.is_empty() {
        unsafe {
            std::env::set_var("CRYPTBOX_RCLONE_BIN", &rclone);
        }
    }
}

#[unsafe(no_mangle)]
pub extern "system" fn Java_com_cryptbox_app_CryptBoxBridge_nativeInitEnvEx(
    mut env: JNIEnv,
    class: JClass,
    home_dir: JString,
    rclone_bin: JString,
    config_pass: JString,
) {
    let pass = get_str(&mut env, &config_pass);
    if !pass.is_empty() {
        unsafe {
            std::env::set_var("CRYPTBOX_CONFIG_PASS", &pass);
        }
    }
    Java_com_cryptbox_app_CryptBoxBridge_nativeInitEnv(env, class, home_dir, rclone_bin);
}

#[unsafe(no_mangle)]
pub extern "system" fn Java_com_cryptbox_app_CryptBoxBridge_nativeGetStateJson(
    mut env: JNIEnv,
    _class: JClass,
) -> jstring {
    let p = paths();
    let cfg = AppConfig::load(&p).ok();
    let initialized = cfg.is_some();
    let sync_dir = cfg
        .as_ref()
        .map(|c| c.sync_dir.to_string_lossy().to_string())
        .unwrap_or_default();
    let union_policy = cfg
        .as_ref()
        .map(|c| c.union_create_policy.clone())
        .unwrap_or_else(|| "mfs".to_string());
    let bwlimit = cfg
        .as_ref()
        .map(|c| c.bwlimit.clone())
        .unwrap_or_default();
    let needs_resync = cfg.as_ref().is_some_and(|c| c.needs_resync);
    let poll_interval_secs = cfg.as_ref().map(|c| c.poll_interval_secs).unwrap_or(60);
    let accounts = cfg
        .as_ref()
        .map(|c| {
            c.accounts
                .iter()
                .map(|a| AccountSummary {
                    name: a.name.clone(),
                    provider: a.provider.display_name(),
                    enabled: a.enabled,
                    upstream: a.upstream_spec(),
                })
                .collect()
        })
        .unwrap_or_default();
    let mut status = SyncStatus::load(&p);
    if let Some(c) = &cfg {
        status.conflicts = sync::scan_conflicts(&c.sync_dir);
    }
    let rclone_version =
        rclone::check_rclone_installed().unwrap_or_else(|e| format!("unavailable ({e})"));
    let payload = StatePayload {
        initialized,
        sync_dir,
        rclone_version,
        status,
        accounts,
        logs: sync::read_recent_logs(&p, 80),
        union_policy,
        bwlimit,
        needs_resync,
        poll_interval_secs,
    };
    let json = serde_json::to_string(&payload).unwrap_or_else(err_json);
    to_jstring(&mut env, &json)
}

#[unsafe(no_mangle)]
pub extern "system" fn Java_com_cryptbox_app_CryptBoxBridge_nativeInitVault(
    mut env: JNIEnv,
    _class: JClass,
    sync_dir: JString,
    password: JString,
) -> jstring {
    let p = paths();
    let dir = get_str(&mut env, &sync_dir);
    let pw = get_str(&mut env, &password);
    let pw_opt = if pw.trim().is_empty() {
        None
    } else {
        Some(pw)
    };
    let res = cryptbox::init_vault_with_options(
        &p,
        VaultInitOptions {
            sync_dir: PathBuf::from(dir),
            crypt_password: pw_opt,
            crypt_salt: None,
            filename_encryption: "standard".to_string(),
            filename_encoding: "base32".to_string(),
            directory_name_encryption: true,
        },
    );
    let out = match res {
        Ok(r) => {
            let kit = format_recovery_kit(&r.config, &r.recovery_password, &r.recovery_salt);
            ok_json(serde_json::json!({
                "syncDir": r.config.sync_dir.to_string_lossy().to_string(),
                "recoveryPassword": r.recovery_password,
                "recoverySalt": r.recovery_salt,
                "recoveryText": kit
            }))
        }
        Err(e) => err_json(format!("{e:#}")),
    };
    to_jstring(&mut env, &out)
}

#[unsafe(no_mangle)]
pub extern "system" fn Java_com_cryptbox_app_CryptBoxBridge_nativeInitVaultEx(
    mut env: JNIEnv,
    _class: JClass,
    sync_dir: JString,
    password: JString,
    salt: JString,
    filename_enc: JString,
    filename_encoding: JString,
    dir_enc: jboolean,
) -> jstring {
    let p = paths();
    let dir = get_str(&mut env, &sync_dir);
    let pw = get_str(&mut env, &password);
    let slt = get_str(&mut env, &salt);
    let fn_enc = get_str(&mut env, &filename_enc);
    let fn_coding = get_str(&mut env, &filename_encoding);
    let res = cryptbox::init_vault_with_options(
        &p,
        VaultInitOptions {
            sync_dir: PathBuf::from(dir),
            crypt_password: if pw.trim().is_empty() { None } else { Some(pw) },
            crypt_salt: if slt.trim().is_empty() {
                None
            } else {
                Some(slt)
            },
            filename_encryption: if fn_enc.trim().is_empty() {
                "standard".to_string()
            } else {
                fn_enc.trim().to_string()
            },
            filename_encoding: if fn_coding.trim().is_empty() {
                "base32".to_string()
            } else {
                fn_coding.trim().to_string()
            },
            directory_name_encryption: dir_enc == JNI_TRUE,
        },
    );
    let out = match res {
        Ok(r) => {
            let kit = format_recovery_kit(&r.config, &r.recovery_password, &r.recovery_salt);
            ok_json(serde_json::json!({
                "syncDir": r.config.sync_dir.to_string_lossy().to_string(),
                "recoveryPassword": r.recovery_password,
                "recoverySalt": r.recovery_salt,
                "recoveryText": kit
            }))
        }
        Err(e) => err_json(format!("{e:#}")),
    };
    to_jstring(&mut env, &out)
}

#[unsafe(no_mangle)]
pub extern "system" fn Java_com_cryptbox_app_CryptBoxBridge_nativeGetRecoveryKitJson(
    mut env: JNIEnv,
    _class: JClass,
) -> jstring {
    let p = paths();
    let res = (|| -> anyhow::Result<serde_json::Value> {
        let cfg = AppConfig::load(&p)?;
        let pw = rclone::reveal_password(Some(&p), &cfg.crypt_password_obscured)?;
        let salt = rclone::reveal_password(Some(&p), &cfg.crypt_salt_obscured)?;
        let kit = format_recovery_kit(&cfg, &pw, &salt);
        Ok(serde_json::json!({
            "recoveryPassword": pw,
            "recoverySalt": salt,
            "recoveryText": kit
        }))
    })();
    let out = match res {
        Ok(val) => ok_json(val),
        Err(e) => err_json(format!("{e:#}")),
    };
    to_jstring(&mut env, &out)
}

#[unsafe(no_mangle)]
pub extern "system" fn Java_com_cryptbox_app_CryptBoxBridge_nativeAddMega(
    mut env: JNIEnv,
    _class: JClass,
    name: JString,
    user: JString,
    pass: JString,
    subdir: JString,
) -> jstring {
    let p = paths();
    let name = get_str(&mut env, &name);
    let user = get_str(&mut env, &user);
    let pass = get_str(&mut env, &pass);
    let subdir = get_str(&mut env, &subdir);
    let out = add_mega_impl(&p, &name, &user, &pass, "", &subdir);
    to_jstring(&mut env, &out)
}

#[unsafe(no_mangle)]
pub extern "system" fn Java_com_cryptbox_app_CryptBoxBridge_nativeAddMegaEx(
    mut env: JNIEnv,
    _class: JClass,
    name: JString,
    user: JString,
    pass: JString,
    two_fa: JString,
    subdir: JString,
) -> jstring {
    let p = paths();
    let name = get_str(&mut env, &name);
    let user = get_str(&mut env, &user);
    let pass = get_str(&mut env, &pass);
    let two_fa = get_str(&mut env, &two_fa);
    let subdir = get_str(&mut env, &subdir);
    let out = add_mega_impl(&p, &name, &user, &pass, &two_fa, &subdir);
    to_jstring(&mut env, &out)
}

fn add_mega_impl(
    p: &AppPaths,
    name: &str,
    user: &str,
    pass: &str,
    two_fa: &str,
    subdir: &str,
) -> String {
    let name = name.trim().to_string();
    let user = user.trim().to_string();
    let subdir = if subdir.trim().is_empty() {
        "cryptbox_vault".to_string()
    } else {
        subdir.trim().to_string()
    };

    let res = (|| -> anyhow::Result<()> {
        config::validate_account_name(&name)?;
        if user.is_empty() || pass.is_empty() {
            anyhow::bail!("email and password are required");
        }
        let mut cfg = AppConfig::load(p)?;
        let obs = rclone::obscure_password(Some(p), pass)?;
        let mut options = BTreeMap::new();
        options.insert("user".to_string(), user);
        options.insert("pass".to_string(), obs);
        if !two_fa.trim().is_empty() {
            options.insert("2fa".to_string(), two_fa.trim().to_string());
        }
        cfg.add_account(CloudAccount {
            name,
            provider: AccountProvider::Mega,
            enabled: true,
            remote_subdir: subdir,
            options,
        })?;
        cfg.save(p)?;
        rclone::write_rclone_config(p, &cfg)?;
        let _ = cryptbox::devices::publish_pool_config_to_cloud(p, &cfg);
        Ok(())
    })();

    match res {
        Ok(()) => ok_json(serde_json::json!({})),
        Err(e) => err_json(format!("{e:#}")),
    }
}

#[unsafe(no_mangle)]
pub extern "system" fn Java_com_cryptbox_app_CryptBoxBridge_nativeAddCustom(
    mut env: JNIEnv,
    _class: JClass,
    name: JString,
    rclone_type: JString,
    subdir: JString,
    opts_lines: JString,
) -> jstring {
    let p = paths();
    let name = get_str(&mut env, &name).trim().to_string();
    let rclone_type = get_str(&mut env, &rclone_type).trim().to_string();
    let subdir = get_str(&mut env, &subdir).trim().to_string();
    let opts_raw = get_str(&mut env, &opts_lines);

    let res = (|| -> anyhow::Result<()> {
        config::validate_account_name(&name)?;
        if rclone_type.is_empty() {
            anyhow::bail!("rclone backend type is required");
        }
        let mut cfg = AppConfig::load(&p)?;
        let mut options = BTreeMap::new();
        for line in opts_raw.lines() {
            let t = line.trim();
            if t.is_empty() || t.starts_with('#') {
                continue;
            }
            if let Some((k, v)) = t.split_once('=') {
                let key = k.trim();
                let val = v.trim();
                if let Some(real_key) = key.strip_suffix("_plain") {
                    options.insert(
                        real_key.to_string(),
                        rclone::obscure_password(Some(&p), val)?,
                    );
                } else {
                    options.insert(key.to_string(), val.to_string());
                }
            }
        }
        cfg.add_account(CloudAccount {
            name,
            provider: AccountProvider::Generic(rclone_type),
            enabled: true,
            remote_subdir: if subdir.is_empty() {
                "cryptbox_vault".to_string()
            } else {
                subdir
            },
            options,
        })?;
        cfg.save(&p)?;
        rclone::write_rclone_config(&p, &cfg)?;
        let _ = cryptbox::devices::publish_pool_config_to_cloud(&p, &cfg);
        Ok(())
    })();

    let out = match res {
        Ok(()) => ok_json(serde_json::json!({})),
        Err(e) => err_json(format!("{e:#}")),
    };
    to_jstring(&mut env, &out)
}

#[unsafe(no_mangle)]
pub extern "system" fn Java_com_cryptbox_app_CryptBoxBridge_nativeRemoveAccount(
    mut env: JNIEnv,
    _class: JClass,
    name: JString,
) -> jstring {
    let p = paths();
    let name = get_str(&mut env, &name);
    let res = (|| -> anyhow::Result<()> {
        let mut cfg = AppConfig::load(&p)?;
        cfg.remove_account(&name)?;
        cfg.save(&p)?;
        rclone::write_rclone_config(&p, &cfg)?;
        let _ = cryptbox::devices::publish_pool_config_to_cloud(&p, &cfg);
        Ok(())
    })();
    let out = match res {
        Ok(()) => ok_json(serde_json::json!({})),
        Err(e) => err_json(format!("{e:#}")),
    };
    to_jstring(&mut env, &out)
}

#[unsafe(no_mangle)]
pub extern "system" fn Java_com_cryptbox_app_CryptBoxBridge_nativeToggleAccount(
    mut env: JNIEnv,
    _class: JClass,
    name: JString,
) -> jstring {
    let p = paths();
    let name = get_str(&mut env, &name);
    let res = (|| -> anyhow::Result<()> {
        let mut cfg = AppConfig::load(&p)?;
        let Some(acc) = cfg.accounts.iter_mut().find(|a| a.name == name) else {
            anyhow::bail!("account '{name}' not found");
        };
        acc.enabled = !acc.enabled;
        cfg.save(&p)?;
        rclone::write_rclone_config(&p, &cfg)?;
        let _ = cryptbox::devices::publish_pool_config_to_cloud(&p, &cfg);
        Ok(())
    })();
    let out = match res {
        Ok(()) => ok_json(serde_json::json!({})),
        Err(e) => err_json(format!("{e:#}")),
    };
    to_jstring(&mut env, &out)
}

#[unsafe(no_mangle)]
pub extern "system" fn Java_com_cryptbox_app_CryptBoxBridge_nativeResolveConflict(
    mut env: JNIEnv,
    _class: JClass,
    conflict_rel: JString,
    choice: JString,
) -> jstring {
    let p = paths();
    let rel = get_str(&mut env, &conflict_rel);
    let ch = get_str(&mut env, &choice);
    let res = (|| -> anyhow::Result<()> {
        let cfg = AppConfig::load(&p)?;
        let parsed = match ch.to_lowercase().as_str() {
            "original" => ConflictChoice::KeepOriginal,
            "conflict" => ConflictChoice::KeepConflict,
            "both" => ConflictChoice::KeepBoth,
            other => anyhow::bail!("invalid choice '{other}'"),
        };
        sync::resolve_conflict(&cfg.sync_dir, &rel, parsed)?;
        let mut st = SyncStatus::load(&p);
        st.conflicts = sync::scan_conflicts(&cfg.sync_dir);
        let _ = st.save(&p);
        Ok(())
    })();
    let out = match res {
        Ok(()) => ok_json(serde_json::json!({})),
        Err(e) => err_json(format!("{e:#}")),
    };
    to_jstring(&mut env, &out)
}

#[unsafe(no_mangle)]
pub extern "system" fn Java_com_cryptbox_app_CryptBoxBridge_nativeUpdateSettings(
    mut env: JNIEnv,
    _class: JClass,
    bwlimit: JString,
    poll_secs: jint,
    excludes_text: JString,
) -> jstring {
    let p = paths();
    let bw = get_str(&mut env, &bwlimit);
    let ex_raw = get_str(&mut env, &excludes_text);
    let res = (|| -> anyhow::Result<bool> {
        let mut cfg = AppConfig::load(&p)?;
        config::validate_bwlimit(&bw)?;
        cfg.bwlimit = bw.trim().to_string();
        if poll_secs >= 10 {
            cfg.poll_interval_secs = poll_secs as u64;
        }
        let mut excludes_changed = false;
        if !ex_raw.is_empty() {
            let new_ex: Vec<String> = ex_raw
                .lines()
                .map(|s| s.trim().to_string())
                .filter(|s| !s.is_empty())
                .collect();
            if new_ex != cfg.exclude_patterns {
                cfg.exclude_patterns = new_ex;
                cfg.needs_resync = true;
                excludes_changed = true;
            }
        }
        cfg.save(&p)?;
        Ok(excludes_changed)
    })();
    let out = match res {
        Ok(changed) => ok_json(serde_json::json!({ "needsResync": changed })),
        Err(e) => err_json(format!("{e:#}")),
    };
    to_jstring(&mut env, &out)
}

#[unsafe(no_mangle)]
pub extern "system" fn Java_com_cryptbox_app_CryptBoxBridge_nativeQueryQuotaJson(
    mut env: JNIEnv,
    _class: JClass,
) -> jstring {
    let p = paths();
    let out = match AppConfig::load(&p) {
        Ok(cfg) => {
            let _ = rclone::write_rclone_config(&p, &cfg);
            let pool = rclone::query_pool_quota(&p, &cfg);
            serde_json::to_string(&pool).unwrap_or_else(err_json)
        }
        Err(e) => err_json(format!("{e:#}")),
    };
    to_jstring(&mut env, &out)
}

#[unsafe(no_mangle)]
pub extern "system" fn Java_com_cryptbox_app_CryptBoxBridge_nativeSync(
    mut env: JNIEnv,
    _class: JClass,
    force_resync: jboolean,
) -> jstring {
    let p = paths();
    let force = force_resync == JNI_TRUE;
    let out = match AppConfig::load(&p).and_then(|cfg| {
        sync::run_sync(
            &p,
            &cfg,
            SyncOptions {
                force_resync: force,
                force: false,
                dry_run: false,
            },
        )
    }) {
        Ok(r) => ok_json(serde_json::json!({
            "durationMs": r.duration_ms,
            "usedResync": r.used_resync
        })),
        Err(e) => err_json(format!("{e:#}")),
    };
    to_jstring(&mut env, &out)
}

#[unsafe(no_mangle)]
pub extern "system" fn Java_com_cryptbox_app_CryptBoxBridge_nativeExportBundle(
    mut env: JNIEnv,
    _class: JClass,
    out_path: JString,
    passphrase: JString,
) -> jstring {
    let p = paths();
    let out_p = PathBuf::from(get_str(&mut env, &out_path));
    let pass = get_str(&mut env, &passphrase);
    let out = match bundle::export_bundle(&p, &pass, &out_p) {
        Ok(()) => ok_json(serde_json::json!({})),
        Err(e) => err_json(format!("{e:#}")),
    };
    to_jstring(&mut env, &out)
}

#[unsafe(no_mangle)]
pub extern "system" fn Java_com_cryptbox_app_CryptBoxBridge_nativeImportBundle(
    mut env: JNIEnv,
    _class: JClass,
    in_path: JString,
    passphrase: JString,
    sync_dir: JString,
) -> jstring {
    let p = paths();
    let in_p = PathBuf::from(get_str(&mut env, &in_path));
    let pass = get_str(&mut env, &passphrase);
    let dir = get_str(&mut env, &sync_dir);
    let ov = if dir.trim().is_empty() {
        None
    } else {
        Some(PathBuf::from(dir))
    };
    let out = match bundle::import_bundle(&in_p, &pass, &p, ov) {
        Ok(cfg) => ok_json(serde_json::json!({
            "syncDir": cfg.sync_dir.to_string_lossy().to_string(),
            "accountCount": cfg.accounts.len()
        })),
        Err(e) => err_json(format!("{e:#}")),
    };
    to_jstring(&mut env, &out)
}

#[unsafe(no_mangle)]
pub extern "system" fn Java_com_cryptbox_app_CryptBoxBridge_nativeImportBundleFromUrl(
    mut env: JNIEnv,
    _class: JClass,
    url: JString,
    passphrase: JString,
    sync_dir: JString,
) -> jstring {
    let p = paths();
    let url_s = get_str(&mut env, &url);
    let pass = get_str(&mut env, &passphrase);
    let dir = get_str(&mut env, &sync_dir);
    let ov = if dir.trim().is_empty() {
        None
    } else {
        Some(PathBuf::from(dir))
    };
    let out = match bundle::import_bundle_from_http_lan(&url_s, &pass, &p, ov) {
        Ok(cfg) => ok_json(serde_json::json!({
            "syncDir": cfg.sync_dir.to_string_lossy().to_string(),
            "accountCount": cfg.accounts.len()
        })),
        Err(e) => err_json(format!("{e:#}")),
    };
    to_jstring(&mut env, &out)
}

fn decode_qr_grayscale(
    data: &[u8],
    width: usize,
    height: usize,
    row_stride: usize,
    pixel_stride: usize,
) -> anyhow::Result<Option<String>> {
    if width == 0
        || height == 0
        || width > 4096
        || height > 4096
        || row_stride < width
        || pixel_stride < 1
    {
        anyhow::bail!("invalid camera frame dimensions");
    }
    let max_idx = (height - 1)
        .saturating_mul(row_stride)
        .saturating_add((width - 1).saturating_mul(pixel_stride));
    if max_idx >= data.len() {
        anyhow::bail!("camera frame buffer too small");
    }

    let step = if width > 960 || height > 960 { 2usize } else { 1usize };
    let sw = width / step;
    let sh = height / step;
    if sw < 16 || sh < 16 {
        return Ok(None);
    }

    let mut img = rqrr::PreparedImage::prepare_from_greyscale(sw, sh, |x, y| {
        let sx = x * step;
        let sy = y * step;
        data[sy * row_stride + sx * pixel_stride]
    });
    for grid in img.detect_grids() {
        if let Ok((_meta, content)) = grid.decode() {
            let trimmed = content.trim();
            if !trimmed.is_empty() {
                return Ok(Some(trimmed.to_string()));
            }
        }
    }
    Ok(None)
}

#[unsafe(no_mangle)]
pub extern "system" fn Java_com_cryptbox_app_CryptBoxBridge_nativeDecodeQrGrayscale(
    mut env: JNIEnv,
    _class: JClass,
    y_plane: JByteArray,
    width: jint,
    height: jint,
    row_stride: jint,
    pixel_stride: jint,
) -> jstring {
    if width <= 0 || height <= 0 || row_stride < width || pixel_stride < 1 {
        return to_jstring(&mut env, &err_json("invalid camera frame dimensions"));
    }
    let Ok(data) = env.convert_byte_array(&y_plane) else {
        return to_jstring(&mut env, &err_json("failed to read camera frame bytes"));
    };
    let out = match decode_qr_grayscale(
        &data,
        width as usize,
        height as usize,
        row_stride as usize,
        pixel_stride as usize,
    ) {
        Ok(Some(text)) => ok_json(serde_json::json!({ "found": true, "text": text })),
        Ok(None) => ok_json(serde_json::json!({ "found": false })),
        Err(e) => err_json(format!("{e:#}")),
    };
    to_jstring(&mut env, &out)
}

#[unsafe(no_mangle)]
pub extern "system" fn Java_com_cryptbox_app_CryptBoxBridge_nativePairReceive(
    mut env: JNIEnv,
    _class: JClass,
    addr_or_uri: JString,
    code: JString,
    sync_dir: JString,
) -> jstring {
    let p = paths();
    let target = get_str(&mut env, &addr_or_uri);
    let pair_code = get_str(&mut env, &code);
    let dir = get_str(&mut env, &sync_dir);
    let ov = if dir.trim().is_empty() {
        None
    } else {
        Some(PathBuf::from(dir))
    };
    let out = match cryptbox::pairing::receive_pairing(&target, &pair_code, &p, ov) {
        Ok(cfg) => ok_json(serde_json::json!({
            "syncDir": cfg.sync_dir.to_string_lossy().to_string(),
            "accountCount": cfg.accounts.len()
        })),
        Err(e) => err_json(format!("{e:#}")),
    };
    to_jstring(&mut env, &out)
}

#[unsafe(no_mangle)]
pub extern "system" fn Java_com_cryptbox_app_CryptBoxBridge_nativeSearchPhotosJson(
    mut env: JNIEnv,
    _class: JClass,
    query: JString,
    only_favorites: jboolean,
    only_videos: jboolean,
) -> jstring {
    let p = paths();
    let q = get_str(&mut env, &query);
    let fav_only = only_favorites == JNI_TRUE;
    let vid_only = only_videos == JNI_TRUE;
    let out = match AppConfig::load(&p) {
        Ok(cfg) => {
            let all = cryptbox::photos::scan_vault_photos(&cfg.sync_dir);
            let memories = cryptbox::photos::build_memories_now(&all);
            let filtered = cryptbox::photos::filter_photos(&all, &q, fav_only, vid_only);
            let mem_json: Vec<serde_json::Value> = memories
                .iter()
                .map(|m| {
                    serde_json::json!({
                        "title": m.title,
                        "yearsAgo": m.years_ago,
                        "count": m.items.len()
                    })
                })
                .collect();
            ok_json(serde_json::json!({
                "totalCount": all.len(),
                "items": filtered,
                "memories": mem_json
            }))
        }
        Err(e) => err_json(format!("{e:#}")),
    };
    to_jstring(&mut env, &out)
}

#[unsafe(no_mangle)]
pub extern "system" fn Java_com_cryptbox_app_CryptBoxBridge_nativeTogglePhotoFavorite(
    mut env: JNIEnv,
    _class: JClass,
    rel_path: JString,
) -> jstring {
    let p = paths();
    let rel = get_str(&mut env, &rel_path);
    let out = match AppConfig::load(&p)
        .and_then(|cfg| cryptbox::photos::PhotoMetadataStore::toggle_favorite(&cfg.sync_dir, &rel))
    {
        Ok(now_fav) => ok_json(serde_json::json!({ "favorite": now_fav })),
        Err(e) => err_json(format!("{e:#}")),
    };
    to_jstring(&mut env, &out)
}

#[unsafe(no_mangle)]
pub extern "system" fn Java_com_cryptbox_app_CryptBoxBridge_nativeListVersionsJson(
    mut env: JNIEnv,
    _class: JClass,
) -> jstring {
    let p = paths();
    let cfg = AppConfig::load(&p).ok();
    let items = cryptbox::versions::list_versions_for_vault(
        &p,
        cfg.as_ref().map(|c| c.sync_dir.as_path()),
    );
    let total_bytes: u64 = items.iter().map(|v| v.size_bytes).sum();
    let out = ok_json(serde_json::json!({
        "totalBytes": total_bytes,
        "items": items
    }));
    to_jstring(&mut env, &out)
}

#[unsafe(no_mangle)]
pub extern "system" fn Java_com_cryptbox_app_CryptBoxBridge_nativeRestoreVersion(
    mut env: JNIEnv,
    _class: JClass,
    snapshot_id: JString,
    rel_path: JString,
) -> jstring {
    let p = paths();
    let snap = get_str(&mut env, &snapshot_id);
    let rel = get_str(&mut env, &rel_path);
    let out = match AppConfig::load(&p)
        .and_then(|cfg| cryptbox::versions::restore_version(&p, &cfg.sync_dir, &snap, &rel))
    {
        Ok(dest) => ok_json(serde_json::json!({
            "restoredTo": dest.to_string_lossy().to_string()
        })),
        Err(e) => err_json(format!("{e:#}")),
    };
    to_jstring(&mut env, &out)
}

#[unsafe(no_mangle)]
pub extern "system" fn Java_com_cryptbox_app_CryptBoxBridge_nativeRestoreAllDeleted(
    mut env: JNIEnv,
    _class: JClass,
) -> jstring {
    let p = paths();
    let out = match AppConfig::load(&p)
        .and_then(|cfg| cryptbox::versions::restore_all_deleted(&p, &cfg.sync_dir))
    {
        Ok((count, bytes)) => ok_json(serde_json::json!({
            "restoredCount": count,
            "restoredBytes": bytes
        })),
        Err(e) => err_json(format!("{e:#}")),
    };
    to_jstring(&mut env, &out)
}

#[unsafe(no_mangle)]
pub extern "system" fn Java_com_cryptbox_app_CryptBoxBridge_nativeEmptyTrash(
    mut env: JNIEnv,
    _class: JClass,
) -> jstring {
    let p = paths();
    let out = match cryptbox::versions::empty_trash(&p) {
        Ok((count, bytes)) => ok_json(serde_json::json!({
            "removedCount": count,
            "reclaimedBytes": bytes
        })),
        Err(e) => err_json(format!("{e:#}")),
    };
    to_jstring(&mut env, &out)
}

#[unsafe(no_mangle)]
pub extern "system" fn Java_com_cryptbox_app_CryptBoxBridge_nativeRemoveAccountEx(
    mut env: JNIEnv,
    _class: JClass,
    name: JString,
    migrate_files: jboolean,
    purge_remote: jboolean,
) -> jstring {
    let p = paths();
    let target = get_str(&mut env, &name);
    let do_migrate = migrate_files == JNI_TRUE;
    let do_purge = purge_remote == JNI_TRUE;
    let out = match AppConfig::load(&p).and_then(|mut cfg| {
        rclone::evacuate_and_remove_account(&p, &mut cfg, &target, do_migrate, do_purge)
    }) {
        Ok(report) => ok_json(serde_json::json!({
            "removedName": report.removed_name,
            "migratedFiles": report.migrated_files,
            "migratedBytes": report.migrated_bytes,
            "purgedRemote": report.purged_remote
        })),
        Err(e) => err_json(format!("{e:#}")),
    };
    to_jstring(&mut env, &out)
}

#[unsafe(no_mangle)]
pub extern "system" fn Java_com_cryptbox_app_CryptBoxBridge_nativeUpdateAccount(
    mut env: JNIEnv,
    _class: JClass,
    current_name: JString,
    new_name: JString,
    subdir: JString,
    user: JString,
    plain_pass: JString,
) -> jstring {
    let p = paths();
    let cur = get_str(&mut env, &current_name);
    let next_name = get_str(&mut env, &new_name);
    let next_subdir = get_str(&mut env, &subdir);
    let next_user = get_str(&mut env, &user);
    let next_pass = get_str(&mut env, &plain_pass);

    let res = (|| -> anyhow::Result<()> {
        let mut cfg = AppConfig::load(&p)?;
        let mut updated = cfg
            .accounts
            .iter()
            .find(|a| a.name == cur)
            .cloned()
            .ok_or_else(|| anyhow::anyhow!("account '{cur}' not found"))?;
        if !next_name.trim().is_empty() {
            updated.name = next_name.trim().to_string();
        }
        if !next_subdir.trim().is_empty() {
            updated.remote_subdir = next_subdir.trim().to_string();
        }
        if !next_user.trim().is_empty() {
            updated
                .options
                .insert("user".to_string(), next_user.trim().to_string());
        }
        if !next_pass.is_empty() {
            let obs = rclone::obscure_password(Some(&p), &next_pass)?;
            updated.options.insert("pass".to_string(), obs);
        }
        let changed = cfg.update_account(&cur, updated)?;
        if changed {
            let _ = sync::reset_bisync_state(&p);
        }
        cfg.save(&p)?;
        rclone::write_rclone_config(&p, &cfg)?;
        let _ = cryptbox::devices::publish_pool_config_to_cloud(&p, &cfg);
        Ok(())
    })();

    let out = match res {
        Ok(()) => ok_json(serde_json::json!({})),
        Err(e) => err_json(format!("{e:#}")),
    };
    to_jstring(&mut env, &out)
}

#[unsafe(no_mangle)]
pub extern "system" fn Java_com_cryptbox_app_CryptBoxBridge_nativeListCloudDirJson(
    mut env: JNIEnv,
    _class: JClass,
    rel_dir: JString,
) -> jstring {
    let p = paths();
    let rel = get_str(&mut env, &rel_dir);
    let out = match AppConfig::load(&p).and_then(|cfg| {
        let entries = rclone::list_cloud_vault_dir(&p, &cfg, &rel)?;
        let mapped: Vec<serde_json::Value> = entries
            .into_iter()
            .map(|e| {
                let is_local = cfg.sync_dir.join(&e.rel_path).exists();
                serde_json::json!({
                    "name": e.name,
                    "relPath": e.rel_path,
                    "isDir": e.is_dir,
                    "size": e.size_bytes,
                    "isLocal": is_local,
                })
            })
            .collect();
        Ok(ok_json(serde_json::json!({ "entries": mapped })))
    }) {
        Ok(s) => s,
        Err(e) => err_json(format!("{e:#}")),
    };
    to_jstring(&mut env, &out)
}

#[unsafe(no_mangle)]
pub extern "system" fn Java_com_cryptbox_app_CryptBoxBridge_nativeDownloadCloudItem(
    mut env: JNIEnv,
    _class: JClass,
    rel_path: JString,
    is_dir: jboolean,
) -> jstring {
    let p = paths();
    let rel = get_str(&mut env, &rel_path);
    let out = match AppConfig::load(&p).and_then(|cfg| {
        let dest = rclone::download_cloud_vault_item(&p, &cfg, &rel, is_dir == JNI_TRUE)?;
        Ok(ok_json(serde_json::json!({
            "localPath": dest.to_string_lossy().to_string(),
        })))
    }) {
        Ok(s) => s,
        Err(e) => err_json(format!("{e:#}")),
    };
    to_jstring(&mut env, &out)
}

#[unsafe(no_mangle)]
pub extern "system" fn Java_com_cryptbox_app_CryptBoxBridge_nativeListSelectiveFoldersJson(
    mut env: JNIEnv,
    _class: JClass,
) -> jstring {
    let p = paths();
    let out = match AppConfig::load(&p).map(|cfg| {
        let mut folders = rclone::list_vault_folders(&p, &cfg).unwrap_or_default();
        for ex in &cfg.selective_excluded_folders {
            if !folders.iter().any(|f| f == ex) {
                folders.push(ex.clone());
            }
        }
        folders.sort();
        folders.dedup();
        ok_json(serde_json::json!({
            "folders": folders,
            "excluded": cfg.selective_excluded_folders,
        }))
    }) {
        Ok(s) => s,
        Err(e) => err_json(format!("{e:#}")),
    };
    to_jstring(&mut env, &out)
}

#[unsafe(no_mangle)]
pub extern "system" fn Java_com_cryptbox_app_CryptBoxBridge_nativeApplySelectiveFolders(
    mut env: JNIEnv,
    _class: JClass,
    excluded_lines: JString,
    remove_local: jboolean,
) -> jstring {
    let p = paths();
    let raw_lines = get_str(&mut env, &excluded_lines);
    let excluded: Vec<String> = raw_lines
        .lines()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string)
        .collect();
    let out = match AppConfig::load(&p).and_then(|mut cfg| {
        let rep = sync::apply_selective_sync_folders(&p, &mut cfg, excluded, remove_local == JNI_TRUE)?;
        Ok(ok_json(serde_json::json!({
            "excludedCount": rep.excluded_folders.len(),
            "removedLocal": rep.removed_local_folders.len(),
        })))
    }) {
        Ok(s) => s,
        Err(e) => err_json(format!("{e:#}")),
    };
    to_jstring(&mut env, &out)
}

#[unsafe(no_mangle)]
pub extern "system" fn Java_com_cryptbox_app_CryptBoxBridge_nativeCheckPoolUpdateJson(
    mut env: JNIEnv,
    _class: JClass,
) -> jstring {
    let p = paths();
    let out = match AppConfig::load(&p).and_then(|cfg| {
        match cryptbox::devices::check_cloud_pool_update(&p, &cfg)? {
            Some(upd) => Ok(ok_json(serde_json::json!({
                "hasUpdate": true,
                "origin": upd.origin_hostname,
                "added": upd.added_accounts,
                "updated": upd.updated_accounts,
                "removed": upd.removed_accounts,
            }))),
            None => Ok(ok_json(serde_json::json!({ "hasUpdate": false }))),
        }
    }) {
        Ok(s) => s,
        Err(e) => err_json(format!("{e:#}")),
    };
    to_jstring(&mut env, &out)
}

#[unsafe(no_mangle)]
pub extern "system" fn Java_com_cryptbox_app_CryptBoxBridge_nativeApplyPoolUpdate(
    mut env: JNIEnv,
    _class: JClass,
) -> jstring {
    let p = paths();
    let out = match AppConfig::load(&p).and_then(|mut cfg| {
        if let Some(upd) = cryptbox::devices::check_cloud_pool_update(&p, &cfg)? {
            let count = cryptbox::devices::apply_cloud_pool_update(&p, &mut cfg, &upd)?;
            let _ = sync::reset_bisync_state(&p);
            Ok(ok_json(serde_json::json!({ "accountCount": count })))
        } else {
            Ok(ok_json(serde_json::json!({ "accountCount": cfg.accounts.len() })))
        }
    }) {
        Ok(s) => s,
        Err(e) => err_json(format!("{e:#}")),
    };
    to_jstring(&mut env, &out)
}

#[cfg(test)]
mod tests {
    use super::decode_qr_grayscale;
    use qrcode::{Color, QrCode};

    fn render_qr_grayscale(
        payload: &str,
        module_px: usize,
        row_stride_pad: usize,
        pixel_stride: usize,
        min_canvas: usize,
    ) -> (Vec<u8>, usize, usize, usize) {
        let code = QrCode::new(payload.as_bytes()).unwrap();
        let mods = code.width();
        let quiet = 4usize;
        let qr_px = (mods + quiet * 2) * module_px;
        let side = qr_px.max(min_canvas);
        let row_stride = side * pixel_stride + row_stride_pad;
        let mut buf = vec![255u8; side * row_stride];
        let offset = (side - qr_px) / 2;

        for my in 0..mods {
            for mx in 0..mods {
                if code[(mx, my)] == Color::Dark {
                    let y0 = offset + (my + quiet) * module_px;
                    let x0 = offset + (mx + quiet) * module_px;
                    for dy in 0..module_px {
                        for dx in 0..module_px {
                            let idx = (y0 + dy) * row_stride + (x0 + dx) * pixel_stride;
                            buf[idx] = 0;
                        }
                    }
                }
            }
        }
        (buf, side, side, row_stride)
    }

    #[test]
    fn test_decode_qr_grayscale_standard_frame() {
        let payload = "cryptbox://bundle?url=http://192.168.1.50:49152/abc123/vault.cryptbox";
        let (buf, w, h, rs) = render_qr_grayscale(payload, 6, 0, 1, 0);
        assert!(w <= 960);
        let decoded = decode_qr_grayscale(&buf, w, h, rs, 1).unwrap();
        assert_eq!(decoded.as_deref(), Some(payload));
    }

    #[test]
    fn test_decode_qr_grayscale_padded_row_stride_and_pixel_stride() {
        let payload = "cryptbox://pair?addr=192.168.1.20:41234&code=123456";
        let (buf, w, h, rs) = render_qr_grayscale(payload, 6, 64, 2, 0);
        let decoded = decode_qr_grayscale(&buf, w, h, rs, 2).unwrap();
        assert_eq!(decoded.as_deref(), Some(payload));
    }

    #[test]
    fn test_decode_qr_grayscale_high_res_downscale() {
        let payload = "cryptbox://pair?addr=10.0.0.5:45555&code=654321";
        let (buf, w, h, rs) = render_qr_grayscale(payload, 20, 0, 1, 1200);
        assert!(w > 960 && h > 960);
        let decoded = decode_qr_grayscale(&buf, w, h, rs, 1).unwrap();
        assert_eq!(decoded.as_deref(), Some(payload));
    }

    #[test]
    fn test_decode_qr_grayscale_blank_and_invalid_dimensions() {
        let blank = vec![255u8; 64 * 64];
        assert_eq!(decode_qr_grayscale(&blank, 64, 64, 64, 1).unwrap(), None);

        assert!(decode_qr_grayscale(&blank, 0, 64, 64, 1).is_err());
        assert!(decode_qr_grayscale(&blank, 4097, 64, 4097, 1).is_err());
        assert!(decode_qr_grayscale(&blank, 64, 64, 32, 1).is_err());
        assert!(decode_qr_grayscale(&blank, 64, 64, 64, 0).is_err());
        assert!(decode_qr_grayscale(&blank[..100], 64, 64, 64, 1).is_err());
    }
}
