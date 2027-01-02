use crate::config::AppPaths;
use anyhow::{Context, Result};
use std::fs;
use std::path::PathBuf;
use std::process::{Command, Stdio};
use zeroize::Zeroizing;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum KeyringBackend {
    EnvVar,
    RamMasterPassphrase,
    GnomeSecretTool,
    WindowsDpapi,
    AndroidKeystore,
    LocalKeyFile,
}

impl KeyringBackend {
    pub fn label(self) -> &'static str {
        match self {
            KeyringBackend::EnvVar => "Environment Variable (CRYPTBOX_CONFIG_PASS)",
            KeyringBackend::RamMasterPassphrase => "Zero-Trust RAM-Only Master Passphrase (No Key on Disk)",
            KeyringBackend::GnomeSecretTool => "GNOME Keyring / Secret Service (secret-tool)",
            KeyringBackend::WindowsDpapi => "Windows DPAPI (Current User)",
            KeyringBackend::AndroidKeystore => "Android Keystore (TEE/StrongBox AES-GCM)",
            KeyringBackend::LocalKeyFile => "Local Protected Keyfile (chmod 600)",
        }
    }
}

pub struct KeyringSecret {
    pub password: Zeroizing<String>,
    pub backend: KeyringBackend,
}

fn key_file_path(paths: &AppPaths) -> PathBuf {
    paths.config_dir.join(".config_key")
}

fn can_use_secret_tool() -> bool {
    if !cfg!(target_os = "linux") {
        return false;
    }
    // Never touch the host user's GNOME keyring inside isolated test profiles.
    if std::env::var_os("CRYPTBOX_HOME").is_some() {
        return false;
    }
    if std::env::var_os("DBUS_SESSION_BUS_ADDRESS").is_none() {
        return false;
    }
    Command::new("secret-tool")
        .arg("--version")
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()
        .is_ok()
}

fn secret_tool_account_for_paths(paths: &AppPaths) -> String {
    if paths
        .config_dir
        .parent()
        .and_then(|p| p.file_name())
        .and_then(|n| n.to_str())
        == Some("profiles")
        && let Some(profile_name) = paths.config_dir.file_name().and_then(|n| n.to_str())
        && !profile_name.is_empty()
    {
        return format!("rclone-config-pass-{profile_name}");
    }
    "rclone-config-pass".to_string()
}

fn lookup_secret_tool_account(account: &str) -> Option<Zeroizing<String>> {
    let out = Command::new("secret-tool")
        .args(["lookup", "service", "cryptbox", "account", account])
        .output()
        .ok()?;
    if !out.status.success() {
        return None;
    }
    let val = String::from_utf8_lossy(&out.stdout).trim().to_string();
    if val.is_empty() {
        None
    } else {
        Some(Zeroizing::new(val))
    }
}

fn lookup_secret_tool(paths: &AppPaths) -> Option<Zeroizing<String>> {
    let scoped = secret_tool_account_for_paths(paths);
    if let Some(val) = lookup_secret_tool_account(&scoped) {
        return Some(val);
    }
    // Backward-compatibility fallback for entries created before per-profile scoping.
    if scoped != "rclone-config-pass" {
        return lookup_secret_tool_account("rclone-config-pass");
    }
    None
}

fn store_secret_tool(paths: &AppPaths, secret: &str) -> bool {
    use std::io::Write;
    let account = secret_tool_account_for_paths(paths);
    let label = if account == "rclone-config-pass" {
        "--label=CryptBox rclone.conf Key".to_string()
    } else {
        format!(
            "--label=CryptBox Key ({})",
            account.trim_start_matches("rclone-config-pass-")
        )
    };
    let Ok(mut child) = Command::new("secret-tool")
        .args(["store", &label, "service", "cryptbox", "account", &account])
        .stdin(Stdio::piped())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
    else {
        return false;
    };
    if let Some(mut stdin) = child.stdin.take() {
        let _ = stdin.write_all(secret.as_bytes());
    }
    child.wait().is_ok_and(|s| s.success())
}

#[cfg(target_os = "windows")]
fn dpapi_key_file_path(paths: &AppPaths) -> PathBuf {
    paths.config_dir.join(".config_key.dpapi")
}

#[cfg(target_os = "windows")]
fn store_windows_dpapi(paths: &AppPaths, secret: &str) -> bool {
    use windows_sys::Win32::Foundation::LocalFree;
    use windows_sys::Win32::Security::Cryptography::{
        CRYPT_INTEGER_BLOB, CRYPTPROTECT_UI_FORBIDDEN, CryptProtectData,
    };

    let input_bytes = secret.as_bytes();
    let in_blob = CRYPT_INTEGER_BLOB {
        cbData: input_bytes.len() as u32,
        pbData: input_bytes.as_ptr() as *mut u8,
    };
    let mut out_blob = CRYPT_INTEGER_BLOB {
        cbData: 0,
        pbData: std::ptr::null_mut(),
    };
    unsafe {
        if CryptProtectData(
            &in_blob,
            std::ptr::null(),
            std::ptr::null(),
            std::ptr::null(),
            std::ptr::null(),
            CRYPTPROTECT_UI_FORBIDDEN,
            &mut out_blob,
        ) == 0
        {
            return false;
        }
        let slice = std::slice::from_raw_parts(out_blob.pbData, out_blob.cbData as usize);
        let ok = crate::write_private_atomic(&dpapi_key_file_path(paths), slice).is_ok();
        LocalFree(out_blob.pbData as _);
        ok
    }
}

#[cfg(target_os = "windows")]
fn lookup_windows_dpapi(paths: &AppPaths) -> Option<Zeroizing<String>> {
    use windows_sys::Win32::Foundation::LocalFree;
    use windows_sys::Win32::Security::Cryptography::{
        CRYPT_INTEGER_BLOB, CRYPTPROTECT_UI_FORBIDDEN, CryptUnprotectData,
    };

    let raw = fs::read(dpapi_key_file_path(paths)).ok()?;
    let in_blob = CRYPT_INTEGER_BLOB {
        cbData: raw.len() as u32,
        pbData: raw.as_ptr() as *mut u8,
    };
    let mut out_blob = CRYPT_INTEGER_BLOB {
        cbData: 0,
        pbData: std::ptr::null_mut(),
    };
    unsafe {
        if CryptUnprotectData(
            &in_blob,
            std::ptr::null_mut(),
            std::ptr::null(),
            std::ptr::null(),
            std::ptr::null(),
            CRYPTPROTECT_UI_FORBIDDEN,
            &mut out_blob,
        ) == 0
        {
            return None;
        }
        let slice = std::slice::from_raw_parts(out_blob.pbData, out_blob.cbData as usize);
        let res = std::str::from_utf8(slice)
            .ok()
            .map(|s| Zeroizing::new(s.trim().to_string()))
            .filter(|s| !s.is_empty());
        LocalFree(out_blob.pbData as _);
        res
    }
}

/// Directly reads the local `.config_key` file if present and non-empty.
pub fn lookup_local_keyfile_pass(paths: &AppPaths) -> Option<KeyringSecret> {
    let kp = key_file_path(paths);
    if kp.is_file()
        && let Ok(raw) = fs::read_to_string(&kp)
    {
        let trimmed = raw.trim().to_string();
        if !trimmed.is_empty() {
            return Some(KeyringSecret {
                password: Zeroizing::new(trimmed),
                backend: KeyringBackend::LocalKeyFile,
            });
        }
    }
    #[cfg(target_os = "windows")]
    if let Some(pw) = lookup_windows_dpapi(paths) {
        return Some(KeyringSecret {
            password: pw,
            backend: KeyringBackend::WindowsDpapi,
        });
    }
    None
}

/// Deletes any persisted keyring / `.config_key` secrets for this profile (used by Zero-Trust RAM-Only mode).
pub fn purge_stored_keys(paths: &AppPaths) {
    let _ = fs::remove_file(key_file_path(paths));
    #[cfg(target_os = "windows")]
    {
        let _ = fs::remove_file(dpapi_key_file_path(paths));
    }
    if can_use_secret_tool() {
        let account = secret_tool_account_for_paths(paths);
        let _ = Command::new("secret-tool")
            .args(["clear", "service", "cryptbox", "account", &account])
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status();
    }
}

/// Looks up an existing `rclone.conf` encryption password without creating one.
/// In Zero-Trust RAM-Only mode, derives strictly in RAM and NEVER touches disk or OS keyring.
pub fn lookup_config_pass(paths: &AppPaths) -> Option<KeyringSecret> {
    if crate::config::is_zero_trust_config(paths) {
        let mp = crate::pqcrypto::get_ram_master_passphrase(paths)?;
        let derived = crate::pqcrypto::derive_zerotrust_rclone_pass(paths, mp.as_str());
        return Some(KeyringSecret {
            password: derived,
            backend: KeyringBackend::RamMasterPassphrase,
        });
    }

    if let Ok(env_pw) = std::env::var("CRYPTBOX_CONFIG_PASS")
        && !env_pw.trim().is_empty()
    {
        return Some(KeyringSecret {
            password: Zeroizing::new(env_pw.trim().to_string()),
            backend: if cfg!(target_os = "android") {
                KeyringBackend::AndroidKeystore
            } else {
                KeyringBackend::EnvVar
            },
        });
    }

    if can_use_secret_tool()
        && let Some(pw) = lookup_secret_tool(paths)
    {
        return Some(KeyringSecret {
            password: pw,
            backend: KeyringBackend::GnomeSecretTool,
        });
    }

    #[cfg(target_os = "windows")]
    if let Some(pw) = lookup_windows_dpapi(paths) {
        return Some(KeyringSecret {
            password: pw,
            backend: KeyringBackend::WindowsDpapi,
        });
    }

    lookup_local_keyfile_pass(paths)
}

/// Retrieves or creates a strong random password for encrypting `rclone.conf` natively.
pub fn get_or_create_config_pass(paths: &AppPaths) -> Result<KeyringSecret> {
    if let Some(existing) = lookup_config_pass(paths) {
        return Ok(existing);
    }

    paths.ensure_dirs()?;
    let generated = Zeroizing::new(crate::generate_secret(32));

    if can_use_secret_tool() && store_secret_tool(paths, generated.as_str()) {
        return Ok(KeyringSecret {
            password: generated,
            backend: KeyringBackend::GnomeSecretTool,
        });
    }

    #[cfg(target_os = "windows")]
    if std::env::var_os("CRYPTBOX_HOME").is_none()
        && store_windows_dpapi(paths, generated.as_str())
    {
        return Ok(KeyringSecret {
            password: generated,
            backend: KeyringBackend::WindowsDpapi,
        });
    }

    let kp = key_file_path(paths);
    crate::write_private_atomic(&kp, generated.as_bytes())
        .with_context(|| format!("failed to write {}", kp.display()))?;
    Ok(KeyringSecret {
        password: generated,
        backend: KeyringBackend::LocalKeyFile,
    })
}

/// Reports whether the given `rclone.conf` file currently uses native rclone encryption.
pub fn is_rclone_conf_encrypted(paths: &AppPaths) -> bool {
    fs::read_to_string(paths.rclone_conf())
        .is_ok_and(|s| s.contains("RCLONE_ENCRYPT_V0"))
}

/// Reports whether `config.toml` secrets are encrypted with the keyring-backed AES-256-GCM / Dual-Cipher envelope.
pub fn is_config_toml_encrypted(paths: &AppPaths) -> bool {
    fs::read_to_string(paths.config_toml()).is_ok_and(|s| {
        s.starts_with(crate::config::ENCRYPTED_CONFIG_HEADER)
            || s.starts_with(crate::config::ENCRYPTED_CONFIG_HEADER_V2)
            || s.starts_with(crate::config::ZEROTRUST_CONFIG_HEADER_V2)
    })
}

/// Reports which backend will be used for storing the `rclone.conf` encryption key.
pub fn active_backend_label(paths: &AppPaths) -> &'static str {
    if let Some(sec) = lookup_config_pass(paths) {
        return sec.backend.label();
    }
    if can_use_secret_tool() {
        KeyringBackend::GnomeSecretTool.label()
    } else {
        KeyringBackend::LocalKeyFile.label()
    }
}
