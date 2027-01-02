use crate::config::{
    AccountProvider, AppConfig, AppPaths, CloudAccount, POOL_REMOTE_NAME, VAULT_REMOTE_NAME,
};
use anyhow::{Context, Result, bail};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::fs;
use std::path::PathBuf;
use std::process::Command;

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct AccountQuota {
    pub name: String,
    pub provider: String,
    pub enabled: bool,
    pub total_bytes: Option<u64>,
    pub used_bytes: Option<u64>,
    pub free_bytes: Option<u64>,
    pub error: Option<String>,
    #[serde(default)]
    pub quota_unsupported: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct PoolQuota {
    pub accounts: Vec<AccountQuota>,
    pub total_bytes: u64,
    pub used_bytes: u64,
    pub free_bytes: u64,
    pub known_count: usize,
}

#[derive(Debug, Deserialize)]
struct RcloneAboutJson {
    total: Option<u64>,
    used: Option<u64>,
    free: Option<u64>,
}

/// Parses an `rclone version` output string (e.g. `"rclone v1.73.5"` or `"rclone v1.60.1-DEV"`)
/// into a `(major, minor, patch)` version tuple.
pub fn parse_rclone_version_tuple(version_output: &str) -> Option<(u32, u32, u32)> {
    let first_line = version_output.lines().next()?.trim();
    let tok = first_line
        .split_whitespace()
        .find(|t| t.starts_with('v') || t.starts_with(|c: char| c.is_ascii_digit()))?;
    let clean = tok.strip_prefix('v').unwrap_or(tok);
    let mut parts = clean.split('.');
    let major: u32 = parts.next()?.parse().ok()?;
    let minor: u32 = parts.next()?.parse().ok()?;
    let patch_raw = parts.next().unwrap_or("0");
    let patch_digits: String = patch_raw
        .chars()
        .take_while(|c| c.is_ascii_digit())
        .collect();
    let patch: u32 = if patch_digits.is_empty() {
        0
    } else {
        patch_digits.parse().ok()?
    };
    Some((major, minor, patch))
}

fn probe_rclone_version(path: &std::path::Path) -> Option<(u32, u32, u32)> {
    let mut cmd = Command::new(path);
    #[cfg(target_os = "windows")]
    {
        use std::os::windows::process::CommandExt;
        const CREATE_NO_WINDOW: u32 = 0x0800_0000;
        cmd.creation_flags(CREATE_NO_WINDOW);
    }
    let out = cmd.arg("version").output().ok()?;
    if !out.status.success() {
        return None;
    }
    parse_rclone_version_tuple(&String::from_utf8_lossy(&out.stdout))
}

fn resolve_best_rclone() -> (PathBuf, (u32, u32, u32)) {
    let bin_name = if cfg!(windows) {
        "rclone.exe"
    } else {
        "rclone"
    };
    let mut candidates: Vec<PathBuf> = Vec::new();
    let mut push_unique = |p: PathBuf| {
        if p.is_file() && !candidates.contains(&p) {
            candidates.push(p);
        }
    };

    if let Ok(exe) = std::env::current_exe()
        && let Some(dir) = exe.parent()
    {
        let skip_sys_dir = !cfg!(windows)
            && matches!(
                dir.to_str(),
                Some("/usr/bin" | "/bin" | "/usr/sbin" | "/sbin")
            );
        if !skip_sys_dir {
            push_unique(dir.join(bin_name));
        }
    }

    #[cfg(target_os = "linux")]
    push_unique(PathBuf::from("/usr/lib/cryptbox/rclone"));

    #[cfg(unix)]
    push_unique(PathBuf::from("/usr/local/bin/rclone"));

    if let Some(path_var) = std::env::var_os("PATH") {
        for dir in std::env::split_paths(&path_var) {
            push_unique(dir.join(bin_name));
        }
    }

    #[cfg(unix)]
    push_unique(PathBuf::from("/usr/bin/rclone"));

    let mut best: Option<(PathBuf, (u32, u32, u32))> = None;
    for cand in candidates {
        if let Some(ver) = probe_rclone_version(&cand)
            && best.as_ref().is_none_or(|(_, bv)| ver > *bv)
        {
            best = Some((cand, ver));
        }
    }

    best.unwrap_or_else(|| (PathBuf::from(bin_name), (0, 0, 0)))
}

static RESOLVED_RCLONE: std::sync::OnceLock<(PathBuf, (u32, u32, u32))> =
    std::sync::OnceLock::new();

/// Resolves the best `rclone` executable path:
/// 1. `CRYPTBOX_RCLONE_BIN` environment variable (dynamic, never cached)
/// 2. Highest-version `rclone` found among portable sibling (excluding `/usr/bin`),
///    `/usr/lib/cryptbox/rclone`, `/usr/local/bin/rclone`, `PATH`, and `/usr/bin/rclone`
/// 3. Fallback to `"rclone"` / `"rclone.exe"`
pub fn rclone_bin() -> PathBuf {
    if let Ok(custom) = std::env::var("CRYPTBOX_RCLONE_BIN") {
        let p = PathBuf::from(custom);
        if !p.as_os_str().is_empty() {
            return p;
        }
    }
    RESOLVED_RCLONE.get_or_init(resolve_best_rclone).0.clone()
}

/// Returns the detected `(major, minor, patch)` version of the active `rclone` binary.
pub fn detected_rclone_version() -> (u32, u32, u32) {
    if let Ok(custom) = std::env::var("CRYPTBOX_RCLONE_BIN") {
        let p = PathBuf::from(custom);
        if !p.as_os_str().is_empty() {
            return probe_rclone_version(&p).unwrap_or((0, 0, 0));
        }
    }
    RESOLVED_RCLONE.get_or_init(resolve_best_rclone).1
}

/// Constructs a `Command` for invoking `rclone` with platform-specific tweaks
/// (no console window flash on Windows; writable temp/cache/home dirs on Android).
pub fn rclone_command(paths: Option<&AppPaths>) -> Command {
    let mut cmd = Command::new(rclone_bin());

    #[cfg(target_os = "windows")]
    {
        use std::os::windows::process::CommandExt;
        const CREATE_NO_WINDOW: u32 = 0x0800_0000;
        cmd.creation_flags(CREATE_NO_WINDOW);
    }

    if let Some(p) = paths {
        let tmp = p.tmp_dir();
        let _ = fs::create_dir_all(&tmp);
        if cfg!(target_os = "android") {
            let cache = p.data_dir.join("cache");
            let _ = fs::create_dir_all(&cache);
            cmd.env("HOME", &p.data_dir);
            cmd.env("TMPDIR", &tmp);
            cmd.env("XDG_CACHE_HOME", &cache);
            cmd.env("XDG_CONFIG_HOME", &p.config_dir);
        } else if std::env::var_os("CRYPTBOX_HOME").is_some() {
            cmd.env("TMPDIR", &tmp);
        }

        // Supply keyring-backed RCLONE_CONFIG_PASS whenever rclone.conf is encrypted.
        if let Some(sec) = crate::keyring::lookup_config_pass(p) {
            cmd.env("RCLONE_CONFIG_PASS", sec.password.as_str());
        }
    }

    cmd
}

pub fn check_rclone_installed() -> Result<String> {
    let bin = rclone_bin();
    let out = rclone_command(None)
        .arg("version")
        .output()
        .with_context(|| {
            format!(
                "failed to execute `{}`. Please install rclone or bundle it beside CryptBox.",
                bin.display()
            )
        })?;
    if !out.status.success() {
        bail!(
            "rclone returned error: {}",
            String::from_utf8_lossy(&out.stderr)
        );
    }
    let first_line = String::from_utf8_lossy(&out.stdout)
        .lines()
        .next()
        .unwrap_or("rclone")
        .trim()
        .to_string();
    Ok(first_line)
}

/// Upstream rclone fixed AES-256-CTR key from `fs/config/obscure/obscure.go`.
const RCLONE_OBSCURE_KEY: [u8; 32] = [
    0x9c, 0x93, 0x5b, 0x48, 0x73, 0x0a, 0x55, 0x4d,
    0x6b, 0xfd, 0x7c, 0x63, 0xc8, 0x86, 0xa9, 0x2b,
    0xd3, 0x90, 0x19, 0x8e, 0xb8, 0x12, 0x8a, 0xfb,
    0xf4, 0xde, 0x16, 0x2b, 0x8b, 0x95, 0xf6, 0x38,
];

/// Pure-Rust implementation of `rclone obscure` (AES-256-CTR + random 16-byte IV + base64url).
/// Avoids passing plaintext passwords on CLI `argv` (`/proc/<pid>/cmdline`) and eliminates subprocess overhead.
pub fn obscure_password(_paths: Option<&AppPaths>, plain: &str) -> Result<String> {
    use aes::Aes256;
    use base64::Engine;
    use base64::engine::general_purpose::URL_SAFE_NO_PAD;
    use ctr::Ctr128BE;
    use ctr::cipher::{KeyIvInit, StreamCipher};
    use rand::RngCore;
    use zeroize::Zeroizing;

    let mut iv = [0u8; 16];
    rand::thread_rng().fill_bytes(&mut iv);
    let mut buf = Zeroizing::new(Vec::with_capacity(16 + plain.len()));
    buf.extend_from_slice(&iv);
    buf.extend_from_slice(plain.as_bytes());
    let mut cipher = Ctr128BE::<Aes256>::new(&RCLONE_OBSCURE_KEY.into(), &iv.into());
    cipher.apply_keystream(&mut buf[16..]);
    Ok(URL_SAFE_NO_PAD.encode(buf.as_slice()))
}

/// Pure-Rust implementation of `rclone reveal` (AES-256-CTR + base64url).
/// Eliminates repeated `rclone reveal` subprocess spawns during manifest, push, and LAN-sync key derivation.
pub fn reveal_password(_paths: Option<&AppPaths>, obscured: &str) -> Result<String> {
    use aes::Aes256;
    use base64::Engine;
    use base64::engine::general_purpose::{URL_SAFE, URL_SAFE_NO_PAD};
    use ctr::Ctr128BE;
    use ctr::cipher::{KeyIvInit, StreamCipher};
    use zeroize::Zeroizing;

    if obscured.is_empty() {
        return Ok(String::new());
    }
    let trimmed = obscured.trim();
    let raw = Zeroizing::new(
        URL_SAFE_NO_PAD
            .decode(trimmed)
            .or_else(|_| URL_SAFE.decode(trimmed))
            .context("rclone reveal failed: invalid base64url input")?,
    );
    if raw.len() < 16 {
        bail!("rclone reveal failed: input too short to contain IV");
    }
    let iv: [u8; 16] = raw[..16]
        .try_into()
        .map_err(|_| anyhow::anyhow!("rclone reveal failed: invalid IV"))?;
    let mut pt = Zeroizing::new(raw[16..].to_vec());
    let mut cipher = Ctr128BE::<Aes256>::new(&RCLONE_OBSCURE_KEY.into(), &iv.into());
    cipher.apply_keystream(&mut pt);
    let text = String::from_utf8(std::mem::take(&mut *pt))
        .context("rclone reveal failed: decrypted bytes are not valid UTF-8")?;
    Ok(text)
}

/// Launches `rclone authorize <backend>` so the user can sign in via their browser and returns the JSON token.
pub fn authorize_oauth(paths: Option<&AppPaths>, backend: &str) -> Result<String> {
    let out = rclone_command(paths)
        .args(["authorize", backend])
        .output()
        .with_context(|| format!("failed to run `rclone authorize {backend}`"))?;
    let stdout = String::from_utf8_lossy(&out.stdout);
    let stderr = String::from_utf8_lossy(&out.stderr);
    if !out.status.success() {
        bail!(
            "OAuth authorization failed for {backend}: {}",
            stderr.trim()
        );
    }
    if let Some(tok) = extract_oauth_token(&stdout) {
        return Ok(tok);
    }
    if let Some(tok) = extract_oauth_token(&stderr) {
        return Ok(tok);
    }
    bail!("could not parse OAuth token from `rclone authorize {backend}` output")
}

fn extract_oauth_token(text: &str) -> Option<String> {
    if let Some(start) = text.find("--->")
        && let Some(end_rel) = text[start + 4..].find("<---")
    {
        let block = &text[start + 4..start + 4 + end_rel];
        for line in block.lines() {
            let trimmed = line.trim();
            if trimmed.starts_with('{') && trimmed.ends_with('}') {
                return Some(trimmed.to_string());
            }
        }
        let joined = block.trim();
        if let Some(j_start) = joined.find('{')
            && let Some(j_end) = joined.rfind('}')
            && j_end > j_start
        {
            return Some(joined[j_start..=j_end].to_string());
        }
    }
    for line in text.lines() {
        let trimmed = line.trim();
        if trimmed.starts_with('{') && trimmed.ends_with('}') && trimmed.contains("access_token") {
            return Some(trimmed.to_string());
        }
    }
    None
}

fn sanitize_ini_value(val: &str) -> String {
    val.replace(['\r', '\n', '\0'], "")
}

/// Quotes an upstream remote specification if it contains whitespace or quotes for `rclone union`.
pub fn quote_union_upstream(spec: &str) -> String {
    let clean = sanitize_ini_value(spec);
    if clean.chars().any(|c| c.is_whitespace() || c == '"' || c == '\'') {
        let escaped = clean.replace('\\', "\\\\").replace('"', "\\\"");
        format!("\"{escaped}\"")
    } else {
        clean
    }
}

/// Renders the managed `rclone.conf` containing:
/// 1. Each configured cloud account remote
/// 2. `[cryptbox_pool]` union remote merging enabled accounts (when >= 2 enabled),
///    applying `:nc` (`NoCreate`) to any account in `nc_accounts` while keeping at least 1 writable
/// 3. `[cryptbox_vault]` crypt remote encrypting all contents + filenames
pub fn render_rclone_config_with_cooldowns(
    config: &AppConfig,
    nc_accounts: &std::collections::BTreeSet<String>,
) -> String {
    let mut out = String::new();
    out.push_str("# Managed by CryptBox — do not edit manually.\n\n");

    for acc in &config.accounts {
        out.push_str(&format!("[{}]\n", sanitize_ini_value(&acc.name)));
        out.push_str(&format!(
            "type = {}\n",
            sanitize_ini_value(acc.provider.rclone_type())
        ));
        for (k, v) in &acc.options {
            out.push_str(&format!(
                "{} = {}\n",
                sanitize_ini_value(k),
                sanitize_ini_value(v)
            ));
        }
        out.push('\n');
    }

    let enabled = config.enabled_accounts();
    if !enabled.is_empty() {
        let crypt_target = if enabled.len() == 1 {
            // `rclone union` rejects a single upstream — point crypt directly at the sole remote.
            sanitize_ini_value(&enabled[0].upstream_spec())
        } else {
            let writable_left = enabled
                .iter()
                .filter(|a| !nc_accounts.contains(&a.name))
                .count();
            let upstreams: Vec<String> = enabled
                .iter()
                .map(|a| {
                    let base = a.upstream_spec();
                    let spec = if writable_left >= 1 && nc_accounts.contains(&a.name) {
                        format!("{base}:nc")
                    } else {
                        base
                    };
                    quote_union_upstream(&spec)
                })
                .collect();
            out.push_str(&format!("[{}]\n", POOL_REMOTE_NAME));
            out.push_str("type = union\n");
            out.push_str(&format!("upstreams = {}\n", upstreams.join(" ")));
            out.push_str(&format!(
                "action_policy = {}\n",
                sanitize_ini_value(&config.union_action_policy)
            ));
            out.push_str(&format!(
                "create_policy = {}\n",
                sanitize_ini_value(&config.union_create_policy)
            ));
            out.push_str(&format!(
                "search_policy = {}\n",
                sanitize_ini_value(&config.union_search_policy)
            ));
            out.push('\n');
            format!("{POOL_REMOTE_NAME}:")
        };

        let crypt_section_name = if config.chunker_enabled {
            crate::config::VAULT_RAW_REMOTE_NAME
        } else {
            VAULT_REMOTE_NAME
        };
        out.push_str(&format!("[{}]\n", crypt_section_name));
        out.push_str("type = crypt\n");
        out.push_str(&format!("remote = {crypt_target}\n"));
        out.push_str(&format!(
            "filename_encryption = {}\n",
            sanitize_ini_value(&config.crypt_filename_encryption)
        ));
        out.push_str(&format!(
            "filename_encoding = {}\n",
            sanitize_ini_value(&config.crypt_filename_encoding)
        ));
        out.push_str(&format!(
            "directory_name_encryption = {}\n",
            config.crypt_directory_name_encryption
        ));
        out.push_str(&format!(
            "password = {}\n",
            sanitize_ini_value(&config.crypt_password_obscured)
        ));
        if !config.crypt_salt_obscured.is_empty() {
            out.push_str(&format!(
                "password2 = {}\n",
                sanitize_ini_value(&config.crypt_salt_obscured)
            ));
        }
        out.push('\n');

        if config.chunker_enabled {
            out.push_str(&format!("[{}]\n", VAULT_REMOTE_NAME));
            out.push_str("type = chunker\n");
            out.push_str(&format!(
                "remote = {}:\n",
                crate::config::VAULT_RAW_REMOTE_NAME
            ));
            out.push_str(&format!(
                "chunk_size = {}\n",
                sanitize_ini_value(&config.chunk_size)
            ));
            out.push_str("hash_type = none\n\n");
        }

        // #17: Dedicated dual-account encrypted mirror remotes for critical folders.
        if config.mirrors_active() {
            for (idx, acc) in enabled.iter().take(2).enumerate() {
                let mirror_base = format!(
                    "{}/cryptbox_mirrors",
                    acc.upstream_spec().trim_end_matches('/')
                );
                out.push_str(&format!("[cryptbox_mirror_{idx}]\n"));
                out.push_str("type = crypt\n");
                out.push_str(&format!("remote = {}\n", sanitize_ini_value(&mirror_base)));
                out.push_str(&format!(
                    "filename_encryption = {}\n",
                    sanitize_ini_value(&config.crypt_filename_encryption)
                ));
                out.push_str(&format!(
                    "filename_encoding = {}\n",
                    sanitize_ini_value(&config.crypt_filename_encoding)
                ));
                out.push_str(&format!(
                    "directory_name_encryption = {}\n",
                    config.crypt_directory_name_encryption
                ));
                out.push_str(&format!(
                    "password = {}\n",
                    sanitize_ini_value(&config.crypt_password_obscured)
                ));
                if !config.crypt_salt_obscured.is_empty() {
                    out.push_str(&format!(
                        "password2 = {}\n",
                        sanitize_ini_value(&config.crypt_salt_obscured)
                    ));
                }
                out.push('\n');
            }
        }
    }

    out
}

pub fn render_rclone_config(config: &AppConfig) -> String {
    render_rclone_config_with_cooldowns(config, &std::collections::BTreeSet::new())
}

fn collect_local_dirs(
    root: &std::path::Path,
    dir: &std::path::Path,
    depth: u32,
    max_depth: u32,
    out: &mut std::collections::BTreeSet<String>,
) {
    if depth >= max_depth {
        return;
    }
    let Ok(rd) = fs::read_dir(dir) else {
        return;
    };
    for entry in rd.flatten() {
        let p = entry.path();
        if !p.is_dir() {
            continue;
        }
        let Some(name) = entry.file_name().to_str().map(ToString::to_string) else {
            continue;
        };
        if name.starts_with('.') {
            continue;
        }
        if let Ok(rel) = p.strip_prefix(root) {
            let rel_s = rel.to_string_lossy().replace('\\', "/");
            if !rel_s.is_empty() {
                out.insert(rel_s);
            }
        }
        collect_local_dirs(root, &p, depth + 1, max_depth, out);
    }
}

/// Lists vault folders across local `sync_dir`, the encrypted cloud vault, and any already-excluded
/// `selective_excluded_folders` up to `max_depth` (per-machine Selective Folder Sync).
pub fn list_vault_folders_depth(
    paths: &AppPaths,
    config: &AppConfig,
    max_depth: u32,
) -> Result<Vec<String>> {
    use std::collections::BTreeSet;
    let mut set = BTreeSet::new();
    let max_d = max_depth.max(1);

    collect_local_dirs(&config.sync_dir, &config.sync_dir, 0, max_d, &mut set);

    for f in &config.selective_excluded_folders {
        let clean = f.trim().replace('\\', "/");
        let clean = clean.trim_matches('/');
        if !clean.is_empty() && !clean.starts_with('.') {
            set.insert(clean.to_string());
        }
    }

    if !config.enabled_accounts().is_empty() {
        if !paths.rclone_conf().is_file() {
            let _ = write_rclone_config(paths, config);
        }
        let target = format!("{VAULT_REMOTE_NAME}:");
        let depth_str = max_d.to_string();
        if let Ok(out) = rclone_command(Some(paths))
            .arg("--ask-password=false")
            .arg("--config")
            .arg(paths.rclone_conf())
            .args(["lsf", "--dirs-only", "--max-depth", &depth_str, &target])
            .output()
            && out.status.success()
        {
            for line in String::from_utf8_lossy(&out.stdout).lines() {
                let d = line.trim().replace('\\', "/");
                let d = d.trim_matches('/');
                if !d.is_empty() && !d.split('/').any(|seg| seg.starts_with('.')) {
                    set.insert(d.to_string());
                }
            }
        }
    }

    Ok(set.into_iter().collect())
}

/// Lists top-level folders across both local `sync_dir` and the encrypted cloud vault (#18 Selective Sync).
pub fn list_vault_folders(paths: &AppPaths, config: &AppConfig) -> Result<Vec<String>> {
    list_vault_folders_depth(paths, config, 1)
}

/// Checks whether a relative file or folder path (including an empty folder) exists in `cryptbox_vault:`.
pub fn cloud_vault_path_exists(paths: &AppPaths, config: &AppConfig, rel_path: &str) -> bool {
    if config.enabled_accounts().is_empty() {
        return false;
    }
    let Ok(rel_clean) = validate_rel_path_or_empty(rel_path) else {
        return false;
    };
    if rel_clean.is_empty() {
        return true;
    }
    if !paths.rclone_conf().is_file() && write_rclone_config(paths, config).is_err() {
        return false;
    }
    let (parent, name) = match rel_clean.rsplit_once('/') {
        Some((p, n)) => (p, n),
        None => ("", rel_clean.as_str()),
    };
    let parent_spec = if parent.is_empty() {
        format!("{VAULT_REMOTE_NAME}:")
    } else {
        format!("{VAULT_REMOTE_NAME}:{parent}")
    };
    if let Ok(out) = rclone_command(Some(paths))
        .arg("--ask-password=false")
        .arg("--config")
        .arg(paths.rclone_conf())
        .args(["lsf", "--dirs-only", "--max-depth", "1", &parent_spec])
        .output()
        && out.status.success()
    {
        let target_dir = format!("{name}/");
        if String::from_utf8_lossy(&out.stdout)
            .lines()
            .any(|l| l.trim() == target_dir || l.trim().trim_end_matches('/') == name)
        {
            return true;
        }
    }
    let spec = format!("{VAULT_REMOTE_NAME}:{rel_clean}");
    rclone_command(Some(paths))
        .arg("--ask-password=false")
        .arg("--config")
        .arg(paths.rclone_conf())
        .args(["lsf", "--max-depth", "1", &spec])
        .output()
        .is_ok_and(|o| o.status.success() && !String::from_utf8_lossy(&o.stdout).trim().is_empty())
}

pub fn write_rclone_config(paths: &AppPaths, config: &AppConfig) -> Result<()> {
    paths.ensure_dirs()?;
    let nc = crate::sync::SyncStatus::load(paths).active_nc_accounts(chrono::Utc::now());
    let content = zeroize::Zeroizing::new(render_rclone_config_with_cooldowns(config, &nc));
    let conf_path = paths.rclone_conf();
    let tmp_conf = paths.config_dir.join(format!(
        ".rclone.conf.{}.{}.tmp",
        std::process::id(),
        crate::random_hex(6)
    ));
    let mut guard = crate::TempFileGuard::new(tmp_conf.clone());
    crate::write_private_atomic(&tmp_conf, content.as_bytes())
        .with_context(|| format!("failed to write {}", tmp_conf.display()))?;

    if config.encrypt_rclone_conf {
        if detected_rclone_version() >= (1, 61, 0) {
            use std::io::Write;
            use std::process::Stdio;

            let secret = crate::keyring::get_or_create_config_pass(paths)?;
            let mut child = Command::new(rclone_bin());
            #[cfg(target_os = "windows")]
            {
                use std::os::windows::process::CommandExt;
                const CREATE_NO_WINDOW: u32 = 0x0800_0000;
                child.creation_flags(CREATE_NO_WINDOW);
            }
            let mut proc = child
                .args(["config", "encryption", "set", "--config"])
                .arg(&tmp_conf)
                .env_remove("RCLONE_CONFIG_PASS")
                .stdin(Stdio::piped())
                .stdout(Stdio::null())
                .stderr(Stdio::piped())
                .spawn()
                .context("failed to run `rclone config encryption set`")?;
            if let Some(mut stdin) = proc.stdin.take() {
                let line = zeroize::Zeroizing::new(format!(
                    "{}\n{}\n",
                    secret.password.as_str(),
                    secret.password.as_str()
                ));
                let _ = stdin.write_all(line.as_bytes());
            }
            let out = proc.wait_with_output()?;
            if !out.status.success() {
                bail!(
                    "failed to encrypt rclone.conf: {}",
                    String::from_utf8_lossy(&out.stderr).trim()
                );
            }
            crate::set_private_permissions(&tmp_conf, 0o600);
            let encrypted_ok = fs::read_to_string(&tmp_conf)
                .is_ok_and(|s| s.contains("RCLONE_ENCRYPT_V0"));
            if !encrypted_ok {
                bail!("rclone.conf encryption check failed (missing RCLONE_ENCRYPT_V0 marker)");
            }
        } else {
            crate::sync::append_log(
                paths,
                "Note: skipping rclone.conf encryption (installed rclone < 1.61 lacks 'rclone config encryption set')",
            );
        }
    }

    fs::rename(&tmp_conf, &conf_path)
        .with_context(|| format!("failed to replace {}", conf_path.display()))?;
    guard.disarm();
    crate::set_private_permissions(&conf_path, 0o600);
    Ok(())
}

/// Ensures backing folders exist on each upstream remote before syncing.
pub fn ensure_remote_dirs(paths: &AppPaths, config: &AppConfig) -> Result<()> {
    for acc in config.enabled_accounts() {
        match acc.provider {
            AccountProvider::Local => {
                fs::create_dir_all(&acc.remote_subdir).with_context(|| {
                    format!("failed to create local backing dir {}", acc.remote_subdir)
                })?;
            }
            _ => {
                let spec = acc.upstream_spec();
                let out = rclone_command(Some(paths))
                    .arg("--ask-password=false")
                    .arg("--config")
                    .arg(paths.rclone_conf())
                    .args(["mkdir", &spec])
                    .output()
                    .with_context(|| format!("failed to run `rclone mkdir {}`", spec))?;
                if !out.status.success() {
                    bail!(
                        "failed to prepare remote folder {}: {}",
                        spec,
                        String::from_utf8_lossy(&out.stderr).trim()
                    );
                }
            }
        }
    }
    Ok(())
}

pub fn test_account(paths: &AppPaths, acc: &CloudAccount) -> Result<()> {
    if acc.provider == AccountProvider::Local {
        fs::create_dir_all(&acc.remote_subdir)?;
    }
    let spec = acc.upstream_spec();
    let out = rclone_command(Some(paths))
        .arg("--ask-password=false")
        .arg("--config")
        .arg(paths.rclone_conf())
        .args(["mkdir", &spec])
        .output()
        .with_context(|| format!("failed to execute rclone for {}", acc.name))?;
    if !out.status.success() {
        bail!(
            "connection test failed for {}: {}",
            acc.name,
            String::from_utf8_lossy(&out.stderr).trim()
        );
    }
    let ls = rclone_command(Some(paths))
        .arg("--ask-password=false")
        .arg("--config")
        .arg(paths.rclone_conf())
        .args(["lsd", &spec, "--max-depth", "1"])
        .output()
        .with_context(|| format!("failed to list {}", acc.name))?;
    if !ls.status.success() {
        bail!(
            "listing failed for {}: {}",
            acc.name,
            String::from_utf8_lossy(&ls.stderr).trim()
        );
    }
    Ok(())
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct AccountRemoveReport {
    pub removed_name: String,
    pub migrated_files: u64,
    pub migrated_bytes: u64,
    pub purged_remote: bool,
}

#[derive(Debug, Deserialize)]
struct RcloneSizeJson {
    count: u64,
    bytes: u64,
}

struct EvacTempGuard(PathBuf);
impl Drop for EvacTempGuard {
    fn drop(&mut self) {
        let _ = fs::remove_file(&self.0);
    }
}

/// Strips rclone `YYYY/MM/DD HH:MM:SS NOTICE|ERROR|...: ` prefixes and redundant wrappers.
pub fn clean_rclone_stderr(raw: &str) -> String {
    let lines: Vec<&str> = raw.lines().map(str::trim).filter(|l| !l.is_empty()).collect();
    let chosen = lines
        .iter()
        .copied()
        .find(|l| {
            l.contains("ERROR")
                || l.contains("CRITICAL")
                || l.contains("Failed ")
                || l.contains("NOTICE")
        })
        .or_else(|| lines.first().copied())
        .unwrap_or("")
        .trim();

    let mut s = chosen;
    let bytes = s.as_bytes();
    if bytes.len() >= 20
        && bytes[0..4].iter().all(|b| b.is_ascii_digit())
        && bytes[4] == b'/'
        && bytes[7] == b'/'
        && bytes[10] == b' '
        && bytes[13] == b':'
        && bytes[16] == b':'
        && bytes[19] == b' '
    {
        s = s[20..].trim_start();
    }
    for prefix in ["NOTICE: ", "ERROR: ", "WARNING: ", "CRITICAL: ", "INFO: "] {
        if let Some(rest) = s.strip_prefix(prefix) {
            s = rest.trim_start();
            break;
        }
    }
    if let Some(rest) = s.strip_prefix("Failed to about: ") {
        s = rest.trim_start();
    }
    s.to_string()
}

/// Returns `true` when rclone reports that a backend does not support `rclone about`.
pub fn is_about_unsupported_message(raw: &str) -> bool {
    let lower = raw.to_ascii_lowercase();
    [
        "doesn't support about",
        "does not support about",
        "about is not supported",
        "about call not supported",
        "quota not supported",
    ]
    .iter()
    .any(|pat| lower.contains(pat))
}

/// Counts encrypted vault objects and bytes currently stored on a single account's remote subfolder.
pub fn query_account_vault_usage(
    paths: &AppPaths,
    cfg: &AppConfig,
    account_name: &str,
) -> Result<(u64, u64)> {
    let acc = cfg
        .accounts
        .iter()
        .find(|a| a.name == account_name)
        .with_context(|| format!("account '{account_name}' not found"))?;
    if !acc.is_pool_compatible() {
        return Ok((0, 0));
    }
    if acc.provider == AccountProvider::Local && !std::path::Path::new(&acc.remote_subdir).exists() {
        return Ok((0, 0));
    }
    write_rclone_config(paths, cfg)?;
    let out = rclone_command(Some(paths))
        .arg("--ask-password=false")
        .arg("--config")
        .arg(paths.rclone_conf())
        .args(["size", &acc.upstream_spec(), "--json"])
        .output()
        .with_context(|| format!("failed to inspect vault files on '{account_name}'"))?;
    if !out.status.success() {
        let err = String::from_utf8_lossy(&out.stderr);
        let lower = err.to_ascii_lowercase();
        if lower.contains("directory not found") || lower.contains("object not found") {
            return Ok((0, 0));
        }
        bail!(
            "failed to check vault files on '{account_name}': {}",
            err.trim()
        );
    }
    let sz: RcloneSizeJson = serde_json::from_slice(&out.stdout)
        .context("failed to parse `rclone size --json` output")?;
    Ok((sz.count, sz.bytes))
}

/// Safely removes an account from the pool, optionally migrating its encrypted vault files onto
/// the remaining enabled accounts first (checking free space so no data is lost) and optionally
/// purging the retiring account's remote encrypted vault folder.
pub fn evacuate_and_remove_account(
    paths: &AppPaths,
    cfg: &mut AppConfig,
    target_name: &str,
    migrate_files: bool,
    purge_remote_vault: bool,
) -> Result<AccountRemoveReport> {
    use fs2::FileExt;
    paths.ensure_dirs()?;
    let lock_file = fs::OpenOptions::new()
        .create(true)
        .write(true)
        .truncate(false)
        .open(paths.sync_lock())
        .context("failed to open sync lock file")?;
    lock_file
        .try_lock_exclusive()
        .map_err(|_| anyhow::anyhow!("a sync or migration is currently in progress — wait for it to finish or pause sync first"))?;

    let target_acc = cfg
        .accounts
        .iter()
        .find(|a| a.name == target_name)
        .cloned()
        .with_context(|| format!("account '{target_name}' not found"))?;
    let remaining: Vec<CloudAccount> = cfg
        .accounts
        .iter()
        .filter(|a| a.enabled && a.name != target_name)
        .cloned()
        .collect();

    write_rclone_config(paths, cfg)?;

    let (obj_count, obj_bytes) = if migrate_files {
        query_account_vault_usage(paths, cfg, target_name)?
    } else {
        (0, 0)
    };

    if migrate_files && obj_count > 0 {
        if remaining.is_empty() {
            let _ = lock_file.unlock();
            bail!(
                "cannot migrate {obj_count} file(s) ({}) off '{target_name}' because no other enabled accounts remain in the pool. Add or enable another account first, or uncheck migration.",
                format_bytes(obj_bytes)
            );
        }

        let quotas: Vec<AccountQuota> = remaining
            .iter()
            .map(|r| query_account_quota(paths, r))
            .collect();
        if quotas.iter().all(|q| q.free_bytes.is_some()) {
            let rem_free: u64 = quotas.iter().filter_map(|q| q.free_bytes).sum();
            if obj_bytes > rem_free {
                let _ = lock_file.unlock();
                bail!(
                    "not enough free space on remaining accounts to migrate '{target_name}' ({} needed, only {} free). Add another account or free up space first.",
                    format_bytes(obj_bytes),
                    format_bytes(rem_free)
                );
            }
        }

        // Ensure backing folders exist on destination accounts.
        for rem in &remaining {
            if rem.provider == AccountProvider::Local {
                fs::create_dir_all(&rem.remote_subdir)?;
            } else {
                let _ = rclone_command(Some(paths))
                    .arg("--ask-password=false")
                    .arg("--config")
                    .arg(paths.rclone_conf())
                    .args(["mkdir", &rem.upstream_spec()])
                    .output();
            }
        }

        let tmp_conf = paths.tmp_dir().join(".tmp_evacuate_rclone.conf");
        let mut conf_buf = String::new();
        let write_remote = |buf: &mut String, acc: &CloudAccount| {
            buf.push_str(&format!("[{}]\n", sanitize_ini_value(&acc.name)));
            buf.push_str(&format!(
                "type = {}\n",
                sanitize_ini_value(acc.provider.rclone_type())
            ));
            for (k, v) in &acc.options {
                buf.push_str(&format!(
                    "{} = {}\n",
                    sanitize_ini_value(k),
                    sanitize_ini_value(v)
                ));
            }
            buf.push('\n');
        };
        write_remote(&mut conf_buf, &target_acc);
        for rem in &remaining {
            write_remote(&mut conf_buf, rem);
        }
        let dest_spec = if remaining.len() == 1 {
            remaining[0].upstream_spec()
        } else {
            let upstreams: Vec<String> = remaining
                .iter()
                .map(|r| quote_union_upstream(&r.upstream_spec()))
                .collect();
            conf_buf.push_str("[cryptbox_evac_dest]\n");
            conf_buf.push_str("type = union\n");
            conf_buf.push_str(&format!("upstreams = {}\n", upstreams.join(" ")));
            conf_buf.push_str("action_policy = epall\n");
            conf_buf.push_str(&format!(
                "create_policy = {}\n",
                sanitize_ini_value(&cfg.union_create_policy)
            ));
            conf_buf.push_str("search_policy = ff\n\n");
            "cryptbox_evac_dest:".to_string()
        };
        crate::write_private_atomic(&tmp_conf, conf_buf.as_bytes())?;
        let _guard = EvacTempGuard(tmp_conf.clone());

        let copy_out = rclone_command(Some(paths))
            .arg("--ask-password=false")
            .arg("--config")
            .arg(&tmp_conf)
            .args(["copy", &target_acc.upstream_spec(), &dest_spec])
            .output()
            .with_context(|| format!("failed to copy encrypted files off '{target_name}'"))?;
        if !copy_out.status.success() {
            let _ = lock_file.unlock();
            bail!(
                "migrating files off '{target_name}' failed (account was NOT removed and no files were lost): {}",
                String::from_utf8_lossy(&copy_out.stderr).trim()
            );
        }
    }

    let mut purged_remote = false;
    if purge_remote_vault && target_acc.is_pool_compatible() {
        if target_acc.provider == AccountProvider::Local {
            let p = std::path::Path::new(&target_acc.remote_subdir);
            if !p.exists() || fs::remove_dir_all(p).is_ok() {
                purged_remote = true;
            }
        } else if let Ok(o) = rclone_command(Some(paths))
            .arg("--ask-password=false")
            .arg("--config")
            .arg(paths.rclone_conf())
            .args(["purge", &target_acc.upstream_spec()])
            .output()
        {
            let stderr_low = String::from_utf8_lossy(&o.stderr).to_ascii_lowercase();
            if o.status.success() || stderr_low.contains("directory not found") {
                purged_remote = true;
            }
        }
    }

    cfg.remove_account(target_name)?;
    let _ = crate::sync::reset_bisync_state(paths);
    let mut st = crate::sync::SyncStatus::load(paths);
    if st.account_upload_cooldowns.remove(target_name).is_some() {
        let _ = st.save(paths);
    }
    cfg.save(paths)?;
    write_rclone_config(paths, cfg)?;
    crate::sync::append_log(
        paths,
        &format!(
            "Removed account '{target_name}' (migrated_files={}, migrated_bytes={}, purged_remote={purged_remote})",
            if migrate_files { obj_count } else { 0 },
            if migrate_files { obj_bytes } else { 0 },
        ),
    );
    let _ = lock_file.unlock();

    Ok(AccountRemoveReport {
        removed_name: target_name.to_string(),
        migrated_files: if migrate_files { obj_count } else { 0 },
        migrated_bytes: if migrate_files { obj_bytes } else { 0 },
        purged_remote,
    })
}

pub fn query_account_quota(paths: &AppPaths, acc: &CloudAccount) -> AccountQuota {
    let mut quota = AccountQuota {
        name: acc.name.clone(),
        provider: acc.provider.display_name(),
        enabled: acc.enabled,
        ..Default::default()
    };

    if !acc.is_pool_compatible() {
        quota.quota_unsupported = true;
        quota.error = None;
        return quota;
    }

    let target = match acc.provider {
        AccountProvider::Local => acc.upstream_spec(),
        _ => format!("{}:", acc.name),
    };

    let out = rclone_command(Some(paths))
        .arg("--ask-password=false")
        .arg("--config")
        .arg(paths.rclone_conf())
        .args(["about", &target, "--json"])
        .output();

    match out {
        Ok(o) if o.status.success() => match serde_json::from_slice::<RcloneAboutJson>(&o.stdout) {
            Ok(about) => {
                quota.total_bytes = about.total;
                quota.used_bytes = about.used;
                quota.free_bytes = about.free.or_else(|| {
                    if let (Some(t), Some(u)) = (about.total, about.used) {
                        Some(t.saturating_sub(u))
                    } else {
                        None
                    }
                });
            }
            Err(e) => {
                quota.error = Some(format!("parse error: {e}"));
            }
        },
        Ok(o) => {
            let err = String::from_utf8_lossy(&o.stderr).trim().to_string();
            if err.is_empty() || is_about_unsupported_message(&err) {
                quota.quota_unsupported = true;
                quota.error = None;
            } else {
                quota.error = Some(clean_rclone_stderr(&err));
            }
        }
        Err(e) => {
            quota.error = Some(e.to_string());
        }
    }

    quota
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct SystemRcloneRemote {
    pub name: String,
    pub remote_type: String,
    pub display_provider: String,
    pub is_virtual: bool,
    #[serde(default)]
    pub is_pool_incompatible: bool,
    pub wraps_remote: Option<String>,
    pub options: BTreeMap<String, String>,
    pub total_bytes: Option<u64>,
    pub used_bytes: Option<u64>,
    pub free_bytes: Option<u64>,
    pub error: Option<String>,
    #[serde(default)]
    pub quota_unsupported: bool,
}

pub fn is_virtual_rclone_type(rtype: &str) -> bool {
    matches!(
        rtype,
        "crypt" | "union" | "combine" | "alias" | "chunker" | "compress" | "hasher"
    )
}

fn extract_wraps_target(rtype: &str, opts: &BTreeMap<String, String>) -> Option<String> {
    match rtype {
        "crypt" | "alias" | "chunker" | "compress" | "hasher" => opts.get("remote").cloned(),
        "union" | "combine" => opts.get("upstreams").cloned(),
        _ => None,
    }
}

/// Persists the latest pool quota snapshot so the Profile Switcher can show space per vault instantly.
pub fn save_quota_cache(paths: &AppPaths, pool: &PoolQuota) {
    if let Ok(json) = serde_json::to_vec_pretty(pool) {
        let _ = fs::create_dir_all(&paths.data_dir);
        let _ = crate::write_private_atomic(&paths.quota_cache_json(), &json);
    }
}

/// Loads the last cached pool quota for a vault profile, if present.
pub fn load_quota_cache(paths: &AppPaths) -> Option<PoolQuota> {
    let raw = fs::read(paths.quota_cache_json()).ok()?;
    serde_json::from_slice(&raw).ok()
}

/// Returns `true` when `paths` refers to the user's real desktop profile directory (or an explicit
/// `CRYPTBOX_SYSTEM_RCLONE_CONF` override is set), and `false` for isolated `TempDir` test sandboxes.
pub fn is_system_profile_paths(paths: &AppPaths) -> bool {
    if std::env::var_os("CRYPTBOX_SYSTEM_RCLONE_CONF").is_some() {
        return true;
    }
    if std::env::var_os("CRYPTBOX_HOME").is_some() {
        return false;
    }
    dirs::config_dir().is_some_and(|cd| paths.config_dir.starts_with(cd.join("cryptbox")))
}

/// Resolves the user's existing system `rclone.conf` path (e.g. `~/.config/rclone/rclone.conf`).
/// Returns `None` inside isolated `CRYPTBOX_HOME` test sandboxes unless `CRYPTBOX_SYSTEM_RCLONE_CONF` is set.
pub fn system_rclone_config_path() -> Option<PathBuf> {
    if let Ok(custom) = std::env::var("CRYPTBOX_SYSTEM_RCLONE_CONF") {
        let p = PathBuf::from(custom);
        if p.is_file() {
            return Some(p);
        }
        return None;
    }
    if std::env::var_os("CRYPTBOX_HOME").is_some() {
        return None;
    }
    if let Ok(rc) = std::env::var("RCLONE_CONFIG") {
        let p = PathBuf::from(rc);
        if p.is_file() {
            return Some(p);
        }
    }
    let default_path = dirs::config_dir()?.join("rclone").join("rclone.conf");
    if default_path.is_file() {
        return Some(default_path);
    }
    None
}

/// Parses an rclone INI configuration string into discovered remote entries.
pub fn parse_rclone_ini(raw: &str) -> Vec<SystemRcloneRemote> {
    let mut remotes = Vec::new();
    let mut cur_name: Option<String> = None;
    let mut cur_type = String::new();
    let mut cur_opts: BTreeMap<String, String> = BTreeMap::new();

    let flush = |name: Option<String>,
                 rtype: &mut String,
                 opts: &mut BTreeMap<String, String>,
                 out: &mut Vec<SystemRcloneRemote>| {
        if let Some(n) = name {
            let trimmed = n.trim().to_string();
            if !trimmed.is_empty()
                && trimmed != POOL_REMOTE_NAME
                && trimmed != VAULT_REMOTE_NAME
                && !rtype.is_empty()
            {
                let provider = match rtype.as_str() {
                    "mega" => AccountProvider::Mega,
                    "local" => AccountProvider::Local,
                    other => AccountProvider::Generic(other.to_string()),
                };
                let is_virtual = is_virtual_rclone_type(rtype.as_str());
                let is_pool_incompatible =
                    crate::config::is_pool_incompatible_rclone_type(rtype.as_str());
                let wraps_remote = extract_wraps_target(rtype.as_str(), opts);
                out.push(SystemRcloneRemote {
                    name: trimmed,
                    remote_type: rtype.clone(),
                    display_provider: provider.display_name(),
                    is_virtual,
                    is_pool_incompatible,
                    wraps_remote,
                    options: std::mem::take(opts),
                    ..Default::default()
                });
            }
        }
        rtype.clear();
        opts.clear();
    };

    for line in raw.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') || trimmed.starts_with(';') {
            continue;
        }
        if trimmed.starts_with('[') && trimmed.ends_with(']') && trimmed.len() > 2 {
            flush(cur_name.take(), &mut cur_type, &mut cur_opts, &mut remotes);
            cur_name = Some(trimmed[1..trimmed.len() - 1].trim().to_string());
        } else if cur_name.is_some()
            && let Some((k, v)) = trimmed.split_once('=')
        {
            let key = k.trim().to_string();
            let val = v.trim().to_string();
            if key == "type" {
                cur_type = val;
            } else if !key.is_empty() {
                cur_opts.insert(key, val);
            }
        }
    }
    flush(cur_name.take(), &mut cur_type, &mut cur_opts, &mut remotes);
    remotes
}

#[derive(Debug, Clone)]
pub enum SystemRcloneScan {
    Found {
        remotes: Vec<SystemRcloneRemote>,
    },
    EncryptedNeedsPassword,
    NotFound,
}

/// Parses JSON output from `rclone config dump` into `SystemRcloneRemote` entries.
pub fn parse_rclone_dump_json(raw_json: &[u8]) -> Result<Vec<SystemRcloneRemote>> {
    let map: BTreeMap<String, BTreeMap<String, String>> =
        serde_json::from_slice(raw_json).context("failed to parse rclone config dump JSON")?;
    let mut out = Vec::new();
    for (name, mut opts) in map {
        let trimmed = name.trim().to_string();
        if trimmed.is_empty()
            || trimmed == POOL_REMOTE_NAME
            || trimmed == VAULT_REMOTE_NAME
        {
            continue;
        }
        let Some(rtype) = opts.remove("type") else {
            continue;
        };
        if rtype.is_empty() {
            continue;
        }
        let provider = match rtype.as_str() {
            "mega" => AccountProvider::Mega,
            "local" => AccountProvider::Local,
            other => AccountProvider::Generic(other.to_string()),
        };
        let is_virtual = is_virtual_rclone_type(rtype.as_str());
        let is_pool_incompatible = crate::config::is_pool_incompatible_rclone_type(rtype.as_str());
        let wraps_remote = extract_wraps_target(rtype.as_str(), &opts);
        out.push(SystemRcloneRemote {
            name: trimmed,
            remote_type: rtype,
            display_provider: provider.display_name(),
            is_virtual,
            is_pool_incompatible,
            wraps_remote,
            options: opts,
            ..Default::default()
        });
    }
    Ok(out)
}

/// Discovers remotes configured in the user's existing `rclone.conf` (supporting both standard
/// and password-encrypted `rclone.conf` via `config_pass` or `RCLONE_CONFIG_PASS`) and
/// optionally queries `rclone about` in parallel to fetch used/free/total space for each remote.
pub fn discover_system_rclone_remotes(
    fetch_quota: bool,
    config_pass: Option<&str>,
) -> Result<SystemRcloneScan> {
    let Some(conf_path) = system_rclone_config_path() else {
        return Ok(SystemRcloneScan::NotFound);
    };
    discover_rclone_remotes_at_path(&conf_path, fetch_quota, config_pass)
}

/// Discovers remotes from an explicit `rclone.conf` path (supporting standard and encrypted configs).
pub fn discover_rclone_remotes_at_path(
    conf_path: &std::path::Path,
    fetch_quota: bool,
    config_pass: Option<&str>,
) -> Result<SystemRcloneScan> {
    if !conf_path.is_file() {
        return Ok(SystemRcloneScan::NotFound);
    }
    let conf_path = conf_path.to_path_buf();
    let raw = fs::read_to_string(&conf_path)
        .with_context(|| format!("failed to read {}", conf_path.display()))?;

    let is_encrypted = raw.contains("RCLONE_ENCRYPT_V0:");
    let effective_pass: Option<String> = config_pass
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(ToString::to_string)
        .or_else(|| std::env::var("RCLONE_CONFIG_PASS").ok().filter(|s| !s.is_empty()));

    let mut remotes = if is_encrypted {
        let Some(pass) = effective_pass.as_deref() else {
            return Ok(SystemRcloneScan::EncryptedNeedsPassword);
        };
        let out = Command::new(rclone_bin())
            .env("RCLONE_CONFIG_PASS", pass)
            .arg("--ask-password=false")
            .arg("--config")
            .arg(&conf_path)
            .args(["config", "dump"])
            .output()
            .context("failed to execute rclone config dump")?;
        if !out.status.success() {
            let err = String::from_utf8_lossy(&out.stderr).trim().to_string();
            bail!(
                "could not unlock encrypted rclone.conf (check password): {}",
                err.lines().next().unwrap_or("decryption failed")
            );
        }
        parse_rclone_dump_json(&out.stdout)?
    } else {
        parse_rclone_ini(&raw)
    };

    if !fetch_quota || remotes.is_empty() {
        return Ok(SystemRcloneScan::Found { remotes });
    }

    let handles: Vec<_> = remotes
        .drain(..)
        .map(|mut rem| {
            let cfg = conf_path.clone();
            let pass_c = effective_pass.clone();
            std::thread::spawn(move || {
                if rem.is_virtual || rem.is_pool_incompatible {
                    rem.quota_unsupported = true;
                    rem.error = None;
                    return rem;
                }
                let target = if rem.remote_type == "local" {
                    "/".to_string()
                } else {
                    format!("{}:", rem.name)
                };
                let mut cmd = Command::new(rclone_bin());
                if let Some(p) = &pass_c {
                    cmd.env("RCLONE_CONFIG_PASS", p);
                }
                let out = cmd
                    .arg("--ask-password=false")
                    .arg("--config")
                    .arg(&cfg)
                    .args(["about", &target, "--json"])
                    .output();
                match out {
                    Ok(o) if o.status.success() => {
                        match serde_json::from_slice::<RcloneAboutJson>(&o.stdout) {
                            Ok(about) => {
                                rem.total_bytes = about.total;
                                rem.used_bytes = about.used;
                                rem.free_bytes = about.free.or_else(|| {
                                    if let (Some(t), Some(u)) = (about.total, about.used) {
                                        Some(t.saturating_sub(u))
                                    } else {
                                        None
                                    }
                                });
                            }
                            Err(e) => rem.error = Some(format!("parse error: {e}")),
                        }
                    }
                    Ok(o) => {
                        let err = String::from_utf8_lossy(&o.stderr).trim().to_string();
                        if err.is_empty() || is_about_unsupported_message(&err) {
                            rem.quota_unsupported = true;
                            rem.error = None;
                        } else {
                            rem.error = Some(clean_rclone_stderr(&err));
                        }
                    }
                    Err(e) => rem.error = Some(e.to_string()),
                }
                rem
            })
        })
        .collect();

    let mut out = Vec::new();
    for h in handles {
        if let Ok(r) = h.join() {
            out.push(r);
        }
    }
    Ok(SystemRcloneScan::Found { remotes: out })
}

/// Converts a discovered system `rclone.conf` remote into a CryptBox `CloudAccount` ready for pooling.
pub fn system_remote_to_account(remote: &SystemRcloneRemote) -> CloudAccount {
    let provider = match remote.remote_type.as_str() {
        "mega" => AccountProvider::Mega,
        "local" => AccountProvider::Local,
        other => AccountProvider::Generic(other.to_string()),
    };
    let pool_compatible = !crate::config::is_pool_incompatible_rclone_type(&remote.remote_type);
    let remote_subdir = if !pool_compatible {
        String::new()
    } else if provider == AccountProvider::Local {
        remote
            .options
            .get("root")
            .cloned()
            .unwrap_or_else(|| "/tmp".to_string())
    } else {
        "CryptBoxVault".to_string()
    };
    CloudAccount {
        name: remote.name.clone(),
        provider,
        enabled: pool_compatible,
        remote_subdir,
        options: remote.options.clone(),
    }
}

fn split_rclone_upstreams(raw: &str) -> Vec<String> {
    let mut out = Vec::new();
    let mut cur = String::new();
    let mut in_quotes = false;
    for ch in raw.chars() {
        match ch {
            '"' => in_quotes = !in_quotes,
            c if c.is_whitespace() && !in_quotes => {
                if !cur.is_empty() {
                    out.push(std::mem::take(&mut cur));
                }
            }
            c => cur.push(c),
        }
    }
    if !cur.is_empty() {
        out.push(cur);
    }
    out
}

fn parse_remote_spec(spec: &str) -> Option<(String, String)> {
    let trimmed = spec.trim().trim_matches('"');
    if trimmed.is_empty() {
        return None;
    }
    if let Some((name, mut rest)) = trimmed.split_once(':') {
        let clean_name = name.trim().to_string();
        if clean_name.is_empty() {
            return None;
        }
        // Strip rclone union mode suffixes like `:nc`, `:ro`, `:ep` when appended to upstreams.
        for suffix in [":nc", ":ro", ":ep"] {
            if let Some(s) = rest.strip_suffix(suffix) {
                rest = s;
                break;
            }
        }
        let clean_sub = rest.trim().trim_matches('/').to_string();
        Some((clean_name, clean_sub))
    } else {
        Some((trimmed.to_string(), String::new()))
    }
}

/// Returns `true` if `crypt_remote`'s password matches `config.crypt_password_obscured`
/// (comparing revealed plaintext so independent `rclone obscure` IVs match accurately).
pub fn crypt_remote_matches_config(
    paths: Option<&AppPaths>,
    crypt_remote: &SystemRcloneRemote,
    config: &AppConfig,
) -> bool {
    let Some(rem_pw_obs) = crypt_remote.options.get("password") else {
        return false;
    };
    let rem_pw = reveal_password(paths, rem_pw_obs).unwrap_or_else(|_| rem_pw_obs.clone());
    let cfg_pw = reveal_password(paths, &config.crypt_password_obscured)
        .unwrap_or_else(|_| config.crypt_password_obscured.clone());
    !rem_pw.is_empty() && rem_pw == cfg_pw
}

/// Adopts an existing `type = crypt` remote (e.g. `clouds_encrypted` wrapping a `union` /
/// `combine` / `alias` / `chunker` of MEGA/cloud accounts) directly into a CryptBox `AppConfig`,
/// preserving exact encryption keys, filename encryption settings, and backing storage remotes.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VirtualRemoteSummary {
    pub union_name: Option<String>,
    pub backing_accounts: Vec<String>,
    pub is_merged_pool: bool,
}

impl VirtualRemoteSummary {
    pub fn format_detail(&self) -> String {
        let count = self.backing_accounts.len();
        let preview: Vec<&str> = self.backing_accounts.iter().take(5).map(|s| s.as_str()).collect();
        let extra = count.saturating_sub(5);
        let list_str = if extra > 0 {
            format!("{} +{extra} more", preview.join(", "))
        } else {
            preview.join(", ")
        };
        if let Some(u) = &self.union_name {
            format!("Merges {count} accounts via '{u}': {list_str}")
        } else if self.is_merged_pool {
            format!("Merges {count} accounts: {list_str}")
        } else if count == 1 {
            format!("Wraps 1 account: {list_str}")
        } else {
            "Virtual wrapper remote".to_string()
        }
    }
}

pub fn describe_virtual_remote(
    all_remotes: &[SystemRcloneRemote],
    remote: &SystemRcloneRemote,
) -> Option<VirtualRemoteSummary> {
    if !remote.is_virtual {
        return None;
    }
    let mut cur = remote;
    let mut union_name: Option<String> = None;
    let mut backing_accounts: Vec<String> = Vec::new();

    for _ in 0..4 {
        match cur.remote_type.as_str() {
            "crypt" | "alias" | "chunker" => {
                let target_spec = cur.options.get("remote")?;
                let (next_name, _) = parse_remote_spec(target_spec)?;
                let Some(next) = all_remotes.iter().find(|r| r.name == next_name) else {
                    if !backing_accounts.contains(&next_name) {
                        backing_accounts.push(next_name);
                    }
                    break;
                };
                cur = next;
            }
            "union" | "combine" => {
                union_name = Some(cur.name.clone());
                if let Some(upstreams_raw) = cur.options.get("upstreams") {
                    for tok in split_rclone_upstreams(upstreams_raw) {
                        let clean_tok = if cur.remote_type == "combine"
                            && let Some((_, rhs)) = tok.split_once('=')
                        {
                            rhs
                        } else {
                            tok.as_str()
                        };
                        if let Some((up_name, _)) = parse_remote_spec(clean_tok) {
                            let resolved = all_remotes
                                .iter()
                                .find(|r| r.name == up_name)
                                .map(|r| r.name.clone())
                                .unwrap_or(up_name);
                            if !backing_accounts.contains(&resolved) {
                                backing_accounts.push(resolved);
                            }
                        }
                    }
                }
                break;
            }
            _ => {
                if !cur.is_virtual && !backing_accounts.contains(&cur.name) {
                    backing_accounts.push(cur.name.clone());
                }
                break;
            }
        }
    }

    let is_merged_pool = union_name.is_some() || backing_accounts.len() > 1;
    Some(VirtualRemoteSummary {
        union_name,
        backing_accounts,
        is_merged_pool,
    })
}

pub fn preferred_crypt_remote(
    all_remotes: &[SystemRcloneRemote],
    predicate: impl Fn(&SystemRcloneRemote) -> bool,
) -> Option<&SystemRcloneRemote> {
    all_remotes
        .iter()
        .filter(|r| r.remote_type == "crypt" && predicate(r))
        .max_by_key(|r| {
            let s = describe_virtual_remote(all_remotes, r);
            (
                s.as_ref().is_some_and(|v| v.is_merged_pool),
                s.map(|v| v.backing_accounts.len()).unwrap_or(0),
            )
        })
}

fn format_local_remote_subdir(sub: &str) -> String {
    let bytes = sub.as_bytes();
    let is_windows_drive =
        bytes.len() >= 2 && bytes[0].is_ascii_alphabetic() && bytes[1] == b':';
    if is_windows_drive || sub.starts_with('/') || sub.starts_with('\\') {
        sub.to_string()
    } else {
        format!("/{sub}")
    }
}

pub fn adopt_existing_crypt_remote(
    all_remotes: &[SystemRcloneRemote],
    crypt_remote: &SystemRcloneRemote,
    sync_dir: PathBuf,
) -> Result<AppConfig> {
    if crypt_remote.remote_type != "crypt" {
        bail!("'{}' is not an rclone crypt remote", crypt_remote.name);
    }
    let crypt_pw = crypt_remote
        .options
        .get("password")
        .cloned()
        .filter(|s| !s.trim().is_empty())
        .context("crypt remote is missing 'password'")?;
    let crypt_salt = crypt_remote
        .options
        .get("password2")
        .cloned()
        .unwrap_or_default();

    let target_spec = crypt_remote
        .options
        .get("remote")
        .context("crypt remote is missing 'remote' target")?;
    let (mut target_name, mut target_sub) =
        parse_remote_spec(target_spec).context("invalid 'remote' spec on crypt remote")?;

    let mut adopted_chunker: Option<String> = None;
    let mut target = all_remotes
        .iter()
        .find(|r| r.name == target_name)
        .with_context(|| format!("backing remote '{target_name}' not found in rclone.conf"))?;

    // Unwrap up to 3 intermediate alias/chunker wrappers.
    for _ in 0..3 {
        if target.remote_type == "alias" || target.remote_type == "chunker" {
            if target.remote_type == "chunker" && adopted_chunker.is_none() {
                adopted_chunker = Some(
                    target
                        .options
                        .get("chunk_size")
                        .cloned()
                        .unwrap_or_else(|| "256M".to_string()),
                );
            }
            let inner_spec = target
                .options
                .get("remote")
                .context("wrapper remote is missing 'remote' target")?;
            let (next_name, next_sub) =
                parse_remote_spec(inner_spec).context("invalid 'remote' spec on wrapper remote")?;
            target_sub = match (next_sub.is_empty(), target_sub.is_empty()) {
                (true, true) => String::new(),
                (false, true) => next_sub,
                (true, false) => target_sub,
                (false, false) => format!("{next_sub}/{target_sub}"),
            };
            target_name = next_name;
            target = all_remotes
                .iter()
                .find(|r| r.name == target_name)
                .with_context(|| format!("backing remote '{target_name}' not found in rclone.conf"))?;
        } else {
            break;
        }
    }

    let mut accounts: Vec<CloudAccount> = Vec::new();
    let mut create_policy = "mfs".to_string();
    let mut action_policy = "epall".to_string();
    let mut search_policy = "ff".to_string();

    if target.remote_type == "union" || target.remote_type == "combine" {
        if let Some(p) = target.options.get("create_policy") {
            create_policy = p.clone();
        }
        if let Some(p) = target.options.get("action_policy") {
            action_policy = p.clone();
        }
        if let Some(p) = target.options.get("search_policy") {
            search_policy = p.clone();
        }
        let upstreams_raw = target
            .options
            .get("upstreams")
            .context("union/combine remote is missing 'upstreams'")?;
        for tok in split_rclone_upstreams(upstreams_raw) {
            // Strip optional `label=` prefix used by `rclone combine`.
            let clean_tok = if target.remote_type == "combine"
                && let Some((_, rhs)) = tok.split_once('=')
            {
                rhs
            } else {
                tok.as_str()
            };
            if let Some((up_name, up_sub)) = parse_remote_spec(clean_tok)
                && let Some(raw_rem) = all_remotes.iter().find(|r| r.name == up_name)
            {
                let mut acc = system_remote_to_account(raw_rem);
                // Preserve exact subdir path (combining union upstream subdir + crypt subdir if any)
                let combined_sub = match (up_sub.is_empty(), target_sub.is_empty()) {
                    (true, true) => String::new(),
                    (false, true) => up_sub,
                    (true, false) => target_sub.clone(),
                    (false, false) => format!("{up_sub}/{target_sub}"),
                };
                if acc.provider != AccountProvider::Local {
                    acc.remote_subdir = combined_sub;
                } else if !combined_sub.is_empty() {
                    acc.remote_subdir = format_local_remote_subdir(&combined_sub);
                }
                if !accounts.iter().any(|a| a.name == acc.name) {
                    accounts.push(acc);
                }
            }
        }
    } else if !target.is_virtual {
        let mut acc = system_remote_to_account(target);
        if acc.provider != AccountProvider::Local {
            acc.remote_subdir = target_sub;
        } else if !target_sub.is_empty() {
            acc.remote_subdir = format_local_remote_subdir(&target_sub);
        }
        accounts.push(acc);
    } else {
        bail!(
            "unsupported nested virtual remote '{}' (type={})",
            target.name,
            target.remote_type
        );
    }

    if accounts.is_empty() {
        bail!("no backing cloud accounts could be resolved for '{}'", crypt_remote.name);
    }

    let mut cfg = AppConfig::new_default(sync_dir, crypt_pw, crypt_salt);
    cfg.union_create_policy = create_policy;
    cfg.union_action_policy = action_policy;
    cfg.union_search_policy = search_policy;
    if let Some(chunk_sz) = adopted_chunker {
        cfg.chunker_enabled = true;
        cfg.chunk_size = chunk_sz;
    }
    if let Some(fe) = crypt_remote.options.get("filename_encryption") {
        cfg.crypt_filename_encryption = fe.clone();
    }
    if let Some(fenc) = crypt_remote.options.get("filename_encoding") {
        cfg.crypt_filename_encoding = fenc.clone();
    }
    if let Some(de) = crypt_remote.options.get("directory_name_encryption") {
        cfg.crypt_directory_name_encryption = de != "false";
    }
    cfg.accounts = accounts;
    cfg.needs_resync = true;
    cfg.setup_completed = true;
    Ok(cfg)
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CloudDirEntry {
    pub name: String,
    pub rel_path: String,
    pub is_dir: bool,
    pub size_bytes: u64,
    pub mtime: Option<chrono::DateTime<chrono::Utc>>,
}

#[derive(Debug, Deserialize)]
struct RcloneLsJsonItem {
    #[serde(rename = "Name")]
    name: String,
    #[serde(rename = "IsDir")]
    is_dir: bool,
    #[serde(rename = "Size")]
    size: i64,
    #[serde(rename = "ModTime")]
    mod_time: Option<String>,
}

fn validate_rel_path_or_empty(rel: &str) -> Result<String> {
    use std::path::Component;
    let clean = rel.trim().replace('\\', "/");
    let clean = clean.trim_matches('/').to_string();
    if clean.is_empty() {
        return Ok(clean);
    }
    if clean.contains('\0') || clean.contains('\r') || clean.contains('\n') {
        bail!("invalid control character in path");
    }
    if !std::path::Path::new(&clean)
        .components()
        .all(|c| matches!(c, Component::Normal(_)))
    {
        bail!("invalid relative path '{rel}'");
    }
    Ok(clean)
}

fn is_internal_cryptbox_name(name: &str) -> bool {
    matches!(
        name,
        ".cryptbox_devices.json"
            | ".cryptbox_trash"
            | ".cryptbox_manifest.json"
            | ".cryptbox_pool_config.json"
            | ".cryptbox_photos_meta.json"
            | ".cryptbox_photos_index.json"
    ) || name.starts_with(".tmp_")
}

fn parse_lsjson_entries(
    stdout: &[u8],
    rel_clean: &str,
    filter_internal: bool,
) -> Result<Vec<CloudDirEntry>> {
    let items: Vec<RcloneLsJsonItem> =
        serde_json::from_slice(stdout).context("failed to parse `rclone lsjson` output")?;
    let mut entries = Vec::with_capacity(items.len());
    for item in items {
        if item.name.is_empty() || (filter_internal && is_internal_cryptbox_name(&item.name)) {
            continue;
        }
        let rel_path = if rel_clean.is_empty() {
            item.name.clone()
        } else {
            format!("{rel_clean}/{}", item.name)
        };
        let mtime = item
            .mod_time
            .as_deref()
            .and_then(|s| chrono::DateTime::parse_from_rfc3339(s).ok())
            .map(|dt| dt.with_timezone(&chrono::Utc));
        entries.push(CloudDirEntry {
            name: item.name,
            rel_path,
            is_dir: item.is_dir,
            size_bytes: if item.is_dir || item.size < 0 {
                0
            } else {
                item.size as u64
            },
            mtime,
        });
    }
    entries.sort_by(|a, b| {
        b.is_dir
            .cmp(&a.is_dir)
            .then_with(|| a.name.to_ascii_lowercase().cmp(&b.name.to_ascii_lowercase()))
    });
    Ok(entries)
}

/// Lists encrypted files & folders directly from `cryptbox_vault:<rel_dir>` so users can see
/// their cloud vault immediately before `rclone bisync` downloads them locally.
pub fn list_cloud_vault_dir(
    paths: &AppPaths,
    config: &AppConfig,
    rel_dir: &str,
) -> Result<Vec<CloudDirEntry>> {
    if config.enabled_accounts().is_empty() {
        return Ok(Vec::new());
    }
    let rel_clean = validate_rel_path_or_empty(rel_dir)?;
    if !paths.rclone_conf().is_file() {
        write_rclone_config(paths, config)?;
    }
    let target = if rel_clean.is_empty() {
        format!("{VAULT_REMOTE_NAME}:")
    } else {
        format!("{VAULT_REMOTE_NAME}:{rel_clean}")
    };
    let out = rclone_command(Some(paths))
        .arg("--ask-password=false")
        .arg("--config")
        .arg(paths.rclone_conf())
        .args([
            "lsjson",
            "--no-mimetype",
            "--contimeout",
            "10s",
            "--timeout",
            "20s",
            "--retries",
            "1",
            "--low-level-retries",
            "2",
            &target,
        ])
        .output()
        .context("failed to execute `rclone lsjson`")?;
    if !out.status.success() {
        let err = String::from_utf8_lossy(&out.stderr).trim().to_string();
        let lower = err.to_ascii_lowercase();
        if lower.contains("directory not found")
            || lower.contains("doesn't exist")
            || lower.contains("object not found")
        {
            return Ok(Vec::new());
        }
        bail!("cloud listing failed: {err}");
    }
    parse_lsjson_entries(&out.stdout, &rel_clean, true)
}

/// Downloads a single file or folder on-demand from `cryptbox_vault:<rel_path>` into `config.sync_dir`.
pub fn download_cloud_vault_item(
    paths: &AppPaths,
    config: &AppConfig,
    rel_path: &str,
    is_dir: bool,
) -> Result<PathBuf> {
    let rel_clean = validate_rel_path_or_empty(rel_path)?;
    if rel_clean.is_empty() {
        bail!("refusing to download empty relative path");
    }
    if !paths.rclone_conf().is_file() {
        write_rclone_config(paths, config)?;
    }
    let remote_src = format!("{VAULT_REMOTE_NAME}:{rel_clean}");
    let local_dest = config.sync_dir.join(&rel_clean);
    if is_dir {
        fs::create_dir_all(&local_dest)?;
    } else if let Some(parent) = local_dest.parent() {
        fs::create_dir_all(parent)?;
    }
    let subcmd = if is_dir { "copy" } else { "copyto" };
    let out = rclone_command(Some(paths))
        .arg("--ask-password=false")
        .arg("--config")
        .arg(paths.rclone_conf())
        .args([subcmd, &remote_src])
        .arg(&local_dest)
        .output()
        .context("failed to download item from encrypted cloud vault")?;
    if !out.status.success() {
        bail!(
            "cloud download failed for '{rel_clean}': {}",
            String::from_utf8_lossy(&out.stderr).trim()
        );
    }
    Ok(local_dest)
}

/// Lists raw (unencrypted root) files & folders on a single configured account so users can
/// inspect plain files sitting outside the encrypted vault folder.
pub fn list_raw_account_dir(
    paths: &AppPaths,
    config: &AppConfig,
    account_name: &str,
    rel_dir: &str,
) -> Result<Vec<CloudDirEntry>> {
    let acc = config
        .accounts
        .iter()
        .find(|a| a.name == account_name)
        .with_context(|| format!("account '{account_name}' not found"))?;
    let rel_clean = validate_rel_path_or_empty(rel_dir)?;

    if acc.provider == AccountProvider::Local {
        let base = std::path::Path::new(&acc.remote_subdir);
        let dir = if rel_clean.is_empty() {
            base.to_path_buf()
        } else {
            base.join(&rel_clean)
        };
        if !dir.is_dir() {
            return Ok(Vec::new());
        }
        let mut entries = Vec::new();
        for ent in fs::read_dir(&dir)?.flatten() {
            let name = ent.file_name().to_string_lossy().to_string();
            let p = ent.path();
            let is_dir = p.is_dir();
            let (size_bytes, mtime) = ent
                .metadata()
                .map(|m| {
                    let dt = m.modified().ok().map(chrono::DateTime::<chrono::Utc>::from);
                    (if is_dir { 0 } else { m.len() }, dt)
                })
                .unwrap_or((0, None));
            let rel_path = if rel_clean.is_empty() {
                name.clone()
            } else {
                format!("{rel_clean}/{name}")
            };
            entries.push(CloudDirEntry {
                name,
                rel_path,
                is_dir,
                size_bytes,
                mtime,
            });
        }
        entries.sort_by(|a, b| {
            b.is_dir
                .cmp(&a.is_dir)
                .then_with(|| a.name.to_ascii_lowercase().cmp(&b.name.to_ascii_lowercase()))
        });
        return Ok(entries);
    }

    if !paths.rclone_conf().is_file() {
        write_rclone_config(paths, config)?;
    }
    let target = if rel_clean.is_empty() {
        format!("{}:", acc.name)
    } else {
        format!("{}:{rel_clean}", acc.name)
    };
    let out = rclone_command(Some(paths))
        .arg("--ask-password=false")
        .arg("--config")
        .arg(paths.rclone_conf())
        .args(["lsjson", "--no-mimetype", &target])
        .output()
        .context("failed to execute `rclone lsjson` for raw account")?;
    if !out.status.success() {
        let err = String::from_utf8_lossy(&out.stderr).trim().to_string();
        let lower = err.to_ascii_lowercase();
        if lower.contains("directory not found") || lower.contains("doesn't exist") {
            return Ok(Vec::new());
        }
        bail!("raw account listing failed: {err}");
    }
    parse_lsjson_entries(&out.stdout, &rel_clean, false)
}

/// Magic 8-byte header written at offset 0 of every `rclone crypt` encrypted file.
pub const RCLONE_CRYPT_MAGIC: &[u8; 8] = b"RCLONE\x00\x00";

/// Returns `true` if the local file begins with the 8-byte `rclone crypt` magic header.
pub fn is_rclone_crypt_file(path: &std::path::Path) -> bool {
    use std::io::Read;
    let Ok(mut f) = fs::File::open(path) else {
        return false;
    };
    let mut buf = [0u8; 8];
    matches!(f.read(&mut buf), Ok(8)) && &buf == RCLONE_CRYPT_MAGIC
}

/// Heuristic detector for `rclone crypt` encrypted filenames (`filename_encryption = standard`,
/// base32hex `[0-9a-v]` or base32 `[a-z2-7]`, >= 20 chars, mixed letters + digits, no punctuation).
pub fn looks_like_rclone_crypt_name(name: &str) -> bool {
    let s = name.trim();
    if s.len() < 20 {
        return false;
    }
    let has_digit = s.bytes().any(|b| b.is_ascii_digit());
    let has_lower = s.bytes().any(|b| b.is_ascii_lowercase());
    if !(has_digit && has_lower) {
        return false;
    }
    let is_base32hex = s
        .bytes()
        .all(|b| b.is_ascii_digit() || (b'a'..=b'v').contains(&b));
    let is_base32 = s
        .bytes()
        .all(|b| b.is_ascii_lowercase() || (b'2'..=b'7').contains(&b));
    is_base32hex || is_base32
}

/// Counts entries in a raw cloud directory listing whose names look like `rclone crypt` ciphertext.
pub fn detect_ciphertext_entries(entries: &[CloudDirEntry]) -> usize {
    entries
        .iter()
        .filter(|e| looks_like_rclone_crypt_name(&e.name))
        .count()
}

/// Returns `true` when a raw cloud directory listing predominantly contains `rclone crypt` ciphertext.
pub fn listing_looks_like_ciphertext(entries: &[CloudDirEntry]) -> bool {
    let hits = detect_ciphertext_entries(entries);
    hits >= 3 || (hits >= 1 && hits * 5 >= entries.len() * 2)
}

/// Returns the first `type = crypt` system remote (e.g. `clouds_encrypted`) that wraps `account_name`
/// directly or through `union` / `combine` / `alias` / `chunker` layers.
pub fn find_crypt_remote_wrapping_account<'a>(
    all_remotes: &'a [SystemRcloneRemote],
    account_name: &str,
) -> Option<&'a SystemRcloneRemote> {
    for cr in all_remotes.iter().filter(|r| r.remote_type == "crypt") {
        let Some(target_spec) = cr.options.get("remote") else {
            continue;
        };
        let Some((mut target_name, _)) = parse_remote_spec(target_spec) else {
            continue;
        };
        if target_name == account_name {
            return Some(cr);
        }
        let mut target = all_remotes.iter().find(|r| r.name == target_name);
        for _ in 0..3 {
            let Some(t) = target else { break };
            if t.remote_type == "alias" || t.remote_type == "chunker" {
                let Some(inner) = t.options.get("remote") else {
                    break;
                };
                let Some((next_name, _)) = parse_remote_spec(inner) else {
                    break;
                };
                if next_name == account_name {
                    return Some(cr);
                }
                target_name = next_name;
                target = all_remotes.iter().find(|r| r.name == target_name);
            } else {
                break;
            }
        }
        if let Some(t) = target
            && (t.remote_type == "union" || t.remote_type == "combine")
            && let Some(upstreams_raw) = t.options.get("upstreams")
        {
            for tok in split_rclone_upstreams(upstreams_raw) {
                let clean_tok = if t.remote_type == "combine"
                    && let Some((_, rhs)) = tok.split_once('=')
                {
                    rhs
                } else {
                    tok.as_str()
                };
                if let Some((up_name, _)) = parse_remote_spec(clean_tok)
                    && up_name == account_name
                {
                    return Some(cr);
                }
            }
        }
    }
    None
}

fn scan_ciphertext_walk(
    dir: &std::path::Path,
    scanned: &mut usize,
    max_files: usize,
    out: &mut Vec<PathBuf>,
) {
    if *scanned >= max_files {
        return;
    }
    let Ok(rd) = fs::read_dir(dir) else {
        return;
    };
    for ent in rd.flatten() {
        if *scanned >= max_files {
            break;
        }
        let name = ent.file_name().to_string_lossy().to_string();
        if name.starts_with(".cryptbox_") || name.starts_with(".tmp_") {
            continue;
        }
        let p = ent.path();
        if p.is_dir() {
            scan_ciphertext_walk(&p, scanned, max_files, out);
        } else if p.is_file() {
            *scanned += 1;
            if is_rclone_crypt_file(&p) {
                out.push(p);
            }
        }
    }
}

/// Scans `sync_dir` (up to `max_files` files) for any local files containing raw `rclone crypt`
/// ciphertext (`RCLONE\x00\x00` magic header).
pub fn scan_local_rclone_ciphertext(sync_dir: &std::path::Path, max_files: usize) -> Vec<PathBuf> {
    let mut scanned = 0usize;
    let mut out = Vec::new();
    scan_ciphertext_walk(sync_dir, &mut scanned, max_files, &mut out);
    out
}

fn remove_ciphertext_walk(dir: &std::path::Path, is_root: bool, removed: &mut usize) {
    let Ok(rd) = fs::read_dir(dir) else {
        return;
    };
    for ent in rd.flatten() {
        let name = ent.file_name().to_string_lossy().to_string();
        if name.starts_with(".cryptbox_") || name.starts_with(".tmp_") {
            continue;
        }
        let p = ent.path();
        if p.is_dir() {
            remove_ciphertext_walk(&p, false, removed);
            // Clean up now-empty directories that held ciphertext.
            if (looks_like_rclone_crypt_name(&name) || name.starts_with("Imported_"))
                && fs::read_dir(&p)
                    .map(|mut it| it.next().is_none())
                    .unwrap_or(false)
            {
                let _ = fs::remove_dir(&p);
            }
        } else if p.is_file() && is_rclone_crypt_file(&p) && fs::remove_file(&p).is_ok() {
            *removed += 1;
        }
    }
    if !is_root
        && fs::read_dir(dir)
            .map(|mut it| it.next().is_none())
            .unwrap_or(false)
        && let Some(name) = dir.file_name().and_then(|n| n.to_str())
        && looks_like_rclone_crypt_name(name)
    {
        let _ = fs::remove_dir(dir);
    }
}

/// Removes ONLY files inside `sync_dir` that start with the `RCLONE\x00\x00` ciphertext magic
/// header, leaving all normal plaintext files untouched.
pub fn remove_local_ciphertext_files(sync_dir: &std::path::Path) -> Result<usize> {
    if !sync_dir.is_dir() {
        return Ok(0);
    }
    let mut removed = 0usize;
    remove_ciphertext_walk(sync_dir, true, &mut removed);
    Ok(removed)
}

/// Imports a plain file or folder from a raw cloud/local account into
/// `<sync_dir>/Imported_<account>/<name>` so it gets encrypted on the next sync.
pub fn import_raw_account_item(
    paths: &AppPaths,
    config: &AppConfig,
    account_name: &str,
    remote_rel_path: &str,
    is_dir: bool,
) -> Result<PathBuf> {
    let acc = config
        .accounts
        .iter()
        .find(|a| a.name == account_name)
        .with_context(|| format!("account '{account_name}' not found"))?;
    let rel_clean = validate_rel_path_or_empty(remote_rel_path)?;
    if rel_clean.is_empty() {
        bail!("refusing to import empty path");
    }
    let item_name = std::path::Path::new(&rel_clean)
        .file_name()
        .and_then(|n| n.to_str())
        .context("invalid item name")?
        .to_string();
    if looks_like_rclone_crypt_name(&item_name) {
        bail!(
            "'{item_name}' is an encrypted (unreadable) file, not a plain file. Connect your existing encrypted vault (e.g. 'clouds_encrypted') and click 'Download from Cloud' so CryptBox decrypts it locally."
        );
    }
    let import_root = config.sync_dir.join(format!("Imported_{}", acc.name));
    let dest = import_root.join(&item_name);
    if is_dir {
        fs::create_dir_all(&dest)?;
    } else {
        fs::create_dir_all(&import_root)?;
    }

    if !paths.rclone_conf().is_file() {
        write_rclone_config(paths, config)?;
    }
    let src = if acc.provider == AccountProvider::Local {
        std::path::Path::new(&acc.remote_subdir)
            .join(&rel_clean)
            .to_string_lossy()
            .to_string()
    } else {
        format!("{}:{rel_clean}", acc.name)
    };
    let subcmd = if is_dir { "copy" } else { "copyto" };
    let out = rclone_command(Some(paths))
        .arg("--ask-password=false")
        .arg("--config")
        .arg(paths.rclone_conf())
        .args([subcmd, &src])
        .arg(&dest)
        .output()
        .context("failed to import item from account")?;
    if !out.status.success() {
        bail!(
            "import failed for '{rel_clean}': {}",
            String::from_utf8_lossy(&out.stderr).trim()
        );
    }
    // Safety net: refuse to leave raw rclone ciphertext inside the local sync folder.
    let found_cipher = if is_dir {
        !scan_local_rclone_ciphertext(&dest, 100).is_empty()
    } else {
        is_rclone_crypt_file(&dest)
    };
    if found_cipher {
        let _ = if is_dir {
            fs::remove_dir_all(&dest)
        } else {
            fs::remove_file(&dest)
        };
        bail!(
            "'{item_name}' contains encrypted rclone ciphertext (RCLONE header). Removed accidental copy — adopt your encrypted vault remote and click 'Pull cloud -> local' to download decrypted plaintext files."
        );
    }
    Ok(dest)
}

/// Queries all configured accounts in parallel and computes aggregate pooled storage.
pub fn query_pool_quota(paths: &AppPaths, config: &AppConfig) -> PoolQuota {
    let handles: Vec<_> = config
        .accounts
        .iter()
        .cloned()
        .map(|acc| {
            let p = paths.clone();
            std::thread::spawn(move || query_account_quota(&p, &acc))
        })
        .collect();

    let mut pool = PoolQuota::default();
    for h in handles {
        if let Ok(q) = h.join() {
            if q.enabled && q.total_bytes.is_some() {
                pool.known_count += 1;
                pool.total_bytes = pool.total_bytes.saturating_add(q.total_bytes.unwrap_or(0));
                pool.used_bytes = pool.used_bytes.saturating_add(q.used_bytes.unwrap_or(0));
                pool.free_bytes = pool.free_bytes.saturating_add(q.free_bytes.unwrap_or(0));
            }
            pool.accounts.push(q);
        }
    }
    save_quota_cache(paths, &pool);
    pool
}

pub fn format_bytes(bytes: u64) -> String {
    const UNITS: &[&str] = &["B", "KB", "MB", "GB", "TB", "PB"];
    let mut val = bytes as f64;
    let mut unit = 0;
    while val >= 1024.0 && unit + 1 < UNITS.len() {
        val /= 1024.0;
        unit += 1;
    }
    if unit == 0 {
        format!("{} B", bytes)
    } else {
        format!("{:.2} {}", val, UNITS[unit])
    }
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct RebalanceReport {
    pub moved_files: usize,
    pub moved_bytes: u64,
    pub source_accounts: Vec<String>,
    pub target_accounts: Vec<String>,
}

/// Moves encrypted vault objects from over-utilized pool accounts (`used >= threshold_pct`)
/// to under-utilized pool accounts with available free space, up to `max_files` files.
pub fn rebalance_pool(
    paths: &AppPaths,
    config: &AppConfig,
    threshold_pct: f64,
    max_files: usize,
) -> Result<RebalanceReport> {
    let enabled = config.enabled_accounts();
    if enabled.len() < 2 || max_files == 0 {
        return Ok(RebalanceReport::default());
    }
    write_rclone_config(paths, config)?;
    let pool = query_pool_quota(paths, config);

    let mut overfull: Vec<(&CloudAccount, f64)> = Vec::new();
    let mut underfull: Vec<(&CloudAccount, u64)> = Vec::new();
    for acc in &enabled {
        let Some(q) = pool.accounts.iter().find(|q| q.name == acc.name) else {
            continue;
        };
        let (Some(used), Some(total), Some(free)) = (q.used_bytes, q.total_bytes, q.free_bytes) else {
            continue;
        };
        if total == 0 {
            continue;
        }
        let pct = (used as f64 / total as f64) * 100.0;
        if pct >= threshold_pct {
            overfull.push((acc, pct));
        } else if pct < (threshold_pct - 10.0).max(0.0) && free > 0 {
            underfull.push((acc, free));
        }
    }
    if overfull.is_empty() || underfull.is_empty() {
        return Ok(RebalanceReport::default());
    }
    overfull.sort_by(|a, b| b.1.partial_cmp(&a.1).unwrap_or(std::cmp::Ordering::Equal));
    underfull.sort_by_key(|a| std::cmp::Reverse(a.1));

    let mut report = RebalanceReport::default();
    for (src_acc, _) in overfull {
        if report.moved_files >= max_files {
            break;
        }
        let src_base = src_acc.upstream_spec();
        let out = rclone_command(Some(paths))
            .arg("lsjson")
            .arg("--recursive")
            .arg("--files-only")
            .arg("--ask-password=false")
            .arg("--config")
            .arg(paths.rclone_conf())
            .arg(&src_base)
            .output()
            .with_context(|| format!("failed to list files on '{}'", src_acc.name))?;
        if !out.status.success() {
            continue;
        }
        let items: Vec<serde_json::Value> =
            serde_json::from_slice(&out.stdout).unwrap_or_default();
        for item in items {
            if report.moved_files >= max_files {
                break;
            }
            let Some(rel) = item.get("Path").and_then(|v| v.as_str()) else {
                continue;
            };
            let size = item.get("Size").and_then(|v| v.as_u64()).unwrap_or(0);
            if rel.is_empty() || size == 0 {
                continue;
            }
            let Some((dst_acc, dst_free)) = underfull.iter_mut().find(|(_, f)| *f > size) else {
                continue;
            };
            let src_obj = format!("{}/{}", src_base.trim_end_matches('/'), rel);
            let dst_obj = format!(
                "{}/{}",
                dst_acc.upstream_spec().trim_end_matches('/'),
                rel
            );
            let mv = rclone_command(Some(paths))
                .arg("moveto")
                .arg(&src_obj)
                .arg(&dst_obj)
                .arg("--ask-password=false")
                .arg("--config")
                .arg(paths.rclone_conf())
                .output();
            if let Ok(mv_out) = mv
                && mv_out.status.success()
            {
                *dst_free = dst_free.saturating_sub(size);
                report.moved_files += 1;
                report.moved_bytes = report.moved_bytes.saturating_add(size);
                if !report.source_accounts.contains(&src_acc.name) {
                    report.source_accounts.push(src_acc.name.clone());
                }
                if !report.target_accounts.contains(&dst_acc.name) {
                    report.target_accounts.push(dst_acc.name.clone());
                }
                underfull.sort_by_key(|a| std::cmp::Reverse(a.1));
            }
        }
    }
    Ok(report)
}
