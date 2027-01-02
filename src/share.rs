use crate::config::AppPaths;
use crate::pqcrypto;
use aes_gcm::aead::{Aead, KeyInit};
use aes_gcm::{Aes256Gcm, Nonce};
use anyhow::{Context, Result, bail};
use argon2::{Algorithm, Argon2, Params, Version};
use base64::Engine;
use base64::engine::general_purpose::STANDARD as B64;
use base64::engine::general_purpose::URL_SAFE_NO_PAD as B64URL;
use chrono::{DateTime, Duration as ChronoDuration, Utc};
use fips203::ml_kem_1024;
use fips203::traits::{Decaps, Encaps, KeyGen, SerDes};
use rand::RngCore;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256, Sha512};
use std::fs;
use std::path::{Path, PathBuf};
use x25519_dalek::{PublicKey, StaticSecret};
use zeroize::Zeroizing;

const SHARE_VERSION_V1: u32 = 1;
const SHARE_VERSION_V2: u32 = 2; // 128 MiB Argon2id + HKDF-SHA512 + Dual-Cipher
const SHARE_VERSION_PQ_V3: u32 = 3; // ML-KEM-1024 + X25519 public-key + Dual-Cipher
pub const PQ_PUBKEY_PREFIX: &str = "cbpq1:";
const PQ_PUBKEY_RAW_LEN: usize = 32 + ml_kem_1024::EK_LEN;
const MAX_SHARE_FILE_BYTES: u64 = 256 * 1024 * 1024; // 256 MiB safety cap for in-memory AEAD packaging

#[derive(Debug, Serialize, Deserialize)]
struct ShareEnvelope {
    version: u32,
    kdf: String,
    cipher: String,
    salt_b64: String,
    nonce_b64: String,
    #[serde(default)]
    xchacha_nonce_b64: String,
    #[serde(default)]
    eph_pub_b64: String,
    #[serde(default)]
    pq_ct_b64: String,
    ciphertext_b64: String,
}

#[derive(Debug, Serialize, Deserialize)]
struct SharePayload {
    filename: String,
    size_bytes: u64,
    sha256_hex: String,
    #[serde(default)]
    sha512_hex: String,
    created_at: DateTime<Utc>,
    expires_at: Option<DateTime<Utc>>,
    content_b64: String,
    #[serde(default)]
    is_dir_archive: bool,
}

#[derive(Debug, Clone)]
pub struct PqShareIdentityInfo {
    pub public_key: String,
    pub fingerprint_hex: String,
}

#[derive(Debug, Serialize, Deserialize)]
struct StoredPqIdentity {
    salt_b64: String,
    aes_nonce_b64: String,
    xchacha_nonce_b64: String,
    ciphertext_b64: String,
    public_key: String,
    fingerprint_hex: String,
}

#[derive(Debug, Clone)]
pub struct OpenedShare {
    pub output_path: PathBuf,
    pub filename: String,
    pub size_bytes: u64,
    pub created_at: DateTime<Utc>,
}

fn derive_share_key_v1(passphrase: &str, salt: &[u8]) -> Result<Zeroizing<[u8; 32]>> {
    let params = Params::new(65_536, 3, 1, Some(32))
        .map_err(|e| anyhow::anyhow!("Argon2id params error: {e}"))?;
    let argon2 = Argon2::new(Algorithm::Argon2id, Version::V0x13, params);
    let mut key = Zeroizing::new([0u8; 32]);
    argon2
        .hash_password_into(passphrase.as_bytes(), salt, key.as_mut())
        .map_err(|e| anyhow::anyhow!("Argon2id key derivation failed: {e}"))?;
    Ok(key)
}

fn derive_share_keys_v2(
    passphrase: &str,
    salt: &[u8],
) -> Result<(pqcrypto::LockedKey32, pqcrypto::LockedKey32)> {
    let params = Params::new(131_072, 3, 1, Some(32))
        .map_err(|e| anyhow::anyhow!("Argon2id 128 MiB params error: {e}"))?;
    let argon2 = Argon2::new(Algorithm::Argon2id, Version::V0x13, params);
    let mut master = pqcrypto::LockedKey32::zeroed();
    argon2
        .hash_password_into(passphrase.as_bytes(), salt, master.as_mut_bytes())
        .map_err(|e| anyhow::anyhow!("Argon2id key derivation failed: {e}"))?;
    Ok(pqcrypto::hkdf_sha512_dual_keys(
        salt,
        master.as_bytes(),
        b"cryptbox-cbshare-v2",
    ))
}

fn sha256_hex(bytes: &[u8]) -> String {
    let digest = Sha256::digest(bytes);
    digest.iter().map(|b| format!("{b:02x}")).collect()
}

fn sha512_hex(bytes: &[u8]) -> String {
    let digest = Sha512::digest(bytes);
    digest.iter().map(|b| format!("{b:02x}")).collect()
}

fn format_pq_fingerprint(pubkey_raw: &[u8]) -> String {
    let d = Sha512::digest(pubkey_raw);
    let h: String = d[..8].iter().map(|b| format!("{b:02X}")).collect();
    format!("{}-{}-{}-{}", &h[0..4], &h[4..8], &h[8..12], &h[12..16])
}

fn pq_identity_path(paths: &AppPaths) -> PathBuf {
    paths.config_dir.join("pq_share_identity.enc")
}

/// Returns this device's Post-Quantum Share Identity (`ML-KEM-1024 + X25519`, `cbpq1:...`),
/// creating and encrypting it under the local keyring / RAM master key on first call.
pub fn get_or_create_pq_share_identity(paths: &AppPaths) -> Result<PqShareIdentityInfo> {
    let id_path = pq_identity_path(paths);
    if id_path.is_file()
        && let Ok(raw) = fs::read_to_string(&id_path)
        && let Ok(stored) = serde_json::from_str::<StoredPqIdentity>(&raw)
    {
        return Ok(PqShareIdentityInfo {
            public_key: stored.public_key,
            fingerprint_hex: stored.fingerprint_hex,
        });
    }

    paths.ensure_dirs()?;
    let x_priv = StaticSecret::random_from_rng(rand::thread_rng());
    let x_pub = PublicKey::from(&x_priv);
    let (pq_ek, pq_dk) = ml_kem_1024::KG::try_keygen()
        .map_err(|e| anyhow::anyhow!("ML-KEM-1024 identity keygen failed: {e}"))?;
    let pq_ek_bytes = pq_ek.into_bytes();
    let pq_dk_bytes = pq_dk.into_bytes();

    let mut pub_raw = Vec::with_capacity(PQ_PUBKEY_RAW_LEN);
    pub_raw.extend_from_slice(x_pub.as_bytes());
    pub_raw.extend_from_slice(&pq_ek_bytes);
    let public_key = format!("{PQ_PUBKEY_PREFIX}{}", B64URL.encode(&pub_raw));
    let fingerprint_hex = format_pq_fingerprint(&pub_raw);

    let mut secret_raw = Zeroizing::new(Vec::with_capacity(32 + pq_dk_bytes.len()));
    secret_raw.extend_from_slice(x_priv.as_bytes());
    secret_raw.extend_from_slice(&pq_dk_bytes);

    let sec = crate::keyring::get_or_create_config_pass(paths)?;
    let mut salt = [0u8; 32];
    rand::thread_rng().fill_bytes(&mut salt);
    let (aes_key, xc_key) = pqcrypto::hkdf_sha512_dual_keys(
        &salt,
        sec.password.as_bytes(),
        b"cryptbox-pq-share-identity-v1",
    );
    let dct = pqcrypto::dual_encrypt(
        aes_key.as_bytes(),
        xc_key.as_bytes(),
        public_key.as_bytes(),
        secret_raw.as_slice(),
    )?;

    let stored = StoredPqIdentity {
        salt_b64: B64.encode(salt),
        aes_nonce_b64: B64.encode(dct.aes_nonce),
        xchacha_nonce_b64: B64.encode(dct.xchacha_nonce),
        ciphertext_b64: B64.encode(dct.ciphertext),
        public_key: public_key.clone(),
        fingerprint_hex: fingerprint_hex.clone(),
    };
    crate::write_private_atomic(&id_path, &serde_json::to_vec_pretty(&stored)?)?;
    Ok(PqShareIdentityInfo {
        public_key,
        fingerprint_hex,
    })
}

fn load_pq_share_secret(paths: &AppPaths) -> Result<(Vec<u8>, Zeroizing<Vec<u8>>)> {
    let raw = fs::read_to_string(pq_identity_path(paths))
        .context("no local PQ share identity found — run `cryptbox share pubkey` first")?;
    let stored: StoredPqIdentity = serde_json::from_str(&raw)?;
    let pub_b64 = stored
        .public_key
        .strip_prefix(PQ_PUBKEY_PREFIX)
        .context("corrupted PQ public key prefix")?;
    let pub_raw = B64URL.decode(pub_b64).context("corrupted PQ public key")?;
    let salt = B64.decode(&stored.salt_b64)?;
    let aes_nonce = B64.decode(&stored.aes_nonce_b64)?;
    let xc_nonce = B64.decode(&stored.xchacha_nonce_b64)?;
    let ct = B64.decode(&stored.ciphertext_b64)?;
    let sec = crate::keyring::lookup_config_pass(paths)
        .context("cannot unlock PQ share identity (keyring / RAM master key unavailable)")?;
    let (aes_key, xc_key) = pqcrypto::hkdf_sha512_dual_keys(
        &salt,
        sec.password.as_bytes(),
        b"cryptbox-pq-share-identity-v1",
    );
    let secret = pqcrypto::dual_decrypt(
        aes_key.as_bytes(),
        xc_key.as_bytes(),
        &aes_nonce,
        &xc_nonce,
        stored.public_key.as_bytes(),
        &ct,
    )?;
    Ok((pub_raw, secret))
}

fn write_tar_header(buf: &mut [u8; 512], rel_path: &str, size: u64, is_dir: bool) -> Result<()> {
    let clean = rel_path.trim_matches('/');
    let (prefix, name) = if clean.len() <= 100 {
        ("", clean)
    } else {
        // Split at a '/' boundary so prefix <= 155 and name <= 100 per POSIX USTAR.
        let split_at = clean
            .rfind('/')
            .filter(|&i| i <= 155 && clean.len() - i - 1 <= 100)
            .context("path inside shared folder exceeds USTAR 255-byte limit")?;
        (&clean[..split_at], &clean[split_at + 1..])
    };
    buf[..name.len()].copy_from_slice(name.as_bytes());
    let mode = if is_dir { b"0000755\0" } else { b"0000644\0" };
    buf[100..108].copy_from_slice(mode);
    buf[108..116].copy_from_slice(b"0000000\0");
    buf[116..124].copy_from_slice(b"0000000\0");
    let size_oct = format!("{size:011o}\0");
    buf[124..136].copy_from_slice(size_oct.as_bytes());
    buf[136..148].copy_from_slice(b"00000000000\0");
    buf[148..156].fill(b' ');
    buf[156] = if is_dir { b'5' } else { b'0' };
    buf[257..263].copy_from_slice(b"ustar\0");
    buf[263..265].copy_from_slice(b"00");
    if !prefix.is_empty() {
        buf[345..345 + prefix.len()].copy_from_slice(prefix.as_bytes());
    }
    let chksum: u32 = buf.iter().map(|&b| u32::from(b)).sum();
    let chk_oct = format!("{chksum:06o}\0 ");
    buf[148..156].copy_from_slice(chk_oct.as_bytes());
    Ok(())
}

fn append_dir_to_tar<W: std::io::Write>(
    writer: &mut W,
    root: &Path,
    dir: &Path,
    total_bytes: &mut u64,
) -> Result<()> {
    let mut entries: Vec<_> = fs::read_dir(dir)?
        .flatten()
        .collect();
    entries.sort_by_key(|e| e.file_name());
    for entry in entries {
        let p = entry.path();
        let Ok(ft) = entry.file_type() else {
            continue;
        };
        if ft.is_symlink() {
            continue;
        }
        let name = entry.file_name().to_string_lossy().to_string();
        if name.starts_with(".tmp_") {
            continue;
        }
        let rel = p
            .strip_prefix(root)
            .context("path escaped shared folder")?
            .to_string_lossy()
            .replace('\\', "/");
        if ft.is_dir() {
            let mut hdr = [0u8; 512];
            write_tar_header(&mut hdr, &rel, 0, true)?;
            writer.write_all(&hdr)?;
            append_dir_to_tar(writer, root, &p, total_bytes)?;
        } else if ft.is_file() {
            let data = fs::read(&p)?;
            *total_bytes = total_bytes.saturating_add(data.len() as u64);
            if *total_bytes > MAX_SHARE_FILE_BYTES {
                bail!("folder exceeds 256 MiB encrypted share limit");
            }
            let mut hdr = [0u8; 512];
            write_tar_header(&mut hdr, &rel, data.len() as u64, false)?;
            writer.write_all(&hdr)?;
            writer.write_all(&data)?;
            let rem = data.len() % 512;
            if rem != 0 {
                let pad = [0u8; 512];
                writer.write_all(&pad[..512 - rem])?;
            }
        }
    }
    Ok(())
}

/// Bundles a directory into a pure-Rust gzipped POSIX USTAR `.tar.gz` archive (<= 256 MiB).
pub fn pack_dir_to_targz(src_dir: &Path) -> Result<(Vec<u8>, u64)> {
    use flate2::Compression;
    use flate2::write::GzEncoder;
    use std::io::Write;

    let mut gz = GzEncoder::new(Vec::new(), Compression::default());
    let mut total_raw = 0u64;
    let folder_name = src_dir
        .file_name()
        .and_then(|n| n.to_str())
        .context("invalid folder name")?;
    let mut root_hdr = [0u8; 512];
    write_tar_header(&mut root_hdr, folder_name, 0, true)?;
    gz.write_all(&root_hdr)?;
    if let Some(parent) = src_dir.parent() {
        append_dir_to_tar(&mut gz, parent, src_dir, &mut total_raw)?;
    } else {
        append_dir_to_tar(&mut gz, src_dir, src_dir, &mut total_raw)?;
    }
    gz.write_all(&[0u8; 1024])?;
    let bytes = gz.finish()?;
    Ok((bytes, total_raw))
}

fn parse_octal_field(field: &[u8]) -> u64 {
    let s = std::str::from_utf8(field)
        .unwrap_or("")
        .trim_matches(|c: char| c == '\0' || c == ' ');
    u64::from_str_radix(s, 8).unwrap_or(0)
}

fn read_cstr(field: &[u8]) -> &str {
    let end = field.iter().position(|&b| b == 0).unwrap_or(field.len());
    std::str::from_utf8(&field[..end]).unwrap_or("")
}

/// Safely extracts a gzipped POSIX USTAR `.tar.gz` archive into `out_dir` with tar-bomb
/// and path-traversal protections. Returns the extracted root path.
pub fn unpack_targz_to_dir(targz_bytes: &[u8], out_dir: &Path) -> Result<PathBuf> {
    use flate2::read::GzDecoder;
    use std::io::Read;
    use std::path::Component;

    let cap = MAX_SHARE_FILE_BYTES + 16 * 1024 * 1024;
    let decoder = GzDecoder::new(targz_bytes);
    let mut tar_bytes = Vec::new();
    decoder
        .take(cap + 1)
        .read_to_end(&mut tar_bytes)
        .context("failed to decompress .tar.gz share archive")?;
    if tar_bytes.len() as u64 > cap {
        bail!("decompressed share archive exceeds safety limit");
    }

    fs::create_dir_all(out_dir)?;
    let out_canon = fs::canonicalize(out_dir)?;
    let mut pos = 0usize;
    let mut first_root: Option<PathBuf> = None;

    while pos + 512 <= tar_bytes.len() {
        let hdr = &tar_bytes[pos..pos + 512];
        pos += 512;
        if hdr.iter().all(|&b| b == 0) {
            break;
        }
        // Verify unsigned USTAR header checksum
        let stored_chk = parse_octal_field(&hdr[148..156]) as u32;
        let calc_chk: u32 = hdr
            .iter()
            .enumerate()
            .map(|(i, &b)| if (148..156).contains(&i) { u32::from(b' ') } else { u32::from(b) })
            .sum();
        if stored_chk != calc_chk {
            bail!("invalid tar header checksum inside encrypted share");
        }
        let name = read_cstr(&hdr[0..100]);
        let prefix = read_cstr(&hdr[345..500]);
        let rel = if prefix.is_empty() {
            name.to_string()
        } else {
            format!("{prefix}/{name}")
        };
        let rel_clean = rel.trim_end_matches('/');
        let rel_path = Path::new(rel_clean);
        if rel_clean.is_empty()
            || rel_path.is_absolute()
            || !rel_path.components().all(|c| matches!(c, Component::Normal(_)))
        {
            bail!("unsafe path inside encrypted folder share: '{rel}'");
        }

        let size = parse_octal_field(&hdr[124..136]) as usize;
        let typeflag = hdr[156];
        let dest = out_canon.join(rel_path);
        if first_root.is_none()
            && let Some(Component::Normal(first_comp)) = rel_path.components().next()
        {
            first_root = Some(out_canon.join(first_comp));
        }

        match typeflag {
            b'5' => {
                fs::create_dir_all(&dest)?;
            }
            b'0' | b'\0' => {
                if pos + size > tar_bytes.len() {
                    bail!("truncated file entry inside encrypted folder share");
                }
                if let Some(parent) = dest.parent() {
                    fs::create_dir_all(parent)?;
                    if !fs::canonicalize(parent)?.starts_with(&out_canon) {
                        bail!("unsafe target directory inside encrypted folder share");
                    }
                }
                if dest.symlink_metadata().is_ok_and(|m| m.file_type().is_symlink()) {
                    bail!("refusing to overwrite existing symlink inside output directory");
                }
                fs::write(&dest, &tar_bytes[pos..pos + size])?;
                let pad = if !size.is_multiple_of(512) {
                    512 - (size % 512)
                } else {
                    0
                };
                pos += size + pad;
            }
            other => {
                bail!("unsupported tar entry type '{}' in encrypted folder share", other as char);
            }
        }
    }

    Ok(first_root.unwrap_or(out_canon))
}

fn read_share_source(src_path: &Path) -> Result<(String, Zeroizing<Vec<u8>>, u64, bool)> {
    if src_path.is_dir() {
        let dir_name = src_path
            .file_name()
            .and_then(|n| n.to_str())
            .context("invalid source folder name")?;
        let (gz, raw_len) = pack_dir_to_targz(src_path)?;
        return Ok((format!("{dir_name}.tar.gz"), Zeroizing::new(gz), raw_len, true));
    }
    if !src_path.is_file() {
        bail!("source file or folder does not exist: {}", src_path.display());
    }
    let meta = fs::metadata(src_path)
        .with_context(|| format!("failed to stat {}", src_path.display()))?;
    if meta.len() > MAX_SHARE_FILE_BYTES {
        bail!(
            "source file is too large for share ({} > 256 MiB limit)",
            crate::rclone::format_bytes(meta.len())
        );
    }
    let filename = src_path
        .file_name()
        .and_then(|n| n.to_str())
        .context("invalid source filename")?
        .to_string();
    let content = Zeroizing::new(
        fs::read(src_path)
            .with_context(|| format!("failed to read {}", src_path.display()))?,
    );
    let size_bytes = content.len() as u64;
    Ok((filename, content, size_bytes, false))
}

/// Uploads a generated `.cbshare.html` file to a configured account's `cryptbox_shares/` folder
/// and returns the live share URL with `#<fragment_key>` appended.
pub fn publish_web_share_to_account(
    paths: &AppPaths,
    config: &crate::config::AppConfig,
    account_name: &str,
    html_path: &Path,
    fragment_key: &str,
) -> Result<String> {
    let acc = config
        .accounts
        .iter()
        .find(|a| a.name == account_name)
        .with_context(|| format!("account '{account_name}' not found"))?;
    let html_name = html_path
        .file_name()
        .and_then(|n| n.to_str())
        .context("invalid share HTML filename")?;
    let fk = fragment_key.trim().trim_start_matches('#');

    if acc.provider == crate::config::AccountProvider::Local {
        let dir = PathBuf::from(&acc.remote_subdir).join("cryptbox_shares");
        fs::create_dir_all(&dir)?;
        let dest = dir.join(html_name);
        fs::copy(html_path, &dest)?;
        let canon = fs::canonicalize(&dest).unwrap_or(dest);
        return Ok(format!("file://{}#{fk}", canon.display()));
    }

    crate::rclone::write_rclone_config(paths, config)?;
    let remote_target = format!("{}:cryptbox_shares/{html_name}", acc.name);
    let cp = crate::rclone::rclone_command(Some(paths))
        .arg("--ask-password=false")
        .arg("--config")
        .arg(paths.rclone_conf())
        .arg("copyto")
        .arg(html_path)
        .arg(&remote_target)
        .output()
        .context("failed to upload web share via rclone")?;
    if !cp.status.success() {
        bail!(
            "failed to upload web share to '{}': {}",
            acc.name,
            String::from_utf8_lossy(&cp.stderr).trim()
        );
    }

    let lk = crate::rclone::rclone_command(Some(paths))
        .arg("--ask-password=false")
        .arg("--config")
        .arg(paths.rclone_conf())
        .args(["link", &remote_target])
        .output()
        .context("failed to create public link via `rclone link`")?;
    if !lk.status.success() {
        bail!(
            "uploaded to '{}', but `rclone link` failed (provider may not support public links): {}",
            acc.name,
            String::from_utf8_lossy(&lk.stderr).trim()
        );
    }
    let link = String::from_utf8_lossy(&lk.stdout).trim().to_string();
    if link.is_empty() {
        bail!("`rclone link` returned an empty URL");
    }
    Ok(format!("{link}#{fk}"))
}

/// Encrypts a single file or folder into a self-contained, password-protected `.cbshare` package
/// using Argon2id (64 MiB) + 256-bit random salt + AES-256-GCM (256-bit post-quantum symmetric).
/// Never exposes any vault master keys or cloud credentials.
pub fn create_share(
    src_file: &Path,
    out_file: &Path,
    passphrase: &str,
    expires_hours: Option<u64>,
) -> Result<u64> {
    if passphrase.len() < 8 {
        bail!("share passphrase must be at least 8 characters for strong security");
    }
    let (filename, content, size_bytes, is_dir_archive) = read_share_source(src_file)?;
    let hash = sha256_hex(content.as_slice());
    let now = Utc::now();
    let expires_at = expires_hours
        .filter(|&h| h > 0)
        .map(|h| now + ChronoDuration::hours(h as i64));

    let payload = SharePayload {
        filename,
        size_bytes,
        sha256_hex: hash,
        sha512_hex: sha512_hex(content.as_slice()),
        created_at: now,
        expires_at,
        content_b64: B64.encode(content.as_slice()),
        is_dir_archive,
    };
    let pt = Zeroizing::new(serde_json::to_vec(&payload)?);

    let mut salt = [0u8; 32]; // 256-bit salt
    rand::thread_rng().fill_bytes(&mut salt);

    let (aes_key, xc_key) = derive_share_keys_v2(passphrase, &salt)?;
    let dct = pqcrypto::dual_encrypt(
        aes_key.as_bytes(),
        xc_key.as_bytes(),
        b"cryptbox-cbshare-v2",
        pt.as_slice(),
    )?;

    let env = ShareEnvelope {
        version: SHARE_VERSION_V2,
        kdf: "argon2id-128m-t3-hkdf-sha512".to_string(),
        cipher: "xchacha20poly1305+aes256gcm".to_string(),
        salt_b64: B64.encode(salt),
        nonce_b64: B64.encode(dct.aes_nonce),
        xchacha_nonce_b64: B64.encode(dct.xchacha_nonce),
        eph_pub_b64: String::new(),
        pq_ct_b64: String::new(),
        ciphertext_b64: B64.encode(dct.ciphertext),
    };
    let encoded = serde_json::to_vec_pretty(&env)?;
    if let Some(parent) = out_file.parent()
        && !parent.as_os_str().is_empty()
    {
        fs::create_dir_all(parent)?;
    }
    crate::write_private_atomic(out_file, &encoded)
        .with_context(|| format!("failed to write {}", out_file.display()))?;
    Ok(size_bytes)
}

/// Encrypts a file or folder directly to a recipient's Post-Quantum `cbpq1:...` public key
/// (`ML-KEM-1024 + X25519` hybrid + `HKDF-SHA512` + cascaded `XChaCha20-Poly1305(AES-256-GCM)`).
/// Zero shared password required!
pub fn create_pq_share(
    src_path: &Path,
    out_file: &Path,
    recipient_pubkey: &str,
    expires_hours: Option<u64>,
) -> Result<u64> {
    let pk_b64 = recipient_pubkey
        .trim()
        .strip_prefix(PQ_PUBKEY_PREFIX)
        .context("recipient key must start with 'cbpq1:'")?;
    let pk_raw = B64URL
        .decode(pk_b64)
        .context("invalid base64url in recipient PQ public key")?;
    if pk_raw.len() != PQ_PUBKEY_RAW_LEN {
        bail!(
            "invalid recipient PQ key length ({} != {PQ_PUBKEY_RAW_LEN})",
            pk_raw.len()
        );
    }
    let mut rec_x_arr = [0u8; 32];
    rec_x_arr.copy_from_slice(&pk_raw[0..32]);
    let mut rec_ek_arr = [0u8; ml_kem_1024::EK_LEN];
    rec_ek_arr.copy_from_slice(&pk_raw[32..PQ_PUBKEY_RAW_LEN]);

    let rec_x_pub = PublicKey::from(rec_x_arr);
    let rec_ek = ml_kem_1024::EncapsKey::try_from_bytes(rec_ek_arr)
        .map_err(|e| anyhow::anyhow!("invalid recipient ML-KEM-1024 key: {e}"))?;

    let (filename, content, size_bytes, is_dir_archive) = read_share_source(src_path)?;
    let now = Utc::now();
    let expires_at = expires_hours
        .filter(|&h| h > 0)
        .map(|h| now + ChronoDuration::hours(h as i64));
    let payload = SharePayload {
        filename,
        size_bytes,
        sha256_hex: sha256_hex(content.as_slice()),
        sha512_hex: sha512_hex(content.as_slice()),
        created_at: now,
        expires_at,
        content_b64: B64.encode(content.as_slice()),
        is_dir_archive,
    };
    let pt = Zeroizing::new(serde_json::to_vec(&payload)?);

    let eph_priv = StaticSecret::random_from_rng(rand::thread_rng());
    let eph_pub = PublicKey::from(&eph_priv);
    let x_ss = Zeroizing::new(*eph_priv.diffie_hellman(&rec_x_pub).as_bytes());
    let (pq_ss_obj, pq_ct) = rec_ek
        .try_encaps()
        .map_err(|e| anyhow::anyhow!("ML-KEM-1024 encapsulation failed: {e}"))?;
    let pq_ss = Zeroizing::new(pq_ss_obj.into_bytes());
    let pq_ct_bytes = pq_ct.into_bytes();

    let mut salt_h = Sha512::new();
    salt_h.update(b"cryptbox-cbshare-pq-v3:");
    salt_h.update(eph_pub.as_bytes());
    salt_h.update(rec_x_arr);
    salt_h.update(pq_ct_bytes);
    salt_h.update(rec_ek_arr);
    let salt = salt_h.finalize();

    let mut ikm = Zeroizing::new(Vec::with_capacity(64));
    ikm.extend_from_slice(pq_ss.as_ref());
    ikm.extend_from_slice(x_ss.as_ref());
    let (aes_key, xc_key) =
        pqcrypto::hkdf_sha512_dual_keys(&salt, ikm.as_slice(), b"cryptbox-cbshare-pq-v3");
    let dct = pqcrypto::dual_encrypt(
        aes_key.as_bytes(),
        xc_key.as_bytes(),
        b"cryptbox-cbshare-pq-v3",
        pt.as_slice(),
    )?;

    let env = ShareEnvelope {
        version: SHARE_VERSION_PQ_V3,
        kdf: "ml-kem-1024+x25519-hkdf-sha512".to_string(),
        cipher: "xchacha20poly1305+aes256gcm".to_string(),
        salt_b64: String::new(),
        nonce_b64: B64.encode(dct.aes_nonce),
        xchacha_nonce_b64: B64.encode(dct.xchacha_nonce),
        eph_pub_b64: B64.encode(eph_pub.as_bytes()),
        pq_ct_b64: B64.encode(pq_ct_bytes),
        ciphertext_b64: B64.encode(dct.ciphertext),
    };
    if let Some(parent) = out_file.parent()
        && !parent.as_os_str().is_empty()
    {
        fs::create_dir_all(parent)?;
    }
    fs::write(out_file, serde_json::to_vec_pretty(&env)?)?;
    crate::set_private_permissions(out_file, 0o644);
    Ok(size_bytes)
}

fn finalize_opened_payload(payload: SharePayload, out_dir: &Path) -> Result<OpenedShare> {
    if let Some(exp) = payload.expires_at
        && Utc::now() > exp
    {
        bail!(
            "this encrypted share expired at {} UTC",
            exp.format("%Y-%m-%d %H:%M")
        );
    }
    let safe_name = Path::new(&payload.filename)
        .file_name()
        .and_then(|n| n.to_str())
        .context("unsafe filename inside share")?
        .to_string();
    let content = Zeroizing::new(
        B64.decode(&payload.content_b64)
            .context("corrupted file content inside share")?,
    );
    if !payload.sha512_hex.is_empty() && sha512_hex(content.as_slice()) != payload.sha512_hex {
        bail!("SHA-512 integrity mismatch inside encrypted share");
    }
    if sha256_hex(content.as_slice()) != payload.sha256_hex {
        bail!("SHA-256 integrity mismatch inside encrypted share");
    }

    fs::create_dir_all(out_dir)?;
    let out_path = if payload.is_dir_archive {
        unpack_targz_to_dir(content.as_slice(), out_dir)?
    } else {
        let p = out_dir.join(&safe_name);
        fs::write(&p, content.as_slice())
            .with_context(|| format!("failed to write {}", p.display()))?;
        p
    };
    Ok(OpenedShare {
        output_path: out_path,
        filename: safe_name,
        size_bytes: payload.size_bytes,
        created_at: payload.created_at,
    })
}

/// Checks whether a `.cbshare` file is a passwordless Post-Quantum public-key share (`version == 3`).
pub fn is_pq_share_file(share_file: &Path) -> bool {
    fs::read(share_file)
        .ok()
        .and_then(|b| serde_json::from_slice::<ShareEnvelope>(&b).ok())
        .is_some_and(|e| e.version == SHARE_VERSION_PQ_V3)
}

/// Decrypts a passwordless `ML-KEM-1024 + X25519` `.cbshare` v3 package using this device's identity.
pub fn open_pq_share(paths: &AppPaths, share_file: &Path, out_dir: &Path) -> Result<OpenedShare> {
    let raw = fs::read(share_file)
        .with_context(|| format!("failed to read {}", share_file.display()))?;
    let env: ShareEnvelope =
        serde_json::from_slice(&raw).context("invalid .cbshare encrypted share format")?;
    if env.version != SHARE_VERSION_PQ_V3 {
        bail!("expected PQ public-key .cbshare v3 (got v{})", env.version);
    }

    let (pub_raw, secret_raw) = load_pq_share_secret(paths)?;
    if pub_raw.len() != PQ_PUBKEY_RAW_LEN || secret_raw.len() != 32 + ml_kem_1024::DK_LEN {
        bail!("corrupted local PQ share identity");
    }
    let mut rec_x_sk_arr = [0u8; 32];
    rec_x_sk_arr.copy_from_slice(&secret_raw[0..32]);
    let rec_x_sk = StaticSecret::from(rec_x_sk_arr);
    let mut rec_dk_arr = [0u8; ml_kem_1024::DK_LEN];
    rec_dk_arr.copy_from_slice(&secret_raw[32..32 + ml_kem_1024::DK_LEN]);
    let rec_dk = ml_kem_1024::DecapsKey::try_from_bytes(rec_dk_arr)
        .map_err(|e| anyhow::anyhow!("corrupted ML-KEM-1024 private key: {e}"))?;

    let eph_pub_vec = B64.decode(&env.eph_pub_b64).context("invalid eph pub")?;
    if eph_pub_vec.len() != 32 {
        bail!("invalid ephemeral X25519 key length");
    }
    let mut eph_pub_arr = [0u8; 32];
    eph_pub_arr.copy_from_slice(&eph_pub_vec);
    let eph_pub = PublicKey::from(eph_pub_arr);

    let pq_ct_vec = B64.decode(&env.pq_ct_b64).context("invalid pq ciphertext")?;
    if pq_ct_vec.len() != ml_kem_1024::CT_LEN {
        bail!("invalid ML-KEM-1024 ciphertext length");
    }
    let mut pq_ct_arr = [0u8; ml_kem_1024::CT_LEN];
    pq_ct_arr.copy_from_slice(&pq_ct_vec);
    let pq_ct = ml_kem_1024::CipherText::try_from_bytes(pq_ct_arr)
        .map_err(|e| anyhow::anyhow!("invalid ML-KEM-1024 ciphertext: {e}"))?;

    let x_ss = Zeroizing::new(*rec_x_sk.diffie_hellman(&eph_pub).as_bytes());
    let pq_ss = Zeroizing::new(
        rec_dk
            .try_decaps(&pq_ct)
            .map_err(|e| anyhow::anyhow!("ML-KEM-1024 decapsulation failed: {e}"))?
            .into_bytes(),
    );

    let mut salt_h = Sha512::new();
    salt_h.update(b"cryptbox-cbshare-pq-v3:");
    salt_h.update(eph_pub_arr);
    salt_h.update(&pub_raw[0..32]);
    salt_h.update(pq_ct_arr);
    salt_h.update(&pub_raw[32..PQ_PUBKEY_RAW_LEN]);
    let salt = salt_h.finalize();

    let mut ikm = Zeroizing::new(Vec::with_capacity(64));
    ikm.extend_from_slice(pq_ss.as_ref());
    ikm.extend_from_slice(x_ss.as_ref());
    let (aes_key, xc_key) =
        pqcrypto::hkdf_sha512_dual_keys(&salt, ikm.as_slice(), b"cryptbox-cbshare-pq-v3");

    let aes_nonce = B64.decode(&env.nonce_b64)?;
    let xc_nonce = B64.decode(&env.xchacha_nonce_b64)?;
    let ct = B64.decode(&env.ciphertext_b64)?;
    let pt = pqcrypto::dual_decrypt(
        aes_key.as_bytes(),
        xc_key.as_bytes(),
        &aes_nonce,
        &xc_nonce,
        b"cryptbox-cbshare-pq-v3",
        &ct,
    )
    .map_err(|_| anyhow::anyhow!("decryption failed — wrong recipient identity or tampered share"))?;
    let payload: SharePayload = serde_json::from_slice(pt.as_slice())?;
    finalize_opened_payload(payload, out_dir)
}

/// Decrypts, verifies integrity & expiry, and extracts a `.cbshare` v1 or v2 encrypted file into `out_dir`.
pub fn open_share(share_file: &Path, out_dir: &Path, passphrase: &str) -> Result<OpenedShare> {
    let raw = fs::read(share_file)
        .with_context(|| format!("failed to read {}", share_file.display()))?;
    let env: ShareEnvelope =
        serde_json::from_slice(&raw).context("invalid .cbshare encrypted share format")?;
    if env.version == SHARE_VERSION_PQ_V3 {
        bail!("this is a passwordless PQ public-key share (v3) — use `cryptbox share open-pq`");
    }
    if env.version != SHARE_VERSION_V1 && env.version != SHARE_VERSION_V2 {
        bail!("unsupported .cbshare version: {}", env.version);
    }
    let salt = B64.decode(&env.salt_b64).context("invalid share salt")?;
    let nonce_bytes = B64.decode(&env.nonce_b64).context("invalid share nonce")?;
    let ct = B64
        .decode(&env.ciphertext_b64)
        .context("invalid share ciphertext")?;

    let pt = if env.version == SHARE_VERSION_V2 {
        let xc_nonce = B64
            .decode(&env.xchacha_nonce_b64)
            .context("invalid XChaCha nonce")?;
        let (aes_key, xc_key) = derive_share_keys_v2(passphrase, &salt)?;
        pqcrypto::dual_decrypt(
            aes_key.as_bytes(),
            xc_key.as_bytes(),
            &nonce_bytes,
            &xc_nonce,
            b"cryptbox-cbshare-v2",
            &ct,
        )
        .map_err(|_| anyhow::anyhow!("decryption failed — wrong passphrase or tampered share"))?
    } else {
        let key = derive_share_key_v1(passphrase, &salt)?;
        let cipher = Aes256Gcm::new_from_slice(key.as_ref())
            .map_err(|_| anyhow::anyhow!("invalid share cipher key"))?;
        Zeroizing::new(
            cipher
                .decrypt(Nonce::from_slice(&nonce_bytes), ct.as_ref())
                .map_err(|_| {
                    anyhow::anyhow!("decryption failed — wrong passphrase or tampered share")
                })?,
        )
    };
    let payload: SharePayload =
        serde_json::from_slice(pt.as_slice()).context("corrupted share payload")?;
    finalize_opened_payload(payload, out_dir)
}

const WEB_SHARE_PBKDF2_ITERS: u32 = 600_000;
const WEB_SHARE_MARKER_START: &str = "<script id=\"cbshare-envelope\" type=\"application/json\">";
const WEB_SHARE_MARKER_END: &str = "</script>";

#[derive(Debug, Serialize, Deserialize)]
struct WebShareEnvelope {
    version: u32,
    requires_passphrase: bool,
    pbkdf2_iters: u32,
    #[serde(default)]
    kdf_hash: String,
    salt_b64: String,
    nonce_b64: String,
    ciphertext_b64: String,
    expires_at: Option<DateTime<Utc>>,
}

#[derive(Debug, Clone)]
pub struct WebShareCreated {
    pub html_path: PathBuf,
    pub fragment_key: String,
    pub share_url: String,
    pub size_bytes: u64,
    pub expires_at: Option<DateTime<Utc>>,
}

/// Standard RFC 2898 PBKDF2-HMAC-SHA256 (for legacy v1 web shares).
fn pbkdf2_hmac_sha256(password: &[u8], salt: &[u8], iterations: u32) -> Zeroizing<[u8; 32]> {
    use hmac::{Hmac, Mac};
    type HmacSha256 = Hmac<Sha256>;

    let iters = iterations.max(1);
    let mut mac = <HmacSha256 as Mac>::new_from_slice(password).expect("HMAC accepts any key length");
    mac.update(salt);
    mac.update(&1u32.to_be_bytes());
    let mut u = mac.finalize().into_bytes();
    let mut dk = Zeroizing::new([0u8; 32]);
    dk.copy_from_slice(&u);

    for _ in 1..iters {
        let mut mac = <HmacSha256 as Mac>::new_from_slice(password).expect("HMAC accepts any key length");
        mac.update(&u);
        u = mac.finalize().into_bytes();
        for (dst, src) in dk.iter_mut().zip(u.iter()) {
            *dst ^= *src;
        }
    }
    dk
}

/// Standard RFC 2898 PBKDF2-HMAC-SHA512 (OWASP 2024+ / Post-Quantum 256-bit derived key).
fn pbkdf2_hmac_sha512(password: &[u8], salt: &[u8], iterations: u32) -> Zeroizing<[u8; 32]> {
    use hmac::{Hmac, Mac};
    type HmacSha512 = Hmac<Sha512>;

    let iters = iterations.max(1);
    let mut mac = <HmacSha512 as Mac>::new_from_slice(password).expect("HMAC accepts any key length");
    mac.update(salt);
    mac.update(&1u32.to_be_bytes());
    let mut u = mac.finalize().into_bytes();
    let mut dk = [0u8; 64];
    dk.copy_from_slice(&u);

    for _ in 1..iters {
        let mut mac = <HmacSha512 as Mac>::new_from_slice(password).expect("HMAC accepts any key length");
        mac.update(&u);
        u = mac.finalize().into_bytes();
        for (dst, src) in dk.iter_mut().zip(u.iter()) {
            *dst ^= *src;
        }
    }
    let mut out = Zeroizing::new([0u8; 32]);
    out.copy_from_slice(&dk[..32]);
    out
}

fn build_web_share_html(env_json: &str) -> String {
    let safe_json = env_json.replace("</", "<\\/");
    format!(
        r#"<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8" />
<meta name="viewport" content="width=device-width,initial-scale=1" />
<meta http-equiv="Content-Security-Policy" content="default-src 'none'; style-src 'unsafe-inline'; script-src 'unsafe-inline'; img-src data: blob:" />
<title>CryptBox Zero-Knowledge Encrypted Share</title>
<style>
  :root {{ color-scheme: dark; }}
  * {{ box-sizing: border-box; }}
  body {{ margin: 0; font-family: system-ui, -apple-system, sans-serif; background: #0A0B0F; color: #F1F5F9; min-height: 100vh; display: flex; align-items: center; justify-content: center; padding: 24px; }}
  .card {{ width: 100%; max-width: 480px; background: #141720; border: 1px solid #262C3A; border-radius: 16px; padding: 28px; box-shadow: 0 24px 60px rgba(0,0,0,0.45); }}
  .badge {{ display: inline-block; font-size: 11px; font-weight: 600; color: #34D399; background: rgba(52,211,153,0.12); border: 1px solid rgba(52,211,153,0.35); border-radius: 99px; padding: 4px 10px; margin-bottom: 14px; }}
  h1 {{ font-size: 21px; margin: 0 0 8px; }}
  p {{ color: #94A3B8; font-size: 14px; line-height: 1.5; margin: 0 0 18px; }}
  label {{ display: block; font-size: 12px; color: #94A3B8; margin-bottom: 6px; }}
  input {{ width: 100%; padding: 10px 12px; border-radius: 10px; border: 1px solid #334155; background: #0F1117; color: #F1F5F9; font-size: 14px; margin-bottom: 14px; }}
  button {{ width: 100%; padding: 12px 16px; border: none; border-radius: 10px; background: #818CF8; color: #0A0B0F; font-weight: 700; font-size: 14px; cursor: pointer; }}
  button:hover {{ background: #93A0FF; }}
  #status {{ margin-top: 14px; font-size: 13px; color: #94A3B8; word-break: break-word; }}
  .ok {{ color: #34D399 !important; }}
  .err {{ color: #F87171 !important; }}
</style>
</head>
<body>
<div class="card">
  <div class="badge">Zero-Knowledge &bull; AES-256-GCM</div>
  <h1>CryptBox Encrypted Share</h1>
  <p>This file is decrypted 100% locally in your browser using WebCrypto. The decryption key lives strictly in the URL <code>#fragment</code> and is never sent to any server.</p>
  <div id="key-wrap" style="display:none;">
    <label for="key-input">Decryption Key (missing from URL #fragment)</label>
    <input id="key-input" type="text" placeholder="Paste key after # from your share link" />
  </div>
  <div id="pw-wrap" style="display:none;">
    <label for="pw-input">Optional Share Passphrase</label>
    <input id="pw-input" type="password" placeholder="Enter sender passphrase" />
  </div>
  <button id="decrypt-btn">Decrypt &amp; Download File</button>
  <div id="status">Ready to decrypt locally.</div>
</div>
{WEB_SHARE_MARKER_START}{safe_json}{WEB_SHARE_MARKER_END}
<script>
(function() {{
  const env = JSON.parse(document.getElementById("cbshare-envelope").textContent);
  const statusEl = document.getElementById("status");
  const keyWrap = document.getElementById("key-wrap");
  const keyInput = document.getElementById("key-input");
  const pwWrap = document.getElementById("pw-wrap");
  const pwInput = document.getElementById("pw-input");
  const btn = document.getElementById("decrypt-btn");

  const hashKey = decodeURIComponent((window.location.hash || "").replace(/^#/, "").trim());
  if (!hashKey) {{ keyWrap.style.display = "block"; }}
  if (env.requires_passphrase) {{ pwWrap.style.display = "block"; }}
  if (env.expires_at && Date.now() > Date.parse(env.expires_at)) {{
    statusEl.className = "err";
    statusEl.textContent = "This encrypted share expired at " + env.expires_at;
    btn.disabled = true;
    return;
  }}

  function b64ToBytes(b64) {{
    const bin = atob(b64);
    const out = new Uint8Array(bin.length);
    for (let i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i);
    return out;
  }}
  function b64UrlToBytes(s) {{
    const pad = s.length % 4 === 0 ? "" : "=".repeat(4 - (s.length % 4));
    return b64ToBytes(s.replace(/-/g, "+").replace(/_/g, "/") + pad);
  }}
  function toHex(buf) {{
    return Array.from(new Uint8Array(buf)).map(b => b.toString(16).padStart(2, "0")).join("");
  }}

  btn.addEventListener("click", async function() {{
    try {{
      const fk = (hashKey || keyInput.value || "").trim();
      if (!fk) throw new Error("Missing decryption key (#fragment).");
      statusEl.className = "";
      statusEl.textContent = "Decrypting locally in browser...";
      const salt = b64ToBytes(env.salt_b64);
      const nonce = b64ToBytes(env.nonce_b64);
      const ct = b64ToBytes(env.ciphertext_b64);

      let aesKey;
      if (env.requires_passphrase) {{
        const pw = pwInput.value || "";
        if (!pw) throw new Error("Please enter the share passphrase.");
        const combined = new TextEncoder().encode(fk + ":" + pw);
        const baseKey = await crypto.subtle.importKey("raw", combined, "PBKDF2", false, ["deriveKey"]);
        aesKey = await crypto.subtle.deriveKey(
          {{ name: "PBKDF2", salt: salt, iterations: env.pbkdf2_iters || 600000, hash: env.kdf_hash || "SHA-256" }},
          baseKey,
          {{ name: "AES-GCM", length: 256 }},
          false,
          ["decrypt"]
        );
      }} else {{
        const rawKey = b64UrlToBytes(fk);
        if (rawKey.length !== 32) throw new Error("Invalid decryption key length.");
        aesKey = await crypto.subtle.importKey("raw", rawKey, "AES-GCM", false, ["decrypt"]);
      }}

      const ptBuf = await crypto.subtle.decrypt({{ name: "AES-GCM", iv: nonce }}, aesKey, ct);
      const payload = JSON.parse(new TextDecoder().decode(ptBuf));
      if (payload.expires_at && Date.now() > Date.parse(payload.expires_at)) {{
        throw new Error("This share expired at " + payload.expires_at);
      }}
      const fileBytes = b64ToBytes(payload.content_b64);
      if (payload.sha512_hex) {{
        const d512 = toHex(await crypto.subtle.digest("SHA-512", fileBytes));
        if (d512 !== payload.sha512_hex) throw new Error("SHA-512 integrity verification failed!");
      }}
      const digestHex = toHex(await crypto.subtle.digest("SHA-256", fileBytes));
      if (digestHex !== payload.sha256_hex) {{
        throw new Error("SHA-256 integrity verification failed!");
      }}

      const blob = new Blob([fileBytes]);
      const url = URL.createObjectURL(blob);
      const a = document.createElement("a");
      a.href = url;
      a.download = (payload.filename || "download").split(/[\\/]/).pop();
      document.body.appendChild(a);
      a.click();
      a.remove();
      setTimeout(() => URL.revokeObjectURL(url), 10000);
      statusEl.className = "ok";
      statusEl.textContent = "Verified & downloaded " + a.download + " (" + fileBytes.length + " bytes).";
    }} catch (err) {{
      statusEl.className = "err";
      statusEl.textContent = "Decryption failed: " + (err && err.message ? err.message : String(err));
    }}
  }});
}})();
</script>
</body>
</html>
"#
    )
}

/// Generates a MEGA-style zero-knowledge self-contained WebCrypto HTML share file (supports
/// both single files and folders bundled as `.tar.gz`) whose 256-bit key lives strictly in `#fragment`.
pub fn create_web_share(
    src_file: &Path,
    out_html: &Path,
    public_base_url: Option<&str>,
    extra_passphrase: Option<&str>,
    expires_hours: Option<u64>,
) -> Result<WebShareCreated> {
    use base64::engine::general_purpose::URL_SAFE_NO_PAD as B64URL;

    let pass_opt = extra_passphrase.map(str::trim).filter(|p| !p.is_empty());
    if let Some(p) = pass_opt
        && p.len() < 8
    {
        bail!("optional web share passphrase must be at least 8 characters");
    }

    let (filename, content, size_bytes, is_dir_archive) = read_share_source(src_file)?;
    let now = Utc::now();
    let expires_at = expires_hours
        .filter(|&h| h > 0)
        .map(|h| now + ChronoDuration::hours(h as i64));

    let payload = SharePayload {
        filename,
        size_bytes,
        sha256_hex: sha256_hex(content.as_slice()),
        sha512_hex: sha512_hex(content.as_slice()),
        created_at: now,
        expires_at,
        content_b64: B64.encode(content.as_slice()),
        is_dir_archive,
    };
    let pt = Zeroizing::new(serde_json::to_vec(&payload)?);

    let mut url_key = Zeroizing::new([0u8; 32]);
    let mut salt = [0u8; 32];
    let mut nonce_bytes = [0u8; 12];
    rand::thread_rng().fill_bytes(url_key.as_mut());
    rand::thread_rng().fill_bytes(&mut salt);
    rand::thread_rng().fill_bytes(&mut nonce_bytes);

    let fragment_key = B64URL.encode(url_key.as_ref());
    let (requires_passphrase, aes_key) = if let Some(p) = pass_opt {
        let combined = Zeroizing::new(format!("{fragment_key}:{p}"));
        (
            true,
            pbkdf2_hmac_sha512(combined.as_bytes(), &salt, WEB_SHARE_PBKDF2_ITERS),
        )
    } else {
        (false, url_key)
    };

    let cipher = Aes256Gcm::new_from_slice(aes_key.as_ref())
        .map_err(|_| anyhow::anyhow!("invalid web share cipher key"))?;
    let ct = cipher
        .encrypt(Nonce::from_slice(&nonce_bytes), pt.as_slice())
        .map_err(|_| anyhow::anyhow!("failed to encrypt web share"))?;

    let env = WebShareEnvelope {
        version: 1,
        requires_passphrase,
        pbkdf2_iters: WEB_SHARE_PBKDF2_ITERS,
        kdf_hash: "SHA-512".to_string(),
        salt_b64: B64.encode(salt),
        nonce_b64: B64.encode(nonce_bytes),
        ciphertext_b64: B64.encode(ct),
        expires_at,
    };
    let env_json = serde_json::to_string(&env)?;
    let html = build_web_share_html(&env_json);

    if let Some(parent) = out_html.parent()
        && !parent.as_os_str().is_empty()
    {
        fs::create_dir_all(parent)?;
    }
    fs::write(out_html, html.as_bytes())
        .with_context(|| format!("failed to write {}", out_html.display()))?;
    // HTML contains only ciphertext (key lives in URL #fragment), so 0644 lets browsers/web hosts serve it.
    crate::set_private_permissions(out_html, 0o644);

    let html_abs = fs::canonicalize(out_html).unwrap_or_else(|_| out_html.to_path_buf());
    let html_name = html_abs
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("share.cbshare.html");
    let share_url = match public_base_url.map(str::trim).filter(|s| !s.is_empty()) {
        Some(base) => format!("{}/{html_name}#{fragment_key}", base.trim_end_matches('/')),
        None => format!("file://{}#{fragment_key}", html_abs.display()),
    };

    Ok(WebShareCreated {
        html_path: html_abs,
        fragment_key,
        share_url,
        size_bytes,
        expires_at,
    })
}

/// Decrypts, verifies integrity & expiry, and extracts a zero-knowledge `.cbshare.html` file
/// using the key from the URL `#fragment` (and optional passphrase).
pub fn open_web_share_html(
    html_file: &Path,
    fragment_key: &str,
    extra_passphrase: Option<&str>,
    out_dir: &Path,
) -> Result<OpenedShare> {
    use base64::engine::general_purpose::URL_SAFE_NO_PAD as B64URL;

    let html = fs::read_to_string(html_file)
        .with_context(|| format!("failed to read {}", html_file.display()))?;
    let start_pos = html
        .find(WEB_SHARE_MARKER_START)
        .context("not a valid CryptBox web share HTML file (missing envelope)")?
        + WEB_SHARE_MARKER_START.len();
    let rest = &html[start_pos..];
    let end_pos = rest
        .find(WEB_SHARE_MARKER_END)
        .context("malformed CryptBox web share HTML envelope")?;
    let raw_json = rest[..end_pos].replace("<\\/", "</");
    let env: WebShareEnvelope =
        serde_json::from_str(&raw_json).context("invalid web share JSON envelope")?;
    if env.version != 1 {
        bail!("unsupported web share version: {}", env.version);
    }
    if let Some(exp) = env.expires_at
        && Utc::now() > exp
    {
        bail!(
            "this encrypted web share expired at {} UTC",
            exp.format("%Y-%m-%d %H:%M")
        );
    }

    let fk = fragment_key.trim().trim_start_matches('#');
    if fk.is_empty() {
        bail!("missing decryption key from URL #fragment");
    }
    let salt = B64.decode(&env.salt_b64).context("invalid web share salt")?;
    let nonce_bytes = B64.decode(&env.nonce_b64).context("invalid web share nonce")?;
    let ct = B64
        .decode(&env.ciphertext_b64)
        .context("invalid web share ciphertext")?;

    let aes_key: Zeroizing<[u8; 32]> = if env.requires_passphrase {
        let p = extra_passphrase.unwrap_or("").trim();
        if p.is_empty() {
            bail!("this web share requires an extra passphrase");
        }
        let combined = Zeroizing::new(format!("{fk}:{p}"));
        if env.kdf_hash.eq_ignore_ascii_case("SHA-512") {
            pbkdf2_hmac_sha512(combined.as_bytes(), &salt, env.pbkdf2_iters.max(1))
        } else {
            pbkdf2_hmac_sha256(combined.as_bytes(), &salt, env.pbkdf2_iters.max(1))
        }
    } else {
        let decoded = B64URL
            .decode(fk)
            .context("invalid base64url fragment key")?;
        if decoded.len() != 32 {
            bail!("invalid web share key length (expected 32 bytes)");
        }
        let mut arr = Zeroizing::new([0u8; 32]);
        arr.copy_from_slice(&decoded);
        arr
    };

    let cipher = Aes256Gcm::new_from_slice(aes_key.as_ref())
        .map_err(|_| anyhow::anyhow!("invalid web share cipher key"))?;
    let pt = Zeroizing::new(
        cipher
            .decrypt(Nonce::from_slice(&nonce_bytes), ct.as_ref())
            .map_err(|_| anyhow::anyhow!("decryption failed — wrong key, passphrase, or tampered share"))?,
    );
    let payload: SharePayload =
        serde_json::from_slice(pt.as_slice()).context("corrupted web share payload")?;
    if let Some(exp) = payload.expires_at
        && Utc::now() > exp
    {
        bail!(
            "this encrypted web share expired at {} UTC",
            exp.format("%Y-%m-%d %H:%M")
        );
    }

    let safe_name = Path::new(&payload.filename)
        .file_name()
        .and_then(|n| n.to_str())
        .context("unsafe filename inside web share")?
        .to_string();
    let content = Zeroizing::new(
        B64.decode(&payload.content_b64)
            .context("corrupted file content inside web share")?,
    );
    if !payload.sha512_hex.is_empty() && sha512_hex(content.as_slice()) != payload.sha512_hex {
        bail!("SHA-512 integrity mismatch inside encrypted web share");
    }
    if sha256_hex(content.as_slice()) != payload.sha256_hex {
        bail!("SHA-256 integrity mismatch inside encrypted web share");
    }

    fs::create_dir_all(out_dir)?;
    let out_path = if payload.is_dir_archive {
        unpack_targz_to_dir(content.as_slice(), out_dir)?
    } else {
        let p = out_dir.join(&safe_name);
        fs::write(&p, content.as_slice())
            .with_context(|| format!("failed to write {}", p.display()))?;
        p
    };
    Ok(OpenedShare {
        output_path: out_path,
        filename: safe_name,
        size_bytes: payload.size_bytes,
        created_at: payload.created_at,
    })
}
