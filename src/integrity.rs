use crate::config::{AppConfig, AppPaths, VAULT_REMOTE_NAME};
use crate::daemon;
use crate::pqcrypto;
use anyhow::{Context, Result};
use base64::Engine;
use base64::engine::general_purpose::STANDARD as B64;
use chrono::{DateTime, Utc};
use ed25519_dalek::{Signature as EdSignature, Signer as EdSigner, SigningKey as EdSigningKey, VerifyingKey as EdVerifyingKey};
use fips204::ml_dsa_87;
use fips204::traits::{KeyGen as DsaKeyGen, SerDes as DsaSerDes, Signer as DsaSigner, Verifier as DsaVerifier};
use hmac::{Hmac, Mac};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256, Sha512};
use std::collections::BTreeMap;
use std::fs::{self, File};
use std::io::Read;
use std::path::{Path, PathBuf};
use std::time::UNIX_EPOCH;

type HmacSha256 = Hmac<Sha256>;
type HmacSha512 = Hmac<Sha512>;

pub const CLOUD_MANIFEST_FILE: &str = ".cryptbox_manifest.json";
const MANIFEST_VERSION_V1: u32 = 1;
const MANIFEST_VERSION_V2: u32 = 2; // SHA-512 + HMAC-SHA512 + Ed25519 + FIPS 204 ML-DSA-87
const ML_DSA_CTX: &[u8] = b"cryptbox-manifest-v2";

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct FileEntry {
    pub size: u64,
    #[serde(default)]
    pub sha256: String,
    #[serde(default)]
    pub sha512: String,
    pub mtime_secs: i64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SignedManifest {
    pub version: u32,
    #[serde(default)]
    pub sequence: u64,
    pub updated_at: DateTime<Utc>,
    pub entries: BTreeMap<String, FileEntry>,
    pub hmac_hex: String,
    #[serde(default)]
    pub ed25519_pub_hex: String,
    #[serde(default)]
    pub ed25519_sig_hex: String,
    #[serde(default)]
    pub ml_dsa_87_pub_b64: String,
    #[serde(default)]
    pub ml_dsa_87_sig_b64: String,
}

pub fn manifest_path(paths: &AppPaths) -> PathBuf {
    paths.data_dir.join("manifest.json")
}

fn hex_encode(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

fn hex_decode(s: &str) -> Option<Vec<u8>> {
    if !s.len().is_multiple_of(2) {
        return None;
    }
    let mut out = Vec::with_capacity(s.len() / 2);
    for i in (0..s.len()).step_by(2) {
        out.push(u8::from_str_radix(&s[i..i + 2], 16).ok()?);
    }
    Some(out)
}

fn derive_legacy_v1_key(config: &AppConfig) -> [u8; 32] {
    let mut h = Sha256::new();
    h.update(b"cryptbox-integrity-manifest-v1:");
    h.update(config.crypt_password_obscured.as_bytes());
    h.update(b":");
    h.update(config.crypt_salt_obscured.as_bytes());
    let out = h.finalize();
    let mut key = [0u8; 32];
    key.copy_from_slice(&out);
    key
}

fn verify_legacy_v1(manifest: &SignedManifest, config: &AppConfig) -> bool {
    let key = derive_legacy_v1_key(config);
    let Some(sig) = hex_decode(&manifest.hmac_hex) else {
        return false;
    };
    let mut mac = <HmacSha256 as Mac>::new_from_slice(&key).expect("HMAC key valid");
    mac.update(format!("v={}|t={}\n", manifest.version, manifest.updated_at.timestamp()).as_bytes());
    for (k, v) in &manifest.entries {
        mac.update(format!("{k}|{}|{}|{}\n", v.size, v.sha256, v.mtime_secs).as_bytes());
    }
    mac.verify_slice(&sig).is_ok()
}

struct HybridManifestKeys {
    hmac_key: pqcrypto::LockedKey32,
    ed_sk: EdSigningKey,
    ed_pk: EdVerifyingKey,
    ml_sk: ml_dsa_87::PrivateKey,
    ml_pk: ml_dsa_87::PublicKey,
    ml_pk_bytes: [u8; ml_dsa_87::PK_LEN],
}

fn derive_hybrid_keys(paths: Option<&AppPaths>, config: &AppConfig) -> HybridManifestKeys {
    let ikm = pqcrypto::canonical_vault_ikm(paths, config);
    let hmac_key = pqcrypto::hkdf_sha512_expand32(
        b"cryptbox-manifest-sig-v2",
        ikm.as_slice(),
        b"hmac-sha512",
    );
    let ed_seed = pqcrypto::hkdf_sha512_expand32(
        b"cryptbox-manifest-sig-v2",
        ikm.as_slice(),
        b"ed25519-seed",
    );
    let ed_sk = EdSigningKey::from_bytes(ed_seed.as_bytes());
    let ed_pk = ed_sk.verifying_key();

    let ml_seed = pqcrypto::hkdf_sha512_expand32(
        b"cryptbox-manifest-sig-v2",
        ikm.as_slice(),
        b"ml-dsa-87-seed",
    );
    let (ml_pk, ml_sk) = ml_dsa_87::KG::keygen_from_seed(ml_seed.as_bytes());
    let ml_pk_bytes = ml_pk.clone().into_bytes();

    HybridManifestKeys {
        hmac_key,
        ed_sk,
        ed_pk,
        ml_sk,
        ml_pk,
        ml_pk_bytes,
    }
}

fn manifest_canonical_digest(manifest: &SignedManifest) -> [u8; 64] {
    let mut h = Sha512::new();
    h.update(
        format!(
            "v={}|seq={}|t={}\n",
            manifest.version,
            manifest.sequence,
            manifest.updated_at.timestamp()
        )
        .as_bytes(),
    );
    for (k, v) in &manifest.entries {
        h.update(
            format!("{k}|{}|{}|{}|{}\n", v.size, v.sha512, v.sha256, v.mtime_secs).as_bytes(),
        );
    }
    let out = h.finalize();
    let mut digest = [0u8; 64];
    digest.copy_from_slice(&out);
    digest
}

fn sign_manifest_v2(manifest: &mut SignedManifest, keys: &HybridManifestKeys) {
    let digest = manifest_canonical_digest(manifest);

    let mut mac =
        <HmacSha512 as Mac>::new_from_slice(keys.hmac_key.as_bytes()).expect("HMAC key valid");
    mac.update(&digest);
    manifest.hmac_hex = hex_encode(&mac.finalize().into_bytes());

    let ed_sig = keys.ed_sk.sign(&digest);
    manifest.ed25519_pub_hex = hex_encode(keys.ed_pk.as_bytes());
    manifest.ed25519_sig_hex = hex_encode(&ed_sig.to_bytes());

    if let Ok(ml_sig) = keys.ml_sk.try_sign_with_seed(&[0u8; 32], &digest, ML_DSA_CTX) {
        manifest.ml_dsa_87_pub_b64 = B64.encode(keys.ml_pk_bytes);
        manifest.ml_dsa_87_sig_b64 = B64.encode(ml_sig);
    }
}

/// Verifies all three hybrid manifest signatures (`HMAC-SHA512` + `Ed25519` + `ML-DSA-87`).
pub fn verify_manifest_signature_details(
    manifest: &SignedManifest,
    paths: Option<&AppPaths>,
    config: &AppConfig,
) -> std::result::Result<(), &'static str> {
    if manifest.version == MANIFEST_VERSION_V1 {
        return if verify_legacy_v1(manifest, config) {
            Ok(())
        } else {
            Err("legacy HMAC-SHA256 signature INVALID")
        };
    }
    if manifest.version != MANIFEST_VERSION_V2 {
        return Err("unsupported manifest version");
    }

    let keys = derive_hybrid_keys(paths, config);
    let digest = manifest_canonical_digest(manifest);

    let Some(hmac_bytes) = hex_decode(&manifest.hmac_hex) else {
        return Err("malformed HMAC-SHA512 tag");
    };
    let mut mac =
        <HmacSha512 as Mac>::new_from_slice(keys.hmac_key.as_bytes()).expect("HMAC key valid");
    mac.update(&digest);
    if mac.verify_slice(&hmac_bytes).is_err() {
        return Err("HMAC-SHA512 verification FAILED");
    }

    let Some(ed_sig_bytes) = hex_decode(&manifest.ed25519_sig_hex) else {
        return Err("missing/malformed Ed25519 signature");
    };
    let Ok(ed_sig_arr): Result<[u8; 64], _> = ed_sig_bytes.try_into() else {
        return Err("invalid Ed25519 signature length");
    };
    let ed_sig = EdSignature::from_bytes(&ed_sig_arr);
    if keys.ed_pk.verify_strict(&digest, &ed_sig).is_err() {
        return Err("Ed25519 signature verification FAILED");
    }

    let Ok(ml_sig_vec) = B64.decode(&manifest.ml_dsa_87_sig_b64) else {
        return Err("missing/malformed ML-DSA-87 signature");
    };
    let Ok(ml_sig_arr): Result<[u8; ml_dsa_87::SIG_LEN], _> = ml_sig_vec.try_into() else {
        return Err("invalid ML-DSA-87 signature length");
    };
    if !keys.ml_pk.verify(&digest, &ml_sig_arr, ML_DSA_CTX) {
        return Err("FIPS 204 ML-DSA-87 post-quantum signature verification FAILED");
    }

    Ok(())
}

fn hash_file_digests(path: &Path) -> Result<(String, String)> {
    let mut file = File::open(path)?;
    let mut h256 = Sha256::new();
    let mut h512 = Sha512::new();
    let mut buf = vec![0u8; 128 * 1024];
    loop {
        let n = file.read(&mut buf)?;
        if n == 0 {
            break;
        }
        h256.update(&buf[..n]);
        h512.update(&buf[..n]);
    }
    Ok((hex_encode(&h256.finalize()), hex_encode(&h512.finalize())))
}

fn scan_dir_entries(
    root: &Path,
    dir: &Path,
    excludes: &[String],
    prev_entries: Option<&BTreeMap<String, FileEntry>>,
    out: &mut BTreeMap<String, FileEntry>,
) {
    let Ok(rd) = fs::read_dir(dir) else {
        return;
    };
    for entry in rd.flatten() {
        let Ok(ft) = entry.file_type() else {
            continue;
        };
        if ft.is_symlink() {
            continue;
        }
        let p = entry.path();
        if daemon::is_excluded_path(root, &p, excludes) {
            continue;
        }
        if ft.is_dir() {
            scan_dir_entries(root, &p, excludes, prev_entries, out);
            continue;
        }
        if !ft.is_file() {
            continue;
        }
        let Ok(rel) = p.strip_prefix(root) else {
            continue;
        };
        let Ok(meta) = entry.metadata() else {
            continue;
        };
        let mtime_secs = meta
            .modified()
            .ok()
            .and_then(|t| t.duration_since(UNIX_EPOCH).ok())
            .map(|d| d.as_secs() as i64)
            .unwrap_or(0);
        let rel_key = rel.to_string_lossy().replace('\\', "/");
        let (sha256, sha512) = if let Some(prev_map) = prev_entries
            && let Some(old) = prev_map.get(&rel_key)
            && old.size == meta.len()
            && old.mtime_secs == mtime_secs
            && !old.sha256.is_empty()
            && !old.sha512.is_empty()
        {
            (old.sha256.clone(), old.sha512.clone())
        } else {
            let Ok(digests) = hash_file_digests(&p) else {
                continue;
            };
            digests
        };
        out.insert(
            rel_key,
            FileEntry {
                size: meta.len(),
                sha256,
                sha512,
                mtime_secs,
            },
        );
    }
}

fn entries_differ(old_e: &FileEntry, new_e: &FileEntry) -> bool {
    if !old_e.sha512.is_empty() && !new_e.sha512.is_empty() {
        old_e.sha512 != new_e.sha512
    } else {
        old_e.sha256 != new_e.sha256
    }
}

fn fetch_cloud_manifest(paths: &AppPaths, config: &AppConfig) -> Option<SignedManifest> {
    if config.enabled_accounts().is_empty() || !paths.rclone_conf().is_file() {
        return None;
    }
    let remote = format!("{VAULT_REMOTE_NAME}:{CLOUD_MANIFEST_FILE}");
    let out = crate::rclone::rclone_command(Some(paths))
        .arg("--ask-password=false")
        .arg("--config")
        .arg(paths.rclone_conf())
        .args(["cat", &remote])
        .output()
        .ok()?;
    if !out.status.success() {
        return None;
    }
    serde_json::from_slice::<SignedManifest>(&out.stdout).ok()
}

fn upload_cloud_manifest(paths: &AppPaths, config: &AppConfig, local_manifest: &Path) -> bool {
    if config.enabled_accounts().is_empty() || !paths.rclone_conf().is_file() {
        return false;
    }
    let remote = format!("{VAULT_REMOTE_NAME}:{CLOUD_MANIFEST_FILE}");
    match crate::rclone::rclone_command(Some(paths))
        .arg("--ask-password=false")
        .arg("--config")
        .arg(paths.rclone_conf())
        .args(["copyto", "--ignore-times"])
        .arg(local_manifest)
        .arg(&remote)
        .output()
    {
        Ok(out) if out.status.success() => true,
        Ok(out) => {
            let err = String::from_utf8_lossy(&out.stderr).trim().to_string();
            crate::sync::append_log(
                paths,
                &format!("Cloud manifest upload failed: {err}"),
            );
            false
        }
        Err(e) => {
            crate::sync::append_log(
                paths,
                &format!("Cloud manifest upload error: {e}"),
            );
            false
        }
    }
}

/// Verifies local files against both local and cloud-synced `ML-DSA-87 + Ed25519` hybrid-signed
/// manifests (`SHA-512`), increments the monotonic sequence counter, re-signs, and syncs out-of-band.
pub fn verify_and_update_manifest(paths: &AppPaths, config: &AppConfig) -> Result<Vec<String>> {
    verify_and_update_manifest_with_options(paths, config, true)
}

pub fn verify_and_update_manifest_with_options(
    paths: &AppPaths,
    config: &AppConfig,
    check_cloud: bool,
) -> Result<Vec<String>> {
    let mpath = manifest_path(paths);
    let mut warnings = Vec::new();
    let mut local_seq = 0u64;
    let mut cloud_seq = 0u64;
    let mut verified_prev: Option<SignedManifest> = None;
    let is_partial_selective = !config.selective_excluded_folders.is_empty();

    if mpath.is_file() {
        match fs::read_to_string(&mpath)
            .ok()
            .and_then(|s| serde_json::from_str::<SignedManifest>(&s).ok())
        {
            Some(prev) => {
                if let Err(reason) = verify_manifest_signature_details(&prev, Some(paths), config) {
                    warnings.push(format!(
                        "Integrity manifest verification FAILED ({reason}) — manifest.json was modified externally."
                    ));
                } else {
                    local_seq = prev.sequence;
                    verified_prev = Some(prev);
                }
            }
            None => {
                warnings.push(
                    "Integrity manifest was corrupted or unreadable and has been rebuilt."
                        .to_string(),
                );
            }
        }
    }

    let mut current = BTreeMap::new();
    scan_dir_entries(
        &config.sync_dir,
        &config.sync_dir,
        &config.exclude_patterns,
        verified_prev.as_ref().map(|m| &m.entries),
        &mut current,
    );

    if let Some(prev) = &verified_prev {
        for (rel, old_e) in &prev.entries {
            if let Some(new_e) = current.get(rel)
                && entries_differ(old_e, new_e)
                && new_e.mtime_secs < old_e.mtime_secs
            {
                warnings.push(format!(
                    "Possible rollback detected on '{rel}': content changed while timestamp moved backward."
                ));
            }
        }
        let missing = prev
            .entries
            .keys()
            .filter(|k| !current.contains_key(*k))
            .count();
        if prev.entries.len() >= 4 && missing * 2 >= prev.entries.len() {
            warnings.push(format!(
                "Sudden drop detected: {missing} of {} previously tracked files disappeared.",
                prev.entries.len()
            ));
        }
    }

    if check_cloud
        && !is_partial_selective
        && let Some(cloud_prev) = fetch_cloud_manifest(paths, config)
    {
        if let Err(reason) = verify_manifest_signature_details(&cloud_prev, Some(paths), config) {
            warnings.push(format!(
                "Cloud manifest verification FAILED ({reason}) — remote manifest may be forged!"
            ));
        } else {
            cloud_seq = cloud_prev.sequence;
            if local_seq > 0 && cloud_seq > 0 && cloud_seq + 1 < local_seq {
                warnings.push(format!(
                    "Cloud manifest rollback warning: cloud sequence ({cloud_seq}) trails local ({local_seq})."
                ));
            }
        }
    }

    let entries_unchanged = verified_prev
        .as_ref()
        .is_some_and(|prev| prev.version == MANIFEST_VERSION_V2 && prev.entries == current);
    if entries_unchanged && local_seq > 0 {
        if check_cloud
            && !is_partial_selective
            && !config.enabled_accounts().is_empty()
            && cloud_seq < local_seq
        {
            let _ = upload_cloud_manifest(paths, config, &mpath);
        }
        return Ok(warnings);
    }

    let keys = derive_hybrid_keys(Some(paths), config);
    let mut next = SignedManifest {
        version: MANIFEST_VERSION_V2,
        sequence: local_seq.max(cloud_seq) + 1,
        updated_at: Utc::now(),
        entries: current,
        hmac_hex: String::new(),
        ed25519_pub_hex: String::new(),
        ed25519_sig_hex: String::new(),
        ml_dsa_87_pub_b64: String::new(),
        ml_dsa_87_sig_b64: String::new(),
    };
    sign_manifest_v2(&mut next, &keys);

    paths.ensure_dirs()?;
    let json = serde_json::to_string_pretty(&next).context("failed to serialize manifest")?;
    crate::write_private_atomic(&mpath, json.as_bytes())
        .with_context(|| format!("failed to write {}", mpath.display()))?;
    if !is_partial_selective {
        let _ = upload_cloud_manifest(paths, config, &mpath);
    }

    Ok(warnings)
}

/// Read-only verification of the local manifest (`HMAC-SHA512` + `Ed25519` + `ML-DSA-87`).
pub fn verify_manifest_readonly(paths: &AppPaths, config: &AppConfig) -> Result<(usize, Vec<String>)> {
    let mpath = manifest_path(paths);
    if !mpath.is_file() {
        return Ok((
            0,
            vec!["No integrity manifest yet — run `cryptbox sync` to create one.".to_string()],
        ));
    }
    let raw = fs::read_to_string(&mpath)?;
    let prev: SignedManifest = serde_json::from_str(&raw).context("corrupted manifest.json")?;
    let mut warnings = Vec::new();
    if let Err(reason) = verify_manifest_signature_details(&prev, Some(paths), config) {
        warnings.push(format!(
            "Manifest signature INVALID ({reason}) — file may have been tampered with!"
        ));
    }
    let mut current = BTreeMap::new();
    scan_dir_entries(
        &config.sync_dir,
        &config.sync_dir,
        &config.exclude_patterns,
        None,
        &mut current,
    );
    for (rel, old_e) in &prev.entries {
        match current.get(rel) {
            None => warnings.push(format!("Missing since last sync: '{rel}'")),
            Some(new_e) if entries_differ(old_e, new_e) && new_e.mtime_secs < old_e.mtime_secs => {
                warnings.push(format!("Possible rollback: '{rel}' (timestamp moved backward)"))
            }
            _ => {}
        }
    }
    Ok((prev.entries.len(), warnings))
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DuplicateGroup {
    pub sha256: String,
    pub size_bytes: u64,
    pub wasted_bytes: u64,
    pub paths: Vec<String>,
}

/// Scans the vault's local sync directory for exact duplicate files using two-pass
/// size-bucketing followed by SHA-256 content hashing (skipping hidden/system entries).
/// Results are sorted by `wasted_bytes` descending.
pub fn find_duplicate_files(paths: &AppPaths) -> Result<Vec<DuplicateGroup>> {
    let cfg = AppConfig::load(paths)?;
    find_duplicate_files_in_dir(&cfg.sync_dir)
}

/// Scans `sync_dir` directly for exact duplicate files using size-bucketing + SHA-256.
pub fn find_duplicate_files_in_dir(sync_dir: &Path) -> Result<Vec<DuplicateGroup>> {
    let mut by_size: BTreeMap<u64, Vec<String>> = BTreeMap::new();
    let mut stack = vec![sync_dir.to_path_buf()];
    while let Some(dir) = stack.pop() {
        let Ok(rd) = fs::read_dir(&dir) else {
            continue;
        };
        for ent in rd.flatten() {
            let Ok(ft) = ent.file_type() else {
                continue;
            };
            let name = ent.file_name().to_string_lossy().to_string();
            if name.starts_with('.') {
                continue;
            }
            let p = ent.path();
            if ft.is_symlink() {
                continue;
            }
            if ft.is_dir() {
                stack.push(p);
            } else if ft.is_file()
                && let Ok(meta) = ent.metadata()
            {
                let sz = meta.len();
                if sz == 0 {
                    continue;
                }
                if let Ok(rel) = p.strip_prefix(sync_dir) {
                    let rel_s = rel.to_string_lossy().replace('\\', "/");
                    by_size.entry(sz).or_default().push(rel_s);
                }
            }
        }
    }

    let mut by_hash: BTreeMap<(u64, String), Vec<String>> = BTreeMap::new();
    for (sz, rels) in by_size {
        if rels.len() < 2 {
            continue;
        }
        for rel in rels {
            let abs = sync_dir.join(&rel);
            let Ok(mut f) = File::open(&abs) else {
                continue;
            };
            let mut hasher = Sha256::new();
            let mut buf = [0u8; 64 * 1024];
            let mut ok = true;
            loop {
                match f.read(&mut buf) {
                    Ok(0) => break,
                    Ok(n) => hasher.update(&buf[..n]),
                    Err(_) => {
                        ok = false;
                        break;
                    }
                }
            }
            if ok {
                let hex = format!("{:x}", hasher.finalize());
                by_hash.entry((sz, hex)).or_default().push(rel);
            }
        }
    }

    let mut groups: Vec<DuplicateGroup> = by_hash
        .into_iter()
        .filter_map(|((sz, sha256), mut rels)| {
            if rels.len() < 2 {
                return None;
            }
            rels.sort();
            let wasted_bytes = sz.saturating_mul((rels.len() - 1) as u64);
            Some(DuplicateGroup {
                sha256,
                size_bytes: sz,
                wasted_bytes,
                paths: rels,
            })
        })
        .collect();
    groups.sort_by(|a, b| {
        b.wasted_bytes
            .cmp(&a.wasted_bytes)
            .then_with(|| a.paths.cmp(&b.paths))
    });
    Ok(groups)
}
