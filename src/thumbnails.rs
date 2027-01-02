use crate::config::AppPaths;
use aes_gcm::aead::{Aead, KeyInit};
use aes_gcm::{Aes256Gcm, Nonce};
use anyhow::{Context, Result, bail};
use rand::RngCore;
use sha2::{Digest, Sha256};
use std::fs;
use std::path::{Path, PathBuf};
use zeroize::Zeroizing;

pub const THUMB_MAX_DIM: u32 = 160;
const THUMB_MAGIC: &[u8; 5] = b"CBTH1";
const MAX_SOURCE_IMAGE_BYTES: u64 = 32 * 1024 * 1024;

pub fn is_decodable_image(path: &Path) -> bool {
    let Some(ext) = path.extension().and_then(|e| e.to_str()) else {
        return false;
    };
    matches!(
        ext.to_ascii_lowercase().as_str(),
        "jpg" | "jpeg" | "png" | "bmp" | "ico" | "tga" | "pnm"
    )
}

pub fn thumb_cache_key(rel_path: &str, size_bytes: u64, mtime_unix: i64) -> String {
    let mut h = Sha256::new();
    h.update(rel_path.as_bytes());
    h.update(b"|");
    h.update(size_bytes.to_le_bytes());
    h.update(b"|");
    h.update(mtime_unix.to_le_bytes());
    let digest = h.finalize();
    digest.iter().map(|b| format!("{b:02x}")).collect()
}

fn derive_thumb_key(paths: &AppPaths) -> Result<Zeroizing<[u8; 32]>> {
    let sec = crate::keyring::get_or_create_config_pass(paths)?;
    let mut h = Sha256::new();
    h.update(b"cryptbox-thumb-v1:");
    h.update(sec.password.as_bytes());
    let out = h.finalize();
    let mut key = Zeroizing::new([0u8; 32]);
    key.copy_from_slice(&out);
    Ok(key)
}

fn thumbs_dir(paths: &AppPaths) -> Result<PathBuf> {
    let dir = paths.data_dir.join("thumbs");
    fs::create_dir_all(&dir)?;
    crate::set_private_permissions(&dir, 0o700);
    Ok(dir)
}

fn decrypt_thumb_envelope(key: &[u8; 32], raw: &[u8]) -> Option<(u32, u32, Vec<u8>)> {
    if raw.len() < 5 + 12 + 16 || &raw[0..5] != THUMB_MAGIC {
        return None;
    }
    let nonce = Nonce::from_slice(&raw[5..17]);
    let ct = &raw[17..];
    let cipher = Aes256Gcm::new_from_slice(key).ok()?;
    let pt = cipher.decrypt(nonce, ct).ok()?;
    if pt.len() < 8 {
        return None;
    }
    let w = u32::from_le_bytes([pt[0], pt[1], pt[2], pt[3]]);
    let h = u32::from_le_bytes([pt[4], pt[5], pt[6], pt[7]]);
    let rgba = pt[8..].to_vec();
    let expected = (w as usize).checked_mul(h as usize)?.checked_mul(4)?;
    if w == 0 || h == 0 || rgba.len() != expected {
        return None;
    }
    Some((w, h, rgba))
}

fn encrypt_thumb_envelope(key: &[u8; 32], w: u32, h: u32, rgba: &[u8]) -> Result<Vec<u8>> {
    let mut pt = Vec::with_capacity(8 + rgba.len());
    pt.extend_from_slice(&w.to_le_bytes());
    pt.extend_from_slice(&h.to_le_bytes());
    pt.extend_from_slice(rgba);

    let mut nonce_bytes = [0u8; 12];
    rand::thread_rng().fill_bytes(&mut nonce_bytes);
    let cipher = Aes256Gcm::new_from_slice(key)
        .map_err(|_| anyhow::anyhow!("invalid thumbnail cipher key"))?;
    let ct = cipher
        .encrypt(Nonce::from_slice(&nonce_bytes), pt.as_slice())
        .map_err(|_| anyhow::anyhow!("failed to encrypt thumbnail cache entry"))?;

    let mut out = Vec::with_capacity(5 + 12 + ct.len());
    out.extend_from_slice(THUMB_MAGIC);
    out.extend_from_slice(&nonce_bytes);
    out.extend_from_slice(&ct);
    Ok(out)
}

/// Loads a cached AES-256-GCM encrypted thumbnail or generates, caches, and returns `(w, h, rgba)`.
pub fn load_or_generate_thumbnail(
    paths: &AppPaths,
    img_path: &Path,
    cache_key: &str,
) -> Result<(u32, u32, Vec<u8>)> {
    if !cache_key.chars().all(|c| c.is_ascii_hexdigit()) || cache_key.is_empty() {
        bail!("invalid thumbnail cache key");
    }
    let key = derive_thumb_key(paths)?;
    let dir = thumbs_dir(paths)?;
    let enc_path = dir.join(format!("{cache_key}.enc"));

    if let Ok(raw) = fs::read(&enc_path)
        && let Some(hit) = decrypt_thumb_envelope(&key, &raw)
    {
        return Ok(hit);
    }

    let meta = fs::metadata(img_path)
        .with_context(|| format!("failed to stat {}", img_path.display()))?;
    if meta.len() > MAX_SOURCE_IMAGE_BYTES {
        bail!("image exceeds 32 MiB thumbnail cap");
    }

    let img = image::open(img_path)
        .with_context(|| format!("failed to decode {}", img_path.display()))?;
    let thumb = if img.width() > THUMB_MAX_DIM || img.height() > THUMB_MAX_DIM {
        img.thumbnail(THUMB_MAX_DIM, THUMB_MAX_DIM).to_rgba8()
    } else {
        img.to_rgba8()
    };
    let (w, h) = (thumb.width(), thumb.height());
    let rgba = thumb.into_raw();

    if let Ok(envelope) = encrypt_thumb_envelope(&key, w, h, &rgba) {
        let _ = fs::write(&enc_path, envelope);
        crate::set_private_permissions(&enc_path, 0o600);
    }

    Ok((w, h, rgba))
}
