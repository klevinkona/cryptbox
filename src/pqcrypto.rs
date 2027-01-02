use crate::config::{AppConfig, AppPaths};
use aes_gcm::aead::{Aead, KeyInit, Payload};
use aes_gcm::{Aes256Gcm, Nonce};
use anyhow::{Result, bail};
use argon2::{Algorithm, Argon2, Params, Version};
use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD as B64URL;
use chacha20poly1305::{XChaCha20Poly1305, XNonce};
use hkdf::Hkdf;
use rand::RngCore;
use sha2::{Digest, Sha512};
use std::collections::BTreeMap;
use std::ops::Deref;
use std::path::PathBuf;
use std::sync::{Mutex, OnceLock};
use zeroize::{Zeroize, Zeroizing};

/// Status of OS-level anti-forensics process hardening.
#[derive(Debug, Clone, Copy, Default)]
pub struct HardeningStatus {
    pub core_dumps_disabled: bool,
    pub dumpable_cleared: bool,
    pub mlock_supported: bool,
}

/// Hardens the current process against core dumps and ptrace/memory inspection:
/// - Sets `PR_SET_DUMPABLE = 0` on Linux/Android
/// - Sets `RLIMIT_CORE = 0` on Unix
pub fn harden_process_memory() -> HardeningStatus {
    #[allow(unused_mut)]
    let mut st = HardeningStatus::default();
    #[cfg(any(target_os = "linux", target_os = "android"))]
    unsafe {
        st.dumpable_cleared = libc::prctl(libc::PR_SET_DUMPABLE, 0, 0, 0, 0) == 0;
    }
    #[cfg(unix)]
    unsafe {
        let zero = libc::rlimit {
            rlim_cur: 0,
            rlim_max: 0,
        };
        st.core_dumps_disabled = libc::setrlimit(libc::RLIMIT_CORE, &zero) == 0;
        // Probe mlock availability using a temporary heap buffer.
        let probe = Box::new([0u8; 32]);
        let ptr = probe.as_ptr() as *const libc::c_void;
        if libc::mlock(ptr, 32) == 0 {
            st.mlock_supported = true;
            let _ = libc::munlock(ptr, 32);
        }
    }
    st
}

/// Heap-allocated 32-byte secret key locked in RAM via `mlock` (on Unix) with guaranteed
/// zeroization on drop before `munlock`. Heap allocation keeps the locked address stable across moves.
pub struct LockedKey32 {
    inner: Box<[u8; 32]>,
    #[cfg_attr(not(unix), allow(dead_code))]
    locked: bool,
}

impl LockedKey32 {
    pub fn from_bytes(bytes: [u8; 32]) -> Self {
        let inner = Box::new(bytes);
        #[cfg(unix)]
        let locked = unsafe { libc::mlock(inner.as_ptr() as *const libc::c_void, 32) == 0 };
        #[cfg(not(unix))]
        let locked = false;
        Self { inner, locked }
    }

    pub fn zeroed() -> Self {
        Self::from_bytes([0u8; 32])
    }

    pub fn as_bytes(&self) -> &[u8; 32] {
        &self.inner
    }

    pub fn as_mut_bytes(&mut self) -> &mut [u8; 32] {
        &mut self.inner
    }
}

impl Clone for LockedKey32 {
    fn clone(&self) -> Self {
        Self::from_bytes(*self.inner)
    }
}

impl Deref for LockedKey32 {
    type Target = [u8; 32];
    fn deref(&self) -> &Self::Target {
        &self.inner
    }
}

impl AsRef<[u8; 32]> for LockedKey32 {
    fn as_ref(&self) -> &[u8; 32] {
        &self.inner
    }
}

impl Drop for LockedKey32 {
    fn drop(&mut self) {
        self.inner.zeroize();
        #[cfg(unix)]
        if self.locked {
            unsafe {
                let _ = libc::munlock(self.inner.as_ptr() as *const libc::c_void, 32);
            }
        }
    }
}

static RAM_MASTER_PASSES: OnceLock<Mutex<BTreeMap<PathBuf, Zeroizing<String>>>> = OnceLock::new();

fn ram_store() -> &'static Mutex<BTreeMap<PathBuf, Zeroizing<String>>> {
    RAM_MASTER_PASSES.get_or_init(|| Mutex::new(BTreeMap::new()))
}

/// Stores the Zero-Trust Master Passphrase strictly in RAM (never written to disk or OS keyring).
pub fn set_ram_master_passphrase(paths: &AppPaths, pass: &str) {
    if let Ok(mut map) = ram_store().lock() {
        map.insert(paths.config_dir.clone(), Zeroizing::new(pass.to_string()));
    }
}

/// Retrieves the in-RAM Zero-Trust Master Passphrase (or `CRYPTBOX_MASTER_PASS` env fallback).
pub fn get_ram_master_passphrase(paths: &AppPaths) -> Option<Zeroizing<String>> {
    if let Ok(map) = ram_store().lock()
        && let Some(p) = map.get(&paths.config_dir)
    {
        return Some(Zeroizing::new(p.as_str().to_string()));
    }
    if let Ok(env_p) = std::env::var("CRYPTBOX_MASTER_PASS")
        && !env_p.trim().is_empty()
    {
        return Some(Zeroizing::new(env_p.trim().to_string()));
    }
    None
}

/// Zeroizes and removes the in-RAM Zero-Trust Master Passphrase for this profile.
pub fn clear_ram_master_passphrase(paths: &AppPaths) {
    if let Ok(mut map) = ram_store().lock() {
        map.remove(&paths.config_dir);
    }
}

/// Derives a deterministic, domain-separated `rclone.conf` password strictly in RAM
/// from a Zero-Trust Master Passphrase using `HKDF-SHA512`.
pub fn derive_zerotrust_rclone_pass(paths: &AppPaths, master_pass: &str) -> Zeroizing<String> {
    let salt = paths.config_dir.to_string_lossy();
    let key = hkdf_sha512_expand32(
        salt.as_bytes(),
        master_pass.as_bytes(),
        b"cryptbox-zerotrust-rclone-conf-v1",
    );
    Zeroizing::new(B64URL.encode(key.as_bytes()))
}

/// Extracts canonical revealed vault password + salt as length-prefixed IKM so independent
/// devices configured with identical vault credentials derive identical keys despite
/// `rclone obscure`'s random IV.
pub fn canonical_vault_ikm(paths: Option<&AppPaths>, config: &AppConfig) -> Zeroizing<Vec<u8>> {
    let pw = Zeroizing::new(
        crate::rclone::reveal_password(paths, &config.crypt_password_obscured)
            .unwrap_or_else(|_| config.crypt_password_obscured.clone()),
    );
    let salt = Zeroizing::new(if config.crypt_salt_obscured.is_empty() {
        String::new()
    } else {
        crate::rclone::reveal_password(paths, &config.crypt_salt_obscured)
            .unwrap_or_else(|_| config.crypt_salt_obscured.clone())
    });

    let mut ikm = Zeroizing::new(Vec::with_capacity(8 + pw.len() + salt.len()));
    ikm.extend_from_slice(&(pw.len() as u32).to_be_bytes());
    ikm.extend_from_slice(pw.as_bytes());
    ikm.extend_from_slice(&(salt.len() as u32).to_be_bytes());
    ikm.extend_from_slice(salt.as_bytes());
    ikm
}

/// Expands a 256-bit `mlock`-protected key using RFC 5869 `HKDF-SHA512`.
pub fn hkdf_sha512_expand32(salt: &[u8], ikm: &[u8], info: &[u8]) -> LockedKey32 {
    let hk = Hkdf::<Sha512>::new(Some(salt), ikm);
    let mut out = LockedKey32::zeroed();
    hk.expand(info, out.as_mut_bytes())
        .expect("HKDF-SHA512 32-byte expand always succeeds");
    out
}

/// Derives two independent 256-bit keys `(aes_256_gcm_key, xchacha20_poly1305_key)` via `HKDF-SHA512`.
pub fn hkdf_sha512_dual_keys(salt: &[u8], ikm: &[u8], domain: &[u8]) -> (LockedKey32, LockedKey32) {
    let hk = Hkdf::<Sha512>::new(Some(salt), ikm);
    let mut info_aes = Vec::with_capacity(domain.len() + 16);
    info_aes.extend_from_slice(domain);
    info_aes.extend_from_slice(b":aes-256-gcm");
    let mut info_xc = Vec::with_capacity(domain.len() + 24);
    info_xc.extend_from_slice(domain);
    info_xc.extend_from_slice(b":xchacha20-poly1305");

    let mut aes_key = LockedKey32::zeroed();
    let mut xc_key = LockedKey32::zeroed();
    hk.expand(&info_aes, aes_key.as_mut_bytes())
        .expect("HKDF-SHA512 expand valid");
    hk.expand(&info_xc, xc_key.as_mut_bytes())
        .expect("HKDF-SHA512 expand valid");
    (aes_key, xc_key)
}

/// Cascaded dual-cipher authenticated encryption output:
/// `XChaCha20-Poly1305(AES-256-GCM(plaintext))`.
#[derive(Debug, Clone)]
pub struct DualCiphertext {
    pub aes_nonce: [u8; 12],
    pub xchacha_nonce: [u8; 24],
    pub ciphertext: Vec<u8>,
}

/// Encrypts `plaintext` with cascaded dual AEAD:
/// inner `AES-256-GCM`, outer `XChaCha20-Poly1305`, binding `aad` in BOTH layers.
pub fn dual_encrypt(
    aes_key: &[u8; 32],
    xchacha_key: &[u8; 32],
    aad: &[u8],
    plaintext: &[u8],
) -> Result<DualCiphertext> {
    let mut aes_nonce = [0u8; 12];
    let mut xchacha_nonce = [0u8; 24];
    rand::thread_rng().fill_bytes(&mut aes_nonce);
    rand::thread_rng().fill_bytes(&mut xchacha_nonce);

    let inner_cipher = Aes256Gcm::new_from_slice(aes_key)
        .map_err(|_| anyhow::anyhow!("invalid AES-256-GCM key"))?;
    let inner_ct = Zeroizing::new(
        inner_cipher
            .encrypt(
                Nonce::from_slice(&aes_nonce),
                Payload {
                    msg: plaintext,
                    aad,
                },
            )
            .map_err(|_| anyhow::anyhow!("inner AES-256-GCM encryption failed"))?,
    );

    let outer_cipher = XChaCha20Poly1305::new_from_slice(xchacha_key)
        .map_err(|_| anyhow::anyhow!("invalid XChaCha20-Poly1305 key"))?;
    let ciphertext = outer_cipher
        .encrypt(
            XNonce::from_slice(&xchacha_nonce),
            Payload {
                msg: inner_ct.as_slice(),
                aad,
            },
        )
        .map_err(|_| anyhow::anyhow!("outer XChaCha20-Poly1305 encryption failed"))?;

    Ok(DualCiphertext {
        aes_nonce,
        xchacha_nonce,
        ciphertext,
    })
}

/// Decrypts and authenticates BOTH layers of `XChaCha20-Poly1305(AES-256-GCM(plaintext))`.
pub fn dual_decrypt(
    aes_key: &[u8; 32],
    xchacha_key: &[u8; 32],
    aes_nonce: &[u8],
    xchacha_nonce: &[u8],
    aad: &[u8],
    ciphertext: &[u8],
) -> Result<Zeroizing<Vec<u8>>> {
    if aes_nonce.len() != 12 || xchacha_nonce.len() != 24 {
        bail!("invalid dual-cipher nonce length");
    }
    let outer_cipher = XChaCha20Poly1305::new_from_slice(xchacha_key)
        .map_err(|_| anyhow::anyhow!("invalid XChaCha20-Poly1305 key"))?;
    let inner_ct = Zeroizing::new(
        outer_cipher
            .decrypt(
                XNonce::from_slice(xchacha_nonce),
                Payload {
                    msg: ciphertext,
                    aad,
                },
            )
            .map_err(|_| anyhow::anyhow!("outer XChaCha20-Poly1305 authentication failed"))?,
    );

    let inner_cipher = Aes256Gcm::new_from_slice(aes_key)
        .map_err(|_| anyhow::anyhow!("invalid AES-256-GCM key"))?;
    let pt = Zeroizing::new(
        inner_cipher
            .decrypt(
                Nonce::from_slice(aes_nonce),
                Payload {
                    msg: inner_ct.as_slice(),
                    aad,
                },
            )
            .map_err(|_| anyhow::anyhow!("inner AES-256-GCM authentication failed"))?,
    );
    Ok(pt)
}

/// Estimates classical Shannon-style password entropy in bits (quantum Grover strength ≈ half).
pub fn estimate_password_entropy_bits(pw: &str) -> f64 {
    if pw.is_empty() {
        return 0.0;
    }
    let (mut has_lower, mut has_upper, mut has_digit, mut has_sym, mut has_other) =
        (false, false, false, false, false);
    let mut unique = std::collections::HashSet::new();
    for ch in pw.chars() {
        unique.insert(ch);
        if ch.is_ascii_lowercase() {
            has_lower = true;
        } else if ch.is_ascii_uppercase() {
            has_upper = true;
        } else if ch.is_ascii_digit() {
            has_digit = true;
        } else if ch.is_ascii_punctuation() || ch == ' ' {
            has_sym = true;
        } else {
            has_other = true;
        }
    }
    let mut pool = 0.0f64;
    if has_lower {
        pool += 26.0;
    }
    if has_upper {
        pool += 26.0;
    }
    if has_digit {
        pool += 10.0;
    }
    if has_sym {
        pool += 33.0;
    }
    if has_other {
        pool += 64.0;
    }
    let total_chars = pw.chars().count() as f64;
    let unique_chars = unique.len() as f64;
    // Discount repetitive strings (e.g. "aaaaaaaaaaaa") heavily.
    let eff_len = (total_chars * 0.5 + unique_chars * 0.5).min(total_chars);
    (eff_len * pool.max(1.0).log2()).min(512.0)
}

/// Stretches a human-memorable vault passphrase via **Argon2id (128 MiB, t=3, p=1)** +
/// **`HKDF-SHA512`** into two independent 256-bit base64url secrets `(pw, salt)`.
pub fn stretch_custom_passphrase_pq(
    passphrase: &str,
    custom_salt: &str,
) -> Result<(Zeroizing<String>, Zeroizing<String>)> {
    if passphrase.len() < 8 {
        bail!("custom vault passphrase must be at least 8 characters");
    }
    let mut sh = Sha512::new();
    sh.update(b"cryptbox-pq-vault-stretch-v1:");
    sh.update(custom_salt.as_bytes());
    let salt_digest = sh.finalize();

    let params = Params::new(131_072, 3, 1, Some(32))
        .map_err(|e| anyhow::anyhow!("Argon2id 128 MiB params error: {e}"))?;
    let argon2 = Argon2::new(Algorithm::Argon2id, Version::V0x13, params);
    let mut master = LockedKey32::zeroed();
    argon2
        .hash_password_into(passphrase.as_bytes(), &salt_digest[..32], master.as_mut_bytes())
        .map_err(|e| anyhow::anyhow!("Argon2id passphrase stretching failed: {e}"))?;

    let k_pw = hkdf_sha512_expand32(&salt_digest[..32], master.as_bytes(), b"rclone-crypt-password");
    let k_salt = hkdf_sha512_expand32(&salt_digest[..32], master.as_bytes(), b"rclone-crypt-salt");
    Ok((
        Zeroizing::new(B64URL.encode(k_pw.as_bytes())),
        Zeroizing::new(B64URL.encode(k_salt.as_bytes())),
    ))
}
