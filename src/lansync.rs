use crate::config::{AppConfig, AppPaths};
use crate::pqcrypto::{self, LockedKey32};
use aes_gcm::aead::{Aead, KeyInit, Payload};
use aes_gcm::{Aes256Gcm, Nonce};
use anyhow::{Context, Result, bail};
use base64::Engine;
use base64::engine::general_purpose::STANDARD as B64;
use chrono::Utc;
use fips203::ml_kem_1024;
use fips203::traits::{Decaps, Encaps, KeyGen, SerDes};
use hmac::{Hmac, Mac};
use rand::RngCore;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha512};
use std::collections::HashSet;
use std::fs::{self, File};
use std::io::{Read, Seek, SeekFrom, Write};
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::path::{Component, Path};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::thread::{self, JoinHandle};
use std::time::{Duration, UNIX_EPOCH};
use x25519_dalek::{PublicKey, StaticSecret};
use zeroize::Zeroizing;

const MAX_CONCURRENT_LAN_CLIENTS: usize = 8;

struct LanClientSlot(Arc<AtomicUsize>);

impl Drop for LanClientSlot {
    fn drop(&mut self) {
        self.0.fetch_sub(1, Ordering::SeqCst);
    }
}

type HmacSha512 = Hmac<Sha512>;

const MAX_FRAME_BYTES: usize = 4 * 1024 * 1024;
const CHUNK_BYTES: usize = 512 * 1024;
const MAX_CLOCK_SKEW_SECS: i64 = 60;
const IO_TIMEOUT: Duration = Duration::from_secs(5);
const SERVER_HELLO_LEN: usize = 32 + ml_kem_1024::EK_LEN + 32 + 64;
const CLIENT_HELLO_LEN: usize = 32 + ml_kem_1024::CT_LEN + 32 + 64;
pub const BIN_CHUNK_MAGIC: [u8; 2] = [0xCB, 0x02];
pub const BIN_CHUNK_HEADER_LEN: usize = 24;
const BIN_FLAG_EOF: u8 = 0x01;

/// Encodes a raw binary chunk response (24-byte header + raw bytes, zero base64/JSON overhead).
pub fn encode_binary_chunk_frame(
    mtime_unix: i64,
    total_size: u64,
    eof: bool,
    data: &[u8],
) -> Vec<u8> {
    let mut out = Vec::with_capacity(BIN_CHUNK_HEADER_LEN + data.len());
    out.extend_from_slice(&BIN_CHUNK_MAGIC);
    out.push(if eof { BIN_FLAG_EOF } else { 0 });
    out.push(0);
    out.extend_from_slice(&mtime_unix.to_be_bytes());
    out.extend_from_slice(&total_size.to_be_bytes());
    out.extend_from_slice(&(data.len() as u32).to_be_bytes());
    out.extend_from_slice(data);
    out
}

/// Decodes a raw binary chunk response frame into `(mtime_unix, total_size, eof, payload)`.
pub fn decode_binary_chunk_frame(frame: &[u8]) -> Result<(i64, u64, bool, &[u8])> {
    if frame.len() < BIN_CHUNK_HEADER_LEN || frame[0..2] != BIN_CHUNK_MAGIC {
        bail!("invalid binary LAN sync chunk header");
    }
    let eof = (frame[2] & BIN_FLAG_EOF) != 0;
    let mtime_unix = i64::from_be_bytes(frame[4..12].try_into()?);
    let total_size = u64::from_be_bytes(frame[12..20].try_into()?);
    let payload_len = u32::from_be_bytes(frame[20..24].try_into()?) as usize;
    if frame.len() != BIN_CHUNK_HEADER_LEN + payload_len {
        bail!("truncated or malformed binary LAN sync chunk payload");
    }
    Ok((mtime_unix, total_size, eof, &frame[BIN_CHUNK_HEADER_LEN..]))
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LanFileEntry {
    pub rel_path: String,
    pub size_bytes: u64,
    pub mtime_unix: i64,
}

#[derive(Debug, Serialize, Deserialize)]
#[serde(tag = "op", rename_all = "snake_case")]
enum LanReq {
    ListIndex {
        ts_unix: i64,
    },
    FetchChunk {
        ts_unix: i64,
        rel_path: String,
        offset: u64,
        max_bytes: u32,
    },
    FetchChunkBin {
        ts_unix: i64,
        rel_path: String,
        offset: u64,
        max_bytes: u32,
    },
}

#[derive(Debug, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
enum LanResp {
    Index {
        files: Vec<LanFileEntry>,
    },
    Chunk {
        data_b64: String,
        mtime_unix: i64,
        total_size: u64,
        eof: bool,
    },
    Err {
        error: String,
    },
}

/// Derives domain-separated `(vault_id, static_auth_key)` for authenticating ephemeral
/// `ML-KEM-1024 + X25519` LAN Sync handshakes using `HKDF-SHA512`.
pub fn derive_lan_sync_key(config: &AppConfig) -> (String, LockedKey32) {
    let ikm = pqcrypto::canonical_vault_ikm(None, config);
    let vid_key = pqcrypto::hkdf_sha512_expand32(
        b"cryptbox-lansync-static-v2",
        ikm.as_slice(),
        b"vault-id",
    );
    let vault_id: String = vid_key.as_bytes()[..8]
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect();
    let static_auth = pqcrypto::hkdf_sha512_expand32(
        b"cryptbox-lansync-static-v2",
        ikm.as_slice(),
        b"auth",
    );
    (vault_id, static_auth)
}

struct SessionKeys {
    vault_id: String,
    c2s_key: LockedKey32,
    s2c_key: LockedKey32,
    send_seq: u64,
    recv_seq: u64,
}

#[allow(clippy::too_many_arguments)]
fn derive_ephemeral_session_keys(
    vault_id: &str,
    static_auth: &[u8; 32],
    x_ss: &[u8; 32],
    pq_ss: &[u8; 32],
    s_pub: &[u8; 32],
    c_pub: &[u8; 32],
    pq_ek: &[u8],
    pq_ct: &[u8],
    s_nonce: &[u8; 32],
    c_nonce: &[u8; 32],
) -> (LockedKey32, LockedKey32, LockedKey32) {
    let mut th = Sha512::new();
    th.update(b"lansync-transcript-v2|");
    th.update(vault_id.as_bytes());
    th.update(s_pub);
    th.update(c_pub);
    th.update(pq_ek);
    th.update(pq_ct);
    th.update(s_nonce);
    th.update(c_nonce);
    let salt = th.finalize();

    let mut combined_ikm = Zeroizing::new(Vec::with_capacity(96));
    combined_ikm.extend_from_slice(pq_ss);
    combined_ikm.extend_from_slice(x_ss);
    combined_ikm.extend_from_slice(static_auth);

    let c2s = pqcrypto::hkdf_sha512_expand32(&salt, combined_ikm.as_slice(), b"c2s-aead");
    let s2c = pqcrypto::hkdf_sha512_expand32(&salt, combined_ikm.as_slice(), b"s2c-aead");
    let confirm = pqcrypto::hkdf_sha512_expand32(&salt, combined_ikm.as_slice(), b"client-confirm");
    (c2s, s2c, confirm)
}

fn server_hello_mac(
    static_auth: &[u8; 32],
    vault_id: &str,
    s_pub: &[u8; 32],
    pq_ek: &[u8],
    s_nonce: &[u8; 32],
) -> [u8; 64] {
    let mut mac = <HmacSha512 as Mac>::new_from_slice(static_auth).expect("HMAC key valid");
    mac.update(b"lansync-shello-v2|");
    mac.update(vault_id.as_bytes());
    mac.update(s_pub);
    mac.update(pq_ek);
    mac.update(s_nonce);
    let bytes = mac.finalize().into_bytes();
    let mut out = [0u8; 64];
    out.copy_from_slice(&bytes);
    out
}

fn server_handshake(
    stream: &mut TcpStream,
    vault_id: &str,
    static_auth: &[u8; 32],
) -> Result<SessionKeys> {
    let s_priv = StaticSecret::random_from_rng(rand::thread_rng());
    let s_pub = PublicKey::from(&s_priv);
    let (pq_ek, pq_dk) = ml_kem_1024::KG::try_keygen()
        .map_err(|e| anyhow::anyhow!("ML-KEM-1024 keygen failed: {e}"))?;
    let pq_ek_bytes = pq_ek.into_bytes();
    let mut s_nonce = [0u8; 32];
    rand::thread_rng().fill_bytes(&mut s_nonce);
    let smac = server_hello_mac(static_auth, vault_id, s_pub.as_bytes(), &pq_ek_bytes, &s_nonce);

    let mut shello = Vec::with_capacity(SERVER_HELLO_LEN);
    shello.extend_from_slice(s_pub.as_bytes());
    shello.extend_from_slice(&pq_ek_bytes);
    shello.extend_from_slice(&s_nonce);
    shello.extend_from_slice(&smac);
    stream.write_all(&shello)?;
    stream.flush()?;

    let mut chello = vec![0u8; CLIENT_HELLO_LEN];
    stream.read_exact(&mut chello)?;
    let mut c_pub_arr = [0u8; 32];
    c_pub_arr.copy_from_slice(&chello[0..32]);
    let mut pq_ct_arr = [0u8; ml_kem_1024::CT_LEN];
    pq_ct_arr.copy_from_slice(&chello[32..32 + ml_kem_1024::CT_LEN]);
    let mut c_nonce = [0u8; 32];
    c_nonce.copy_from_slice(&chello[32 + ml_kem_1024::CT_LEN..32 + ml_kem_1024::CT_LEN + 32]);
    let cmac_recv = &chello[CLIENT_HELLO_LEN - 64..CLIENT_HELLO_LEN];

    let c_pub = PublicKey::from(c_pub_arr);
    let x_ss = Zeroizing::new(*s_priv.diffie_hellman(&c_pub).as_bytes());
    let ct = ml_kem_1024::CipherText::try_from_bytes(pq_ct_arr)
        .map_err(|e| anyhow::anyhow!("invalid ML-KEM-1024 ciphertext: {e}"))?;
    let pq_ss_obj = pq_dk
        .try_decaps(&ct)
        .map_err(|e| anyhow::anyhow!("ML-KEM-1024 decapsulation failed: {e}"))?;
    let pq_ss = Zeroizing::new(pq_ss_obj.into_bytes());

    let (c2s_key, s2c_key, confirm_key) = derive_ephemeral_session_keys(
        vault_id,
        static_auth,
        &x_ss,
        &pq_ss,
        s_pub.as_bytes(),
        c_pub.as_bytes(),
        &pq_ek_bytes,
        &pq_ct_arr,
        &s_nonce,
        &c_nonce,
    );
    let mut cmac = <HmacSha512 as Mac>::new_from_slice(confirm_key.as_bytes()).expect("HMAC key valid");
    cmac.update(b"lansync-cfin-v2");
    cmac.verify_slice(cmac_recv)
        .map_err(|_| anyhow::anyhow!("LAN sync client confirmation failed"))?;

    Ok(SessionKeys {
        vault_id: vault_id.to_string(),
        c2s_key,
        s2c_key,
        send_seq: 0,
        recv_seq: 0,
    })
}

fn client_handshake(
    stream: &mut TcpStream,
    vault_id: &str,
    static_auth: &[u8; 32],
) -> Result<SessionKeys> {
    let mut shello = vec![0u8; SERVER_HELLO_LEN];
    stream.read_exact(&mut shello)?;
    let mut s_pub_arr = [0u8; 32];
    s_pub_arr.copy_from_slice(&shello[0..32]);
    let mut pq_ek_arr = [0u8; ml_kem_1024::EK_LEN];
    pq_ek_arr.copy_from_slice(&shello[32..32 + ml_kem_1024::EK_LEN]);
    let mut s_nonce = [0u8; 32];
    s_nonce.copy_from_slice(&shello[32 + ml_kem_1024::EK_LEN..32 + ml_kem_1024::EK_LEN + 32]);
    let smac_recv = &shello[SERVER_HELLO_LEN - 64..SERVER_HELLO_LEN];

    let mut verify_mac = <HmacSha512 as Mac>::new_from_slice(static_auth).expect("HMAC key valid");
    verify_mac.update(b"lansync-shello-v2|");
    verify_mac.update(vault_id.as_bytes());
    verify_mac.update(&s_pub_arr);
    verify_mac.update(&pq_ek_arr);
    verify_mac.update(&s_nonce);
    verify_mac
        .verify_slice(smac_recv)
        .map_err(|_| anyhow::anyhow!("LAN sync server authentication failed (wrong vault key or MITM)"))?;

    let s_pub = PublicKey::from(s_pub_arr);
    let c_priv = StaticSecret::random_from_rng(rand::thread_rng());
    let c_pub = PublicKey::from(&c_priv);
    let x_ss = Zeroizing::new(*c_priv.diffie_hellman(&s_pub).as_bytes());

    let ek = ml_kem_1024::EncapsKey::try_from_bytes(pq_ek_arr)
        .map_err(|e| anyhow::anyhow!("invalid ML-KEM-1024 encaps key: {e}"))?;
    let (pq_ss_obj, pq_ct) = ek
        .try_encaps()
        .map_err(|e| anyhow::anyhow!("ML-KEM-1024 encapsulation failed: {e}"))?;
    let pq_ss = Zeroizing::new(pq_ss_obj.into_bytes());
    let pq_ct_bytes = pq_ct.into_bytes();

    let mut c_nonce = [0u8; 32];
    rand::thread_rng().fill_bytes(&mut c_nonce);

    let (c2s_key, s2c_key, confirm_key) = derive_ephemeral_session_keys(
        vault_id,
        static_auth,
        &x_ss,
        &pq_ss,
        s_pub.as_bytes(),
        c_pub.as_bytes(),
        &pq_ek_arr,
        &pq_ct_bytes,
        &s_nonce,
        &c_nonce,
    );
    let mut cmac = <HmacSha512 as Mac>::new_from_slice(confirm_key.as_bytes()).expect("HMAC key valid");
    cmac.update(b"lansync-cfin-v2");
    let cmac_bytes = cmac.finalize().into_bytes();

    let mut chello = Vec::with_capacity(CLIENT_HELLO_LEN);
    chello.extend_from_slice(c_pub.as_bytes());
    chello.extend_from_slice(&pq_ct_bytes);
    chello.extend_from_slice(&c_nonce);
    chello.extend_from_slice(&cmac_bytes);
    stream.write_all(&chello)?;
    stream.flush()?;

    Ok(SessionKeys {
        vault_id: vault_id.to_string(),
        c2s_key,
        s2c_key,
        send_seq: 0,
        recv_seq: 0,
    })
}

fn is_safe_relative(rel: &str) -> bool {
    let p = Path::new(rel);
    !rel.is_empty()
        && !rel.starts_with('/')
        && !rel.starts_with('\\')
        && !p.is_absolute()
        && p.components().all(|c| matches!(c, Component::Normal(_)))
}

fn is_hidden_internal_name(name: &str) -> bool {
    name.starts_with(".cryptbox_") || name.starts_with(".tmp_") || name.contains(".conflict")
}

fn build_frame_aad(vault_id: &str, dir_tag: &[u8], seq: u64) -> Vec<u8> {
    let mut aad = Vec::with_capacity(vault_id.len() + dir_tag.len() + 10);
    aad.extend_from_slice(vault_id.as_bytes());
    aad.extend_from_slice(dir_tag);
    aad.extend_from_slice(&seq.to_be_bytes());
    aad
}

fn write_encrypted_frame(
    stream: &mut TcpStream,
    key: &[u8; 32],
    aad: &[u8],
    plaintext: &[u8],
) -> Result<()> {
    let cipher =
        Aes256Gcm::new_from_slice(key).map_err(|_| anyhow::anyhow!("invalid LAN sync cipher key"))?;
    let mut nonce_bytes = [0u8; 12];
    rand::thread_rng().fill_bytes(&mut nonce_bytes);
    let ct = cipher
        .encrypt(
            Nonce::from_slice(&nonce_bytes),
            Payload {
                msg: plaintext,
                aad,
            },
        )
        .map_err(|_| anyhow::anyhow!("LAN sync encryption failed"))?;
    let frame_len = 12usize + ct.len();
    if frame_len > MAX_FRAME_BYTES {
        bail!("LAN sync frame exceeds limit");
    }
    stream.write_all(&(frame_len as u32).to_be_bytes())?;
    stream.write_all(&nonce_bytes)?;
    stream.write_all(&ct)?;
    stream.flush()?;
    Ok(())
}

fn read_encrypted_frame(
    stream: &mut TcpStream,
    key: &[u8; 32],
    aad: &[u8],
) -> Result<Vec<u8>> {
    let mut len_buf = [0u8; 4];
    stream.read_exact(&mut len_buf)?;
    let frame_len = u32::from_be_bytes(len_buf) as usize;
    if !(12 + 16..=MAX_FRAME_BYTES).contains(&frame_len) {
        bail!("invalid LAN sync frame length");
    }
    let mut frame = vec![0u8; frame_len];
    stream.read_exact(&mut frame)?;
    let (nonce_bytes, ct) = frame.split_at(12);
    let cipher =
        Aes256Gcm::new_from_slice(key).map_err(|_| anyhow::anyhow!("invalid LAN sync cipher key"))?;
    let pt = cipher
        .decrypt(
            Nonce::from_slice(nonce_bytes),
            Payload { msg: ct, aad },
        )
        .map_err(|_| anyhow::anyhow!("LAN sync authentication failed"))?;
    Ok(pt)
}

fn walk_sync_index(root: &Path, dir: &Path, excludes: &[String], out: &mut Vec<LanFileEntry>) {
    let Ok(rd) = fs::read_dir(dir) else {
        return;
    };
    for entry in rd.flatten() {
        let p = entry.path();
        let Ok(ft) = entry.file_type() else {
            continue;
        };
        if ft.is_symlink() {
            continue;
        }
        let name = entry.file_name().to_string_lossy().to_string();
        if is_hidden_internal_name(&name) {
            continue;
        }
        if crate::daemon::is_excluded_path(root, &p, excludes) {
            continue;
        }
        if ft.is_dir() {
            walk_sync_index(root, &p, excludes, out);
        } else if ft.is_file()
            && let Ok(meta) = entry.metadata()
            && let Ok(rel) = p.strip_prefix(root)
        {
            let rel_path = rel.to_string_lossy().replace('\\', "/");
            if !is_safe_relative(&rel_path) {
                continue;
            }
            let mtime_unix = meta
                .modified()
                .ok()
                .and_then(|t| t.duration_since(UNIX_EPOCH).ok())
                .map(|d| d.as_secs() as i64)
                .unwrap_or(0);
            out.push(LanFileEntry {
                rel_path,
                size_bytes: meta.len(),
                mtime_unix,
            });
        }
    }
}

fn read_local_chunk(
    config: &AppConfig,
    root_canon: &Path,
    ts_unix: i64,
    rel_path: &str,
    offset: u64,
    max_bytes: u32,
) -> std::result::Result<(Vec<u8>, i64, u64, bool), String> {
    let now = Utc::now().timestamp();
    if (now - ts_unix).abs() > MAX_CLOCK_SKEW_SECS {
        return Err("clock skew rejected".to_string());
    }
    if !is_safe_relative(rel_path) {
        return Err("invalid relative path".to_string());
    }
    let candidate = config.sync_dir.join(rel_path);
    if crate::daemon::is_excluded_path(&config.sync_dir, &candidate, &config.exclude_patterns) {
        return Err("excluded path".to_string());
    }
    let Ok(canon) = fs::canonicalize(&candidate) else {
        return Err("file not found".to_string());
    };
    if !canon.starts_with(root_canon) || !canon.is_file() {
        return Err("file not found".to_string());
    }
    let Ok(mut file) = File::open(&canon) else {
        return Err("file not found".to_string());
    };
    let Ok(meta) = file.metadata() else {
        return Err("file not found".to_string());
    };
    let total_size = meta.len();
    let mtime_unix = meta
        .modified()
        .ok()
        .and_then(|t| t.duration_since(UNIX_EPOCH).ok())
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0);
    let cap = (max_bytes as usize).clamp(1, CHUNK_BYTES);
    if offset > total_size {
        return Err("offset past EOF".to_string());
    }
    if file.seek(SeekFrom::Start(offset)).is_err() {
        return Err("seek failed".to_string());
    }
    let to_read = (total_size - offset).min(cap as u64) as usize;
    let mut buf = vec![0u8; to_read];
    match file.read_exact(&mut buf) {
        Ok(()) => {
            let eof = offset + to_read as u64 >= total_size;
            Ok((buf, mtime_unix, total_size, eof))
        }
        Err(e) => Err(format!("read error: {e}")),
    }
}

fn handle_client(mut stream: TcpStream, config: &AppConfig, vault_id: &str, static_auth: &[u8; 32]) {
    let _ = stream.set_read_timeout(Some(IO_TIMEOUT));
    let _ = stream.set_write_timeout(Some(IO_TIMEOUT));
    let Ok(mut sess) = server_handshake(&mut stream, vault_id, static_auth) else {
        return;
    };
    let root_canon = fs::canonicalize(&config.sync_dir).unwrap_or_else(|_| config.sync_dir.clone());

    loop {
        let recv_aad = build_frame_aad(&sess.vault_id, b":c2s:", sess.recv_seq);
        let Ok(req_bytes) = read_encrypted_frame(&mut stream, sess.c2s_key.as_bytes(), &recv_aad) else {
            break;
        };
        sess.recv_seq += 1;
        let Ok(req) = serde_json::from_slice::<LanReq>(&req_bytes) else {
            break;
        };
        let now = Utc::now().timestamp();
        let resp_bytes = match req {
            LanReq::ListIndex { ts_unix } => {
                let resp = if (now - ts_unix).abs() > MAX_CLOCK_SKEW_SECS {
                    LanResp::Err {
                        error: "clock skew rejected".to_string(),
                    }
                } else {
                    let mut files = Vec::new();
                    let effective_excludes = config.effective_exclude_patterns();
                    walk_sync_index(&config.sync_dir, &config.sync_dir, &effective_excludes, &mut files);
                    LanResp::Index { files }
                };
                match serde_json::to_vec(&resp) {
                    Ok(b) => b,
                    Err(_) => break,
                }
            }
            LanReq::FetchChunk {
                ts_unix,
                rel_path,
                offset,
                max_bytes,
            } => {
                let resp = match read_local_chunk(config, &root_canon, ts_unix, &rel_path, offset, max_bytes) {
                    Ok((buf, mtime_unix, total_size, eof)) => LanResp::Chunk {
                        data_b64: B64.encode(&buf),
                        mtime_unix,
                        total_size,
                        eof,
                    },
                    Err(error) => LanResp::Err { error },
                };
                match serde_json::to_vec(&resp) {
                    Ok(b) => b,
                    Err(_) => break,
                }
            }
            LanReq::FetchChunkBin {
                ts_unix,
                rel_path,
                offset,
                max_bytes,
            } => match read_local_chunk(config, &root_canon, ts_unix, &rel_path, offset, max_bytes) {
                Ok((buf, mtime_unix, total_size, eof)) => {
                    encode_binary_chunk_frame(mtime_unix, total_size, eof, &buf)
                }
                Err(error) => match serde_json::to_vec(&LanResp::Err { error }) {
                    Ok(b) => b,
                    Err(_) => break,
                },
            },
        };

        let send_aad = build_frame_aad(&sess.vault_id, b":s2c:", sess.send_seq);
        if write_encrypted_frame(&mut stream, sess.s2c_key.as_bytes(), &send_aad, &resp_bytes).is_err() {
            break;
        }
        sess.send_seq += 1;
    }
}

/// Starts the post-quantum forward-secret P2P LAN Sync TCP server (`ML-KEM-1024 + X25519`).
pub fn start_lan_sync_server(
    bind_addr: &str,
    config: AppConfig,
    stop: Arc<AtomicBool>,
) -> Result<(SocketAddr, JoinHandle<()>)> {
    let listener = TcpListener::bind(bind_addr)
        .with_context(|| format!("failed to bind LAN sync server on {bind_addr}"))?;
    let local_addr = listener.local_addr()?;
    listener.set_nonblocking(true)?;
    let (vault_id, static_auth) = derive_lan_sync_key(&config);

    let active = Arc::new(AtomicUsize::new(0));
    let handle = thread::spawn(move || {
        while !stop.load(Ordering::SeqCst) {
            match listener.accept() {
                Ok((stream, _peer)) => {
                    if active.fetch_add(1, Ordering::SeqCst) >= MAX_CONCURRENT_LAN_CLIENTS {
                        active.fetch_sub(1, Ordering::SeqCst);
                        continue;
                    }
                    let _ = stream.set_nonblocking(false);
                    let cfg_c = config.clone();
                    let vid_c = vault_id.clone();
                    let key_c = static_auth.clone();
                    let slot = LanClientSlot(active.clone());
                    thread::spawn(move || {
                        let _slot = slot;
                        handle_client(stream, &cfg_c, &vid_c, key_c.as_bytes());
                    });
                }
                Err(ref e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                    thread::sleep(Duration::from_millis(120));
                }
                Err(_) => {
                    thread::sleep(Duration::from_millis(200));
                }
            }
        }
    });

    Ok((local_addr, handle))
}

/// Loads relative paths already tracked in `rclone bisync` listing files so LAN pull
/// never resurrects a file that was deleted locally.
pub fn load_bisync_baseline_paths(paths: &AppPaths) -> HashSet<String> {
    let mut set = HashSet::new();
    let Ok(rd) = fs::read_dir(paths.bisync_workdir()) else {
        return set;
    };
    for entry in rd.flatten() {
        let p = entry.path();
        if p.extension().and_then(|e| e.to_str()) != Some("lst") {
            continue;
        }
        let Ok(content) = fs::read_to_string(&p) else {
            continue;
        };
        for line in content.lines() {
            let trimmed = line.trim();
            if trimmed.is_empty() || trimmed.starts_with('#') {
                continue;
            }
            if let Ok(val) = serde_json::from_str::<serde_json::Value>(trimmed)
                && let Some(path_str) = val.get("path").and_then(|v| v.as_str())
            {
                let norm = path_str.trim().trim_start_matches('/').replace('\\', "/");
                if !norm.is_empty() {
                    set.insert(norm);
                }
                continue;
            }
            if let Some(first_q) = trimmed.find('"')
                && let Some(last_q) = trimmed.rfind('"')
                && last_q > first_q
            {
                let inner = &trimmed[first_q + 1..last_q];
                let norm = inner.trim().trim_start_matches('/').replace('\\', "/");
                if !norm.is_empty() {
                    set.insert(norm);
                }
            }
        }
    }
    set
}

fn roundtrip(stream: &mut TcpStream, sess: &mut SessionKeys, req: &LanReq) -> Result<LanResp> {
    let req_bytes = serde_json::to_vec(req)?;
    let send_aad = build_frame_aad(&sess.vault_id, b":c2s:", sess.send_seq);
    write_encrypted_frame(stream, sess.c2s_key.as_bytes(), &send_aad, &req_bytes)?;
    sess.send_seq += 1;

    let recv_aad = build_frame_aad(&sess.vault_id, b":s2c:", sess.recv_seq);
    let resp_bytes = read_encrypted_frame(stream, sess.s2c_key.as_bytes(), &recv_aad)?;
    sess.recv_seq += 1;

    let resp: LanResp = serde_json::from_slice(&resp_bytes)?;
    Ok(resp)
}

fn roundtrip_chunk(
    stream: &mut TcpStream,
    sess: &mut SessionKeys,
    rel_path: &str,
    offset: u64,
    max_bytes: u32,
    use_binary: bool,
) -> Result<(Vec<u8>, i64, u64, bool)> {
    let ts_unix = Utc::now().timestamp();
    let req = if use_binary {
        LanReq::FetchChunkBin {
            ts_unix,
            rel_path: rel_path.to_string(),
            offset,
            max_bytes,
        }
    } else {
        LanReq::FetchChunk {
            ts_unix,
            rel_path: rel_path.to_string(),
            offset,
            max_bytes,
        }
    };
    let req_bytes = serde_json::to_vec(&req)?;
    let send_aad = build_frame_aad(&sess.vault_id, b":c2s:", sess.send_seq);
    write_encrypted_frame(stream, sess.c2s_key.as_bytes(), &send_aad, &req_bytes)?;
    sess.send_seq += 1;

    let recv_aad = build_frame_aad(&sess.vault_id, b":s2c:", sess.recv_seq);
    let resp_bytes = read_encrypted_frame(stream, sess.s2c_key.as_bytes(), &recv_aad)?;
    sess.recv_seq += 1;

    if resp_bytes.starts_with(&BIN_CHUNK_MAGIC) {
        let (mtime_unix, total_size, eof, data) = decode_binary_chunk_frame(&resp_bytes)?;
        return Ok((data.to_vec(), mtime_unix, total_size, eof));
    }

    match serde_json::from_slice::<LanResp>(&resp_bytes)? {
        LanResp::Chunk {
            data_b64,
            mtime_unix,
            total_size,
            eof,
        } => {
            let bytes = B64.decode(&data_b64)?;
            Ok((bytes, mtime_unix, total_size, eof))
        }
        LanResp::Err { error } => bail!("{error}"),
        LanResp::Index { .. } => bail!("unexpected index response for chunk request"),
    }
}

/// Connects to a post-quantum forward-secret P2P LAN Sync peer (`ML-KEM-1024 + X25519`)
/// and pulls any missing or strictly newer non-baseline files directly over LAN.
pub fn pull_from_lan_peer(paths: &AppPaths, config: &AppConfig, peer: SocketAddr) -> Result<usize> {
    let (vault_id, static_auth) = derive_lan_sync_key(config);
    let mut stream = TcpStream::connect_timeout(&peer, Duration::from_millis(800))
        .with_context(|| format!("failed to connect to LAN peer {peer}"))?;
    let _ = stream.set_read_timeout(Some(IO_TIMEOUT));
    let _ = stream.set_write_timeout(Some(IO_TIMEOUT));

    let mut sess = client_handshake(&mut stream, &vault_id, static_auth.as_bytes())?;
    let resp = roundtrip(
        &mut stream,
        &mut sess,
        &LanReq::ListIndex {
            ts_unix: Utc::now().timestamp(),
        },
    )?;
    let LanResp::Index { files } = resp else {
        bail!("unexpected LAN sync index response");
    };

    let baseline = load_bisync_baseline_paths(paths);
    let effective_excludes = config.effective_exclude_patterns();
    fs::create_dir_all(&config.sync_dir)?;
    let mut pulled = 0usize;
    let mut use_binary = true;

    for entry in files {
        if !is_safe_relative(&entry.rel_path) {
            continue;
        }
        let local_path = config.sync_dir.join(&entry.rel_path);
        if crate::daemon::is_excluded_path(&config.sync_dir, &local_path, &effective_excludes) {
            continue;
        }
        if baseline.contains(&entry.rel_path) {
            continue;
        }
        if local_path.exists() {
            let local_mtime = fs::metadata(&local_path)
                .ok()
                .and_then(|m| m.modified().ok())
                .and_then(|t| t.duration_since(UNIX_EPOCH).ok())
                .map(|d| d.as_secs() as i64)
                .unwrap_or(0);
            if entry.mtime_unix <= local_mtime + 2 {
                continue;
            }
        }

        let Some(parent) = local_path.parent() else {
            continue;
        };
        if fs::create_dir_all(parent).is_err() {
            continue;
        }
        let tmp_path = parent.join(format!(".tmp_lansync_{}.tmp", crate::random_hex(6)));
        let Ok(mut out_file) = File::create(&tmp_path) else {
            continue;
        };
        let mut offset = 0u64;
        let mut ok = true;
        let mut final_mtime = entry.mtime_unix;

        loop {
            let chunk_resp = roundtrip_chunk(
                &mut stream,
                &mut sess,
                &entry.rel_path,
                offset,
                CHUNK_BYTES as u32,
                use_binary,
            );
            match chunk_resp {
                Ok((bytes, mtime_unix, total_size, eof)) => {
                    if out_file.write_all(&bytes).is_err() {
                        ok = false;
                        break;
                    }
                    offset += bytes.len() as u64;
                    final_mtime = mtime_unix;
                    if eof {
                        if offset != total_size {
                            ok = false;
                        }
                        break;
                    }
                    if bytes.is_empty() {
                        ok = false;
                        break;
                    }
                }
                Err(_) if use_binary && offset == 0 => {
                    // Older v1.1.0 peer may close connection on unknown FetchChunkBin variant;
                    // reconnect once and fall back to legacy JSON FetchChunk.
                    use_binary = false;
                    let Ok(mut new_stream) = TcpStream::connect_timeout(&peer, Duration::from_millis(800)) else {
                        ok = false;
                        break;
                    };
                    let _ = new_stream.set_read_timeout(Some(IO_TIMEOUT));
                    let _ = new_stream.set_write_timeout(Some(IO_TIMEOUT));
                    let Ok(new_sess) = client_handshake(&mut new_stream, &vault_id, static_auth.as_bytes()) else {
                        ok = false;
                        break;
                    };
                    stream = new_stream;
                    sess = new_sess;
                }
                Err(_) => {
                    ok = false;
                    break;
                }
            }
        }

        if ok && offset == entry.size_bytes {
            let target_time = UNIX_EPOCH + Duration::from_secs(final_mtime.max(0) as u64);
            let _ = out_file.set_modified(target_time);
            let _ = out_file.sync_all();
            drop(out_file);
            if fs::rename(&tmp_path, &local_path).is_ok() {
                pulled += 1;
            } else {
                let _ = fs::remove_file(&tmp_path);
            }
        } else {
            drop(out_file);
            let _ = fs::remove_file(&tmp_path);
        }
    }

    Ok(pulled)
}

/// Pulls missing/newer files from every recently-discovered post-quantum LAN Sync peer.
pub fn pull_from_lan_peers(paths: &AppPaths, config: &AppConfig, peers: &[SocketAddr]) -> usize {
    let mut total = 0usize;
    for peer in peers {
        match pull_from_lan_peer(paths, config, *peer) {
            Ok(n) if n > 0 => {
                crate::sync::append_log(
                    paths,
                    &format!("LAN Sync (ML-KEM-1024 PFS) pulled {n} file(s) from peer {peer}"),
                );
                total += n;
            }
            _ => {}
        }
    }
    total
}
