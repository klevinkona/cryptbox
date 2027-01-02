use crate::config::{AppConfig, AppPaths};
use crate::pqcrypto;
use crate::rclone;
use aes_gcm::aead::{Aead, KeyInit};
use aes_gcm::{Aes256Gcm, Nonce};
use anyhow::{Context, Result, bail};
use argon2::{Algorithm, Argon2, Params, Version};
use base64::Engine;
use base64::engine::general_purpose::STANDARD as B64;
use chrono::{DateTime, Duration as ChronoDuration, Utc};
use rand::RngCore;
use serde::{Deserialize, Serialize};
use std::fs;
use std::io::{BufRead, BufReader, Read, Write};
use std::net::{IpAddr, SocketAddr, TcpListener, TcpStream, ToSocketAddrs};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::thread;
use std::time::{Duration, Instant};
use zeroize::Zeroizing;

const BUNDLE_VERSION: u32 = 3;
const MAX_HTTP_BUNDLE_BYTES: usize = 2 * 1024 * 1024;
const MAX_HTTP_HEADER_BYTES: usize = 16 * 1024;
const MAX_HTTP_SERVE_REQUESTS: usize = 100;

#[derive(Debug, Clone)]
pub struct HttpBundleSessionInfo {
    pub url: String,
    pub addr: String,
    pub expires_at: DateTime<Utc>,
}

pub struct HttpBundleServerHandle {
    pub info: HttpBundleSessionInfo,
    cancel: Arc<AtomicBool>,
    downloads: Arc<AtomicUsize>,
}

impl HttpBundleServerHandle {
    pub fn cancel(&self) {
        self.cancel.store(true, Ordering::SeqCst);
    }

    pub fn downloads(&self) -> usize {
        self.downloads.load(Ordering::SeqCst)
    }

    pub fn is_expired(&self) -> bool {
        Utc::now() >= self.info.expires_at
    }
}

impl Drop for HttpBundleServerHandle {
    fn drop(&mut self) {
        self.cancel.store(true, Ordering::SeqCst);
    }
}

#[derive(Debug, Serialize, Deserialize)]
struct EncryptedBundle {
    version: u32,
    kdf: String,
    cipher: String,
    salt_b64: String,
    nonce_b64: String,
    #[serde(default)]
    xchacha_nonce_b64: String,
    ciphertext_b64: String,
}

#[derive(Debug, Serialize, Deserialize)]
struct BundlePayload {
    config: AppConfig,
}

fn derive_key_v1(passphrase: &str, salt: &[u8]) -> Result<Zeroizing<[u8; 32]>> {
    let mut key = Zeroizing::new([0u8; 32]);
    Argon2::default()
        .hash_password_into(passphrase.as_bytes(), salt, key.as_mut())
        .map_err(|e| anyhow::anyhow!("Argon2 key derivation failed: {e}"))?;
    Ok(key)
}

fn derive_key_v2(passphrase: &str, salt: &[u8]) -> Result<Zeroizing<[u8; 32]>> {
    // 64 MiB memory-hard Argon2id (3 iterations, 1 lane) -> 256-bit PQ-safe symmetric key
    let params = Params::new(65_536, 3, 1, Some(32))
        .map_err(|e| anyhow::anyhow!("Argon2id params error: {e}"))?;
    let argon2 = Argon2::new(Algorithm::Argon2id, Version::V0x13, params);
    let mut key = Zeroizing::new([0u8; 32]);
    argon2
        .hash_password_into(passphrase.as_bytes(), salt, key.as_mut())
        .map_err(|e| anyhow::anyhow!("Argon2id key derivation failed: {e}"))?;
    Ok(key)
}

fn derive_key_v3_dual(
    passphrase: &str,
    salt: &[u8],
) -> Result<(pqcrypto::LockedKey32, pqcrypto::LockedKey32)> {
    // 128 MiB memory-hard Argon2id (3 iterations, 1 lane) + HKDF-SHA512 -> two 256-bit keys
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
        b"cryptbox-bundle-v3",
    ))
}

/// Serializes and encrypts the CryptBox profile into a `.cryptbox` v3 bundle using
/// Argon2id (128 MiB) + `HKDF-SHA512` + cascaded `XChaCha20-Poly1305(AES-256-GCM)`.
pub fn export_bundle_bytes(paths: &AppPaths, passphrase: &str) -> Result<Vec<u8>> {
    if passphrase.len() < 8 {
        bail!("export passphrase must be at least 8 characters for strong security");
    }
    let config = AppConfig::load(paths)?;
    let payload = BundlePayload { config };
    let plaintext = Zeroizing::new(
        serde_json::to_vec(&payload).context("failed to serialize bundle payload")?,
    );

    let mut salt = [0u8; 32]; // 256-bit salt
    rand::thread_rng().fill_bytes(&mut salt);

    let (aes_key, xc_key) = derive_key_v3_dual(passphrase, &salt)?;
    let dct = pqcrypto::dual_encrypt(
        aes_key.as_bytes(),
        xc_key.as_bytes(),
        b"cryptbox-bundle-v3",
        plaintext.as_slice(),
    )?;

    let bundle = EncryptedBundle {
        version: BUNDLE_VERSION,
        kdf: "argon2id-128m-t3-hkdf-sha512".to_string(),
        cipher: "xchacha20poly1305+aes256gcm".to_string(),
        salt_b64: B64.encode(salt),
        nonce_b64: B64.encode(dct.aes_nonce),
        xchacha_nonce_b64: B64.encode(dct.xchacha_nonce),
        ciphertext_b64: B64.encode(dct.ciphertext),
    };

    serde_json::to_vec_pretty(&bundle).context("failed to serialize bundle")
}

/// Exports the CryptBox configuration (including all cloud accounts & crypt keys)
/// encrypted with Argon2id + AES-256-GCM so it can be safely transferred to another device.
pub fn export_bundle(
    paths: &AppPaths,
    passphrase: &str,
    out_file: &Path,
) -> Result<()> {
    let bytes = export_bundle_bytes(paths, passphrase)?;
    crate::write_private_atomic(out_file, &bytes)
        .with_context(|| format!("failed to write bundle to {}", out_file.display()))?;
    Ok(())
}

/// Decrypts and imports an Argon2id + AES-256-GCM `.cryptbox` bundle from raw bytes.
pub fn import_bundle_bytes(
    raw: &[u8],
    passphrase: &str,
    paths: &AppPaths,
    override_sync_dir: Option<PathBuf>,
) -> Result<AppConfig> {
    let bundle: EncryptedBundle =
        serde_json::from_slice(raw).context("invalid .cryptbox bundle format")?;
    if !matches!(bundle.version, 1..=BUNDLE_VERSION) {
        bail!("unsupported bundle version: {}", bundle.version);
    }

    let salt = B64.decode(&bundle.salt_b64).context("invalid bundle salt")?;
    let nonce_bytes = B64
        .decode(&bundle.nonce_b64)
        .context("invalid bundle nonce")?;
    let ciphertext = B64
        .decode(&bundle.ciphertext_b64)
        .context("invalid bundle ciphertext")?;

    let plaintext = if bundle.version == BUNDLE_VERSION {
        let xc_nonce = B64
            .decode(&bundle.xchacha_nonce_b64)
            .context("invalid bundle XChaCha nonce")?;
        let (aes_key, xc_key) = derive_key_v3_dual(passphrase, &salt)?;
        pqcrypto::dual_decrypt(
            aes_key.as_bytes(),
            xc_key.as_bytes(),
            &nonce_bytes,
            &xc_nonce,
            b"cryptbox-bundle-v3",
            &ciphertext,
        )
        .map_err(|_| anyhow::anyhow!("decryption failed — wrong passphrase or corrupted file"))?
    } else {
        let key = if bundle.version == 1 {
            derive_key_v1(passphrase, &salt)?
        } else {
            derive_key_v2(passphrase, &salt)?
        };
        if nonce_bytes.len() != 12 {
            bail!("invalid bundle nonce length (expected 12 bytes)");
        }
        let cipher = Aes256Gcm::new_from_slice(key.as_ref())
            .map_err(|_| anyhow::anyhow!("invalid cipher key"))?;
        let nonce = Nonce::from_slice(&nonce_bytes);
        Zeroizing::new(
            cipher
                .decrypt(nonce, ciphertext.as_ref())
                .map_err(|_| {
                    anyhow::anyhow!("decryption failed — wrong passphrase or corrupted file")
                })?,
        )
    };

    let mut payload: BundlePayload =
        serde_json::from_slice(plaintext.as_slice()).context("corrupted bundle payload")?;

    if let Some(dir) = override_sync_dir {
        payload.config.sync_dir = dir;
    }

    paths.ensure_dirs()?;
    // Clear stale bisync listings and keep Selective Folder Sync strictly per-machine.
    let _ = crate::sync::reset_bisync_state(paths);
    let notices = payload.config.sanitize_for_imported_device();
    for note in notices {
        crate::sync::append_log(paths, &format!("Bundle import sanitized config: {note}"));
    }
    fs::create_dir_all(&payload.config.sync_dir).with_context(|| {
        format!(
            "failed to create sync folder {}",
            payload.config.sync_dir.display()
        )
    })?;
    payload.config.save(paths)?;
    rclone::write_rclone_config(paths, &payload.config)?;

    Ok(payload.config)
}

/// Imports an encrypted `.cryptbox` profile bundle onto this device, writes `config.toml`,
/// regenerates `rclone.conf`, and creates the local sync directory.
pub fn import_bundle(
    bundle_file: &Path,
    passphrase: &str,
    paths: &AppPaths,
    override_sync_dir: Option<PathBuf>,
) -> Result<AppConfig> {
    let raw = fs::read(bundle_file)
        .with_context(|| format!("failed to read {}", bundle_file.display()))?;
    import_bundle_bytes(&raw, passphrase, paths, override_sync_dir)
}

/// Returns `true` if `ip` is a loopback, private LAN, link-local, or CGNAT address.
pub fn is_lan_or_loopback_ip(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => {
            let oct = v4.octets();
            let is_cgnat = oct[0] == 100 && (oct[1] & 0xc0) == 64;
            v4.is_loopback() || v4.is_private() || v4.is_link_local() || is_cgnat
        }
        IpAddr::V6(v6) => {
            if let Some(v4) = v6.to_ipv4_mapped() {
                return is_lan_or_loopback_ip(IpAddr::V4(v4));
            }
            let seg0 = v6.segments()[0];
            let is_ula = (seg0 & 0xfe00) == 0xfc00;
            let is_link_local = (seg0 & 0xffc0) == 0xfe80;
            v6.is_loopback() || is_ula || is_link_local
        }
    }
}

fn percent_decode(s: &str) -> String {
    let bytes = s.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%'
            && i + 2 < bytes.len()
            && let (Some(hi), Some(lo)) = (
                (bytes[i + 1] as char).to_digit(16),
                (bytes[i + 2] as char).to_digit(16),
            )
        {
            out.push(((hi << 4) | lo) as u8);
            i += 3;
            continue;
        }
        out.push(bytes[i]);
        i += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

/// Normalizes an HTTP LAN bundle URL or `cryptbox://bundle?url=...` deep-link into `http://...`.
pub fn normalize_bundle_http_url(input: &str) -> Result<String> {
    let trimmed = input.trim();
    let candidate = if let Some(rest) = trimmed.strip_prefix("cryptbox://bundle?") {
        let mut extracted = None;
        for pair in rest.split('&') {
            if let Some((k, v)) = pair.split_once('=')
                && k == "url"
            {
                extracted = Some(percent_decode(v));
                break;
            }
        }
        extracted.context("missing url= parameter in cryptbox://bundle link")?
    } else {
        trimmed.to_string()
    };

    if candidate.chars().any(|c| c.is_control() || c.is_whitespace()) {
        bail!("bundle URL contains invalid whitespace or control characters");
    }
    let lower = candidate.to_ascii_lowercase();
    let after_scheme = if lower.starts_with("http://") {
        &candidate[7..]
    } else {
        bail!("only http:// LAN URLs are supported for HTTP bundle import");
    };
    let authority = after_scheme.split('/').next().unwrap_or("");
    if authority.is_empty() || authority.contains('@') {
        bail!("invalid host in bundle URL");
    }
    Ok(format!("http://{after_scheme}"))
}

fn parse_http_url_parts(normalized_url: &str) -> Result<(String, String, u16, String)> {
    let rest = normalized_url
        .get(7..)
        .context("expected http:// URL")?;
    let (authority, path) = match rest.find('/') {
        Some(idx) => (&rest[..idx], &rest[idx..]),
        None => (rest, "/"),
    };
    let (host, port) = if let Some(after_open) = authority.strip_prefix('[') {
        let close = after_open.find(']').context("invalid IPv6 host")?;
        let h = &after_open[..close];
        let rem = &after_open[close + 1..];
        let p = if let Some(port_s) = rem.strip_prefix(':') {
            port_s.parse::<u16>().context("invalid port in URL")?
        } else if rem.is_empty() {
            80
        } else {
            bail!("invalid authority in URL");
        };
        (h.to_string(), p)
    } else if let Some((h, port_s)) = authority.rsplit_once(':') {
        let p = port_s.parse::<u16>().context("invalid port in URL")?;
        (h.to_string(), p)
    } else {
        (authority.to_string(), 80)
    };
    if host.is_empty() {
        bail!("empty host in bundle URL");
    }
    Ok((authority.to_string(), host, port, path.to_string()))
}

fn decode_chunked_body(reader: &mut BufReader<&mut TcpStream>, max_bytes: usize) -> Result<Vec<u8>> {
    let mut out = Vec::new();
    loop {
        let mut line = String::new();
        let n = reader.read_line(&mut line).context("failed reading HTTP chunk size")?;
        if n == 0 {
            bail!("unexpected EOF in chunked HTTP response");
        }
        let size_hex = line.trim().split(';').next().unwrap_or("").trim();
        let chunk_len = usize::from_str_radix(size_hex, 16)
            .with_context(|| format!("invalid HTTP chunk size: {size_hex}"))?;
        if chunk_len == 0 {
            break;
        }
        if out.len().saturating_add(chunk_len) > max_bytes {
            bail!("HTTP bundle exceeds maximum size ({max_bytes} bytes)");
        }
        let start = out.len();
        out.resize(start + chunk_len, 0);
        reader
            .read_exact(&mut out[start..])
            .context("unexpected EOF in HTTP chunk payload")?;
        let mut crlf = [0u8; 2];
        reader
            .read_exact(&mut crlf)
            .context("missing CRLF after HTTP chunk")?;
    }
    Ok(out)
}

/// Fetches an encrypted `.cryptbox` bundle from a private LAN / loopback `http://` URL.
pub fn fetch_bundle_bytes_http_lan(url: &str) -> Result<Vec<u8>> {
    let normalized = normalize_bundle_http_url(url)?;
    let (authority, host, port, path) = parse_http_url_parts(&normalized)?;
    let addrs: Vec<SocketAddr> = (host.as_str(), port)
        .to_socket_addrs()
        .with_context(|| format!("failed to resolve {host}:{port}"))?
        .collect();
    if addrs.is_empty() {
        bail!("no addresses resolved for {host}:{port}");
    }
    if addrs.iter().any(|a| !is_lan_or_loopback_ip(a.ip())) {
        bail!("only private LAN / loopback HTTP URLs are allowed");
    }

    let mut stream = None;
    let mut last_err = None;
    for addr in addrs {
        match TcpStream::connect_timeout(&addr, Duration::from_secs(10)) {
            Ok(s) => {
                stream = Some(s);
                break;
            }
            Err(e) => last_err = Some(e),
        }
    }
    let mut stream = stream.ok_or_else(|| {
        anyhow::anyhow!(
            "failed to connect to {authority}: {}",
            last_err
                .map(|e| e.to_string())
                .unwrap_or_else(|| "connection failed".to_string())
        )
    })?;

    stream.set_read_timeout(Some(Duration::from_secs(10)))?;
    stream.set_write_timeout(Some(Duration::from_secs(10)))?;

    let req = format!(
        "GET {path} HTTP/1.1\r\nHost: {authority}\r\nAccept: application/octet-stream, application/json, */*\r\nConnection: close\r\n\r\n"
    );
    stream.write_all(req.as_bytes())?;
    stream.flush()?;

    let mut reader = BufReader::new(&mut stream);
    let mut header_bytes = 0usize;
    let mut status_line = String::new();
    let n = reader
        .read_line(&mut status_line)
        .context("failed reading HTTP response status")?;
    if n == 0 {
        bail!("empty HTTP response from {authority}");
    }
    header_bytes += n;
    let status_code = status_line
        .split_whitespace()
        .nth(1)
        .and_then(|s| s.parse::<u16>().ok())
        .with_context(|| format!("invalid HTTP status line: {}", status_line.trim()))?;
    if status_code != 200 {
        bail!("HTTP server returned status {status_code}");
    }

    let mut content_length: Option<usize> = None;
    let mut is_chunked = false;
    loop {
        let mut line = String::new();
        let n = reader
            .read_line(&mut line)
            .context("failed reading HTTP response headers")?;
        if n == 0 {
            break;
        }
        header_bytes += n;
        if header_bytes > MAX_HTTP_HEADER_BYTES {
            bail!("HTTP response headers exceeded {MAX_HTTP_HEADER_BYTES} bytes");
        }
        let trimmed = line.trim_end_matches(['\r', '\n']);
        if trimmed.is_empty() {
            break;
        }
        if let Some((name, val)) = trimmed.split_once(':') {
            let lname = name.trim().to_ascii_lowercase();
            let lval = val.trim();
            if lname == "content-length" {
                content_length = Some(
                    lval.parse::<usize>()
                        .context("invalid Content-Length header")?,
                );
            } else if lname == "transfer-encoding"
                && lval.to_ascii_lowercase().contains("chunked")
            {
                is_chunked = true;
            }
        }
    }

    let body = if is_chunked {
        decode_chunked_body(&mut reader, MAX_HTTP_BUNDLE_BYTES)?
    } else if let Some(len) = content_length {
        if len > MAX_HTTP_BUNDLE_BYTES {
            bail!("HTTP bundle exceeds maximum size ({MAX_HTTP_BUNDLE_BYTES} bytes)");
        }
        let mut buf = vec![0u8; len];
        reader
            .read_exact(&mut buf)
            .context("truncated HTTP bundle response")?;
        buf
    } else {
        let mut buf = Vec::new();
        reader
            .take((MAX_HTTP_BUNDLE_BYTES + 1) as u64)
            .read_to_end(&mut buf)
            .context("failed reading HTTP bundle body")?;
        if buf.len() > MAX_HTTP_BUNDLE_BYTES {
            bail!("HTTP bundle exceeds maximum size ({MAX_HTTP_BUNDLE_BYTES} bytes)");
        }
        buf
    };

    if body.is_empty() {
        bail!("HTTP server returned an empty bundle");
    }
    Ok(body)
}

/// Downloads an encrypted `.cryptbox` bundle over HTTP LAN and imports it onto this device.
pub fn import_bundle_from_http_lan(
    url: &str,
    passphrase: &str,
    paths: &AppPaths,
    override_sync_dir: Option<PathBuf>,
) -> Result<AppConfig> {
    let raw = fetch_bundle_bytes_http_lan(url)?;
    import_bundle_bytes(&raw, passphrase, paths, override_sync_dir)
}

/// Starts a short-lived HTTP LAN server serving the encrypted `.cryptbox` bundle at a
/// single-session random URL path (`http://LAN-IP:PORT/<token>/vault.cryptbox`).
pub fn start_http_bundle_server(
    paths: AppPaths,
    passphrase: &str,
    bind_ip: Option<&str>,
    ttl_secs: u64,
) -> Result<HttpBundleServerHandle> {
    let bundle_bytes = Arc::new(export_bundle_bytes(&paths, passphrase)?);
    let mut token_raw = [0u8; 16];
    rand::thread_rng().fill_bytes(&mut token_raw);
    let token: String = token_raw.iter().map(|b| format!("{b:02x}")).collect();
    let expected_path = format!("/{token}/vault.cryptbox");

    let bind_host = bind_ip.unwrap_or("0.0.0.0");
    let listener = TcpListener::bind((bind_host, 0))
        .with_context(|| format!("failed to bind HTTP bundle server on {bind_host}"))?;
    listener.set_nonblocking(true)?;
    let port = listener.local_addr()?.port();
    let advertise_ip = match bind_ip {
        Some(ip) if ip != "0.0.0.0" => ip.to_string(),
        _ => crate::pairing::detect_lan_ip(),
    };
    let addr = format!("{advertise_ip}:{port}");
    let url = format!("http://{addr}{expected_path}");
    let expires_at = Utc::now() + ChronoDuration::seconds(ttl_secs as i64);

    let cancel = Arc::new(AtomicBool::new(false));
    let downloads = Arc::new(AtomicUsize::new(0));
    let cancel_t = cancel.clone();
    let downloads_t = downloads.clone();
    let deadline = Instant::now() + Duration::from_secs(ttl_secs);

    thread::spawn(move || {
        let mut served = 0usize;
        while Instant::now() < deadline
            && !cancel_t.load(Ordering::SeqCst)
            && served < MAX_HTTP_SERVE_REQUESTS
        {
            match listener.accept() {
                Ok((mut stream, _peer)) => {
                    served += 1;
                    let _ = stream.set_nonblocking(false);
                    let _ = stream.set_read_timeout(Some(Duration::from_secs(5)));
                    let _ = stream.set_write_timeout(Some(Duration::from_secs(5)));

                    let mut reader = BufReader::new(&stream);
                    let mut req_line = String::new();
                    if reader.read_line(&mut req_line).is_err() {
                        continue;
                    }
                    let mut total_hdr = req_line.len();
                    loop {
                        let mut hline = String::new();
                        match reader.read_line(&mut hline) {
                            Ok(0) | Err(_) => break,
                            Ok(n) => {
                                total_hdr += n;
                                if hline.trim().is_empty() || total_hdr > 8192 {
                                    break;
                                }
                            }
                        }
                    }

                    let mut parts = req_line.split_whitespace();
                    let method = parts.next().unwrap_or("");
                    let raw_target = parts.next().unwrap_or("");
                    let target_path = raw_target.split('?').next().unwrap_or("");

                    if method != "GET" {
                        let _ = stream.write_all(
                            b"HTTP/1.1 405 Method Not Allowed\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
                        );
                        continue;
                    }
                    if target_path != expected_path {
                        let _ = stream.write_all(
                            b"HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
                        );
                        continue;
                    }

                    let hdr = format!(
                        "HTTP/1.1 200 OK\r\nContent-Type: application/octet-stream\r\nContent-Disposition: attachment; filename=\"vault.cryptbox\"\r\nCache-Control: no-store\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                        bundle_bytes.len()
                    );
                    if stream.write_all(hdr.as_bytes()).is_ok()
                        && stream.write_all(bundle_bytes.as_slice()).is_ok()
                    {
                        let _ = stream.flush();
                        downloads_t.fetch_add(1, Ordering::SeqCst);
                    }
                }
                Err(ref e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                    thread::sleep(Duration::from_millis(50));
                }
                Err(_) => break,
            }
        }
    });

    Ok(HttpBundleServerHandle {
        info: HttpBundleSessionInfo {
            url,
            addr,
            expires_at,
        },
        cancel,
        downloads,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::{AccountProvider, CloudAccount};
    use std::collections::BTreeMap;
    use tempfile::TempDir;

    fn sample_paths(root: &Path) -> AppPaths {
        let paths = AppPaths {
            config_dir: root.join("cfg"),
            data_dir: root.join("data"),
            runtime_dir: root.join("run"),
        };
        paths.ensure_dirs().unwrap();
        paths
    }

    #[test]
    fn test_http_lan_bundle_server_and_import_e2e() {
        let src_dir = TempDir::new().unwrap();
        let src_paths = sample_paths(src_dir.path());
        let mut cfg = AppConfig::new_default(
            src_dir.path().join("Vault"),
            "vault_pw".to_string(),
            "vault_salt".to_string(),
        );
        cfg.accounts.push(CloudAccount {
            name: "mega1".to_string(),
            provider: AccountProvider::Mega,
            remote_subdir: "cryptbox_vault".to_string(),
            enabled: true,
            options: BTreeMap::new(),
        });
        cfg.save(&src_paths).unwrap();

        let handle =
            start_http_bundle_server(src_paths, "strong_pass_123", Some("127.0.0.1"), 30).unwrap();
        assert_eq!(handle.downloads(), 0);

        // Wrong path should fail with 404
        let bad_url = format!("http://{}/wrong/vault.cryptbox", handle.info.addr);
        assert!(fetch_bundle_bytes_http_lan(&bad_url).is_err());

        // Non-LAN IP must be rejected immediately without network I/O
        assert!(fetch_bundle_bytes_http_lan("http://8.8.8.8:8080/vault.cryptbox").is_err());

        // Valid import via HTTP LAN URL
        let dst_dir = TempDir::new().unwrap();
        let dst_paths = sample_paths(dst_dir.path());
        let dst_sync = dst_dir.path().join("PhoneVault");
        let imported = import_bundle_from_http_lan(
            &handle.info.url,
            "strong_pass_123",
            &dst_paths,
            Some(dst_sync.clone()),
        )
        .unwrap();
        assert_eq!(handle.downloads(), 1);
        assert_eq!(imported.sync_dir, dst_sync);
        assert_eq!(imported.accounts.len(), 1);
        assert_eq!(imported.accounts[0].name, "mega1");

        // Wrong passphrase must fail
        assert!(
            import_bundle_from_http_lan(&handle.info.url, "wrong_pass_123", &dst_paths, None)
                .is_err()
        );

        // cryptbox://bundle?url=... wrapper works
        let wrapped = format!("cryptbox://bundle?url={}", handle.info.url);
        assert!(fetch_bundle_bytes_http_lan(&wrapped).is_ok());

        handle.cancel();
    }

    #[test]
    fn test_import_sanitizes_machine_local_and_zero_trust_fields() {
        let src_dir = TempDir::new().unwrap();
        let src_paths = sample_paths(src_dir.path());
        let mut cfg = AppConfig::new_default(
            src_dir.path().join("Vault"),
            "vault_pw".to_string(),
            "vault_salt".to_string(),
        );
        cfg.selective_excluded_folders = vec!["Movies".to_string()];
        cfg.backup_folders = vec!["/nonexistent/pc/docs".to_string()];
        cfg.gphotos_auto_import_remote = "gphotos_src".to_string();
        cfg.desktop_lock_hash = "deadbeef".to_string();
        cfg.needs_resync = true;
        cfg.accounts.push(CloudAccount {
            name: "pc_nas".to_string(),
            provider: AccountProvider::Local,
            remote_subdir: "/definitely/missing/nas/path_12345".to_string(),
            enabled: true,
            options: BTreeMap::new(),
        });
        cfg.save(&src_paths).unwrap();

        let bundle_file = src_dir.path().join("profile.cryptbox");
        export_bundle(&src_paths, "bundle_pass_123", &bundle_file).unwrap();

        // Inject zero_trust_ram_only = true inside a fresh bundle payload via import/export simulation
        let mut raw_cfg = cfg.clone();
        raw_cfg.zero_trust_ram_only = true;
        let payload = BundlePayload { config: raw_cfg };
        let pt = Zeroizing::new(serde_json::to_vec(&payload).unwrap());
        let mut salt = [0u8; 32];
        rand::thread_rng().fill_bytes(&mut salt);
        let (aes_k, xc_k) = derive_key_v3_dual("bundle_pass_123", &salt).unwrap();
        let dct = pqcrypto::dual_encrypt(
            aes_k.as_bytes(),
            xc_k.as_bytes(),
            b"cryptbox-bundle-v3",
            pt.as_slice(),
        )
        .unwrap();
        let env = EncryptedBundle {
            version: BUNDLE_VERSION,
            kdf: "argon2id-128m-t3-hkdf-sha512".to_string(),
            cipher: "xchacha20poly1305+aes256gcm".to_string(),
            salt_b64: B64.encode(salt),
            nonce_b64: B64.encode(dct.aes_nonce),
            xchacha_nonce_b64: B64.encode(dct.xchacha_nonce),
            ciphertext_b64: B64.encode(dct.ciphertext),
        };
        let raw_bytes = serde_json::to_vec(&env).unwrap();

        let dst_dir = TempDir::new().unwrap();
        let dst_paths = sample_paths(dst_dir.path());
        let imported = import_bundle_bytes(
            &raw_bytes,
            "bundle_pass_123",
            &dst_paths,
            Some(dst_dir.path().join("PhoneVault")),
        )
        .unwrap();

        assert!(!imported.zero_trust_ram_only);
        assert!(imported.selective_excluded_folders.is_empty());
        assert!(imported.backup_folders.is_empty());
        assert!(imported.gphotos_auto_import_remote.is_empty());
        assert!(imported.desktop_lock_hash.is_empty());
        assert!(!imported.needs_resync);
        assert!(!imported.accounts[0].enabled);
    }

    #[test]
    fn test_is_lan_or_loopback_ip_and_url_validation() {
        for ok in [
            "127.0.0.1",
            "10.0.0.5",
            "172.16.0.2",
            "192.168.1.10",
            "100.64.0.1",
            "::1",
            "fc00::1",
            "fe80::1",
            "::ffff:192.168.1.10",
        ] {
            let ip: IpAddr = ok.parse().unwrap();
            assert!(is_lan_or_loopback_ip(ip), "expected LAN/loopback for {ok}");
        }

        for bad in [
            "0.0.0.0",
            "8.8.8.8",
            "1.1.1.1",
            "::ffff:8.8.8.8",
            "2001:4860:4860::8888",
        ] {
            let ip: IpAddr = bad.parse().unwrap();
            assert!(!is_lan_or_loopback_ip(ip), "expected rejection for {bad}");
        }

        assert!(normalize_bundle_http_url("https://127.0.0.1/x").is_err());
        assert!(normalize_bundle_http_url("http://user@127.0.0.1/x").is_err());
        assert!(normalize_bundle_http_url("http://127.0.0.1/a\r\nX: y").is_err());
        assert!(normalize_bundle_http_url("cryptbox://bundle?foo=bar").is_err());
    }

    #[test]
    fn test_http_lan_bundle_chunked_encoding_and_oversized_rejection() {
        fn spawn_once(raw_response: &'static [u8]) -> (String, thread::JoinHandle<()>) {
            let listener = TcpListener::bind("127.0.0.1:0").unwrap();
            let addr = listener.local_addr().unwrap();
            let handle = thread::spawn(move || {
                if let Ok((mut stream, _)) = listener.accept() {
                    let mut buf = [0u8; 512];
                    let _ = std::io::Read::read(&mut stream, &mut buf);
                    let _ = stream.write_all(raw_response);
                    let _ = stream.flush();
                }
            });
            (format!("http://{addr}/vault.cryptbox"), handle)
        }

        let (url_chunked, h1) = spawn_once(
            b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n5;ext=1\r\nhello\r\n6\r\n world\r\n0\r\n\r\n",
        );
        let got = fetch_bundle_bytes_http_lan(&url_chunked).unwrap();
        assert_eq!(got, b"hello world");
        let _ = h1.join();

        let (url_big_cl, h2) = spawn_once(
            b"HTTP/1.1 200 OK\r\nContent-Length: 3000000\r\nConnection: close\r\n\r\n",
        );
        let err_cl = fetch_bundle_bytes_http_lan(&url_big_cl).unwrap_err();
        assert!(
            format!("{err_cl:#}").contains("exceeds maximum size"),
            "unexpected Content-Length error: {err_cl:#}"
        );
        let _ = h2.join();

        let (url_big_chunk, h3) = spawn_once(
            b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n300000\r\n",
        );
        let err_chunk = fetch_bundle_bytes_http_lan(&url_big_chunk).unwrap_err();
        assert!(
            format!("{err_chunk:#}").contains("exceeds maximum size"),
            "unexpected chunked error: {err_chunk:#}"
        );
        let _ = h3.join();
    }
}
