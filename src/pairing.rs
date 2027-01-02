use crate::bundle;
use crate::config::{AccountProvider, AppConfig, AppPaths, CloudAccount};
use crate::pqcrypto::{self, LockedKey32};
use crate::rclone;
use anyhow::{Context, Result, bail};
use base64::Engine;
use base64::engine::general_purpose::STANDARD as B64;
use chrono::{DateTime, Duration as ChronoDuration, Utc};
use fips203::ml_kem_1024;
use fips203::traits::{Decaps, Encaps, KeyGen, SerDes};
use hmac::{Hmac, Mac};
use qrcode::QrCode;
use rand::{Rng, RngCore};
use sha2::{Digest, Sha512};
use std::collections::BTreeMap;
use std::fs;
use std::io::{BufReader, Write};
use std::net::{TcpListener, TcpStream, UdpSocket};
use std::path::PathBuf;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::thread;
use std::time::{Duration, Instant};
use x25519_dalek::{PublicKey, StaticSecret};
use zeroize::Zeroizing;

type HmacSha512 = Hmac<Sha512>;

const MAX_FAILED_ATTEMPTS: usize = 3;

#[derive(Debug, Clone)]
pub struct PairingSessionInfo {
    pub addr: String,
    pub code: String,
    pub qr_uri: String,
    pub expires_at: DateTime<Utc>,
}

pub struct PairingServerHandle {
    pub info: PairingSessionInfo,
    cancel: Arc<AtomicBool>,
    redeemed: Arc<AtomicBool>,
    failed_attempts: Arc<std::sync::atomic::AtomicUsize>,
}

impl PairingServerHandle {
    pub fn cancel(&self) {
        self.cancel.store(true, Ordering::SeqCst);
    }

    pub fn is_redeemed(&self) -> bool {
        self.redeemed.load(Ordering::SeqCst)
    }

    pub fn failed_attempts(&self) -> usize {
        self.failed_attempts.load(Ordering::SeqCst)
    }

    pub fn is_expired(&self) -> bool {
        Utc::now() >= self.info.expires_at
    }
}

impl Drop for PairingServerHandle {
    fn drop(&mut self) {
        self.cancel.store(true, Ordering::SeqCst);
    }
}

fn normalize_code(raw: &str) -> String {
    raw.chars().filter(|c| c.is_ascii_digit()).collect()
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

#[allow(clippy::too_many_arguments)]
fn derive_pairing_keys_pq(
    x25519_shared: &[u8; 32],
    pq_shared: &[u8; 32],
    server_pub: &[u8; 32],
    client_pub: &[u8; 32],
    pq_ek: &[u8],
    pq_ct: &[u8],
    server_nonce: &[u8],
    code_digits: &str,
) -> (LockedKey32, LockedKey32, LockedKey32) {
    let mut salt_h = Sha512::new();
    salt_h.update(b"cryptbox-pq-pair-v4:");
    salt_h.update(server_pub);
    salt_h.update(client_pub);
    salt_h.update(pq_ek);
    salt_h.update(pq_ct);
    salt_h.update(server_nonce);
    let salt = salt_h.finalize();

    let mut ikm = Zeroizing::new(Vec::with_capacity(64));
    ikm.extend_from_slice(pq_shared);
    ikm.extend_from_slice(x25519_shared);

    let auth_info = format!("auth:{code_digits}");
    let aes_info = format!("aes:{code_digits}");
    let xc_info = format!("xchacha:{code_digits}");
    (
        pqcrypto::hkdf_sha512_expand32(&salt, ikm.as_slice(), auth_info.as_bytes()),
        pqcrypto::hkdf_sha512_expand32(&salt, ikm.as_slice(), aes_info.as_bytes()),
        pqcrypto::hkdf_sha512_expand32(&salt, ikm.as_slice(), xc_info.as_bytes()),
    )
}

/// Detects this machine's preferred LAN IPv4 address (no packets actually sent).
pub fn detect_lan_ip() -> String {
    if let Ok(sock) = UdpSocket::bind("0.0.0.0:0")
        && sock.connect("8.8.8.8:80").is_ok()
        && let Ok(addr) = sock.local_addr()
    {
        let ip = addr.ip();
        if !ip.is_unspecified() {
            return ip.to_string();
        }
    }
    "127.0.0.1".to_string()
}

/// Parses `cryptbox://pair?addr=IP:PORT&code=XXX-XXX` into `(addr, code)`.
pub fn parse_pairing_uri(input: &str) -> Option<(String, String)> {
    let trimmed = input.trim();
    let rest = trimmed.strip_prefix("cryptbox://pair?")?;
    let mut addr = None;
    let mut code = None;
    for pair in rest.split('&') {
        if let Some((k, v)) = pair.split_once('=') {
            match k {
                "addr" => addr = Some(v.to_string()),
                "code" => code = Some(v.to_string()),
                _ => {}
            }
        }
    }
    Some((addr?, code?))
}

/// Renders a QR code matrix (`(side_len, row_major_dark_modules)`).
pub fn render_qr_matrix(data: &str) -> Result<(usize, Vec<bool>)> {
    let code = QrCode::new(data.as_bytes()).context("failed to encode QR code")?;
    let width = code.width();
    let mut modules = Vec::with_capacity(width * width);
    for y in 0..width {
        for x in 0..width {
            modules.push(code[(x, y)] == qrcode::Color::Dark);
        }
    }
    Ok((width, modules))
}

/// Starts a forward-secret, single-use, time-limited LAN pairing server using ephemeral
/// X25519 key agreement + HMAC proof + AES-256-GCM. Passive sniffers cannot brute-force
/// the 6-digit code offline, and active guessing locks out after 3 failed attempts.
pub fn start_pairing_server(
    paths: AppPaths,
    bind_ip: Option<&str>,
    ttl_secs: u64,
) -> Result<PairingServerHandle> {
    let config = AppConfig::load(&paths)?;
    let payload_json = Zeroizing::new(
        serde_json::to_vec(&config).context("failed to serialize pairing payload")?,
    );

    let mut rng = rand::thread_rng();
    let d1: u32 = rng.gen_range(0..1000);
    let d2: u32 = rng.gen_range(0..1000);
    let code = format!("{d1:03}-{d2:03}");
    let digits = normalize_code(&code);

    let bind_host = bind_ip.unwrap_or("0.0.0.0");
    let listener = TcpListener::bind((bind_host, 0))
        .with_context(|| format!("failed to bind pairing server on {bind_host}"))?;
    listener.set_nonblocking(true)?;
    let port = listener.local_addr()?.port();
    let advertise_ip = match bind_ip {
        Some(ip) if ip != "0.0.0.0" => ip.to_string(),
        _ => detect_lan_ip(),
    };
    let addr = format!("{advertise_ip}:{port}");
    let qr_uri = format!("cryptbox://pair?addr={addr}&code={code}");
    let expires_at = Utc::now() + ChronoDuration::seconds(ttl_secs as i64);

    let cancel = Arc::new(AtomicBool::new(false));
    let redeemed = Arc::new(AtomicBool::new(false));
    let failed_attempts = Arc::new(std::sync::atomic::AtomicUsize::new(0));

    let cancel_t = cancel.clone();
    let redeemed_t = redeemed.clone();
    let failed_t = failed_attempts.clone();
    let deadline = Instant::now() + Duration::from_secs(ttl_secs);

    thread::spawn(move || {
        while Instant::now() < deadline
            && !cancel_t.load(Ordering::SeqCst)
            && !redeemed_t.load(Ordering::SeqCst)
            && failed_t.load(Ordering::SeqCst) < MAX_FAILED_ATTEMPTS
        {
            match listener.accept() {
                Ok((mut stream, _peer)) => {
                    let _ = stream.set_read_timeout(Some(Duration::from_secs(5)));
                    let _ = stream.set_write_timeout(Some(Duration::from_secs(5)));
                    let _ = stream.set_nonblocking(false);

                    // Round 1: ephemeral server X25519 + NIST FIPS 203 ML-KEM-1024 keypair + nonce
                    let s_priv = StaticSecret::random_from_rng(rand::thread_rng());
                    let s_pub = PublicKey::from(&s_priv);
                    let Ok((pq_ek, pq_dk)) = ml_kem_1024::KG::try_keygen() else {
                        continue;
                    };
                    let pq_ek_bytes = pq_ek.into_bytes();
                    let mut server_nonce = [0u8; 16];
                    rand::thread_rng().fill_bytes(&mut server_nonce);
                    let hello = format!(
                        "HELLO_PQ {} {} {}\n",
                        B64.encode(s_pub.as_bytes()),
                        B64.encode(pq_ek_bytes),
                        B64.encode(server_nonce)
                    );
                    if stream.write_all(hello.as_bytes()).is_err() || stream.flush().is_err() {
                        continue;
                    }

                    // Round 2: receive client ephemeral X25519 key + ML-KEM-1024 ciphertext + HMAC proof
                    let mut reader = BufReader::new(&stream);
                    let Ok(line) = crate::read_bounded_line(&mut reader, 64 * 1024) else {
                        let _ = stream.write_all(b"ERR request line too large\n");
                        continue;
                    };
                    let parts: Vec<&str> = line.split_whitespace().collect();
                    let (c_pub_bytes, pq_ct_vec, proof_bytes) =
                        if parts.len() == 4 && parts[0] == "AUTH_PQ" {
                            match (B64.decode(parts[1]), B64.decode(parts[2]), hex_decode(parts[3]))
                            {
                                (Ok(cp), Ok(ct), Some(pr))
                                    if cp.len() == 32 && ct.len() == ml_kem_1024::CT_LEN =>
                                {
                                    let mut arr = [0u8; 32];
                                    arr.copy_from_slice(&cp);
                                    (arr, ct, pr)
                                }
                                _ => {
                                    failed_t.fetch_add(1, Ordering::SeqCst);
                                    let _ = stream.write_all(b"ERR malformed pq auth\n");
                                    continue;
                                }
                            }
                        } else if parts.first() == Some(&"AUTH") {
                            failed_t.fetch_add(1, Ordering::SeqCst);
                            let _ = stream.write_all(
                                b"ERR classical downgrade blocked - ML-KEM-1024 AUTH_PQ required\n",
                            );
                            let _ = stream.flush();
                            continue;
                        } else {
                            let fails = failed_t.fetch_add(1, Ordering::SeqCst) + 1;
                            let msg = if fails >= MAX_FAILED_ATTEMPTS {
                                "ERR locked out after 3 failed attempts\n"
                            } else {
                                "ERR invalid pairing code\n"
                            };
                            let _ = stream.write_all(msg.as_bytes());
                            let _ = stream.flush();
                            continue;
                        };

                    let c_pub = PublicKey::from(c_pub_bytes);
                    let x_shared = Zeroizing::new(*s_priv.diffie_hellman(&c_pub).as_bytes());
                    let mut ct_arr = [0u8; ml_kem_1024::CT_LEN];
                    ct_arr.copy_from_slice(&pq_ct_vec);
                    let Ok(ct) = ml_kem_1024::CipherText::try_from_bytes(ct_arr) else {
                        failed_t.fetch_add(1, Ordering::SeqCst);
                        let _ = stream.write_all(b"ERR invalid pq ciphertext\n");
                        continue;
                    };
                    let Ok(ss) = pq_dk.try_decaps(&ct) else {
                        failed_t.fetch_add(1, Ordering::SeqCst);
                        let _ = stream.write_all(b"ERR pq decaps failed\n");
                        continue;
                    };
                    let pq_shared = Zeroizing::new(ss.into_bytes());
                    let (auth_key, aes_key, xc_key) = derive_pairing_keys_pq(
                        &x_shared,
                        &pq_shared,
                        s_pub.as_bytes(),
                        c_pub.as_bytes(),
                        &pq_ek_bytes,
                        &pq_ct_vec,
                        &server_nonce,
                        &digits,
                    );

                    let Ok(mut mac) = <HmacSha512 as Mac>::new_from_slice(auth_key.as_bytes()) else {
                        continue;
                    };
                    mac.update(b"client-proof-v4");
                    if mac.verify_slice(&proof_bytes).is_ok() {
                        if let Ok(dct) = pqcrypto::dual_encrypt(
                            aes_key.as_bytes(),
                            xc_key.as_bytes(),
                            b"cryptbox-pq-pair-v4",
                            payload_json.as_slice(),
                        ) {
                            let out = format!(
                                "OK_PQ2 {} {} {}\n",
                                B64.encode(dct.aes_nonce),
                                B64.encode(dct.xchacha_nonce),
                                B64.encode(dct.ciphertext)
                            );
                            if stream.write_all(out.as_bytes()).is_ok() && stream.flush().is_ok() {
                                redeemed_t.store(true, Ordering::SeqCst);
                                break;
                            }
                        }
                    } else {
                        let fails = failed_t.fetch_add(1, Ordering::SeqCst) + 1;
                        let msg = if fails >= MAX_FAILED_ATTEMPTS {
                            "ERR locked out after 3 failed attempts\n"
                        } else {
                            "ERR invalid pairing code\n"
                        };
                        let _ = stream.write_all(msg.as_bytes());
                        let _ = stream.flush();
                    }
                }
                Err(ref e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                    thread::sleep(Duration::from_millis(120));
                }
                Err(_) => break,
            }
        }
    });

    Ok(PairingServerHandle {
        info: PairingSessionInfo {
            addr,
            code,
            qr_uri,
            expires_at,
        },
        cancel,
        redeemed,
        failed_attempts,
    })
}

/// Connects to a peer pairing server, runs the forward-secret ephemeral X25519 handshake,
/// decrypts the profile, resets stale bisync listings, and saves config locally.
pub fn receive_pairing(
    addr_or_uri: &str,
    code: &str,
    paths: &AppPaths,
    override_sync_dir: Option<PathBuf>,
) -> Result<AppConfig> {
    let (addr, resolved_code) = if let Some((a, c)) = parse_pairing_uri(addr_or_uri) {
        (a, c)
    } else {
        (addr_or_uri.trim().to_string(), code.trim().to_string())
    };
    let digits = normalize_code(&resolved_code);
    if digits.len() != 6 {
        bail!("pairing code must contain 6 digits (e.g. 742-918)");
    }

    let sock_addr: std::net::SocketAddr = addr
        .parse()
        .with_context(|| format!("invalid pairing address '{addr}' (expected IP:PORT)"))?;
    let mut stream = TcpStream::connect_timeout(&sock_addr, Duration::from_secs(5))
        .with_context(|| format!("could not connect to pairing host {sock_addr}"))?;
    stream.set_read_timeout(Some(Duration::from_secs(10)))?;
    stream.set_write_timeout(Some(Duration::from_secs(5)))?;

    let mut reader = BufReader::new(stream.try_clone()?);
    let hello = crate::read_bounded_line(&mut reader, 64 * 1024)
        .context("failed to read pairing handshake")?;
    let hparts: Vec<&str> = hello.split_whitespace().collect();
    let (s_pub_arr, pq_ek_bytes, server_nonce) = if hparts.len() == 4 && hparts[0] == "HELLO_PQ" {
        let s_pub_vec = B64.decode(hparts[1]).context("invalid host public key")?;
        if s_pub_vec.len() != 32 {
            bail!("invalid host public key length");
        }
        let mut s_pub_arr = [0u8; 32];
        s_pub_arr.copy_from_slice(&s_pub_vec);
        let pq_ek_vec = B64.decode(hparts[2]).context("invalid host ML-KEM key")?;
        if pq_ek_vec.len() != ml_kem_1024::EK_LEN {
            bail!("invalid host ML-KEM-1024 key length");
        }
        let server_nonce = B64.decode(hparts[3]).context("invalid host nonce")?;
        (s_pub_arr, pq_ek_vec, server_nonce)
    } else if hparts.first() == Some(&"HELLO") {
        bail!("pairing host attempted classical downgrade (ML-KEM-1024 HELLO_PQ required)");
    } else {
        bail!("unexpected pairing handshake from host (expected HELLO_PQ)");
    };
    let s_pub = PublicKey::from(s_pub_arr);

    let c_priv = StaticSecret::random_from_rng(rand::thread_rng());
    let c_pub = PublicKey::from(&c_priv);
    let x_shared = Zeroizing::new(*c_priv.diffie_hellman(&s_pub).as_bytes());

    let mut ek_arr = [0u8; ml_kem_1024::EK_LEN];
    ek_arr.copy_from_slice(&pq_ek_bytes);
    let ek = ml_kem_1024::EncapsKey::try_from_bytes(ek_arr)
        .map_err(|e| anyhow::anyhow!("invalid ML-KEM-1024 encaps key: {e}"))?;
    let (pq_ss_obj, pq_ct) = ek
        .try_encaps()
        .map_err(|e| anyhow::anyhow!("ML-KEM-1024 encapsulation failed: {e}"))?;
    let pq_ss = Zeroizing::new(pq_ss_obj.into_bytes());
    let pq_ct_bytes = pq_ct.into_bytes();
    let (auth_key, aes_key, xc_key) = derive_pairing_keys_pq(
        &x_shared,
        &pq_ss,
        s_pub.as_bytes(),
        c_pub.as_bytes(),
        &pq_ek_bytes,
        &pq_ct_bytes,
        &server_nonce,
        &digits,
    );
    let mut mac = <HmacSha512 as Mac>::new_from_slice(auth_key.as_bytes()).expect("HMAC key valid");
    mac.update(b"client-proof-v4");
    let proof_hex = hex_encode(&mac.finalize().into_bytes());
    writeln!(
        stream,
        "AUTH_PQ {} {} {}",
        B64.encode(c_pub.as_bytes()),
        B64.encode(pq_ct_bytes),
        proof_hex
    )?;
    stream.flush()?;

    let resp = crate::read_bounded_line(&mut reader, 4 * 1024 * 1024)
        .context("failed to read pairing response")?;
    let trimmed = resp.trim();
    if let Some(rest) = trimmed.strip_prefix("OK_PQ2 ") {
        let mut oparts = rest.split_whitespace();
        let (Some(aes_n_b64), Some(xc_n_b64), Some(ct_b64)) =
            (oparts.next(), oparts.next(), oparts.next())
        else {
            bail!("malformed dual-cipher pairing payload");
        };
        let aes_nonce = B64.decode(aes_n_b64).context("invalid AES nonce")?;
        let xc_nonce = B64.decode(xc_n_b64).context("invalid XChaCha nonce")?;
        let ct = B64.decode(ct_b64).context("invalid payload ciphertext")?;
        let pt = pqcrypto::dual_decrypt(
            aes_key.as_bytes(),
            xc_key.as_bytes(),
            &aes_nonce,
            &xc_nonce,
            b"cryptbox-pq-pair-v4",
            &ct,
        )
        .map_err(|_| anyhow::anyhow!("pairing dual-cipher decryption failed"))?;
        let mut cfg: AppConfig =
            serde_json::from_slice(pt.as_slice()).context("invalid paired config payload")?;
        if let Some(dir) = override_sync_dir {
            cfg.sync_dir = dir;
        }
        paths.ensure_dirs()?;
        let _ = crate::sync::reset_bisync_state(paths);
        let notices = cfg.sanitize_for_imported_device();
        for note in notices {
            crate::sync::append_log(paths, &format!("Pairing sanitized config: {note}"));
        }
        fs::create_dir_all(&cfg.sync_dir)?;
        cfg.save(paths)?;
        rclone::write_rclone_config(paths, &cfg)?;
        Ok(cfg)
    } else if let Some(err) = trimmed.strip_prefix("ERR ") {
        bail!("pairing rejected: {err}");
    } else {
        bail!("unexpected pairing response from host");
    }
}

/// Uploads an Argon2id + AES-256-GCM encrypted `.cryptbox-profile.enc` backup into the
/// first enabled cloud account so new devices can bootstrap from just 1 primary account.
pub fn push_cloud_profile(
    paths: &AppPaths,
    config: &AppConfig,
    passphrase: &str,
) -> Result<String> {
    let first = config
        .enabled_accounts()
        .into_iter()
        .next()
        .context("add at least one enabled cloud account first")?;
    paths.ensure_dirs()?;
    let tmp_bundle = paths
        .tmp_dir()
        .join(format!("cloud-bootstrap-{}.cryptbox", crate::random_hex(6)));
    let _bundle_guard = crate::TempFileGuard::new(tmp_bundle.clone());
    bundle::export_bundle(paths, passphrase, &tmp_bundle)?;

    let remote_dest = format!(
        "{}/.cryptbox-profile.enc",
        first.upstream_spec().trim_end_matches('/')
    );
    let mut cmd = rclone::rclone_command(Some(paths));
    cmd.args(["copyto", "--ask-password=false", "--config"])
        .arg(paths.rclone_conf())
        .arg(&tmp_bundle)
        .arg(&remote_dest);
    let out = cmd.output().context("failed to run `rclone copyto`")?;
    if !out.status.success() {
        bail!(
            "cloud profile backup failed: {}",
            String::from_utf8_lossy(&out.stderr).trim()
        );
    }
    Ok(remote_dest)
}

/// Downloads and decrypts `.cryptbox-profile.enc` from a single primary remote into `paths`.
/// Strictly validates all options before writing the temporary bootstrap `rclone.conf` (#21).
pub fn pull_cloud_profile(
    paths: &AppPaths,
    rclone_type: &str,
    opts: BTreeMap<String, String>,
    remote_subdir: &str,
    passphrase: &str,
    override_sync_dir: Option<PathBuf>,
) -> Result<AppConfig> {
    let acc = CloudAccount {
        name: "bootstrap".to_string(),
        provider: if rclone_type == "local" {
            AccountProvider::Local
        } else {
            AccountProvider::Generic(rclone_type.to_string())
        },
        enabled: true,
        remote_subdir: remote_subdir.to_string(),
        options: opts,
    };
    crate::config::validate_account(&acc)?;

    paths.ensure_dirs()?;
    let rand_tag = crate::random_hex(6);
    let tmp_conf = paths
        .tmp_dir()
        .join(format!("bootstrap-{rand_tag}.conf"));
    let tmp_bundle = paths
        .tmp_dir()
        .join(format!("bootstrap-{rand_tag}.cryptbox"));
    let _conf_guard = crate::TempFileGuard::new(tmp_conf.clone());
    let _bundle_guard = crate::TempFileGuard::new(tmp_bundle.clone());

    let mut tmp_acc_conf = zeroize::Zeroizing::new(String::from("[bootstrap]\n"));
    tmp_acc_conf.push_str(&format!("type = {}\n", acc.provider.rclone_type()));
    for (k, v) in &acc.options {
        tmp_acc_conf.push_str(&format!("{k} = {v}\n"));
    }
    crate::write_private_atomic(&tmp_conf, tmp_acc_conf.as_bytes())?;

    let remote_src = format!(
        "{}/.cryptbox-profile.enc",
        acc.upstream_spec().trim_end_matches('/')
    );

    let mut cmd = rclone::rclone_command(Some(paths));
    cmd.args(["copyto", "--ask-password=false", "--config"])
        .arg(&tmp_conf)
        .arg(&remote_src)
        .arg(&tmp_bundle);
    let out = cmd.output().context("failed to run `rclone copyto`")?;
    drop(_conf_guard);
    if !out.status.success() {
        bail!(
            "cloud profile download failed: {}",
            String::from_utf8_lossy(&out.stderr).trim()
        );
    }

    bundle::import_bundle(&tmp_bundle, passphrase, paths, override_sync_dir)
}
