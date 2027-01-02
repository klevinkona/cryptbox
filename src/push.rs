use crate::config::AppConfig;
use anyhow::{Context, Result};
use chrono::Utc;
use hmac::{Hmac, Mac};
use serde::{Deserialize, Serialize};
use sha2::Sha256;
use std::collections::{HashMap, HashSet};
use std::io::Write;
use std::net::UdpSocket;
use std::process::{Command, Stdio};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::thread::{self, JoinHandle};
use std::time::Duration;

type HmacSha256 = Hmac<Sha256>;

const MAX_CLOCK_SKEW_SECS: i64 = 30;
const MAX_NONCE_CACHE: usize = 512;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PushPacket {
    pub v: u8,
    pub vault_id: String,
    pub sender_id: String,
    pub ts_unix: i64,
    pub nonce: String,
    pub hmac_hex: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub lan_sync_port: Option<u16>,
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

/// Derives domain-separated `(vault_id, hmac_key, relay_topic)` from canonical revealed
/// vault credentials using RFC 5869 `HKDF-SHA512`. Zero raw passwords or filenames ever
/// leave the device in push notifications.
pub fn derive_push_keys(config: &AppConfig) -> (String, [u8; 32], String) {
    let ikm = crate::pqcrypto::canonical_vault_ikm(None, config);
    let vid_k = crate::pqcrypto::hkdf_sha512_expand32(
        b"cryptbox-push-v2",
        ikm.as_slice(),
        b"vault-id",
    );
    let vault_id = hex_encode(&vid_k.as_bytes()[..8]);

    let hmac_k = crate::pqcrypto::hkdf_sha512_expand32(
        b"cryptbox-push-v2",
        ikm.as_slice(),
        b"hmac-key",
    );
    let hmac_key = *hmac_k.as_bytes();

    let topic_k = crate::pqcrypto::hkdf_sha512_expand32(
        b"cryptbox-push-v2",
        ikm.as_slice(),
        b"relay-topic",
    );
    let relay_topic = format!("cb-{}", hex_encode(&topic_k.as_bytes()[..12]));

    (vault_id, hmac_key, relay_topic)
}

fn packet_signing_message(pkt: &PushPacket) -> String {
    let base = format!(
        "v={}|vid={}|sid={}|ts={}|n={}",
        pkt.v, pkt.vault_id, pkt.sender_id, pkt.ts_unix, pkt.nonce
    );
    match pkt.lan_sync_port {
        Some(port) => format!("{base}|sp={port}"),
        None => base,
    }
}

pub fn sign_packet(vault_id: &str, hmac_key: &[u8; 32], sender_id: &str) -> PushPacket {
    sign_packet_at(vault_id, hmac_key, sender_id, Utc::now().timestamp())
}

pub fn sign_packet_with_sync_port(
    vault_id: &str,
    hmac_key: &[u8; 32],
    sender_id: &str,
    lan_sync_port: Option<u16>,
) -> PushPacket {
    sign_packet_at_with_port(
        vault_id,
        hmac_key,
        sender_id,
        Utc::now().timestamp(),
        lan_sync_port,
    )
}

pub fn sign_packet_at(
    vault_id: &str,
    hmac_key: &[u8; 32],
    sender_id: &str,
    ts_unix: i64,
) -> PushPacket {
    sign_packet_at_with_port(vault_id, hmac_key, sender_id, ts_unix, None)
}

pub fn sign_packet_at_with_port(
    vault_id: &str,
    hmac_key: &[u8; 32],
    sender_id: &str,
    ts_unix: i64,
    lan_sync_port: Option<u16>,
) -> PushPacket {
    let mut pkt = PushPacket {
        v: 1,
        vault_id: vault_id.to_string(),
        sender_id: sender_id.to_string(),
        ts_unix,
        nonce: crate::random_hex(8),
        hmac_hex: String::new(),
        lan_sync_port,
    };
    let msg = packet_signing_message(&pkt);
    let mut mac = HmacSha256::new_from_slice(hmac_key).expect("HMAC key length valid");
    mac.update(msg.as_bytes());
    pkt.hmac_hex = hex_encode(&mac.finalize().into_bytes());
    pkt
}

/// Verifies an incoming push packet: version, vault_id, non-self sender, clock skew,
/// nonce freshness (anti-replay), and constant-time HMAC-SHA256 signature.
pub fn verify_packet(
    pkt: &PushPacket,
    expected_vault_id: &str,
    hmac_key: &[u8; 32],
    self_sender_id: &str,
    seen_nonces: &mut HashSet<String>,
) -> bool {
    if pkt.v != 1
        || pkt.vault_id != expected_vault_id
        || pkt.sender_id == self_sender_id
        || pkt.nonce.is_empty()
    {
        return false;
    }
    let now = Utc::now().timestamp();
    if (now - pkt.ts_unix).abs() > MAX_CLOCK_SKEW_SECS {
        return false;
    }
    if seen_nonces.contains(&pkt.nonce) {
        return false;
    }
    let Some(sig_bytes) = hex_decode(&pkt.hmac_hex) else {
        return false;
    };
    let msg = packet_signing_message(pkt);
    let Ok(mut mac) = HmacSha256::new_from_slice(hmac_key) else {
        return false;
    };
    mac.update(msg.as_bytes());
    if mac.verify_slice(&sig_bytes).is_err() {
        return false;
    }
    if seen_nonces.len() >= MAX_NONCE_CACHE {
        seen_nonces.clear();
    }
    seen_nonces.insert(pkt.nonce.clone());
    true
}

fn verify_packet_with_timestamps(
    pkt: &PushPacket,
    expected_vault_id: &str,
    hmac_key: &[u8; 32],
    self_sender_id: &str,
    seen_nonces: &mut HashMap<String, i64>,
) -> bool {
    if pkt.v != 1
        || pkt.vault_id != expected_vault_id
        || pkt.sender_id == self_sender_id
        || pkt.nonce.is_empty()
    {
        return false;
    }
    let now = Utc::now().timestamp();
    if (now - pkt.ts_unix).abs() > MAX_CLOCK_SKEW_SECS {
        return false;
    }
    seen_nonces.retain(|_, ts| (now - *ts).abs() <= MAX_CLOCK_SKEW_SECS);
    if seen_nonces.contains_key(&pkt.nonce) {
        return false;
    }
    let Some(sig_bytes) = hex_decode(&pkt.hmac_hex) else {
        return false;
    };
    let msg = packet_signing_message(pkt);
    let Ok(mut mac) = HmacSha256::new_from_slice(hmac_key) else {
        return false;
    };
    mac.update(msg.as_bytes());
    if mac.verify_slice(&sig_bytes).is_err() {
        return false;
    }
    if seen_nonces.len() >= MAX_NONCE_CACHE
        && let Some(oldest_key) = seen_nonces
            .iter()
            .min_by_key(|(_, ts)| **ts)
            .map(|(k, _)| k.clone())
    {
        seen_nonces.remove(&oldest_key);
    }
    seen_nonces.insert(pkt.nonce.clone(), pkt.ts_unix);
    true
}

/// Broadcasts an HMAC-authenticated UDP push ping on the LAN (or to a specific `host:port`).
pub fn broadcast_lan_ping(
    config: &AppConfig,
    sender_id: &str,
    target_addr: Option<&str>,
) -> Result<()> {
    let (vault_id, hmac_key, _) = derive_push_keys(config);
    let sync_port = if config.lan_sync_enabled {
        Some(config.lan_sync_port)
    } else {
        None
    };
    let pkt = sign_packet_with_sync_port(&vault_id, &hmac_key, sender_id, sync_port);
    let payload = serde_json::to_vec(&pkt)?;

    let socket = UdpSocket::bind("0.0.0.0:0").context("failed to bind UDP socket for LAN push")?;
    socket.set_broadcast(true)?;
    let default_target = format!("255.255.255.255:{}", config.lan_push_port);
    let dest = target_addr.unwrap_or(&default_target);
    socket
        .send_to(&payload, dest)
        .with_context(|| format!("failed to send LAN push ping to {dest}"))?;
    Ok(())
}

/// Starts a background UDP listener on `0.0.0.0:<port>` that invokes `on_push(src_addr, packet)` on valid pings.
pub fn start_lan_listener_with_peer(
    port: u16,
    config: AppConfig,
    sender_id: String,
    stop: Arc<AtomicBool>,
    on_push: impl Fn(std::net::SocketAddr, PushPacket) + Send + 'static,
) -> Result<JoinHandle<()>> {
    let socket = UdpSocket::bind(("0.0.0.0", port))
        .with_context(|| format!("failed to bind LAN push listener on port {port}"))?;
    socket.set_read_timeout(Some(Duration::from_millis(400)))?;
    let (vault_id, hmac_key, _) = derive_push_keys(&config);

    Ok(thread::spawn(move || {
        let mut buf = [0u8; 2048];
        let mut seen = HashMap::new();
        while !stop.load(Ordering::SeqCst) {
            if let Ok((n, src)) = socket.recv_from(&mut buf)
                && let Ok(pkt) = serde_json::from_slice::<PushPacket>(&buf[..n])
                && verify_packet_with_timestamps(&pkt, &vault_id, &hmac_key, &sender_id, &mut seen)
            {
                on_push(src, pkt);
            }
        }
    }))
}

/// Starts a background UDP listener on `0.0.0.0:<port>` that invokes `on_push` on valid pings.
pub fn start_lan_listener(
    port: u16,
    config: AppConfig,
    sender_id: String,
    stop: Arc<AtomicBool>,
    on_push: impl Fn() + Send + 'static,
) -> Result<JoinHandle<()>> {
    start_lan_listener_with_peer(port, config, sender_id, stop, move |_, _| on_push())
}

fn validate_relay_base_url(raw: &str) -> Result<String> {
    let base = raw.trim().trim_end_matches('/').to_string();
    if !(base.starts_with("https://") || base.starts_with("http://")) {
        anyhow::bail!("push_relay_url must start with https:// or http://");
    }
    if base.chars().any(|c| c.is_whitespace() || c.is_control()) {
        anyhow::bail!("push_relay_url must not contain whitespace or control characters");
    }
    Ok(base)
}

/// Publishes an opaque signed push notification (zero filenames/content) to a configured relay
/// (e.g. `https://ntfy.sh` or a self-hosted endpoint).
pub fn publish_relay_ping(config: &AppConfig, sender_id: &str) -> Result<()> {
    if config.push_relay_url.trim().is_empty() {
        return Ok(());
    }
    let base = validate_relay_base_url(&config.push_relay_url)?;
    let (vault_id, hmac_key, topic) = derive_push_keys(config);
    let pkt = sign_packet(&vault_id, &hmac_key, sender_id);
    let payload = serde_json::to_vec(&pkt)?;
    let url = format!("{base}/{topic}");

    let mut child = Command::new("curl")
        .args(["-fsS", "-m", "5", "-X", "POST", "--data-binary", "@-", "--", &url])
        .stdin(Stdio::piped())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .context("failed to execute curl for push relay")?;
    if let Some(mut stdin) = child.stdin.take() {
        stdin.write_all(&payload)?;
    }
    let status = child.wait()?;
    if !status.success() {
        anyhow::bail!("push relay returned error status: {status}");
    }
    Ok(())
}

/// Parses an incoming NDJSON/SSE relay line (either a raw `PushPacket` JSON line or an
/// `ntfy.sh` envelope `{"event":"message","message":"<PushPacket JSON>"}`).
pub fn parse_relay_line(line: &str) -> Option<PushPacket> {
    let trimmed = line.trim();
    if trimmed.is_empty() {
        return None;
    }
    let json_str = trimmed.strip_prefix("data:").map(str::trim).unwrap_or(trimmed);
    if let Ok(pkt) = serde_json::from_str::<PushPacket>(json_str) {
        return Some(pkt);
    }
    if let Ok(val) = serde_json::from_str::<serde_json::Value>(json_str)
        && val.get("event").and_then(|e| e.as_str()) == Some("message")
        && let Some(msg) = val.get("message").and_then(|m| m.as_str())
        && let Ok(pkt) = serde_json::from_str::<PushPacket>(msg.trim())
    {
        return Some(pkt);
    }
    None
}

/// Starts a background streaming subscriber on `<push_relay_url>/<relay_topic>/json`
/// (`ntfy.sh`-compatible NDJSON stream). Verifies HMAC, non-self sender, clock skew,
/// and nonce freshness before calling `on_push` (#23).
pub fn start_relay_listener(
    config: AppConfig,
    sender_id: String,
    stop: Arc<AtomicBool>,
    on_push: impl Fn() + Send + 'static,
) -> Result<JoinHandle<()>> {
    use std::io::{BufRead, BufReader};
    use std::process::Child;
    use std::sync::Mutex;

    if config.push_relay_url.trim().is_empty() {
        anyhow::bail!("push_relay_url is empty");
    }
    let base = validate_relay_base_url(&config.push_relay_url)?;
    let (vault_id, hmac_key, topic) = derive_push_keys(&config);
    let url = format!("{base}/{topic}/json");

    Ok(thread::spawn(move || {
        let mut seen = HashMap::new();
        let mut backoff_secs = 2u64;
        while !stop.load(Ordering::SeqCst) {
            let mut cmd = Command::new("curl");
            cmd.args(["-fsSN", "--no-buffer", "--max-time", "25", "--", &url])
                .stdout(Stdio::piped())
                .stderr(Stdio::null());
            #[cfg(target_os = "windows")]
            {
                use std::os::windows::process::CommandExt;
                const CREATE_NO_WINDOW: u32 = 0x0800_0000;
                cmd.creation_flags(CREATE_NO_WINDOW);
            }
            let Ok(mut child) = cmd.spawn() else {
                thread::sleep(Duration::from_secs(backoff_secs));
                backoff_secs = (backoff_secs * 2).min(15);
                continue;
            };
            let Some(stdout) = child.stdout.take() else {
                let _ = child.kill();
                let _ = child.wait();
                continue;
            };

            let child_slot: Arc<Mutex<Option<Child>>> = Arc::new(Mutex::new(Some(child)));
            let killer_slot = child_slot.clone();
            let stop_watch = stop.clone();
            let done_reading = Arc::new(AtomicBool::new(false));
            let done_watch = done_reading.clone();
            let killer = thread::spawn(move || {
                while !done_watch.load(Ordering::SeqCst) {
                    if stop_watch.load(Ordering::SeqCst) {
                        if let Ok(mut guard) = killer_slot.lock()
                            && let Some(c) = guard.as_mut()
                        {
                            let _ = c.kill();
                        }
                        break;
                    }
                    thread::sleep(Duration::from_millis(100));
                }
            });

            let reader = BufReader::new(stdout);
            for line in reader.lines().map_while(Result::ok) {
                if stop.load(Ordering::SeqCst) {
                    break;
                }
                if let Some(pkt) = parse_relay_line(&line)
                    && verify_packet_with_timestamps(&pkt, &vault_id, &hmac_key, &sender_id, &mut seen)
                {
                    backoff_secs = 2;
                    on_push();
                }
            }

            done_reading.store(true, Ordering::SeqCst);
            let _ = killer.join();
            if let Ok(mut guard) = child_slot.lock()
                && let Some(mut c) = guard.take()
            {
                let _ = c.wait();
            }

            if !stop.load(Ordering::SeqCst) {
                for _ in 0..(backoff_secs * 10) {
                    if stop.load(Ordering::SeqCst) {
                        break;
                    }
                    thread::sleep(Duration::from_millis(100));
                }
                backoff_secs = (backoff_secs * 2).min(15);
            }
        }
    }))
}

const MAX_RELAY_TOPICS: usize = 512;
const MAX_SUBS_PER_TOPIC: usize = 64;
const MAX_RELAY_BODY_BYTES: usize = 2048;
const RELAY_CLOCK_SKEW_SECS: i64 = 60;
const MAX_CONCURRENT_RELAY_CONNS: usize = 256;
const MAX_RELAY_HEADER_SECS: u64 = 5;
static NEXT_RELAY_SUB_ID: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(1);

type RelayTopicMap = HashMap<String, Vec<(u64, std::sync::mpsc::SyncSender<String>)>>;

struct RelayConnSlot(Arc<std::sync::atomic::AtomicUsize>);
impl Drop for RelayConnSlot {
    fn drop(&mut self) {
        self.0.fetch_sub(1, Ordering::SeqCst);
    }
}

struct RelaySubGuard {
    topics: Arc<std::sync::Mutex<RelayTopicMap>>,
    topic: String,
    sub_id: u64,
}
impl Drop for RelaySubGuard {
    fn drop(&mut self) {
        if let Ok(mut map) = self.topics.lock()
            && let Some(subs) = map.get_mut(&self.topic)
        {
            subs.retain(|(id, _)| *id != self.sub_id);
            if subs.is_empty() {
                map.remove(&self.topic);
            }
        }
    }
}

/// Validates an opaque HKDF-derived relay topic ID (6..=64 ASCII alphanumeric or `-` chars).
pub fn is_valid_relay_topic(topic: &str) -> bool {
    let len = topic.len();
    (6..=64).contains(&len) && topic.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-')
}

/// Handle to a running built-in zero-knowledge WAN Push Relay server.
pub struct RelayServerHandle {
    pub addr: std::net::SocketAddr,
    stop: Arc<AtomicBool>,
    join: Option<JoinHandle<()>>,
}

impl RelayServerHandle {
    pub fn stop(&mut self) {
        self.stop.store(true, Ordering::SeqCst);
        let wake_addr = if self.addr.ip().is_unspecified() {
            std::net::SocketAddr::from(([127, 0, 0, 1], self.addr.port()))
        } else {
            self.addr
        };
        let _ = std::net::TcpStream::connect_timeout(&wake_addr, Duration::from_millis(150));
        if let Some(j) = self.join.take() {
            let _ = j.join();
        }
    }
}

impl Drop for RelayServerHandle {
    fn drop(&mut self) {
        self.stop();
    }
}

fn write_http_json(stream: &mut std::net::TcpStream, status: &str, body: &str) {
    let resp = format!(
        "HTTP/1.1 {status}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
        body.len()
    );
    let _ = stream.write_all(resp.as_bytes());
    let _ = stream.flush();
    let _ = stream.shutdown(std::net::Shutdown::Write);
}

fn handle_relay_conn(
    mut stream: std::net::TcpStream,
    topics: Arc<std::sync::Mutex<RelayTopicMap>>,
    stop: Arc<AtomicBool>,
) {
    use std::io::Read;

    let _ = stream.set_read_timeout(Some(Duration::from_secs(5)));
    let _ = stream.set_write_timeout(Some(Duration::from_secs(5)));

    // Read HTTP request header up to `\r\n\r\n` (cap 8 KiB, bounded total header time).
    let header_deadline = std::time::Instant::now() + Duration::from_secs(MAX_RELAY_HEADER_SECS);
    let mut header_buf = Vec::with_capacity(512);
    let mut byte = [0u8; 1];
    let header_end = loop {
        if std::time::Instant::now() > header_deadline {
            write_http_json(&mut stream, "408 Request Timeout", "{\"ok\":false}\n");
            return;
        }
        if header_buf.len() >= 8192 {
            write_http_json(&mut stream, "431 Request Header Fields Too Large", "{\"ok\":false}\n");
            return;
        }
        match stream.read(&mut byte) {
            Ok(0) => return,
            Ok(_) => {
                header_buf.push(byte[0]);
                if header_buf.ends_with(b"\r\n\r\n") {
                    break header_buf.len();
                }
            }
            Err(_) => return,
        }
    };

    let Ok(header_str) = std::str::from_utf8(&header_buf[..header_end]) else {
        write_http_json(&mut stream, "400 Bad Request", "{\"ok\":false}\n");
        return;
    };
    let mut lines = header_str.split("\r\n");
    let Some(req_line) = lines.next() else {
        return;
    };
    let mut parts = req_line.split_whitespace();
    let (Some(method), Some(raw_path)) = (parts.next(), parts.next()) else {
        write_http_json(&mut stream, "400 Bad Request", "{\"ok\":false}\n");
        return;
    };
    let path = raw_path.split('?').next().unwrap_or(raw_path);

    let mut content_length: usize = 0;
    for hdr in lines {
        if let Some((k, v)) = hdr.split_once(':')
            && k.trim().eq_ignore_ascii_case("content-length")
            && let Ok(n) = v.trim().parse::<usize>()
        {
            content_length = n;
        }
    }

    if method == "GET" && path == "/health" {
        let count = topics.lock().map(|m| m.len()).unwrap_or(0);
        let body = format!("{{\"ok\":true,\"service\":\"cryptbox-relay\",\"topics\":{count}}}\n");
        write_http_json(&mut stream, "200 OK", &body);
        return;
    }

    if method == "POST" {
        let topic = path.trim_matches('/');
        if !is_valid_relay_topic(topic) {
            write_http_json(
                &mut stream,
                "400 Bad Request",
                "{\"ok\":false,\"error\":\"invalid topic\"}\n",
            );
            return;
        }
        if content_length == 0 || content_length > MAX_RELAY_BODY_BYTES {
            let status = if content_length > MAX_RELAY_BODY_BYTES {
                "413 Payload Too Large"
            } else {
                "400 Bad Request"
            };
            write_http_json(&mut stream, status, "{\"ok\":false,\"error\":\"invalid body size\"}\n");
            return;
        }
        let mut body = vec![0u8; content_length];
        if stream.read_exact(&mut body).is_err() {
            write_http_json(&mut stream, "400 Bad Request", "{\"ok\":false}\n");
            return;
        }
        let Ok(pkt) = serde_json::from_slice::<PushPacket>(&body) else {
            write_http_json(
                &mut stream,
                "400 Bad Request",
                "{\"ok\":false,\"error\":\"invalid packet\"}\n",
            );
            return;
        };
        let now = Utc::now().timestamp();
        if pkt.v != 1
            || pkt.vault_id.is_empty()
            || pkt.hmac_hex.is_empty()
            || (now - pkt.ts_unix).abs() > RELAY_CLOCK_SKEW_SECS
        {
            write_http_json(
                &mut stream,
                "400 Bad Request",
                "{\"ok\":false,\"error\":\"stale or malformed packet\"}\n",
            );
            return;
        }
        let Ok(compact) = serde_json::to_string(&pkt) else {
            write_http_json(&mut stream, "500 Internal Server Error", "{\"ok\":false}\n");
            return;
        };

        let mut delivered = 0usize;
        if let Ok(mut map) = topics.lock()
            && let Some(subs) = map.get_mut(topic)
        {
            subs.retain(|(_, tx)| match tx.try_send(compact.clone()) {
                Ok(()) => {
                    delivered += 1;
                    true
                }
                Err(std::sync::mpsc::TrySendError::Full(_)) => true,
                Err(std::sync::mpsc::TrySendError::Disconnected(_)) => false,
            });
            if subs.is_empty() {
                map.remove(topic);
            }
        }
        let resp = format!("{{\"ok\":true,\"delivered\":{delivered}}}\n");
        write_http_json(&mut stream, "200 OK", &resp);
        return;
    }

    if method == "GET"
        && let Some((topic, is_sse)) = path
            .strip_prefix('/')
            .and_then(|rest| {
                rest.strip_suffix("/json")
                    .map(|t| (t, false))
                    .or_else(|| rest.strip_suffix("/sse").map(|t| (t, true)))
            })
        && is_valid_relay_topic(topic)
    {
        let (tx, rx) = std::sync::mpsc::sync_channel::<String>(32);
        let sub_id = NEXT_RELAY_SUB_ID.fetch_add(1, Ordering::Relaxed);
        {
            let Ok(mut map) = topics.lock() else {
                write_http_json(&mut stream, "500 Internal Server Error", "{\"ok\":false}\n");
                return;
            };
            if !map.contains_key(topic) && map.len() >= MAX_RELAY_TOPICS {
                write_http_json(
                    &mut stream,
                    "503 Service Unavailable",
                    "{\"ok\":false,\"error\":\"topic limit reached\"}\n",
                );
                return;
            }
            let subs = map.entry(topic.to_string()).or_default();
            if subs.len() >= MAX_SUBS_PER_TOPIC {
                write_http_json(
                    &mut stream,
                    "503 Service Unavailable",
                    "{\"ok\":false,\"error\":\"subscriber limit reached\"}\n",
                );
                return;
            }
            subs.push((sub_id, tx));
        }
        let _sub_guard = RelaySubGuard {
            topics: topics.clone(),
            topic: topic.to_string(),
            sub_id,
        };

        let content_type = if is_sse {
            "text/event-stream"
        } else {
            "application/x-ndjson"
        };
        let hdr = format!(
            "HTTP/1.1 200 OK\r\nContent-Type: {content_type}\r\nCache-Control: no-cache\r\nConnection: close\r\nX-Accel-Buffering: no\r\n\r\n"
        );
        if stream.write_all(hdr.as_bytes()).is_err() || stream.flush().is_err() {
            return;
        }

        while !stop.load(Ordering::SeqCst) {
            match rx.recv_timeout(Duration::from_secs(10)) {
                Ok(json_line) => {
                    let frame = if is_sse {
                        format!("data: {json_line}\n\n")
                    } else {
                        format!("{json_line}\n")
                    };
                    if stream.write_all(frame.as_bytes()).is_err() || stream.flush().is_err() {
                        break;
                    }
                }
                Err(std::sync::mpsc::RecvTimeoutError::Timeout) => {
                    let ka = if is_sse { ": keepalive\n\n" } else { "\n" };
                    if stream.write_all(ka.as_bytes()).is_err() || stream.flush().is_err() {
                        break;
                    }
                }
                Err(std::sync::mpsc::RecvTimeoutError::Disconnected) => break,
            }
        }
        return;
    }

    write_http_json(&mut stream, "404 Not Found", "{\"ok\":false,\"error\":\"not found\"}\n");
}

/// Starts a lightweight zero-knowledge WAN Push Relay server on `bind_addr` (e.g. `0.0.0.0:8787`).
/// Compatible with CryptBox's `publish_relay_ping` (`POST /<topic>`) and `start_relay_listener`
/// (`GET /<topic>/json` or `/<topic>/sse`). Zero vault secrets or filenames ever touch the relay.
pub fn start_relay_server(bind_addr: &str) -> Result<RelayServerHandle> {
    let listener = std::net::TcpListener::bind(bind_addr)
        .with_context(|| format!("failed to bind CryptBox push relay on {bind_addr}"))?;
    let addr = listener.local_addr()?;
    let stop = Arc::new(AtomicBool::new(false));
    let stop_c = stop.clone();
    let topics: Arc<std::sync::Mutex<RelayTopicMap>> =
        Arc::new(std::sync::Mutex::new(HashMap::new()));

    let active = Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let join = thread::spawn(move || {
        for stream in listener.incoming().flatten() {
            if stop_c.load(Ordering::SeqCst) {
                break;
            }
            if active.fetch_add(1, Ordering::SeqCst) >= MAX_CONCURRENT_RELAY_CONNS {
                active.fetch_sub(1, Ordering::SeqCst);
                continue;
            }
            let topics_c = topics.clone();
            let stop_conn = stop_c.clone();
            let slot = RelayConnSlot(active.clone());
            thread::spawn(move || {
                let _slot = slot;
                handle_relay_conn(stream, topics_c, stop_conn);
            });
        }
    });

    Ok(RelayServerHandle {
        addr,
        stop,
        join: Some(join),
    })
}

/// Runs the built-in zero-knowledge WAN Push Relay server in the foreground until terminated.
pub fn run_relay_server_blocking(bind_addr: &str) -> Result<()> {
    let handle = start_relay_server(bind_addr)?;
    println!(
        "CryptBox zero-knowledge Push Relay listening on http://{}",
        handle.addr
    );
    println!("  Health check : GET  http://{}/health", handle.addr);
    println!("  Publish ping : POST http://{}/<relay_topic>", handle.addr);
    println!("  Subscribe    : GET  http://{}/<relay_topic>/json", handle.addr);
    loop {
        thread::sleep(Duration::from_secs(3600));
    }
}
