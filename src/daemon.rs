use crate::config::{AppConfig, AppPaths};
use crate::ipc::{self, IpcEnvelope, IpcRequest, IpcResponse};
use crate::sync::{self, SyncOptions, SyncState, SyncStatus};
use anyhow::{Context, Result};
use notify::event::ModifyKind;
use notify::{Event, EventKind, RecommendedWatcher, RecursiveMode, Watcher};
use std::fs;
use std::io::BufReader;
use std::path::Path;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, mpsc};
use std::thread;
use std::time::{Duration, Instant};

const MAX_IPC_LINE_BYTES: usize = 64 * 1024;
const MAX_CONCURRENT_IPC_HANDLERS: usize = 16;

struct HandlerSlot(Arc<AtomicUsize>);

impl Drop for HandlerSlot {
    fn drop(&mut self) {
        self.0.fetch_sub(1, Ordering::SeqCst);
    }
}

enum DaemonMsg {
    FsChange,
    RemotePush,
    Ipc {
        req: IpcRequest,
        reply: mpsc::Sender<IpcResponse>,
    },
    SyncFinished {
        ok: bool,
        message: String,
        from_remote_push: bool,
    },
}

fn send_desktop_notification(title: &str, body: &str) {
    crate::send_desktop_notification(title, body);
}

/// Simple glob matcher supporting `*` (single segment) and `**` (across `/`).
pub fn matches_exclude_pattern(text: &str, pattern: &str) -> bool {
    let t: Vec<char> = text.chars().collect();
    let p: Vec<char> = pattern.chars().collect();
    let (mut ti, mut pi) = (0usize, 0usize);
    let mut star_pi: Option<usize> = None;
    let mut star_ti = 0usize;
    let mut star_crosses_slash = false;

    while ti < t.len() {
        if pi < p.len() && p[pi] == '*' {
            let is_double = pi + 1 < p.len() && p[pi + 1] == '*';
            star_crosses_slash = is_double;
            pi += if is_double { 2 } else { 1 };
            star_pi = Some(pi);
            star_ti = ti;
        } else if pi < p.len() && p[pi] == t[ti] {
            ti += 1;
            pi += 1;
        } else if let Some(sp) = star_pi
            && (star_crosses_slash || t[star_ti] != '/')
        {
            star_ti += 1;
            ti = star_ti;
            pi = sp;
        } else {
            return false;
        }
    }

    while pi < p.len() && p[pi] == '*' {
        pi += 1;
    }
    pi == p.len()
}

/// Returns `true` if `path` matches any configured ignore pattern relative to `sync_dir`.
pub fn is_excluded_path(sync_dir: &Path, path: &Path, patterns: &[String]) -> bool {
    let rel = path
        .strip_prefix(sync_dir)
        .unwrap_or(path)
        .to_string_lossy()
        .replace('\\', "/");
    let file_name = path
        .file_name()
        .map(|n| n.to_string_lossy().to_string())
        .unwrap_or_default();

    for raw_pat in patterns {
        let pat = raw_pat.trim().trim_start_matches('/');
        if pat.is_empty() || pat.starts_with('#') {
            continue;
        }
        if pat.contains('/') {
            if matches_exclude_pattern(&rel, pat)
                || pat.strip_suffix("/**").is_some_and(|dir| rel == dir)
            {
                return true;
            }
        } else if !file_name.is_empty() && matches_exclude_pattern(&file_name, pat) {
            return true;
        }
    }
    false
}

fn handle_stream<S: std::io::Read + std::io::Write>(
    mut stream: S,
    tx: mpsc::Sender<DaemonMsg>,
    expected_token: Option<&str>,
) {
    let line = {
        let mut reader = BufReader::new(&mut stream);
        match crate::read_bounded_line(&mut reader, MAX_IPC_LINE_BYTES) {
            Ok(l) => l,
            Err(_) => return,
        }
    };
    if line.trim().is_empty() {
        return;
    }

    let parsed_req: Result<IpcRequest> = if let Some(exp) = expected_token {
        match serde_json::from_str::<IpcEnvelope>(&line) {
            Ok(env)
                if env
                    .token
                    .as_deref()
                    .is_some_and(|t| crate::constant_time_eq(t.as_bytes(), exp.as_bytes())) =>
            {
                Ok(env.req)
            }
            Ok(_) => Err(anyhow::anyhow!("unauthorized IPC request")),
            Err(e) => Err(anyhow::anyhow!("invalid request envelope: {e}")),
        }
    } else if let Ok(env) = serde_json::from_str::<IpcEnvelope>(&line) {
        Ok(env.req)
    } else {
        serde_json::from_str::<IpcRequest>(&line)
            .map_err(|e| anyhow::anyhow!("invalid request: {e}"))
    };

    let response = match parsed_req {
        Ok(req) => {
            let (reply_tx, reply_rx) = mpsc::channel();
            if tx.send(DaemonMsg::Ipc { req, reply: reply_tx }).is_ok() {
                reply_rx
                    .recv_timeout(Duration::from_secs(2))
                    .unwrap_or(IpcResponse::Err {
                        error: "daemon timed out".to_string(),
                    })
            } else {
                IpcResponse::Err {
                    error: "daemon shutting down".to_string(),
                }
            }
        }
        Err(e) => IpcResponse::Err {
            error: e.to_string(),
        },
    };

    if let Ok(mut out) = serde_json::to_string(&response) {
        out.push('\n');
        let _ = stream.write_all(out.as_bytes());
        let _ = stream.flush();
    }
}

#[cfg(unix)]
fn start_ipc_listener(paths: &AppPaths, tx: mpsc::Sender<DaemonMsg>) -> Result<()> {
    use std::os::unix::net::UnixListener;

    let sock_path = paths.ipc_socket();
    if sock_path.exists() {
        let _ = fs::remove_file(&sock_path);
    }
    let listener = UnixListener::bind(&sock_path)
        .with_context(|| format!("failed to bind IPC socket {}", sock_path.display()))?;
    crate::set_private_permissions(&sock_path, 0o600);
    let active = Arc::new(AtomicUsize::new(0));
    thread::spawn(move || {
        for stream in listener.incoming().flatten() {
            if active.fetch_add(1, Ordering::SeqCst) >= MAX_CONCURRENT_IPC_HANDLERS {
                active.fetch_sub(1, Ordering::SeqCst);
                continue;
            }
            let _ = stream.set_read_timeout(Some(Duration::from_secs(2)));
            let _ = stream.set_write_timeout(Some(Duration::from_secs(2)));
            let tx_c = tx.clone();
            let slot = HandlerSlot(active.clone());
            thread::spawn(move || {
                let _slot = slot;
                handle_stream(stream, tx_c, None);
            });
        }
    });
    Ok(())
}

#[cfg(not(unix))]
fn start_ipc_listener(paths: &AppPaths, tx: mpsc::Sender<DaemonMsg>) -> Result<()> {
    use std::net::TcpListener;

    let listener =
        TcpListener::bind("127.0.0.1:0").context("failed to bind local IPC TCP listener")?;
    let addr = listener.local_addr()?;
    let token = crate::random_hex(16);
    let addr_file = paths.ipc_addr_file();
    crate::write_private_atomic(&addr_file, format!("{addr}|{token}").as_bytes())
        .with_context(|| format!("failed to write {}", addr_file.display()))?;
    let active = Arc::new(AtomicUsize::new(0));
    thread::spawn(move || {
        for stream in listener.incoming().flatten() {
            if active.fetch_add(1, Ordering::SeqCst) >= MAX_CONCURRENT_IPC_HANDLERS {
                active.fetch_sub(1, Ordering::SeqCst);
                continue;
            }
            let _ = stream.set_read_timeout(Some(Duration::from_secs(2)));
            let _ = stream.set_write_timeout(Some(Duration::from_secs(2)));
            let tx_c = tx.clone();
            let tok_c = token.clone();
            let slot = HandlerSlot(active.clone());
            thread::spawn(move || {
                let _slot = slot;
                handle_stream(stream, tx_c, Some(&tok_c));
            });
        }
    });
    Ok(())
}

fn cleanup_ipc_endpoint(paths: &AppPaths) {
    #[cfg(unix)]
    {
        let _ = fs::remove_file(paths.ipc_socket());
    }
    #[cfg(not(unix))]
    {
        let _ = fs::remove_file(paths.ipc_addr_file());
    }
}

fn setup_watcher(
    sync_dir: &Path,
    exclude_patterns: Vec<String>,
    tx: mpsc::Sender<DaemonMsg>,
) -> Result<RecommendedWatcher> {
    fs::create_dir_all(sync_dir)?;
    let root = sync_dir.to_path_buf();
    let mut watcher = notify::recommended_watcher(move |res: notify::Result<Event>| {
        if let Ok(ev) = res {
            let relevant_kind = matches!(
                ev.kind,
                EventKind::Create(_)
                    | EventKind::Remove(_)
                    | EventKind::Modify(ModifyKind::Data(_) | ModifyKind::Name(_) | ModifyKind::Any)
            );
            if !relevant_kind {
                return;
            }
            let has_non_excluded = ev.paths.is_empty()
                || ev
                    .paths
                    .iter()
                    .any(|p| !is_excluded_path(&root, p, &exclude_patterns));
            if has_non_excluded {
                let _ = tx.send(DaemonMsg::FsChange);
            }
        }
    })
    .context("failed to initialize filesystem watcher")?;

    watcher
        .watch(sync_dir, RecursiveMode::Recursive)
        .with_context(|| format!("failed to watch {}", sync_dir.display()))?;
    Ok(watcher)
}

/// Sends a systemd `sd_notify` datagram directly to `sock_addr` (filesystem or Linux `@abstract` path).
pub fn send_sd_notify_to(sock_addr: &str, state: &str) -> bool {
    #[cfg(unix)]
    {
        use std::os::unix::net::UnixDatagram;
        let raw = sock_addr.trim();
        if raw.is_empty() {
            return false;
        }
        let Ok(sock) = UnixDatagram::unbound() else {
            return false;
        };
        if let Some(abstract_name) = raw.strip_prefix('@') {
            #[cfg(target_os = "linux")]
            {
                use std::os::linux::net::SocketAddrExt;
                if let Ok(addr) = std::os::unix::net::SocketAddr::from_abstract_name(abstract_name.as_bytes()) {
                    return sock.send_to_addr(state.as_bytes(), &addr).is_ok();
                }
            }
            let _ = abstract_name;
            return false;
        }
        sock.send_to(state.as_bytes(), raw).is_ok()
    }
    #[cfg(not(unix))]
    {
        let _ = (sock_addr, state);
        false
    }
}

/// Sends a systemd `sd_notify` message if `NOTIFY_SOCKET` is present in the environment.
pub fn send_sd_notify(state: &str) -> bool {
    match std::env::var("NOTIFY_SOCKET") {
        Ok(addr) => send_sd_notify_to(&addr, state),
        Err(_) => false,
    }
}

fn systemd_watchdog_interval() -> Option<Duration> {
    let usec: u64 = std::env::var("WATCHDOG_USEC").ok()?.trim().parse().ok()?;
    if usec == 0 {
        return None;
    }
    if let Ok(wpid) = std::env::var("WATCHDOG_PID")
        && let Ok(parsed) = wpid.trim().parse::<u32>()
        && parsed != std::process::id()
    {
        return None;
    }
    Some(Duration::from_micros(usec / 2).max(Duration::from_secs(1)))
}

struct NetworkListeners {
    stop: Arc<AtomicBool>,
    handles: Vec<thread::JoinHandle<()>>,
}

impl NetworkListeners {
    fn start(
        paths: &AppPaths,
        config: Option<&AppConfig>,
        sender_id: &str,
        tx: &mpsc::Sender<DaemonMsg>,
        lan_peers: &Arc<std::sync::Mutex<std::collections::BTreeMap<std::net::SocketAddr, Instant>>>,
    ) -> Self {
        let stop = Arc::new(AtomicBool::new(false));
        let mut handles = Vec::new();

        if let Some(cfg) = config.cloned()
            && cfg.lan_push_enabled
            && !cfg.crypt_password_obscured.is_empty()
        {
            let tx_push = tx.clone();
            let peers_c = lan_peers.clone();
            let default_sync_port = cfg.lan_sync_port;
            match crate::push::start_lan_listener_with_peer(
                cfg.lan_push_port,
                cfg,
                sender_id.to_string(),
                stop.clone(),
                move |src, pkt| {
                    let sync_port = pkt.lan_sync_port.unwrap_or(default_sync_port);
                    let peer_addr = std::net::SocketAddr::new(src.ip(), sync_port);
                    if let Ok(mut map) = peers_c.lock() {
                        map.insert(peer_addr, Instant::now());
                    }
                    let _ = tx_push.send(DaemonMsg::RemotePush);
                },
            ) {
                Ok(h) => handles.push(h),
                Err(e) => sync::append_log(paths, &format!("LAN push listener unavailable: {e}")),
            }
        }

        if let Some(cfg) = config.cloned()
            && cfg.lan_sync_enabled
            && !cfg.crypt_password_obscured.is_empty()
        {
            let bind_addr = format!("0.0.0.0:{}", cfg.lan_sync_port);
            match crate::lansync::start_lan_sync_server(&bind_addr, cfg, stop.clone()) {
                Ok((_addr, h)) => handles.push(h),
                Err(e) => sync::append_log(paths, &format!("LAN sync server unavailable: {e}")),
            }
        }

        if let Some(cfg) = config.cloned()
            && !cfg.push_relay_url.trim().is_empty()
            && !cfg.crypt_password_obscured.is_empty()
        {
            let tx_relay = tx.clone();
            match crate::push::start_relay_listener(
                cfg,
                sender_id.to_string(),
                stop.clone(),
                move || {
                    let _ = tx_relay.send(DaemonMsg::RemotePush);
                },
            ) {
                Ok(h) => handles.push(h),
                Err(e) => sync::append_log(paths, &format!("Relay push subscriber unavailable: {e}")),
            }
        }

        Self { stop, handles }
    }

    fn stop_and_join(&mut self) {
        self.stop.store(true, Ordering::SeqCst);
        for h in self.handles.drain(..) {
            let _ = h.join();
        }
    }
}

/// Runs the CryptBox background daemon:
/// - Watches the local sync directory (debounced, ignoring metadata-only and temp/excluded events)
/// - Polls remote changes periodically on `poll_interval_secs` (never mid-copy)
/// - Suppresses download-echo watcher events triggered by rclone's own writes
/// - Serves CLI / GUI / System Tray commands over local IPC
/// - Sends systemd `sd_notify` READY/RELOADING/WATCHDOG/STOPPING notifications when supervised
pub fn run_daemon(paths: AppPaths) -> Result<()> {
    paths.ensure_dirs()?;

    if ipc::is_daemon_running(&paths) {
        anyhow::bail!("cryptbox daemon is already running");
    }

    let mut config = AppConfig::load(&paths).ok();
    let (tx, rx) = mpsc::channel::<DaemonMsg>();
    start_ipc_listener(&paths, tx.clone())?;

    let sender_id = crate::random_hex(6);
    let lan_peers: Arc<std::sync::Mutex<std::collections::BTreeMap<std::net::SocketAddr, Instant>>> =
        Arc::new(std::sync::Mutex::new(std::collections::BTreeMap::new()));
    let mut listeners = NetworkListeners::start(&paths, config.as_ref(), &sender_id, &tx, &lan_peers);

    let mut _watcher = config.as_ref().and_then(|cfg| {
        setup_watcher(&cfg.sync_dir, cfg.effective_exclude_patterns(), tx.clone()).ok()
    });

    let watchdog_interval = systemd_watchdog_interval();
    let mut last_watchdog = Instant::now();
    send_sd_notify("READY=1\nSTATUS=CryptBox daemon ready");

    let mut paused = false;
    let mut paused_until: Option<Instant> = None;
    let syncing = Arc::new(AtomicBool::new(false));
    let mut pending_sync = false;
    let mut pending_resync = false;
    let mut pending_force = false;
    let mut triggered_by_remote_push = false;
    let mut last_push_broadcast: Option<Instant> = None;
    let mut debounce_deadline: Option<Instant> = None;
    let mut suppress_fs_until: Option<Instant> = None;
    let mut last_poll = Instant::now();
    let mut idle_streak: u32 = 0;
    let mut last_env_check = Instant::now() - Duration::from_secs(30);
    let mut cached_on_battery = false;
    let mut cached_on_metered = false;

    let status = SyncStatus::update(&paths, |status| {
        status.daemon_pid = Some(std::process::id());
        if config.is_some() && status.state == SyncState::Uninitialized {
            status.state = SyncState::Idle;
            status.message = "Daemon ready".to_string();
        }
        if status.paused {
            match status.paused_until {
                Some(until_utc) if until_utc > chrono::Utc::now() => {
                    let rem = (until_utc - chrono::Utc::now()).num_seconds().max(1) as u64;
                    paused = true;
                    paused_until = Some(Instant::now() + Duration::from_secs(rem));
                    pending_sync = false;
                }
                Some(_) => {
                    status.paused = false;
                    status.paused_until = None;
                    status.quota_limited_banner = None;
                    status.account_upload_cooldowns.clear();
                    status.state = SyncState::Idle;
                    status.message = "Bandwidth cooldown ended — resuming sync".to_string();
                    paused = false;
                    pending_sync = true;
                }
                None => {
                    paused = true;
                    paused_until = None;
                    pending_sync = false;
                }
            }
        }
    })
    .unwrap_or_else(|_| SyncStatus::load(&paths));
    let _ = status;

    sync::append_log(&paths, &format!("Daemon started (pid={})", std::process::id()));

    if !paused
        && config.as_ref().is_some_and(|c| {
            !c.enabled_accounts().is_empty() || crate::rclone::is_system_profile_paths(&paths)
        })
    {
        pending_sync = true;
    }

    loop {
        if let Some(iv) = watchdog_interval
            && last_watchdog.elapsed() >= iv
        {
            send_sd_notify("WATCHDOG=1");
            last_watchdog = Instant::now();
        }
        if paused
            && let Some(deadline) = paused_until
            && Instant::now() >= deadline
        {
            paused = false;
            paused_until = None;
            pending_sync = true;
            let _ = SyncStatus::update(&paths, |st| {
                st.paused = false;
                st.paused_until = None;
                st.quota_limited_banner = None;
                st.account_upload_cooldowns.clear();
                st.state = SyncState::Idle;
                st.message = "Timed pause ended — resuming sync".to_string();
            });
            sync::append_log(&paths, "Timed pause expired — resuming sync automatically");
        }

        let base_poll_secs = config
            .as_ref()
            .map(|c| c.poll_interval_secs.max(10))
            .unwrap_or(60);
        let poll_interval =
            Duration::from_secs(compute_adaptive_poll_secs(base_poll_secs, idle_streak));
        let debounce_dur = Duration::from_secs(
            config
                .as_ref()
                .map(|c| c.debounce_secs.max(1))
                .unwrap_or(3),
        );

        let debounce_ready = debounce_deadline.is_some_and(|d| Instant::now() >= d);
        // Never fire periodic remote polling while local edits are still settling.
        let poll_ready = debounce_deadline.is_none() && last_poll.elapsed() >= poll_interval;
        let should_launch_sync = !paused
            && !syncing.load(Ordering::SeqCst)
            && (pending_sync || debounce_ready || poll_ready);

        if should_launch_sync {
            // Reload config from disk so newly adopted/added accounts are picked up automatically.
            if let Ok(fresh) = AppConfig::load(&paths) {
                config = Some(fresh);
            }

            let auto_pause_reason = if !pending_force
                && let Some(cfg) = &config
                && !cfg.enabled_accounts().is_empty()
            {
                if last_env_check.elapsed() >= Duration::from_secs(20) {
                    cached_on_battery = if cfg.pause_on_battery {
                        crate::devices::detect_on_battery()
                    } else {
                        false
                    };
                    cached_on_metered = if cfg.pause_on_metered {
                        crate::devices::detect_metered_network()
                    } else {
                        false
                    };
                    last_env_check = Instant::now();
                }
                use chrono::Timelike;
                let local = chrono::Local::now();
                let now_mins = (local.hour() * 60 + local.minute()) as u16;
                match crate::devices::evaluate_power_policy(
                    cfg,
                    cached_on_battery,
                    cached_on_metered,
                    now_mins,
                ) {
                    crate::devices::PowerPolicyDecision::AutoPause { reason } => Some(reason),
                    crate::devices::PowerPolicyDecision::Allow { .. } => None,
                }
            } else {
                None
            };

            if let Some(reason) = auto_pause_reason {
                pending_sync = false;
                debounce_deadline = None;
                last_poll = Instant::now();
                let _ = SyncStatus::update(&paths, |st| {
                    st.state = SyncState::Paused;
                    st.message = format!("Auto-paused ({reason})");
                });
                continue;
            }

            pending_sync = false;
            debounce_deadline = None;
            last_poll = Instant::now();
            let force_resync = pending_resync;
            pending_resync = false;
            let force_run = pending_force;
            pending_force = false;
            let sync_was_remote_push = triggered_by_remote_push;
            triggered_by_remote_push = false;

            if let Some(cfg) = config.clone()
                && (!cfg.enabled_accounts().is_empty()
                    || crate::rclone::is_system_profile_paths(&paths))
            {
                syncing.store(true, Ordering::SeqCst);
                let paths_c = paths.clone();
                let syncing_c = syncing.clone();
                let tx_c = tx.clone();
                let peer_list: Vec<std::net::SocketAddr> = if cfg.lan_sync_enabled {
                    lan_peers
                        .lock()
                        .ok()
                        .map(|mut map| {
                            map.retain(|_, ts| ts.elapsed() < Duration::from_secs(30 * 60));
                            map.keys().copied().collect()
                        })
                        .unwrap_or_default()
                } else {
                    Vec::new()
                };
                thread::spawn(move || {
                    if !peer_list.is_empty() && cfg.lan_sync_enabled {
                        let _ = crate::lansync::pull_from_lan_peers(&paths_c, &cfg, &peer_list);
                    }
                    let res = sync::run_sync(
                        &paths_c,
                        &cfg,
                        SyncOptions {
                            force_resync,
                            force: force_run,
                            dry_run: false,
                        },
                    );
                    syncing_c.store(false, Ordering::SeqCst);
                    let msg = match res {
                        Ok(r) => DaemonMsg::SyncFinished {
                            ok: true,
                            message: format!("Synced in {} ms", r.duration_ms),
                            from_remote_push: sync_was_remote_push,
                        },
                        Err(e) => DaemonMsg::SyncFinished {
                            ok: false,
                            message: e.to_string(),
                            from_remote_push: sync_was_remote_push,
                        },
                    };
                    let _ = tx_c.send(msg);
                });
            }
        }

        match rx.recv_timeout(Duration::from_millis(250)) {
            Ok(DaemonMsg::FsChange) => {
                let suppressed = syncing.load(Ordering::SeqCst)
                    || suppress_fs_until.is_some_and(|t| Instant::now() < t);
                if !paused && !suppressed {
                    idle_streak = 0;
                    triggered_by_remote_push = false;
                    debounce_deadline = Some(Instant::now() + debounce_dur);
                }
            }
            Ok(DaemonMsg::RemotePush) => {
                if !paused && !syncing.load(Ordering::SeqCst) {
                    idle_streak = 0;
                    if !pending_sync && debounce_deadline.is_none() {
                        triggered_by_remote_push = true;
                    }
                    sync::append_log(&paths, "Received authenticated LAN push ping — syncing now");
                    pending_sync = true;
                }
            }
            Ok(DaemonMsg::SyncFinished {
                ok,
                message,
                from_remote_push,
            }) => {
                // Suppress echo events generated by rclone's own local writes / mtime updates.
                suppress_fs_until = Some(Instant::now() + Duration::from_millis(1500));
                if let Ok(fresh) = AppConfig::load(&paths) {
                    config = Some(fresh);
                }
                let st_after = SyncStatus::load(&paths);
                if !ok
                    && st_after.paused
                    && let Some(until_utc) = st_after.paused_until
                {
                    let rem = (until_utc - chrono::Utc::now()).num_seconds().max(1) as u64;
                    paused = true;
                    paused_until = Some(Instant::now() + Duration::from_secs(rem));
                    debounce_deadline = None;
                    send_desktop_notification("CryptBox Paused — Bandwidth Limit", &st_after.message);
                } else if ok && let Some(cfg) = config.clone() {
                    let had_recent_transfer = st_after.recent_activity.first().is_some_and(|a| {
                        st_after
                            .last_sync_at
                            .is_some_and(|t| (t - a.timestamp).num_seconds().abs() <= 5)
                    });
                    if had_recent_transfer {
                        idle_streak = 0;
                    } else {
                        idle_streak = idle_streak.saturating_add(1).min(8);
                    }
                    let now = Instant::now();
                    if should_broadcast_push(
                        had_recent_transfer,
                        from_remote_push,
                        last_push_broadcast,
                        now,
                    ) {
                        last_push_broadcast = Some(now);
                        let sid = sender_id.clone();
                        thread::spawn(move || {
                            if cfg.lan_push_enabled {
                                let _ = crate::push::broadcast_lan_ping(&cfg, &sid, None);
                            }
                            if !cfg.push_relay_url.trim().is_empty() {
                                let _ = crate::push::publish_relay_ping(&cfg, &sid);
                            }
                        });
                    }
                } else if !ok {
                    if !st_after.paused && st_after.state != SyncState::Error {
                        let msg_c = message.clone();
                        let _ = SyncStatus::update(&paths, |st_err| {
                            st_err.state = SyncState::Error;
                            st_err.message = msg_c.clone();
                            st_err.last_error = Some(msg_c);
                            st_err.progress = None;
                        });
                        sync::append_log(&paths, &format!("Daemon sync failed: {message}"));
                    }
                    send_desktop_notification("CryptBox Sync Error", &message);
                }
                if paused && st_after.quota_limited_banner.is_none() && st_after.paused_until.is_none() {
                    let _ = SyncStatus::update(&paths, |st| {
                        st.paused = true;
                        st.state = SyncState::Paused;
                        st.message = "Paused".to_string();
                    });
                }
            }
            Ok(DaemonMsg::Ipc { req, reply }) => match req {
                IpcRequest::Ping => {
                    let _ = reply.send(IpcResponse::Ok {
                        message: format!("pong:{}", env!("CARGO_PKG_VERSION")),
                        status: Some(SyncStatus::load(&paths)),
                    });
                }
                IpcRequest::GetStatus => {
                    let _ = reply.send(IpcResponse::Ok {
                        message: "ok".to_string(),
                        status: Some(SyncStatus::load(&paths)),
                    });
                }
                IpcRequest::SyncNow { resync, force } => {
                    idle_streak = 0;
                    triggered_by_remote_push = false;
                    if paused {
                        paused = false;
                        paused_until = None;
                        let _ = SyncStatus::update(&paths, |st| {
                            st.paused = false;
                            st.paused_until = None;
                            st.quota_limited_banner = None;
                            st.account_upload_cooldowns.clear();
                        });
                    }
                    pending_sync = true;
                    if resync {
                        pending_resync = true;
                    }
                    if force {
                        pending_force = true;
                    }
                    let _ = reply.send(IpcResponse::Ok {
                        message: "sync scheduled".to_string(),
                        status: Some(SyncStatus::load(&paths)),
                    });
                }
                IpcRequest::Pause => {
                    paused = true;
                    paused_until = None;
                    debounce_deadline = None;
                    let st = SyncStatus::update(&paths, |st| {
                        st.paused = true;
                        st.paused_until = None;
                        if !syncing.load(Ordering::SeqCst) {
                            st.state = SyncState::Paused;
                            st.message = "Paused by user".to_string();
                        }
                    })
                    .unwrap_or_else(|_| SyncStatus::load(&paths));
                    sync::append_log(&paths, "Sync paused by user");
                    let _ = reply.send(IpcResponse::Ok {
                        message: "paused".to_string(),
                        status: Some(st),
                    });
                }
                IpcRequest::PauseFor { seconds } => {
                    let secs = seconds.max(1);
                    paused = true;
                    paused_until = Some(Instant::now() + Duration::from_secs(secs));
                    debounce_deadline = None;
                    let until_utc = chrono::Utc::now() + chrono::Duration::seconds(secs as i64);
                    let local_str = chrono::DateTime::<chrono::Local>::from(until_utc)
                        .format("%b %d at %H:%M")
                        .to_string();
                    let st = SyncStatus::update(&paths, |st| {
                        st.paused = true;
                        st.paused_until = Some(until_utc);
                        if !syncing.load(Ordering::SeqCst) {
                            st.state = SyncState::Paused;
                            st.message = format!("Paused until {local_str}");
                        }
                    })
                    .unwrap_or_else(|_| SyncStatus::load(&paths));
                    sync::append_log(&paths, &format!("Sync paused until {local_str} ({secs}s)"));
                    let _ = reply.send(IpcResponse::Ok {
                        message: format!("paused until {local_str}"),
                        status: Some(st),
                    });
                }
                IpcRequest::Resume => {
                    paused = false;
                    paused_until = None;
                    pending_sync = true;
                    let st = SyncStatus::update(&paths, |st| {
                        st.paused = false;
                        st.paused_until = None;
                        st.quota_limited_banner = None;
                        st.account_upload_cooldowns.clear();
                        if !syncing.load(Ordering::SeqCst) {
                            st.state = SyncState::Idle;
                            st.message = "Resuming sync...".to_string();
                        }
                    })
                    .unwrap_or_else(|_| SyncStatus::load(&paths));
                    sync::append_log(&paths, "Sync resumed by user");
                    let _ = reply.send(IpcResponse::Ok {
                        message: "resumed".to_string(),
                        status: Some(st),
                    });
                }
                IpcRequest::ReloadConfig => {
                    send_sd_notify("RELOADING=1");
                    config = AppConfig::load(&paths).ok();
                    _watcher = config.as_ref().and_then(|cfg| {
                        setup_watcher(&cfg.sync_dir, cfg.effective_exclude_patterns(), tx.clone()).ok()
                    });
                    listeners.stop_and_join();
                    listeners =
                        NetworkListeners::start(&paths, config.as_ref(), &sender_id, &tx, &lan_peers);
                    pending_sync = true;
                    send_sd_notify("READY=1\nSTATUS=Configuration reloaded");
                    sync::append_log(&paths, "Configuration, watcher, and network listeners reloaded");
                    let _ = reply.send(IpcResponse::Ok {
                        message: "config reloaded".to_string(),
                        status: Some(SyncStatus::load(&paths)),
                    });
                }
                IpcRequest::Shutdown => {
                    send_sd_notify("STOPPING=1");
                    let _ = reply.send(IpcResponse::Ok {
                        message: "shutting down".to_string(),
                        status: None,
                    });
                    // Allow the IPC handler thread to flush the JSON reply before process exit.
                    thread::sleep(Duration::from_millis(30));
                    sync::append_log(&paths, "Daemon stopping via IPC");
                    let _ = SyncStatus::update(&paths, |st| {
                        st.daemon_pid = None;
                    });
                    listeners.stop_and_join();
                    cleanup_ipc_endpoint(&paths);
                    break;
                }
            },
            Err(mpsc::RecvTimeoutError::Timeout) => {}
            Err(mpsc::RecvTimeoutError::Disconnected) => break,
        }
    }

    Ok(())
}

pub const PUSH_BROADCAST_COOLDOWN: Duration = Duration::from_secs(15);

/// Returns `true` when a finished sync should broadcast a LAN/WAN push ping to peer devices.
/// Suppresses idle polls, remote-push-triggered syncs (anti-ping-pong), and bursts inside `PUSH_BROADCAST_COOLDOWN`.
pub fn should_broadcast_push(
    had_recent_transfer: bool,
    from_remote_push: bool,
    last_push_broadcast: Option<Instant>,
    now: Instant,
) -> bool {
    had_recent_transfer
        && !from_remote_push
        && last_push_broadcast
            .is_none_or(|t| now.saturating_duration_since(t) >= PUSH_BROADCAST_COOLDOWN)
}

/// Computes an adaptive cloud-poll interval (in seconds) that backs off exponentially
/// when consecutive polls find no changes, capping at `max(base * 15, 900)` seconds (15 min)
/// (and at least 10s). Resets to `base_secs` whenever `idle_streak == 0`.
pub fn compute_adaptive_poll_secs(base_secs: u64, idle_streak: u32) -> u64 {
    let base = base_secs.max(10);
    if idle_streak == 0 {
        return base;
    }
    let shift = idle_streak.min(4);
    let cap = base.saturating_mul(15).max(900);
    base.saturating_mul(1u64 << shift).min(cap)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_should_broadcast_push_prevents_ping_pong_and_enforces_cooldown() {
        let t0 = Instant::now();
        assert!(!should_broadcast_push(false, false, None, t0));
        assert!(!should_broadcast_push(true, true, None, t0));
        assert!(should_broadcast_push(true, false, None, t0));

        let t_14s = t0 + Duration::from_secs(14);
        assert!(!should_broadcast_push(true, false, Some(t0), t_14s));

        let t_15s = t0 + Duration::from_secs(15);
        assert!(should_broadcast_push(true, false, Some(t0), t_15s));
    }
}
