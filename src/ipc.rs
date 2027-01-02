use crate::config::AppPaths;
use crate::sync::SyncStatus;
use anyhow::{Context, Result};
use serde::{Deserialize, Serialize};
use std::io::{BufRead, BufReader, Write};
use std::time::Duration;

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "cmd", rename_all = "snake_case")]
pub enum IpcRequest {
    Ping,
    GetStatus,
    SyncNow {
        resync: bool,
        #[serde(default)]
        force: bool,
    },
    Pause,
    PauseFor {
        seconds: u64,
    },
    Resume,
    ReloadConfig,
    Shutdown,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct IpcEnvelope {
    #[serde(default)]
    pub token: Option<String>,
    pub req: IpcRequest,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
#[allow(clippy::large_enum_variant)]
pub enum IpcResponse {
    Ok {
        message: String,
        status: Option<SyncStatus>,
    },
    Err {
        error: String,
    },
}

#[cfg(unix)]
pub fn send_request(paths: &AppPaths, req: &IpcRequest) -> Result<IpcResponse> {
    use std::os::unix::net::UnixStream;

    let sock_path = paths.ipc_socket();
    let mut stream = UnixStream::connect(&sock_path)
        .with_context(|| format!("daemon is not reachable at {}", sock_path.display()))?;
    stream.set_read_timeout(Some(Duration::from_secs(2)))?;
    stream.set_write_timeout(Some(Duration::from_secs(2)))?;

    let env = IpcEnvelope {
        token: None,
        req: req.clone(),
    };
    let mut payload = serde_json::to_string(&env)?;
    payload.push('\n');
    stream.write_all(payload.as_bytes())?;
    stream.flush()?;

    let mut reader = BufReader::new(stream);
    let mut line = String::new();
    reader
        .read_line(&mut line)
        .context("failed to read response from daemon")?;
    let resp: IpcResponse =
        serde_json::from_str(&line).context("invalid JSON response from daemon")?;
    Ok(resp)
}

#[cfg(not(unix))]
pub fn send_request(paths: &AppPaths, req: &IpcRequest) -> Result<IpcResponse> {
    use std::net::{SocketAddr, TcpStream};

    let addr_file = paths.ipc_addr_file();
    let raw = std::fs::read_to_string(&addr_file)
        .with_context(|| format!("daemon is not reachable (missing {})", addr_file.display()))?;
    let (addr_str, token) = raw
        .trim()
        .split_once('|')
        .context("invalid daemon addr/token file")?;
    let addr: SocketAddr = addr_str.trim().parse().context("invalid daemon address")?;
    let mut stream = TcpStream::connect_timeout(&addr, Duration::from_secs(2))
        .with_context(|| format!("daemon is not reachable at {addr}"))?;
    stream.set_read_timeout(Some(Duration::from_secs(2)))?;
    stream.set_write_timeout(Some(Duration::from_secs(2)))?;

    let env = IpcEnvelope {
        token: Some(token.to_string()),
        req: req.clone(),
    };
    let mut payload = serde_json::to_string(&env)?;
    payload.push('\n');
    stream.write_all(payload.as_bytes())?;
    stream.flush()?;

    let mut reader = BufReader::new(stream);
    let mut line = String::new();
    reader
        .read_line(&mut line)
        .context("failed to read response from daemon")?;
    let resp: IpcResponse =
        serde_json::from_str(&line).context("invalid JSON response from daemon")?;
    Ok(resp)
}

pub fn is_daemon_running(paths: &AppPaths) -> bool {
    matches!(send_request(paths, &IpcRequest::Ping), Ok(IpcResponse::Ok { .. }))
}

/// Ensures the background sync daemon is running at the current binary version.
/// - If an older daemon binary is running (e.g. after a `.deb` upgrade), shuts it down and restarts.
/// - If the current daemon is already running and the local folder has no plaintext files, queues a
///   sync immediately so automatic Cloud -> Local hydration runs without clicking anything.
pub fn ensure_daemon_running(paths: &AppPaths) {
    if std::env::var_os("CRYPTBOX_HOME").is_some() || !paths.is_initialized() {
        return;
    }
    let Ok(cfg) = crate::config::AppConfig::load(paths) else {
        return;
    };
    if !cfg.setup_completed {
        return;
    }

    let expected = format!("pong:{}", env!("CARGO_PKG_VERSION"));
    match send_request(paths, &IpcRequest::Ping) {
        Ok(IpcResponse::Ok { message, status }) if message == expected => {
            let idle_or_ready = status.as_ref().is_none_or(|s| {
                !s.paused && s.state != crate::sync::SyncState::Syncing
            });
            if idle_or_ready && crate::sync::count_local_plaintext_files(&cfg.sync_dir, 1) == 0 {
                let _ = send_request(
                    paths,
                    &IpcRequest::SyncNow {
                        resync: false,
                        force: false,
                    },
                );
            }
            return;
        }
        Ok(_) => {
            // Older daemon version left running after an upgrade — shut it down cleanly.
            let _ = send_request(paths, &IpcRequest::Shutdown);
            for _ in 0..15 {
                if !is_daemon_running(paths) {
                    break;
                }
                std::thread::sleep(Duration::from_millis(100));
            }
        }
        Err(_) => {}
    }

    #[cfg(target_os = "linux")]
    if !is_daemon_running(paths) {
        let _ = std::process::Command::new("systemctl")
            .args(["--user", "daemon-reload"])
            .status();
        let active_or_enabled = std::process::Command::new("systemctl")
            .args(["--user", "is-enabled", "cryptbox-daemon.service"])
            .output()
            .is_ok_and(|o| o.status.success())
            || std::process::Command::new("systemctl")
                .args(["--user", "is-active", "cryptbox-daemon.service"])
                .output()
                .is_ok_and(|o| o.status.success());
        if active_or_enabled {
            let _ = std::process::Command::new("systemctl")
                .args(["--user", "restart", "cryptbox-daemon.service"])
                .status();
            std::thread::sleep(Duration::from_millis(250));
        }
    }

    if !is_daemon_running(paths)
        && let Ok(exe) = std::env::current_exe()
    {
        let mut cmd = std::process::Command::new(exe);
        cmd.arg("daemon");
        #[cfg(target_os = "windows")]
        {
            use std::os::windows::process::CommandExt;
            const CREATE_NO_WINDOW: u32 = 0x0800_0000;
            cmd.creation_flags(CREATE_NO_WINDOW);
        }
        let _ = cmd.spawn();
    }
}
