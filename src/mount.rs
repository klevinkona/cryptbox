use crate::config::{AppConfig, AppPaths, VAULT_REMOTE_NAME};
use crate::rclone;
use anyhow::{Context, Result, bail};
use std::fs;
use std::path::{Path, PathBuf};
#[cfg(any(
    target_os = "linux",
    target_os = "freebsd",
    target_os = "openbsd",
    target_os = "netbsd",
    target_os = "windows"
))]
use std::process::Command;
use std::process::Stdio;

fn mount_pid_file(paths: &AppPaths) -> PathBuf {
    paths.data_dir.join("mount.pid")
}

/// Checks whether the OS has FUSE / WinFsp support required for Smart Sync (`rclone mount`).
pub fn check_mount_support() -> Result<String> {
    #[cfg(target_os = "linux")]
    {
        for tool in ["fusermount3", "fusermount"] {
            if Command::new(tool)
                .arg("-V")
                .stdout(Stdio::null())
                .stderr(Stdio::null())
                .status()
                .is_ok()
            {
                return Ok(format!("FUSE available ({tool})"));
            }
        }
        bail!(
            "FUSE not found. Install `fuse3` (e.g. `sudo apt install fuse3`) to use Smart Sync (`rclone mount`)."
        );
    }
    #[cfg(target_os = "windows")]
    {
        let pf = std::env::var("ProgramFiles(x86)").unwrap_or_else(|_| r"C:\Program Files (x86)".into());
        let winfsp = Path::new(&pf).join("WinFsp");
        if winfsp.exists() {
            return Ok("WinFsp available".to_string());
        }
        bail!(
            "WinFsp not found. Install WinFsp from https://winfsp.dev/ to use Smart Sync (`rclone mount`) on Windows."
        );
    }
    #[cfg(any(
        target_os = "freebsd",
        target_os = "openbsd",
        target_os = "netbsd"
    ))]
    {
        if Path::new("/dev/fuse").exists()
            || Command::new("mount_fusefs")
                .arg("-h")
                .stdout(Stdio::null())
                .stderr(Stdio::null())
                .status()
                .is_ok()
        {
            return Ok("FUSE available (/dev/fuse)".to_string());
        }
        bail!("FUSE not found. Load `fusefs` (e.g. `kldload fusefs` on FreeBSD) to use Smart Sync (`rclone mount`).");
    }
    #[cfg(not(any(
        target_os = "linux",
        target_os = "freebsd",
        target_os = "openbsd",
        target_os = "netbsd",
        target_os = "windows"
    )))]
    {
        bail!("Smart Sync mount is not supported on this platform");
    }
}

/// Starts an on-demand Smart Sync virtual drive via `rclone mount --vfs-cache-mode full`.
pub fn start_smart_mount(paths: &AppPaths, config: &AppConfig, mountpoint: &Path) -> Result<u32> {
    if config.enabled_accounts().is_empty() {
        bail!("add at least one cloud account before mounting");
    }
    check_mount_support()?;
    paths.ensure_dirs()?;
    fs::create_dir_all(mountpoint)
        .with_context(|| format!("failed to create mountpoint {}", mountpoint.display()))?;
    rclone::write_rclone_config(paths, config)?;

    let vault = format!("{VAULT_REMOTE_NAME}:");
    let mut cmd = rclone::rclone_command(Some(paths));
    cmd.args(["mount", &vault])
        .arg(mountpoint)
        .arg("--ask-password=false")
        .arg("--config")
        .arg(paths.rclone_conf())
        .args([
            "--vfs-cache-mode",
            "full",
            "--vfs-cache-max-age",
            "24h",
        ])
        .stdout(Stdio::null())
        .stderr(Stdio::null());

    let mut child = cmd.spawn().context("failed to spawn `rclone mount`")?;
    let pid = child.id();
    let pid_file = mount_pid_file(paths);
    let _ = crate::write_private_atomic(
        &pid_file,
        format!("{pid}\n{}", mountpoint.display()).as_bytes(),
    );
    // Reap exited child in the background so it never lingers as a <defunct> zombie.
    std::thread::spawn(move || {
        let _ = child.wait();
    });
    Ok(pid)
}

/// Unmounts an active Smart Sync virtual drive and clears `data/mount.pid`.
pub fn stop_smart_mount(paths: &AppPaths, mountpoint: &Path) -> Result<()> {
    #[cfg(not(any(
        target_os = "linux",
        target_os = "freebsd",
        target_os = "openbsd",
        target_os = "netbsd"
    )))]
    let _ = mountpoint;
    #[cfg(any(
        target_os = "linux",
        target_os = "freebsd",
        target_os = "openbsd",
        target_os = "netbsd"
    ))]
    {
        let mut ok = false;
        for (bin, args) in [
            ("fusermount3", vec!["-u"]),
            ("fusermount", vec!["-u"]),
            ("umount", vec![]),
        ] {
            if let Ok(st) = Command::new(bin).args(&args).arg(mountpoint).status()
                && st.success()
            {
                ok = true;
                break;
            }
        }
        if !ok && let Ok(raw) = fs::read_to_string(mount_pid_file(paths))
            && let Some(pid_line) = raw.lines().next()
            && let Ok(pid) = pid_line.trim().parse::<u32>()
            && is_pid_rclone(pid)
        {
            let _ = Command::new("kill").arg(pid.to_string()).status();
        }
    }
    #[cfg(target_os = "windows")]
    {
        if let Ok(raw) = fs::read_to_string(mount_pid_file(paths))
            && let Some(pid_line) = raw.lines().next()
        {
            let _ = Command::new("taskkill")
                .args(["/F", "/PID", pid_line.trim()])
                .status();
        }
    }
    let _ = fs::remove_file(mount_pid_file(paths));
    Ok(())
}

pub fn active_mount_info(paths: &AppPaths) -> Option<(u32, String)> {
    let pid_file = mount_pid_file(paths);
    let raw = fs::read_to_string(&pid_file).ok()?;
    let mut lines = raw.lines();
    let pid: u32 = lines.next()?.trim().parse().ok()?;
    if !is_pid_alive(pid) {
        let _ = fs::remove_file(&pid_file);
        return None;
    }
    let mp = lines.next().unwrap_or("").trim().to_string();
    Some((pid, mp))
}

fn webdav_pid_file(paths: &AppPaths) -> PathBuf {
    paths.data_dir.join("webdav.pid")
}

#[cfg(unix)]
fn is_pid_rclone(pid: u32) -> bool {
    #[cfg(target_os = "linux")]
    {
        if let Ok(comm) = fs::read_to_string(format!("/proc/{pid}/comm"))
            && comm.to_ascii_lowercase().contains("rclone")
        {
            return true;
        }
        if let Ok(cmdline) = fs::read(format!("/proc/{pid}/cmdline"))
            && String::from_utf8_lossy(&cmdline)
                .to_ascii_lowercase()
                .contains("rclone")
        {
            return true;
        }
        false
    }
    #[cfg(not(target_os = "linux"))]
    {
        is_pid_alive(pid)
    }
}

fn is_pid_alive(pid: u32) -> bool {
    #[cfg(unix)]
    {
        if pid == 0 || pid > i32::MAX as u32 {
            return false;
        }
        // SAFETY: signal 0 only checks process existence/permission without delivering a signal.
        unsafe { libc::kill(pid as libc::pid_t, 0) == 0 }
    }
    #[cfg(target_os = "windows")]
    {
        std::process::Command::new("tasklist")
            .args(["/FI", &format!("PID eq {pid}"), "/NH"])
            .output()
            .is_ok_and(|o| String::from_utf8_lossy(&o.stdout).contains(&pid.to_string()))
    }
    #[cfg(not(any(unix, target_os = "windows")))]
    {
        let _ = pid;
        false
    }
}

/// Starts an authenticated `rclone serve webdav` gateway for iOS Files, macOS Finder, or LAN browsers.
/// Credentials are passed via `RCLONE_USER` / `RCLONE_PASS` env vars so they never appear on argv.
pub fn start_webdav_gateway(
    paths: &AppPaths,
    config: &AppConfig,
    addr: &str,
    user: &str,
    pass_plain: &str,
) -> Result<(u32, String)> {
    if config.enabled_accounts().is_empty() {
        bail!("add at least one cloud account before starting WebDAV");
    }
    let clean_addr = addr.trim();
    if clean_addr.is_empty() || clean_addr.chars().any(|c| c.is_whitespace() || c.is_control()) {
        bail!("invalid WebDAV bind address '{clean_addr}' (expected e.g. 127.0.0.1:8085)");
    }
    let clean_user = user.trim();
    if clean_user.is_empty() || clean_user.chars().any(char::is_control) {
        bail!("WebDAV username must not be empty");
    }
    if pass_plain.len() < 8 {
        bail!("WebDAV password must be at least 8 characters");
    }
    paths.ensure_dirs()?;
    if active_webdav_info(paths).is_some() {
        let _ = stop_webdav_gateway(paths);
    }
    rclone::write_rclone_config(paths, config)?;

    let vault = format!("{VAULT_REMOTE_NAME}:");
    let mut cmd = rclone::rclone_command(Some(paths));
    cmd.args([
        "serve",
        "webdav",
        &vault,
        "--addr",
        clean_addr,
        "--vfs-cache-mode",
        "writes",
        "--ask-password=false",
        "--config",
    ])
    .arg(paths.rclone_conf())
    .env("RCLONE_USER", clean_user)
    .env("RCLONE_PASS", pass_plain)
    .stdout(Stdio::null())
    .stderr(Stdio::null());

    let mut child = cmd.spawn().context("failed to spawn `rclone serve webdav`")?;
    let pid = child.id();
    let url = format!("http://{clean_addr}/");
    let pid_file = webdav_pid_file(paths);
    let _ = crate::write_private_atomic(
        &pid_file,
        format!("{pid}\n{url}\n{clean_user}").as_bytes(),
    );
    // Reap exited child in the background so it never lingers as a <defunct> zombie.
    std::thread::spawn(move || {
        let _ = child.wait();
    });
    Ok((pid, url))
}

/// Stops any running WebDAV gateway started by CryptBox and removes `data/webdav.pid`.
pub fn stop_webdav_gateway(paths: &AppPaths) -> Result<()> {
    let pid_file = webdav_pid_file(paths);
    if let Ok(raw) = fs::read_to_string(&pid_file)
        && let Some(pid_line) = raw.lines().next()
    {
        let pid_str = pid_line.trim();
        #[cfg(unix)]
        if let Ok(pid) = pid_str.parse::<u32>()
            && is_pid_rclone(pid)
        {
            let _ = std::process::Command::new("kill")
                .arg(pid.to_string())
                .stdout(Stdio::null())
                .stderr(Stdio::null())
                .status();
        }
        #[cfg(target_os = "windows")]
        {
            let _ = std::process::Command::new("taskkill")
                .args(["/F", "/PID", pid_str])
                .stdout(Stdio::null())
                .stderr(Stdio::null())
                .status();
        }
    }
    let _ = fs::remove_file(&pid_file);
    Ok(())
}

/// Returns `(pid, url, user)` if the WebDAV gateway is currently running.
pub fn active_webdav_info(paths: &AppPaths) -> Option<(u32, String, String)> {
    let pid_file = webdav_pid_file(paths);
    let raw = fs::read_to_string(&pid_file).ok()?;
    let mut lines = raw.lines();
    let pid: u32 = lines.next()?.trim().parse().ok()?;
    if !is_pid_alive(pid) {
        let _ = fs::remove_file(&pid_file);
        return None;
    }
    let url = lines.next().unwrap_or("").trim().to_string();
    let user = lines.next().unwrap_or("").trim().to_string();
    Some((pid, url, user))
}
