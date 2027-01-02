use crate::config::AppPaths;
use crate::sync::SyncState;
use anyhow::{Context, Result};
use fs2::FileExt;
use std::fs::{self, File, OpenOptions};
use std::path::Path;

#[derive(Clone, Copy)]
struct Rgb(u8, u8, u8);

#[derive(Clone, Copy)]
struct Pt(f32, f32);

#[allow(dead_code)]
fn blend_px(buf: &mut [u8], size: usize, x: i32, y: i32, color: Rgb, a: f32) {
    if x < 0 || y < 0 || x >= size as i32 || y >= size as i32 || a <= 0.0 {
        return;
    }
    let alpha = a.clamp(0.0, 1.0);
    let idx = ((y as usize) * size + (x as usize)) * 4;
    let da = buf[idx + 3] as f32 / 255.0;
    let out_a = alpha + da * (1.0 - alpha);
    if out_a <= 0.0 {
        return;
    }
    buf[idx] = ((color.0 as f32 * alpha + buf[idx] as f32 * da * (1.0 - alpha)) / out_a) as u8;
    buf[idx + 1] = ((color.1 as f32 * alpha + buf[idx + 1] as f32 * da * (1.0 - alpha)) / out_a) as u8;
    buf[idx + 2] = ((color.2 as f32 * alpha + buf[idx + 2] as f32 * da * (1.0 - alpha)) / out_a) as u8;
    buf[idx + 3] = (out_a * 255.0) as u8;
}

fn dist_to_segment(p: Pt, a: Pt, b: Pt) -> f32 {
    let dx = b.0 - a.0;
    let dy = b.1 - a.1;
    let len2 = dx * dx + dy * dy;
    if len2 == 0.0 {
        return ((p.0 - a.0).powi(2) + (p.1 - a.1).powi(2)).sqrt();
    }
    let t = (((p.0 - a.0) * dx + (p.1 - a.1) * dy) / len2).clamp(0.0, 1.0);
    let cx = a.0 + t * dx;
    let cy = a.1 + t * dy;
    ((p.0 - cx).powi(2) + (p.1 - cy).powi(2)).sqrt()
}

fn draw_line(buf: &mut [u8], size: usize, a: Pt, b: Pt, half_w: f32, color: Rgb) {
    let min_x = (a.0.min(b.0) - half_w - 1.5).floor() as i32;
    let max_x = (a.0.max(b.0) + half_w + 1.5).ceil() as i32;
    let min_y = (a.1.min(b.1) - half_w - 1.5).floor() as i32;
    let max_y = (a.1.max(b.1) + half_w + 1.5).ceil() as i32;
    for y in min_y..=max_y {
        for x in min_x..=max_x {
            let d = dist_to_segment(Pt(x as f32 + 0.5, y as f32 + 0.5), a, b);
            let cov = (half_w + 0.65 - d).clamp(0.0, 1.0);
            if cov > 0.0 {
                blend_px(buf, size, x, y, color, cov);
            }
        }
    }
}

#[inline]
fn sd_circle(px: f32, py: f32, cx: f32, cy: f32, r: f32) -> f32 {
    ((px - cx).powi(2) + (py - cy).powi(2)).sqrt() - r
}

#[inline]
fn sd_round_rect(px: f32, py: f32, cx: f32, cy: f32, hw: f32, hh: f32, r: f32) -> f32 {
    let qx = (px - cx).abs() - (hw - r);
    let qy = (py - cy).abs() - (hh - r);
    let out = (qx.max(0.0).powi(2) + qy.max(0.0).powi(2)).sqrt();
    out + qx.max(qy).min(0.0) - r
}

/// Smooth mathematically seamless signed-distance-field cloud silhouette.
#[inline]
fn sd_cloud(px: f32, py: f32, cx: f32, cy: f32, sc: f32) -> f32 {
    let u = (px - cx) / sc;
    let v = (py - cy) / sc;
    let d_left = sd_circle(u, v, -0.22, 0.06, 0.19);
    let d_top = sd_circle(u, v, -0.02, -0.07, 0.24);
    let d_right = sd_circle(u, v, 0.21, 0.07, 0.18);
    let d_base = sd_round_rect(u, v, 0.0, 0.14, 0.25, 0.11, 0.09);
    d_left.min(d_top).min(d_right).min(d_base) * sc
}

#[inline]
fn mix_u8(a: u8, b: u8, t: f32) -> u8 {
    let t = t.clamp(0.0, 1.0);
    (a as f32 * (1.0 - t) + b as f32 * t).round() as u8
}

#[inline]
fn over_rgba(dst: &mut [f32; 4], r: u8, g: u8, b: u8, a: f32) {
    let sa = a.clamp(0.0, 1.0);
    if sa <= 0.0 {
        return;
    }
    let out_a = sa + dst[3] * (1.0 - sa);
    if out_a <= 0.0 {
        return;
    }
    dst[0] = (r as f32 * sa + dst[0] * dst[3] * (1.0 - sa)) / out_a;
    dst[1] = (g as f32 * sa + dst[1] * dst[3] * (1.0 - sa)) / out_a;
    dst[2] = (b as f32 * sa + dst[2] * dst[3] * (1.0 - sa)) / out_a;
    dst[3] = out_a;
}

#[allow(dead_code)]
fn sd_segment(px: f32, py: f32, ax: f32, ay: f32, bx: f32, by: f32) -> f32 {
    let pax = px - ax;
    let pay = py - ay;
    let bax = bx - ax;
    let bay = by - ay;
    let h = ((pax * bax + pay * bay) / (bax * bax + bay * bay)).clamp(0.0, 1.0);
    ((pax - bax * h).powi(2) + (pay - bay * h).powi(2)).sqrt()
}

/// Renders the Nordic Vault app icon: Royal-Indigo (#1D4ED8) -> Cyan-Teal (#06B6D4) squircle
/// with a crisp white Cloud Vault silhouette, deep-indigo padlock keyhole, and emerald security dot.
pub fn render_app_icon_rgba_sized(size: usize) -> Vec<u8> {
    let mut buf = vec![0u8; size * size * 4];
    let aa = 1.0 / (size as f32 * 4.0);
    let sub_offsets = [0.125f32, 0.375, 0.625, 0.875];

    for y in 0..size {
        for x in 0..size {
            let mut acc = [0.0f32; 4];
            for sy in sub_offsets {
                for sx in sub_offsets {
                    let nx = (x as f32 + sx) / size as f32;
                    let ny = (y as f32 + sy) / size as f32;
                    let mut col = [0.0f32; 4];

                    // 1. Royal-Indigo (#1D4ED8) -> Cyan-Teal (#06B6D4) rounded squircle
                    let d_tile = sd_round_rect(nx, ny, 0.5, 0.5, 0.468, 0.468, 0.215);
                    if d_tile <= aa {
                        let cov = (0.5 - d_tile / (2.0 * aa)).clamp(0.0, 1.0);
                        let t = (nx * 0.65 + ny * 0.35).clamp(0.0, 1.0);
                        let cr = mix_u8(29, 6, t);
                        let cg = mix_u8(78, 182, t);
                        let cb = mix_u8(216, 212, t);
                        over_rgba(&mut col, cr, cg, cb, cov);

                        // Subtle inner top-left glass rim highlight
                        let d_rim = d_tile.abs();
                        if d_rim < 0.018 && ny < 0.52 {
                            let rim_cov = (1.0 - d_rim / 0.018) * 0.22 * cov;
                            over_rgba(&mut col, 255, 255, 255, rim_cov);
                        }
                    }

                    // 2. Crisp white Cloud Vault silhouette
                    let d_cloud = sd_cloud(nx, ny, 0.50, 0.50, 0.72);
                    if d_cloud <= aa {
                        let cov = (0.5 - d_cloud / (2.0 * aa)).clamp(0.0, 1.0);
                        over_rgba(&mut col, 255, 255, 255, cov);
                    }

                    // 3. Deep-indigo padlock keyhole cut-in at center of cloud
                    let d_hole_head = sd_circle(nx, ny, 0.50, 0.51, 0.044);
                    let d_hole_stem = sd_round_rect(nx, ny, 0.50, 0.57, 0.022, 0.048, 0.014);
                    let d_keyhole = d_hole_head.min(d_hole_stem);
                    if d_keyhole <= aa {
                        let cov = (0.5 - d_keyhole / (2.0 * aa)).clamp(0.0, 1.0);
                        over_rgba(&mut col, 30, 58, 138, cov);
                    }

                    // 4. Emerald security indicator dot (#34D399) at top-right
                    let d_dot = sd_circle(nx, ny, 0.72, 0.30, 0.055);
                    if d_dot <= aa {
                        let cov = (0.5 - d_dot / (2.0 * aa)).clamp(0.0, 1.0);
                        over_rgba(&mut col, 52, 211, 153, cov);
                    }

                    over_rgba(
                        &mut acc,
                        col[0].round() as u8,
                        col[1].round() as u8,
                        col[2].round() as u8,
                        col[3],
                    );
                }
            }
            let idx = (y * size + x) * 4;
            buf[idx] = acc[0].round().clamp(0.0, 255.0) as u8;
            buf[idx + 1] = acc[1].round().clamp(0.0, 255.0) as u8;
            buf[idx + 2] = acc[2].round().clamp(0.0, 255.0) as u8;
            buf[idx + 3] = (acc[3] * 255.0).round().clamp(0.0, 255.0) as u8;
        }
    }
    buf
}

/// Writes `cryptbox-512.png`, `cryptbox-256.png`, and `cryptbox-64.png` into `dir`.
pub fn dump_app_icons_png(dir: &Path) -> Result<()> {
    fs::create_dir_all(dir)?;
    for (sz, name) in [
        (512usize, "cryptbox-512.png"),
        (256usize, "cryptbox-256.png"),
        (64usize, "cryptbox-64.png"),
    ] {
        let rgba = render_app_icon_rgba_sized(sz);
        let path = dir.join(name);
        let file = File::create(&path)
            .with_context(|| format!("failed to create {}", path.display()))?;
        let mut encoder = png::Encoder::new(file, sz as u32, sz as u32);
        encoder.set_color(png::ColorType::Rgba);
        encoder.set_depth(png::BitDepth::Eight);
        let mut writer = encoder.write_header()?;
        writer.write_image_data(&rgba)?;
    }
    Ok(())
}

/// Number of animation frames used for the pulsing syncing toolbar icon.
pub const SYNC_PULSE_FRAMES: u8 = 4;

/// Renders a clean Cloud-Vault tray icon at `size`x`size` (e.g. 24 or 32):
/// - `Idle`: quiet neutral white cloud vault with dark-slate keyhole (no badge)
/// - `Syncing`: spinning royal-blue circle badge (`phase` drives rotation)
/// - `Paused`: amber pause circle badge
/// - `Error`: red error circle badge
pub fn render_state_rgba_sized_phase(state: SyncState, size: usize, phase: u8) -> Vec<u8> {
    let mut buf = vec![0u8; size * size * 4];
    let s = size as f32 / 32.0;
    let cloud_cx = 0.46f32;
    let cloud_cy = 0.46f32;
    let cloud_sc = 0.94f32;
    let sub_offsets = [0.125f32, 0.375, 0.625, 0.875];
    let aa = 0.9 / (size as f32 * 4.0);
    let p = phase % SYNC_PULSE_FRAMES;

    let (cloud_top, cloud_bot) = match state {
        SyncState::Uninitialized => (Rgb(203, 213, 225), Rgb(148, 163, 184)), // Muted Slate
        _ => (Rgb(255, 255, 255), Rgb(226, 232, 240)),                        // Clean White -> Cool Frost
    };

    for y in 0..size {
        for x in 0..size {
            let mut acc = [0.0f32; 4];
            for sy in sub_offsets {
                for sx in sub_offsets {
                    let nx = (x as f32 + sx) / size as f32;
                    let ny = (y as f32 + sy) / size as f32;
                    let mut col = [0.0f32; 4];

                    let d = sd_cloud(nx, ny, cloud_cx, cloud_cy, cloud_sc);

                    // Crisp dark outer contrast outline so the white cloud reads on both dark and light bars
                    let d_halo = d - 0.048;
                    if d_halo <= aa {
                        let cov = (0.5 - d_halo / (2.0 * aa)).clamp(0.0, 1.0) * 0.72;
                        over_rgba(&mut col, 15, 23, 42, cov);
                    }

                    // Clean white cloud silhouette with gentle vertical sheen
                    if d <= aa {
                        let cov = (0.5 - d / (2.0 * aa)).clamp(0.0, 1.0);
                        let vt = ((ny - 0.16) / 0.52).clamp(0.0, 1.0);
                        let cr = mix_u8(cloud_top.0, cloud_bot.0, vt);
                        let cg = mix_u8(cloud_top.1, cloud_bot.1, vt);
                        let cb = mix_u8(cloud_top.2, cloud_bot.2, vt);
                        over_rgba(&mut col, cr, cg, cb, cov);
                    }

                    // Crisp dark-slate padlock keyhole cut-in at center of cloud
                    let d_hole_head = sd_circle(nx, ny, cloud_cx, cloud_cy + 0.015, 0.040);
                    let d_hole_stem = sd_round_rect(nx, ny, cloud_cx, cloud_cy + 0.072, 0.018, 0.042, 0.012);
                    let d_keyhole = d_hole_head.min(d_hole_stem);
                    if d_keyhole <= aa {
                        let cov = (0.5 - d_keyhole / (2.0 * aa)).clamp(0.0, 1.0);
                        over_rgba(&mut col, 30, 41, 59, cov);
                    }

                    over_rgba(
                        &mut acc,
                        col[0].round() as u8,
                        col[1].round() as u8,
                        col[2].round() as u8,
                        col[3],
                    );
                }
            }
            let idx = (y * size + x) * 4;
            buf[idx] = acc[0].round().clamp(0.0, 255.0) as u8;
            buf[idx + 1] = acc[1].round().clamp(0.0, 255.0) as u8;
            buf[idx + 2] = acc[2].round().clamp(0.0, 255.0) as u8;
            buf[idx + 3] = (acc[3] * 255.0).round().clamp(0.0, 255.0) as u8;
        }
    }

    // Bottom-right status circle badge: omitted when Idle/Uninitialized
    if matches!(state, SyncState::Syncing | SyncState::Paused | SyncState::Error) {
        let (cx, cy) = (23.5 * s, 23.5 * s);
        let badge_r = 6.4 * s;
        let ring_r = 7.8 * s;
        let badge_color = match state {
            SyncState::Syncing => Rgb(37, 99, 235), // #2563EB Royal Blue
            SyncState::Paused => Rgb(245, 158, 11), // #F59E0B Amber
            SyncState::Error => Rgb(239, 68, 68),   // #EF4444 Red
            _ => Rgb(148, 163, 184),
        };

        let y_start = (14.0 * s).floor() as usize;
        let x_start = (14.0 * s).floor() as usize;
        for y in y_start..size {
            for x in x_start..size {
                let d = ((x as f32 + 0.5 - cx).powi(2) + (y as f32 + 0.5 - cy).powi(2)).sqrt();
                if d <= badge_r + 0.5 {
                    let cov = (badge_r + 0.5 - d).clamp(0.0, 1.0);
                    let idx = (y * size + x) * 4;
                    buf[idx] = 15;
                    buf[idx + 1] = 19;
                    buf[idx + 2] = 28;
                    buf[idx + 3] = 255;
                    blend_px(&mut buf, size, x as i32, y as i32, badge_color, cov);
                } else if d <= ring_r {
                    let cov = (ring_r - d).clamp(0.0, 1.0);
                    blend_px(&mut buf, size, x as i32, y as i32, Rgb(15, 19, 28), cov);
                }
            }
        }

        let glyph_white = Rgb(255, 255, 255);
        match state {
            SyncState::Syncing => {
                // Crisp spinning white dual-arc sync arrows inside blue circle
                let r = 3.2 * s;
                let rot = (p as f32) * std::f32::consts::FRAC_PI_2;
                let arcs = [(0.15f32 + rot, 2.35f32 + rot), (3.29f32 + rot, 5.49f32 + rot)];
                for (start_a, end_a) in arcs {
                    let steps = 16;
                    let mut prev = Pt(cx + start_a.cos() * r, cy + start_a.sin() * r);
                    for step in 1..=steps {
                        let a = start_a + (end_a - start_a) * (step as f32 / steps as f32);
                        let cur = Pt(cx + a.cos() * r, cy + a.sin() * r);
                        draw_line(&mut buf, size, prev, cur, 0.72 * s, glyph_white);
                        prev = cur;
                    }
                    let tip = Pt(cx + end_a.cos() * r, cy + end_a.sin() * r);
                    let wing1 = Pt(
                        tip.0 + (end_a - 2.35).cos() * 2.0 * s,
                        tip.1 + (end_a - 2.35).sin() * 2.0 * s,
                    );
                    let wing2 = Pt(
                        tip.0 + (end_a + 1.05).cos() * 1.8 * s,
                        tip.1 + (end_a + 1.05).sin() * 1.8 * s,
                    );
                    draw_line(&mut buf, size, tip, wing1, 0.6 * s, glyph_white);
                    draw_line(&mut buf, size, tip, wing2, 0.6 * s, glyph_white);
                }
            }
            SyncState::Paused => {
                draw_line(
                    &mut buf,
                    size,
                    Pt(21.9 * s, 21.0 * s),
                    Pt(21.9 * s, 26.0 * s),
                    0.85 * s,
                    glyph_white,
                );
                draw_line(
                    &mut buf,
                    size,
                    Pt(25.1 * s, 21.0 * s),
                    Pt(25.1 * s, 26.0 * s),
                    0.85 * s,
                    glyph_white,
                );
            }
            SyncState::Error => {
                // Crisp white X inside red error circle
                draw_line(
                    &mut buf,
                    size,
                    Pt(21.2 * s, 21.2 * s),
                    Pt(25.8 * s, 25.8 * s),
                    0.85 * s,
                    glyph_white,
                );
                draw_line(
                    &mut buf,
                    size,
                    Pt(25.8 * s, 21.2 * s),
                    Pt(21.2 * s, 25.8 * s),
                    0.85 * s,
                    glyph_white,
                );
            }
            _ => {}
        }
    }

    buf
}

pub fn render_state_rgba_sized(state: SyncState, size: usize) -> Vec<u8> {
    render_state_rgba_sized_phase(state, size, 0)
}

pub fn render_state_rgba(state: SyncState) -> Vec<u8> {
    render_state_rgba_sized_phase(state, 32, 0)
}

/// Writes crisp 32x32 RGBA tray PNGs (including 4 pulsing syncing frames) for hicolor icon theme
/// installation (GNOME AppIndicator).
pub fn dump_tray_icons_png(dir: &Path) -> Result<()> {
    fs::create_dir_all(dir)?;
    let write_png = |rgba: &[u8], name: &str| -> Result<()> {
        let path = dir.join(name);
        let file = File::create(&path)
            .with_context(|| format!("failed to create {}", path.display()))?;
        let mut encoder = png::Encoder::new(file, 32, 32);
        encoder.set_color(png::ColorType::Rgba);
        encoder.set_depth(png::BitDepth::Eight);
        let mut writer = encoder.write_header()?;
        writer.write_image_data(rgba)?;
        Ok(())
    };
    for (state, name) in [
        (SyncState::Idle, "cryptbox-tray-idle.png"),
        (SyncState::Syncing, "cryptbox-tray-syncing.png"),
        (SyncState::Paused, "cryptbox-tray-paused.png"),
        (SyncState::Error, "cryptbox-tray-error.png"),
    ] {
        write_png(&render_state_rgba_sized_phase(state, 32, 0), name)?;
    }
    for phase in 0..SYNC_PULSE_FRAMES {
        let name = format!("cryptbox-tray-syncing-{phase}.png");
        write_png(
            &render_state_rgba_sized_phase(SyncState::Syncing, 32, phase),
            &name,
        )?;
    }
    Ok(())
}

#[cfg(target_os = "linux")]
fn terminate_stale_linux_tray_procs() {
    let my_pid = std::process::id();
    let Ok(rd) = fs::read_dir("/proc") else {
        return;
    };
    for ent in rd.flatten() {
        let fname = ent.file_name().to_string_lossy().to_string();
        let Ok(pid) = fname.parse::<u32>() else {
            continue;
        };
        if pid == my_pid {
            continue;
        }
        let cmdline_path = ent.path().join("cmdline");
        let Ok(raw) = fs::read(&cmdline_path) else {
            continue;
        };
        let args: Vec<&str> = raw
            .split(|b| *b == 0)
            .filter(|s| !s.is_empty())
            .filter_map(|s| std::str::from_utf8(s).ok())
            .collect();
        if args.len() >= 2
            && args[args.len() - 1] == "tray"
            && args[0].ends_with("cryptbox")
        {
            let _ = std::process::Command::new("kill")
                .args(["-TERM", &pid.to_string()])
                .status();
        }
    }
}

/// Spawns `cryptbox tray` in the background if no tray instance is currently running.
/// If an older tray version is still holding `tray.lock` after an upgrade, replaces it cleanly.
pub fn ensure_tray_running(paths: &AppPaths) {
    let _ = paths.ensure_dirs();
    let lock_path = paths.data_dir.join("tray.lock");
    let pid_path = paths.data_dir.join("tray.pid");
    let expected_suffix = format!(":{}", env!("CARGO_PKG_VERSION"));
    if let Ok(f) = OpenOptions::new()
        .create(true)
        .write(true)
        .truncate(false)
        .open(&lock_path)
    {
        if f.try_lock_exclusive().is_err() {
            let pid_content = fs::read_to_string(&pid_path).unwrap_or_default();
            if pid_content.trim().ends_with(&expected_suffix) {
                return; // Current version tray is already running
            }
            if let Some(pid_str) = pid_content.trim().split(':').next()
                && let Ok(pid) = pid_str.parse::<u32>()
            {
                #[cfg(unix)]
                {
                    let _ = std::process::Command::new("kill")
                        .args(["-TERM", &pid.to_string()])
                        .status();
                }
                #[cfg(target_os = "windows")]
                {
                    let _ = std::process::Command::new("taskkill")
                        .args(["/PID", &pid.to_string(), "/F"])
                        .status();
                }
            } else {
                #[cfg(target_os = "linux")]
                terminate_stale_linux_tray_procs();
            }
            for _ in 0..6 {
                std::thread::sleep(std::time::Duration::from_millis(100));
                if let Ok(lf) = OpenOptions::new().read(true).write(true).open(&lock_path)
                    && lf.try_lock_exclusive().is_ok()
                {
                    let _ = lf.unlock();
                    break;
                }
            }
        } else {
            let _ = f.unlock();
        }
    }
    spawn_self("tray");
}

fn spawn_self(arg: &str) {
    if let Ok(exe) = std::env::current_exe() {
        let mut cmd = std::process::Command::new(exe);
        cmd.arg(arg);
        #[cfg(target_os = "windows")]
        if arg == "daemon" || arg == "sync" || arg == "tray" {
            use std::os::windows::process::CommandExt;
            const CREATE_NO_WINDOW: u32 = 0x0800_0000;
            cmd.creation_flags(CREATE_NO_WINDOW);
        }
        let _ = cmd.spawn();
    }
}

#[cfg(any(
    target_os = "linux",
    target_os = "freebsd",
    target_os = "openbsd",
    target_os = "netbsd"
))]
mod linux_tray {
    use super::*;
    use crate::config::AppConfig;
    use crate::ipc::{self, IpcRequest};
    use crate::sync::SyncStatus;
    use ksni::blocking::TrayMethods;
    use std::time::Duration;

    struct CryptBoxTray {
        paths: AppPaths,
        status: SyncStatus,
        quota: Option<crate::rclone::PoolQuota>,
        daemon_running: bool,
        pulse_frame: u8,
    }

    fn truncate_tray_text(s: &str, max_chars: usize) -> String {
        let mut chars = s.chars();
        let taken: String = chars.by_ref().take(max_chars).collect();
        if chars.next().is_some() {
            format!("{taken}…")
        } else {
            taken
        }
    }

    fn format_reason_line(status: &SyncStatus, daemon_running: bool) -> Option<String> {
        if !daemon_running {
            return Some("Reason: Background sync is off".to_string());
        }
        if status.state == SyncState::Paused || status.paused {
            if let Some(banner) = &status.quota_limited_banner
                && !banner.trim().is_empty()
            {
                return Some(format!("Reason: {}", truncate_tray_text(banner.trim(), 84)));
            }
            if let Some(until) = status.paused_until {
                let local_until = chrono::DateTime::<chrono::Local>::from(until);
                return Some(format!(
                    "Paused until {} (select Resume Syncing)",
                    local_until.format("%H:%M")
                ));
            }
            if !status.message.trim().is_empty() {
                return Some(format!(
                    "Reason: {}",
                    truncate_tray_text(status.message.trim(), 84)
                ));
            }
            return Some("Paused by user (select Resume Syncing)".to_string());
        }
        if status.state == SyncState::Error {
            let raw = status
                .last_error
                .as_deref()
                .filter(|s| !s.trim().is_empty())
                .unwrap_or(status.message.as_str());
            if !raw.trim().is_empty() {
                return Some(format!("Error: {}", truncate_tray_text(raw.trim(), 84)));
            }
        }
        if let Some(warn) = status.integrity_warnings.first() {
            return Some(format!("Warning: {}", truncate_tray_text(warn.trim(), 84)));
        }
        if !status.conflicts.is_empty() {
            return Some(format!(
                "Conflicts: {} file(s) need review",
                status.conflicts.len()
            ));
        }
        if status.state == SyncState::Syncing
            && status.progress.is_none()
            && !status.message.trim().is_empty()
        {
            return Some(format!(
                "Activity: {}",
                truncate_tray_text(status.message.trim(), 84)
            ));
        }
        None
    }

    fn format_transfer_lines(status: &SyncStatus) -> Vec<String> {
        let mut lines = Vec::new();
        if status.state == SyncState::Syncing
            && let Some(prog) = &status.progress
        {
            let mut summary = format!(
                "Transfer: {:.0}% • {}/s",
                prog.percent,
                crate::rclone::format_bytes(prog.speed_bps as u64)
            );
            if prog.bytes_total > 0 {
                summary.push_str(&format!(
                    " • {} / {}",
                    crate::rclone::format_bytes(prog.bytes_done),
                    crate::rclone::format_bytes(prog.bytes_total)
                ));
            }
            if let Some(eta) = prog.eta_secs {
                summary.push_str(&format!(" • ETA {eta}s"));
            }
            lines.push(summary);
            if !prog.current_file.is_empty() {
                let prefix = if prog.active_transfers.len() > 1 {
                    format!("Files ({} active): ", prog.active_transfers.len())
                } else {
                    "File: ".to_string()
                };
                lines.push(format!("{prefix}{}", truncate_tray_text(&prog.current_file, 64)));
            }
        }
        lines
    }

    fn format_storage_line(quota: Option<&crate::rclone::PoolQuota>) -> Option<String> {
        let q = quota?;
        if q.total_bytes == 0 {
            return None;
        }
        let pct = (q.used_bytes as f64 / q.total_bytes as f64 * 100.0).clamp(0.0, 100.0);
        Some(format!(
            "Storage: {:.0}% used ({} / {}, {} free)",
            pct,
            crate::rclone::format_bytes(q.used_bytes),
            crate::rclone::format_bytes(q.total_bytes),
            crate::rclone::format_bytes(q.free_bytes),
        ))
    }

    fn rgba_to_argb_icon(rgba: Vec<u8>, size: i32) -> ksni::Icon {
        let mut data = rgba;
        for px in data.as_chunks_mut::<4>().0 {
            px.rotate_right(1); // RGBA -> ARGB
        }
        ksni::Icon {
            width: size,
            height: size,
            data,
        }
    }

    fn state_theme_icon_name(state: SyncState, pulse_frame: u8) -> String {
        match state {
            SyncState::Idle | SyncState::Uninitialized => "cryptbox-tray-idle".to_string(),
            SyncState::Syncing => {
                let p = pulse_frame % SYNC_PULSE_FRAMES;
                let frame_name = format!("cryptbox-tray-syncing-{p}");
                let frame_path = format!("/usr/share/icons/hicolor/32x32/apps/{frame_name}.png");
                if Path::new(&frame_path).exists() {
                    frame_name
                } else {
                    "cryptbox-tray-syncing".to_string()
                }
            }
            SyncState::Paused => "cryptbox-tray-paused".to_string(),
            SyncState::Error => "cryptbox-tray-error".to_string(),
        }
    }

    impl ksni::Tray for CryptBoxTray {
        fn id(&self) -> String {
            "cryptbox".to_string()
        }

        fn category(&self) -> ksni::Category {
            ksni::Category::ApplicationStatus
        }

        fn status(&self) -> ksni::Status {
            ksni::Status::Active
        }

        fn title(&self) -> String {
            if self.status.state == SyncState::Syncing
                && let Some(prog) = &self.status.progress
            {
                return format!(
                    "CryptBox — Syncing {:.0}% ({}/s)",
                    prog.percent,
                    crate::rclone::format_bytes(prog.speed_bps as u64)
                );
            }
            format!("CryptBox — {}", self.status.state.label())
        }

        fn icon_theme_path(&self) -> String {
            if Path::new("/usr/share/icons/hicolor/32x32/apps/cryptbox-tray-idle.png").exists() {
                "/usr/share/icons/hicolor".to_string()
            } else {
                String::new()
            }
        }

        fn icon_name(&self) -> String {
            let name = state_theme_icon_name(self.status.state, self.pulse_frame);
            let p = format!("/usr/share/icons/hicolor/32x32/apps/{name}.png");
            if Path::new(&p).exists() {
                name
            } else if Path::new("/usr/share/icons/hicolor/48x48/apps/cryptbox.png").exists() {
                "cryptbox".to_string()
            } else {
                String::new()
            }
        }

        fn icon_pixmap(&self) -> Vec<ksni::Icon> {
            vec![
                rgba_to_argb_icon(
                    render_state_rgba_sized_phase(self.status.state, 24, self.pulse_frame),
                    24,
                ),
                rgba_to_argb_icon(
                    render_state_rgba_sized_phase(self.status.state, 32, self.pulse_frame),
                    32,
                ),
            ]
        }

        fn tool_tip(&self) -> ksni::ToolTip {
            let mut parts = Vec::new();
            let xfer = format_transfer_lines(&self.status);
            if !xfer.is_empty() {
                parts.extend(xfer);
            } else if let Some(reason) = format_reason_line(&self.status, self.daemon_running) {
                parts.push(reason);
            } else {
                parts.push(self.status.message.clone());
            }
            if let Some(storage) = format_storage_line(self.quota.as_ref()) {
                parts.push(storage);
            }
            ksni::ToolTip {
                title: format!("CryptBox — {}", self.status.state.label()),
                description: parts.join("\n"),
                ..Default::default()
            }
        }

        fn activate(&mut self, _x: i32, _y: i32, _xdg_token: Option<String>) {
            spawn_self("popover");
        }

        fn menu(&self) -> Vec<ksni::MenuItem<Self>> {
            use ksni::menu::*;

            let status_label = if self.status.state == SyncState::Syncing
                && let Some(prog) = &self.status.progress
            {
                let file_part = if prog.current_file.is_empty() {
                    String::new()
                } else {
                    format!(" • {}", prog.current_file)
                };
                format!(
                    "Syncing: {:.0}% • {}/s{}",
                    prog.percent,
                    crate::rclone::format_bytes(prog.speed_bps as u64),
                    file_part
                )
            } else if let Some(ts) = self.status.last_sync_at {
                format!(
                    "{} (last sync: {})",
                    self.status.state.label(),
                    ts.format("%H:%M:%S UTC")
                )
            } else {
                self.status.state.label().to_string()
            };

            let daemon_label = if self.daemon_running {
                "Background Sync: Active"
            } else {
                "Background Sync: Off"
            };

            let pause_label = if self.status.paused {
                "Resume Syncing"
            } else {
                "Pause Syncing"
            };

            let mut items: Vec<ksni::MenuItem<Self>> = Vec::new();
            items.push(
                StandardItem {
                    label: status_label,
                    enabled: false,
                    ..Default::default()
                }
                .into(),
            );
            if let Some(reason) = format_reason_line(&self.status, self.daemon_running) {
                items.push(
                    StandardItem {
                        label: reason,
                        enabled: false,
                        ..Default::default()
                    }
                    .into(),
                );
            }
            for xfer_line in format_transfer_lines(&self.status) {
                items.push(
                    StandardItem {
                        label: xfer_line,
                        enabled: false,
                        ..Default::default()
                    }
                    .into(),
                );
            }
            if let Some(storage) = format_storage_line(self.quota.as_ref()) {
                items.push(
                    StandardItem {
                        label: storage,
                        enabled: false,
                        ..Default::default()
                    }
                    .into(),
                );
            }
            items.push(
                StandardItem {
                    label: daemon_label.to_string(),
                    enabled: false,
                    ..Default::default()
                }
                .into(),
            );
            items.push(MenuItem::Separator);
            items.push(
                StandardItem {
                    label: "Show Quick Status".into(),
                    icon_name: "cryptbox".into(),
                    activate: Box::new(|_, _| spawn_self("popover")),
                    ..Default::default()
                }
                .into(),
            );
            items.push(
                StandardItem {
                    label: "Open CryptBox".into(),
                    icon_name: "cryptbox".into(),
                    activate: Box::new(|_, _| spawn_self("gui")),
                    ..Default::default()
                }
                .into(),
            );
            items.push(
                StandardItem {
                    label: "Open Sync Folder".into(),
                    icon_name: "folder".into(),
                    activate: Box::new(|this: &mut Self, _| {
                        if let Ok(cfg) = AppConfig::load(&this.paths) {
                            crate::open_folder_in_file_manager(&cfg.sync_dir);
                        }
                    }),
                    ..Default::default()
                }
                .into(),
            );
            items.push(MenuItem::Separator);
            items.push(
                StandardItem {
                    label: "Sync Now".into(),
                    icon_name: "view-refresh".into(),
                    activate: Box::new(|this: &mut Self, _| {
                        if ipc::send_request(
                            &this.paths,
                            &IpcRequest::SyncNow {
                                resync: false,
                                force: false,
                            },
                        )
                        .is_err()
                        {
                            spawn_self("sync");
                        }
                    }),
                    ..Default::default()
                }
                .into(),
            );
            items.push(
                StandardItem {
                    label: pause_label.into(),
                    icon_name: if self.status.paused {
                        "media-playback-start".into()
                    } else {
                        "media-playback-pause".into()
                    },
                    activate: Box::new(|this: &mut Self, _| {
                        let req = if this.status.paused {
                            IpcRequest::Resume
                        } else {
                            IpcRequest::Pause
                        };
                        let _ = ipc::send_request(&this.paths, &req);
                    }),
                    ..Default::default()
                }
                .into(),
            );
            if !self.status.paused {
                items.push(
                    StandardItem {
                        label: "Pause for 1 Hour".into(),
                        icon_name: "alarm-symbolic".into(),
                        activate: Box::new(|this: &mut Self, _| {
                            let _ = ipc::send_request(&this.paths, &IpcRequest::PauseFor { seconds: 3600 });
                        }),
                        ..Default::default()
                    }
                    .into(),
                );
                items.push(
                    StandardItem {
                        label: "Pause Until Tomorrow".into(),
                        icon_name: "appointment-soon".into(),
                        activate: Box::new(|this: &mut Self, _| {
                            let _ = crate::sync::pause_until_tomorrow(&this.paths);
                        }),
                        ..Default::default()
                    }
                    .into(),
                );
            }
            items.push(
                StandardItem {
                    label: "Lock Vault Now".into(),
                    icon_name: "system-lock-screen".into(),
                    activate: Box::new(|this: &mut Self, _| {
                        let _ = crate::config::trigger_panic_lock(&this.paths);
                    }),
                    ..Default::default()
                }
                .into(),
            );
            items.push(MenuItem::Separator);
            items.push(
                StandardItem {
                    label: "Quit Tray".into(),
                    icon_name: "application-exit".into(),
                    activate: Box::new(|_, _| std::process::exit(0)),
                    ..Default::default()
                }
                .into(),
            );
            items
        }
    }

    fn file_stamp(path: &Path) -> Option<(u64, std::time::SystemTime)> {
        let meta = std::fs::metadata(path).ok()?;
        Some((meta.len(), meta.modified().ok()?))
    }

    pub fn run(paths: AppPaths) -> Result<()> {
        crate::ipc::ensure_daemon_running(&paths);
        let initial_status = SyncStatus::load(&paths);
        let initial_quota = crate::rclone::load_quota_cache(&paths);
        let daemon_running = ipc::is_daemon_running(&paths);
        let mut last_stamp = file_stamp(&paths.status_json());
        let mut last_quota_stamp = file_stamp(&paths.quota_cache_json());
        let mut last_alive = daemon_running;
        let mut last_state = initial_status.state;
        let mut last_pulse_frame: u8 = 0;

        let tray = CryptBoxTray {
            paths: paths.clone(),
            status: initial_status,
            quota: initial_quota,
            daemon_running,
            pulse_frame: 0,
        };

        let handle = tray.spawn().context(
            "failed to register system tray icon over D-Bus (is a desktop session running?)",
        )?;

        let mut pulse_frame: u8 = 0;
        loop {
            let sleep_ms = if last_state == SyncState::Syncing {
                450
            } else {
                2500
            };
            std::thread::sleep(Duration::from_millis(sleep_ms));
            let cur_stamp = file_stamp(&paths.status_json());
            let new_status = if cur_stamp != last_stamp {
                Some(SyncStatus::load(&paths))
            } else {
                None
            };
            let cur_quota_stamp = file_stamp(&paths.quota_cache_json());
            let new_quota = if cur_quota_stamp != last_quota_stamp {
                Some(crate::rclone::load_quota_cache(&paths))
            } else {
                None
            };
            let cur_state = new_status.as_ref().map(|s| s.state).unwrap_or(last_state);
            let alive = ipc::is_daemon_running(&paths);
            if cur_state == SyncState::Syncing {
                pulse_frame = (pulse_frame + 1) % SYNC_PULSE_FRAMES;
            } else {
                pulse_frame = 0;
            }
            if new_status.is_some()
                || new_quota.is_some()
                || alive != last_alive
                || pulse_frame != last_pulse_frame
            {
                let _ = handle.update(|t: &mut CryptBoxTray| {
                    if let Some(st) = new_status {
                        t.status = st;
                    }
                    if let Some(q) = new_quota {
                        t.quota = q;
                    }
                    t.daemon_running = alive;
                    t.pulse_frame = pulse_frame;
                });
            }
            last_stamp = cur_stamp;
            last_quota_stamp = cur_quota_stamp;
            last_alive = alive;
            last_state = cur_state;
            last_pulse_frame = pulse_frame;
        }
    }
}

#[cfg(target_os = "windows")]
mod windows_tray {
    use super::*;
    use crate::config::AppConfig;
    use crate::ipc::{self, IpcRequest};
    use crate::sync::SyncStatus;
    use std::time::{Duration, Instant};
    use tray_icon::menu::{Menu, MenuEvent, MenuItem, PredefinedMenuItem};
    use tray_icon::{Icon, MouseButton, MouseButtonState, TrayIconBuilder, TrayIconEvent};
    use windows_sys::Win32::UI::WindowsAndMessaging::{
        DispatchMessageW, MSG, PM_REMOVE, PeekMessageW, TranslateMessage,
    };

    pub fn run(paths: AppPaths) -> Result<()> {
        if paths.is_initialized() && !ipc::is_daemon_running(&paths) {
            spawn_self("daemon");
        }

        let mut last_state = SyncStatus::load(&paths).state;
        let icon = Icon::from_rgba(render_state_rgba(last_state), 32, 32)
            .context("failed to construct tray icon")?;

        let menu = Menu::new();
        let status_item = MenuItem::new(format!("CryptBox — {}", last_state.label()), false, None);
        let open_item = MenuItem::new("Open CryptBox", true, None);
        let folder_item = MenuItem::new("Open Sync Folder", true, None);
        let sync_item = MenuItem::new("Sync Now", true, None);
        let pause_item = MenuItem::new("Pause Syncing", true, None);
        let pause_1h_item = MenuItem::new("Pause for 1 Hour", true, None);
        let pause_tomorrow_item = MenuItem::new("Pause Until Tomorrow", true, None);
        let panic_lock_item = MenuItem::new("Lock Vault Now", true, None);
        let quit_item = MenuItem::new("Quit Tray", true, None);

        let _ = menu.append_items(&[
            &status_item,
            &PredefinedMenuItem::separator(),
            &open_item,
            &folder_item,
            &PredefinedMenuItem::separator(),
            &sync_item,
            &pause_item,
            &pause_1h_item,
            &pause_tomorrow_item,
            &panic_lock_item,
            &PredefinedMenuItem::separator(),
            &quit_item,
        ]);

        let tray = TrayIconBuilder::new()
            .with_menu(Box::new(menu))
            .with_tooltip(format!("CryptBox — {}", last_state.label()))
            .with_icon(icon)
            .build()
            .context("failed to create Windows system tray icon")?;

        let menu_rx = MenuEvent::receiver();
        let tray_rx = TrayIconEvent::receiver();
        let mut last_poll = Instant::now();
        let mut pulse_frame: u8 = 0;

        unsafe {
            let mut msg: MSG = std::mem::zeroed();
            loop {
                while PeekMessageW(&mut msg, std::ptr::null_mut(), 0, 0, PM_REMOVE) != 0 {
                    TranslateMessage(&msg);
                    DispatchMessageW(&msg);
                }

                while let Ok(ev) = tray_rx.try_recv() {
                    let open = matches!(
                        ev,
                        TrayIconEvent::Click {
                            button: MouseButton::Left,
                            button_state: MouseButtonState::Up,
                            ..
                        } | TrayIconEvent::DoubleClick {
                            button: MouseButton::Left,
                            ..
                        }
                    );
                    if open {
                        spawn_self("popover");
                    }
                }

                while let Ok(ev) = menu_rx.try_recv() {
                    if ev.id == open_item.id() {
                        spawn_self("gui");
                    } else if ev.id == folder_item.id() {
                        if let Ok(cfg) = AppConfig::load(&paths) {
                            crate::open_folder_in_file_manager(&cfg.sync_dir);
                        }
                    } else if ev.id == sync_item.id() {
                        if ipc::send_request(
                            &paths,
                            &IpcRequest::SyncNow {
                                resync: false,
                                force: false,
                            },
                        )
                        .is_err()
                        {
                            spawn_self("sync");
                        }
                    } else if ev.id == pause_item.id() {
                        let st = SyncStatus::load(&paths);
                        let req = if st.paused {
                            IpcRequest::Resume
                        } else {
                            IpcRequest::Pause
                        };
                        let _ = ipc::send_request(&paths, &req);
                    } else if ev.id == pause_1h_item.id() {
                        let _ = ipc::send_request(&paths, &IpcRequest::PauseFor { seconds: 3600 });
                    } else if ev.id == pause_tomorrow_item.id() {
                        let _ = crate::sync::pause_until_tomorrow(&paths);
                    } else if ev.id == panic_lock_item.id() {
                        let _ = crate::config::trigger_panic_lock(&paths);
                    } else if ev.id == quit_item.id() {
                        return Ok(());
                    }
                }

                let poll_interval = if last_state == SyncState::Syncing {
                    Duration::from_millis(450)
                } else {
                    Duration::from_millis(1500)
                };
                if last_poll.elapsed() >= poll_interval {
                    last_poll = Instant::now();
                    let st = SyncStatus::load(&paths);
                    let progress_txt = if st.state == SyncState::Syncing
                        && let Some(prog) = &st.progress
                    {
                        format!(
                            "Syncing {:.0}% ({}/s) {}",
                            prog.percent,
                            crate::rclone::format_bytes(prog.speed_bps as u64),
                            prog.current_file
                        )
                    } else {
                        st.message.clone()
                    };
                    status_item.set_text(format!("CryptBox — {}", st.state.label()));
                    pause_item.set_text(if st.paused {
                        "Resume Syncing"
                    } else {
                        "Pause Syncing"
                    });
                    let _ = tray.set_tooltip(Some(format!(
                        "CryptBox — {} ({})",
                        st.state.label(),
                        progress_txt
                    )));
                    let state_changed = st.state != last_state;
                    last_state = st.state;
                    if last_state == SyncState::Syncing {
                        pulse_frame = (pulse_frame + 1) % SYNC_PULSE_FRAMES;
                        if let Ok(new_icon) = Icon::from_rgba(
                            render_state_rgba_sized_phase(last_state, 32, pulse_frame),
                            32,
                            32,
                        ) {
                            let _ = tray.set_icon(Some(new_icon));
                        }
                    } else if state_changed {
                        pulse_frame = 0;
                        if let Ok(new_icon) = Icon::from_rgba(render_state_rgba(last_state), 32, 32)
                        {
                            let _ = tray.set_icon(Some(new_icon));
                        }
                    }
                }

                std::thread::sleep(Duration::from_millis(50));
            }
        }
    }
}

/// Runs the platform system tray icon (single-instance locked via `tray.lock`).
pub fn run_tray(paths: AppPaths) -> Result<()> {
    paths.ensure_dirs()?;
    let lock_path = paths.data_dir.join("tray.lock");
    let _lock_file = OpenOptions::new()
        .create(true)
        .write(true)
        .truncate(false)
        .open(&lock_path)
        .context("failed to open tray lock file")?;
    if _lock_file.try_lock_exclusive().is_err() {
        // Another CryptBox tray indicator is already running.
        return Ok(());
    }
    let _ = fs::write(
        paths.data_dir.join("tray.pid"),
        format!("{}:{}", std::process::id(), env!("CARGO_PKG_VERSION")),
    );

    #[cfg(any(
        target_os = "linux",
        target_os = "freebsd",
        target_os = "openbsd",
        target_os = "netbsd"
    ))]
    {
        linux_tray::run(paths)
    }
    #[cfg(target_os = "windows")]
    {
        windows_tray::run(paths)
    }
    #[cfg(not(any(
        target_os = "linux",
        target_os = "freebsd",
        target_os = "openbsd",
        target_os = "netbsd",
        target_os = "windows"
    )))]
    {
        let _ = paths;
        anyhow::bail!("system tray is not supported on this platform")
    }
}
