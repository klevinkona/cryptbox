use super::theme::*;
use super::widgets::*;
use super::*;

struct PopoverApp {
    paths: AppPaths,
    config: Option<AppConfig>,
    status: SyncStatus,
    daemon_running: bool,
    active_profile: String,
    cached_quota: Option<PoolQuota>,
    last_refresh: Instant,
    light_mode: bool,
}

impl PopoverApp {
    fn new(paths: AppPaths) -> Self {
        let config = AppConfig::load(&paths).ok();
        let status = SyncStatus::load(&paths);
        let daemon_running = ipc::is_daemon_running(&paths);
        let active_profile = AppPaths::active_profile_name();
        let cached_quota = rclone::load_quota_cache(&paths);
        let light_mode = config
            .as_ref()
            .map(|c| resolve_light_mode(&c.theme_mode, c.light_mode))
            .unwrap_or_else(detect_system_light_mode);
        Self {
            paths,
            config,
            status,
            daemon_running,
            active_profile,
            cached_quota,
            last_refresh: Instant::now(),
            light_mode,
        }
    }

    fn spawn_subcommand(sub: &str) {
        if let Ok(exe) = std::env::current_exe() {
            let mut cmd = Command::new(exe);
            cmd.arg(sub);
            #[cfg(target_os = "windows")]
            if sub == "daemon" || sub == "tray" {
                use std::os::windows::process::CommandExt;
                const CREATE_NO_WINDOW: u32 = 0x0800_0000;
                cmd.creation_flags(CREATE_NO_WINDOW);
            }
            let _ = cmd.spawn();
        }
    }
}

impl eframe::App for PopoverApp {
    fn ui(&mut self, ui: &mut egui::Ui, _frame: &mut eframe::Frame) {
        let ctx = ui.ctx().clone();
        if ctx.input(|i| i.key_pressed(egui::Key::Escape)) {
            ctx.send_viewport_cmd(egui::ViewportCommand::Close);
            return;
        }
        if self.last_refresh.elapsed() >= Duration::from_secs(2) {
            self.status = SyncStatus::load(&self.paths);
            self.daemon_running = ipc::is_daemon_running(&self.paths);
            self.active_profile = AppPaths::active_profile_name();
            self.cached_quota = rclone::load_quota_cache(&self.paths);
            self.last_refresh = Instant::now();
        }
        ctx.request_repaint_after(Duration::from_secs(1));

        egui::Panel::top("pop_header")
            .exact_size(42.0)
            .resizable(false)
            .frame(
                egui::Frame::default()
                    .fill(pal().bg_sidebar)
                    .stroke(Stroke::new(1.0, pal().border))
                    .inner_margin(Margin::symmetric(12, 6)),
            )
            .show(ui, |ui| {
                ui.horizontal_centered(|ui| {
                    paint_vault_logo(ui, 22.0);
                    ui.label(RichText::new("CryptBox").size(TYPE_BODY).strong());
                    let (lbl, col) = if self.status.state == SyncState::Idle
                        && self.status.last_sync_at.is_none()
                    {
                        ("Ready to Sync", pal().accent)
                    } else {
                        (
                            self.status.state.label(),
                            CryptBoxApp::state_color(self.status.state),
                        )
                    };
                    pill_badge(ui, lbl, col, true);
                    if self.active_profile != config::DEFAULT_PROFILE_NAME {
                        pill_badge(ui, &self.active_profile, pal().text_muted, false);
                    }
                    ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                        if ui
                            .add(
                                egui::Button::new(
                                    RichText::new("Close").color(pal().text_muted).size(TYPE_CAPTION),
                                )
                                .frame(false),
                            )
                            .clicked()
                        {
                            ctx.send_viewport_cmd(egui::ViewportCommand::Close);
                        }
                    });
                });
            });

        egui::Panel::bottom("pop_footer")
            .exact_size(50.0)
            .resizable(false)
            .frame(
                egui::Frame::default()
                    .fill(pal().bg_sidebar)
                    .stroke(Stroke::new(1.0, pal().border))
                    .inner_margin(Margin::symmetric(12, 8)),
            )
            .show(ui, |ui| {
                ui.horizontal_centered(|ui| {
                    let dot_col = CryptBoxApp::state_color(self.status.state);
                    let (dr, _) = ui.allocate_exact_size(Vec2::splat(8.0), egui::Sense::hover());
                    ui.painter().circle_filled(dr.center(), 4.0, dot_col);
                    let footer_txt = if let Some(q) = &self.cached_quota
                        && q.total_bytes > 0
                    {
                        let pct = (q.used_bytes as f64 / q.total_bytes as f64) * 100.0;
                        format!("{} · {:.0}%", self.status.state.label(), pct)
                    } else {
                        self.status.state.label().to_string()
                    };
                    ui.label(
                        RichText::new(footer_txt)
                            .size(TYPE_CAPTION)
                            .color(pal().text_muted),
                    );
                    ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                        if primary_button(ui, "Open").clicked() {
                            Self::spawn_subcommand("gui");
                            ctx.send_viewport_cmd(egui::ViewportCommand::Close);
                        }
                        if let Some(cfg) = &self.config
                            && secondary_button(ui, "Folder").clicked()
                        {
                            crate::open_folder_in_file_manager(&cfg.sync_dir);
                        }
                        let pause_lbl = if self.status.paused {
                            "Resume"
                        } else {
                            "Pause"
                        };
                        if secondary_button(ui, pause_lbl).clicked() {
                            let req = if self.status.paused {
                                ipc::IpcRequest::Resume
                            } else {
                                ipc::IpcRequest::Pause
                            };
                            let _ = ipc::send_request(&self.paths, &req);
                            self.status = SyncStatus::load(&self.paths);
                        }
                    });
                });
            });

        egui::CentralPanel::default()
            .frame(
                egui::Frame::default()
                    .fill(pal().bg_canvas)
                    .inner_margin(Margin::same(14)),
            )
            .show(ui, |ui| {
                egui::ScrollArea::vertical().show(ui, |ui| {
                    if let Some(banner) = &self.status.quota_limited_banner {
                        full_alert(ui, pal().amber, |ui| {
                            ui.label(
                                RichText::new(banner)
                                    .color(pal().text_primary)
                                    .size(TYPE_CAPTION),
                            );
                        });
                        ui.add_space(SPACE_SM);
                    }
                    ui.horizontal_wrapped(|ui| {
                        if primary_button(ui, "Sync Now").clicked() {
                            if self.daemon_running {
                                let _ = ipc::send_request(
                                    &self.paths,
                                    &IpcRequest::SyncNow {
                                        resync: false,
                                        force: false,
                                    },
                                );
                            } else {
                                Self::spawn_subcommand("sync");
                            }
                        }
                        if self.status.paused {
                            if secondary_button(ui, "Resume").clicked() {
                                let _ = sync::clear_pause_and_cooldowns(&self.paths);
                                self.status = SyncStatus::load(&self.paths);
                            }
                        } else {
                            if self.daemon_running && secondary_button(ui, "Pause 1h").clicked() {
                                let _ = ipc::send_request(
                                    &self.paths,
                                    &IpcRequest::PauseFor { seconds: 3600 },
                                );
                                self.status = SyncStatus::load(&self.paths);
                            }
                            if secondary_button(ui, "Till Tomorrow").clicked() {
                                let _ = sync::pause_until_tomorrow(&self.paths);
                                self.status = SyncStatus::load(&self.paths);
                            }
                        }
                        if !self.daemon_running && secondary_button(ui, "Start Sync").clicked() {
                            Self::spawn_subcommand("daemon");
                        }
                    });
                    ui.add_space(SPACE_SM);

                    if let Some(q) = &self.cached_quota
                        && q.total_bytes > 0
                    {
                        mini_card_frame().show(ui, |ui| {
                            ui.set_width((ui.available_width() - 4.0).max(200.0));
                            let frac = (q.used_bytes as f32 / q.total_bytes as f32).clamp(0.0, 1.0);
                            ui.horizontal(|ui| {
                                ui.label(
                                    RichText::new("Storage")
                                        .size(TYPE_CAPTION)
                                        .strong()
                                        .color(pal().text_primary),
                                );
                                ui.with_layout(
                                    egui::Layout::right_to_left(egui::Align::Center),
                                    |ui| {
                                        ui.label(
                                            RichText::new(format!(
                                                "{} / {} ({} free)",
                                                rclone::format_bytes(q.used_bytes),
                                                rclone::format_bytes(q.total_bytes),
                                                rclone::format_bytes(q.free_bytes)
                                            ))
                                            .size(TYPE_CAPTION)
                                            .color(pal().text_muted),
                                        );
                                    },
                                );
                            });
                            ui.add_space(SPACE_XS);
                            paint_mini_bar(
                                ui,
                                frac,
                                if frac >= 0.9 {
                                    pal().amber
                                } else {
                                    pal().accent
                                },
                            );
                        });
                        ui.add_space(SPACE_SM);
                    }

                    if self.status.state == SyncState::Syncing
                        && let Some(prog) = &self.status.progress
                    {
                        paint_mini_bar(ui, (prog.percent / 100.0).clamp(0.0, 1.0), pal().accent);
                        ui.label(
                            RichText::new(format!(
                                "{:.0}% • {}/s • {}",
                                prog.percent,
                                rclone::format_bytes(prog.speed_bps as u64),
                                prog.current_file
                            ))
                            .color(pal().accent)
                            .size(TYPE_CAPTION),
                        );
                        ui.add_space(SPACE_SM);
                    }

                    ui.label(
                        RichText::new("Recent Files")
                            .size(TYPE_SM)
                            .strong()
                            .color(pal().text_muted),
                    );
                    ui.add_space(SPACE_XS);
                    if self.status.recent_activity.is_empty() {
                        ui.label(
                            RichText::new("No files synced yet.")
                                .color(pal().text_muted)
                                .size(TYPE_SM),
                        );
                    } else if let Some(cfg) = &self.config {
                        for item in self.status.recent_activity.iter().take(6) {
                            ui.horizontal(|ui| {
                                paint_file_type_badge(ui, &item.file);
                                if ui
                                    .add(
                                        egui::Button::new(
                                            RichText::new(&item.file)
                                                .color(pal().text_primary)
                                                .size(TYPE_SM),
                                        )
                                        .frame(false),
                                    )
                                    .on_hover_cursor(egui::CursorIcon::PointingHand)
                                    .clicked()
                                {
                                    let p = cfg.sync_dir.join(&item.file);
                                    if p.exists() {
                                        crate::open_file_in_os(&p);
                                    }
                                }
                                ui.with_layout(
                                    egui::Layout::right_to_left(egui::Align::Center),
                                    |ui| {
                                        ui.label(
                                            RichText::new(relative_time(item.timestamp))
                                                .color(pal().text_muted)
                                                .size(TYPE_CAPTION),
                                        );
                                    },
                                );
                            });
                            ui.separator();
                        }
                    }
                });
            });
    }
}

/// Launches the compact 380x480 tray quick-status popover window.
pub fn run_popover(paths: AppPaths) -> Result<()> {
    use fs2::FileExt;
    let _ = paths.ensure_dirs();
    let lock_path = paths.data_dir.join("popover.lock");
    let _lock = std::fs::OpenOptions::new()
        .create(true)
        .write(true)
        .truncate(false)
        .open(&lock_path)
        .ok();
    if let Some(f) = &_lock
        && f.try_lock_exclusive().is_err()
    {
        return Ok(());
    }

    let mut viewport = egui::ViewportBuilder::default()
        .with_app_id("cryptbox")
        .with_decorations(false)
        .with_always_on_top()
        .with_inner_size([380.0, 480.0])
        .with_min_inner_size([340.0, 380.0])
        .with_title("CryptBox Quick Status");
    if let Some(icon) = load_window_icon() {
        viewport = viewport.with_icon(icon);
    }
    let options = eframe::NativeOptions {
        viewport,
        ..Default::default()
    };
    eframe::run_native(
        "CryptBox Quick Status",
        options,
        Box::new(move |cc| {
            let app = PopoverApp::new(paths);
            install_fonts(&cc.egui_ctx);
            apply_theme(&cc.egui_ctx, app.light_mode);
            Ok(Box::new(app))
        }),
    )
    .map_err(|e| anyhow::anyhow!("Popover failed to start: {e}"))
}
