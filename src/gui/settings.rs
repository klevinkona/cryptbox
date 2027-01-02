use super::theme::*;
use super::widgets::*;
use super::*;

impl CryptBoxApp {
    pub(super) fn settings_has_unsaved_changes(&self) -> bool {
        let Some(cfg) = &self.config else {
            return false;
        };
        let new_excludes: Vec<String> = self
            .settings_excludes
            .lines()
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty())
            .collect();
        let new_mirrors: Vec<String> = self
            .settings_mirror_folders
            .lines()
            .map(|s| s.trim().trim_matches('/').to_string())
            .filter(|s| !s.is_empty())
            .collect();
        std::path::Path::new(self.settings_sync_dir.trim()) != cfg.sync_dir.as_path()
            || self.settings_poll_secs != cfg.poll_interval_secs
            || self.settings_debounce_secs != cfg.debounce_secs
            || self.settings_bwlimit.trim() != cfg.bwlimit.trim()
            || self.settings_pause_battery != cfg.pause_on_battery
            || self.settings_pause_metered != cfg.pause_on_metered
            || self.settings_quiet_bwlimit.trim() != cfg.quiet_hours_bwlimit.trim()
            || self.settings_quiet_range.trim() != cfg.quiet_hours_range.trim()
            || self.settings_quota_action.trim() != cfg.quota_limit_action.trim()
            || self.settings_close_to_tray != cfg.close_to_tray
            || self.settings_theme_mode != cfg.theme_mode
            || self.settings_lan_push != cfg.lan_push_enabled
            || self.settings_lan_sync != cfg.lan_sync_enabled
            || self.settings_chunker_enabled != cfg.chunker_enabled
            || self.settings_chunk_size.trim() != cfg.chunk_size.trim()
            || self.settings_relay_url.trim() != cfg.push_relay_url.trim()
            || self.settings_encrypt_conf != cfg.encrypt_rclone_conf
            || self.settings_integrity != cfg.integrity_manifest_enabled
            || new_mirrors != cfg.mirror_folders
            || self.settings_auto_mirror_all != cfg.auto_mirror_all
            || self.settings_versioning != cfg.versioning_enabled
            || self.settings_version_days != cfg.version_retention_days
            || self.settings_auto_lock_mins != cfg.desktop_auto_lock_mins
            || self.settings_backup_folders != cfg.backup_folders
            || self.settings_create_policy != cfg.union_create_policy
            || self.settings_conflict_resolve != cfg.conflict_resolve
            || new_excludes != cfg.exclude_patterns
    }

    pub(super) fn save_settings_from_ui(&mut self) {
        let Some(cfg) = &mut self.config else {
            return;
        };
        if let Err(e) = config::validate_bwlimit(&self.settings_bwlimit) {
            self.set_toast(true, e.to_string());
            return;
        }
        if let Err(e) = config::validate_bwlimit(&self.settings_quiet_bwlimit) {
            self.set_toast(true, format!("Quiet hours speed limit invalid: {e}"));
            return;
        }
        if let Err(e) = config::validate_quiet_hours_range(&self.settings_quiet_range) {
            self.set_toast(true, e.to_string());
            return;
        }
        if let Err(e) = config::validate_quota_limit_action(&self.settings_quota_action) {
            self.set_toast(true, e.to_string());
            return;
        }
        if let Err(e) = config::validate_chunk_size(&self.settings_chunk_size) {
            self.set_toast(true, e.to_string());
            return;
        }
        let chunker_changed = self.settings_chunker_enabled != cfg.chunker_enabled
            || self.settings_chunk_size.trim() != cfg.chunk_size.trim();
        let new_excludes: Vec<String> = self
            .settings_excludes
            .lines()
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty())
            .collect();
        let excludes_changed = new_excludes != cfg.exclude_patterns;
        let new_sync_dir = PathBuf::from(self.settings_sync_dir.trim());
        let sync_dir_changed = new_sync_dir != cfg.sync_dir;

        cfg.sync_dir = new_sync_dir;
        cfg.poll_interval_secs = self.settings_poll_secs;
        cfg.debounce_secs = self.settings_debounce_secs;
        cfg.bwlimit = self.settings_bwlimit.trim().to_string();
        cfg.pause_on_battery = self.settings_pause_battery;
        cfg.pause_on_metered = self.settings_pause_metered;
        cfg.quiet_hours_bwlimit = self.settings_quiet_bwlimit.trim().to_string();
        cfg.quiet_hours_range = self.settings_quiet_range.trim().to_string();
        cfg.quota_limit_action = self.settings_quota_action.trim().to_string();
        cfg.close_to_tray = self.settings_close_to_tray;
        cfg.theme_mode = self.settings_theme_mode.clone();
        cfg.light_mode = self.settings_theme_mode == "light";
        self.light_mode = resolve_light_mode(&cfg.theme_mode, cfg.light_mode);
        self.settings_light_mode = self.light_mode;
        cfg.lan_push_enabled = self.settings_lan_push;
        cfg.lan_sync_enabled = self.settings_lan_sync;
        cfg.chunker_enabled = self.settings_chunker_enabled;
        cfg.chunk_size = self.settings_chunk_size.trim().to_string();
        cfg.push_relay_url = self.settings_relay_url.trim().to_string();
        cfg.encrypt_rclone_conf = self.settings_encrypt_conf;
        cfg.integrity_manifest_enabled = self.settings_integrity;
        cfg.desktop_auto_lock_mins = self.settings_auto_lock_mins;
        cfg.backup_folders = self.settings_backup_folders.clone();
        cfg.webdav_bind_addr = self.settings_webdav_addr.trim().to_string();
        cfg.webdav_user = self.settings_webdav_user.trim().to_string();
        cfg.mirror_folders = self
            .settings_mirror_folders
            .lines()
            .map(|s| s.trim().trim_matches('/').to_string())
            .filter(|s| !s.is_empty())
            .collect();
        cfg.auto_mirror_all = self.settings_auto_mirror_all;
        cfg.versioning_enabled = self.settings_versioning;
        cfg.version_retention_days = self.settings_version_days;
        cfg.union_create_policy = self.settings_create_policy.clone();
        cfg.conflict_resolve = self.settings_conflict_resolve.clone();
        cfg.exclude_patterns = new_excludes;
        if excludes_changed || sync_dir_changed || chunker_changed {
            cfg.needs_resync = true;
        }
        if sync_dir_changed || chunker_changed {
            let _ = sync::reset_bisync_state(&self.paths);
        }
        match cfg
            .save(&self.paths)
            .and_then(|_| rclone::write_rclone_config(&self.paths, cfg))
        {
            Ok(()) => {
                let _ = ipc::send_request(&self.paths, &IpcRequest::ReloadConfig);
                if sync_dir_changed {
                    self.set_toast(
                        false,
                        "Sync folder updated — re-syncing files with the new folder.",
                    );
                } else if excludes_changed {
                    self.set_toast(
                        false,
                        "Settings saved. Filter changes will apply on the next sync.",
                    );
                } else {
                    self.set_toast(false, "Settings saved and applied.");
                }
            }
            Err(e) => self.set_toast(true, format!("Save error: {e}")),
        }
    }

    pub(super) fn show_settings(&mut self, ui: &mut egui::Ui) {
        let dirty = self.settings_has_unsaved_changes();
        let mut do_save = false;

        ui.horizontal(|ui| {
            ui.set_width((ui.available_width() - 6.0).max(240.0));
            ui.label(bold_text("Settings", TYPE_H1, pal().text_primary));
            if dirty {
                ui.add_space(SPACE_SM);
                pill_badge(ui, "Unsaved changes", pal().amber, true);
            }
            ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                if primary_button(ui, "Save Settings").clicked() {
                    do_save = true;
                }
            });
        });
        ui.add_space(SPACE_SM);
        ui.horizontal_wrapped(|ui| {
            ui.spacing_mut().item_spacing.x = 8.0;
            for (idx, lbl) in [
                (0u8, "General"),
                (1u8, "Security"),
                (2u8, "Sync & Devices"),
                (3u8, "Advanced"),
            ] {
                let clicked = if self.settings_tab == idx {
                    primary_button(ui, lbl).clicked()
                } else {
                    secondary_button(ui, lbl).clicked()
                };
                if clicked {
                    self.settings_tab = idx;
                }
            }
        });
        ui.add_space(SPACE_MD);

        // 1. General
        if self.settings_tab == 0 {
        full_card(ui, |ui| {
            ui.label(bold_text("General", TYPE_H2, pal().text_primary));
            ui.add_space(SPACE_SM);
            egui::Grid::new("settings_general_grid")
                .num_columns(2)
                .spacing([SPACE_MD, 10.0])
                .show(ui, |ui| {
                    ui.label(RichText::new("Local Sync Folder").color(pal().text_muted));
                    ui.horizontal(|ui| {
                        ui.add(
                            egui::TextEdit::singleline(&mut self.settings_sync_dir)
                                .desired_width(300.0),
                        );
                        if secondary_button(ui, "Browse...").clicked()
                            && let Some(p) = file_dialog::pick_folder("Select Sync Folder")
                        {
                            self.settings_sync_dir = p.to_string_lossy().to_string();
                        }
                    });
                    ui.end_row();

                    ui.label(RichText::new("Speed Limit").color(pal().text_muted));
                    ui.add(
                        egui::TextEdit::singleline(&mut self.settings_bwlimit)
                            .hint_text("e.g. 5M or 2M:500k (blank = unlimited)")
                            .desired_width(300.0),
                    );
                    ui.end_row();

                    ui.label(RichText::new("Laptop Power & Network").color(pal().text_muted));
                    ui.vertical(|ui| {
                        ui.checkbox(
                            &mut self.settings_pause_battery,
                            "Auto-pause background sync on battery power",
                        );
                        ui.checkbox(
                            &mut self.settings_pause_metered,
                            "Auto-pause background sync on metered Wi-Fi / hotspot",
                        );
                    });
                    ui.end_row();

                    ui.label(RichText::new("Quiet Hours Limit").color(pal().text_muted));
                    ui.horizontal_wrapped(|ui| {
                        ui.add(
                            egui::TextEdit::singleline(&mut self.settings_quiet_bwlimit)
                                .hint_text("e.g. 500k")
                                .desired_width(110.0),
                        );
                        ui.label(RichText::new("during").color(pal().text_muted));
                        ui.add(
                            egui::TextEdit::singleline(&mut self.settings_quiet_range)
                                .hint_text("09:00-17:00")
                                .desired_width(120.0),
                        );
                    });
                    ui.end_row();

                    ui.label(RichText::new("Bandwidth Quota Limit").color(pal().text_muted));
                    let quota_lbl = match self.settings_quota_action.as_str() {
                        "6h" => "Auto-pause for 6 hours (MEGA rolling window)",
                        "12h" => "Auto-pause for 12 hours",
                        "24h" => "Auto-pause for 24 hours",
                        "off" => "Do not auto-pause (show sync error)",
                        _ => "Auto-pause until next day (Recommended for free MEGA)",
                    };
                    egui::ComboBox::from_id_salt("quota_limit_action_combo")
                        .selected_text(quota_lbl)
                        .width(340.0)
                        .show_ui(ui, |ui| {
                            ui.selectable_value(
                                &mut self.settings_quota_action,
                                "next_day".to_string(),
                                "Auto-pause until next day (Recommended for free MEGA)",
                            );
                            ui.selectable_value(
                                &mut self.settings_quota_action,
                                "6h".to_string(),
                                "Auto-pause for 6 hours (MEGA rolling window)",
                            );
                            ui.selectable_value(
                                &mut self.settings_quota_action,
                                "12h".to_string(),
                                "Auto-pause for 12 hours",
                            );
                            ui.selectable_value(
                                &mut self.settings_quota_action,
                                "24h".to_string(),
                                "Auto-pause for 24 hours",
                            );
                            ui.selectable_value(
                                &mut self.settings_quota_action,
                                "off".to_string(),
                                "Do not auto-pause (show sync error)",
                            );
                        });
                    ui.end_row();

                    ui.label(RichText::new("Window Behavior").color(pal().text_muted));
                    ui.checkbox(
                        &mut self.settings_close_to_tray,
                        "Minimize to system tray when clicking Close",
                    );
                    ui.end_row();

                    ui.label(RichText::new("Appearance").color(pal().text_muted));
                    let prev_tm = self.settings_theme_mode.clone();
                    let tm_lbl = match self.settings_theme_mode.as_str() {
                        "light" => "Light",
                        "dark" => "Dark",
                        _ => "System (Auto)",
                    };
                    egui::ComboBox::from_id_salt("settings_theme_combo")
                        .selected_text(tm_lbl)
                        .show_ui(ui, |ui| {
                            ui.selectable_value(
                                &mut self.settings_theme_mode,
                                "system".to_string(),
                                "System (Auto)",
                            );
                            ui.selectable_value(
                                &mut self.settings_theme_mode,
                                "dark".to_string(),
                                "Dark",
                            );
                            ui.selectable_value(
                                &mut self.settings_theme_mode,
                                "light".to_string(),
                                "Light",
                            );
                        });
                    if self.settings_theme_mode != prev_tm {
                        self.light_mode = resolve_light_mode(
                            &self.settings_theme_mode,
                            self.settings_theme_mode == "light",
                        );
                        self.settings_light_mode = self.light_mode;
                        apply_theme(ui.ctx(), self.light_mode);
                    }
                    ui.end_row();
                });
        });

        ui.add_space(SPACE_MD);
        full_card(ui, |ui| {
            ui.horizontal_wrapped(|ui| {
                ui.label(bold_text("App Updates", TYPE_H2, pal().text_primary));
                pill_badge(ui, &format!("v{}", env!("CARGO_PKG_VERSION")), pal().accent, false);
            });
            ui.add_space(SPACE_XS);
            ui.horizontal_wrapped(|ui| {
                if !self.update_checking && secondary_button(ui, "Check for Updates").clicked() {
                    self.update_checking = true;
                    let (tx, rx) = mpsc::channel();
                    self.update_rx = Some(rx);
                    thread::spawn(move || {
                        let res = crate::update::check_latest_github_release()
                            .map_err(|e| format!("{e:#}"));
                        let _ = tx.send(res);
                    });
                } else if self.update_checking {
                    ui.spinner();
                }
                if let Some(info) = &self.update_info {
                    if info.update_available {
                        pill_badge(
                            ui,
                            &format!("v{} available", info.latest_version),
                            pal().emerald,
                            true,
                        );
                        if primary_button(ui, "Open Download Page").clicked() {
                            ui.ctx().open_url(egui::OpenUrl::new_tab(&info.release_url));
                        }
                    } else {
                        ui.label(
                            RichText::new(format!(
                                "You are running the latest version (v{}).",
                                info.current_version
                            ))
                            .color(pal().text_muted)
                            .size(TYPE_SM),
                        );
                    }
                }
            });
        });
        }

        // 2. Security & Recovery
        if self.settings_tab == 1 {
        full_card(ui, |ui| {
            ui.label(bold_text("Security & Recovery", TYPE_H2, pal().text_primary));
            ui.add_space(SPACE_SM);
            egui::Grid::new("settings_security_grid")
                .num_columns(2)
                .spacing([SPACE_MD, 10.0])
                .show(ui, |ui| {
                    ui.label(RichText::new("Encryption & Integrity").color(pal().text_muted));
                    ui.vertical(|ui| {
                        ui.checkbox(
                            &mut self.settings_encrypt_conf,
                            "Protect local settings with system keyring (config.toml & rclone.conf)",
                        );
                        ui.checkbox(
                            &mut self.settings_integrity,
                            "Tamper & Rollback Protection (verify file integrity)",
                        );
                    });
                    ui.end_row();

                    ui.label(RichText::new("Critical Folder Mirroring").color(pal().text_muted));
                    ui.vertical(|ui| {
                        ui.checkbox(
                            &mut self.settings_auto_mirror_all,
                            "Auto 2x Backup for all folders (when ≥2 accounts & space allow)",
                        );
                        ui.add(
                            egui::TextEdit::multiline(&mut self.settings_mirror_folders)
                                .desired_rows(2)
                                .desired_width(300.0)
                                .hint_text("One folder per line, e.g. Taxes"),
                        );
                        ui.label(
                            RichText::new(
                                "Mirrored to 2 separate cloud accounts (requires at least 2 accounts).",
                            )
                            .color(pal().text_muted)
                            .size(TYPE_CAPTION),
                        );
                    });
                    ui.end_row();

                    ui.label(RichText::new("Version History").color(pal().text_muted));
                    ui.horizontal(|ui| {
                        ui.checkbox(
                            &mut self.settings_versioning,
                            "Keep overwritten/deleted snapshots",
                        );
                        ui.label(RichText::new("Days:").color(pal().text_muted));
                        ui.add(
                            egui::DragValue::new(&mut self.settings_version_days).range(1..=365),
                        );
                    });
                    ui.end_row();

                    ui.label(RichText::new("Desktop App PIN Lock").color(pal().text_muted));
                    let has_pin = self
                        .config
                        .as_ref()
                        .is_some_and(|c| !c.desktop_lock_hash.is_empty());
                    ui.vertical(|ui| {
                        ui.horizontal_wrapped(|ui| {
                            ui.add(
                                egui::TextEdit::singleline(&mut self.settings_new_pin)
                                    .password(true)
                                    .hint_text(if has_pin {
                                        "New PIN/Password (min 4 chars)"
                                    } else {
                                        "Set PIN/Password (min 4 chars)"
                                    })
                                    .desired_width(200.0),
                            );
                            if secondary_button(ui, "Set PIN").clicked() {
                                match config::hash_desktop_lock_pin(&self.settings_new_pin) {
                                    Ok(h) => {
                                        if let Some(cfg) = &mut self.config {
                                            cfg.desktop_lock_hash = h;
                                            if cfg.save(&self.paths).is_ok() {
                                                self.settings_new_pin.clear();
                                                self.set_toast(false, "Desktop app PIN lock enabled.");
                                            }
                                        }
                                    }
                                    Err(e) => self.set_toast(true, e.to_string()),
                                }
                            }
                            if has_pin && danger_button(ui, "Remove PIN").clicked()
                                && let Some(cfg) = &mut self.config
                            {
                                cfg.desktop_lock_hash.clear();
                                if cfg.save(&self.paths).is_ok() {
                                    self.set_toast(false, "Desktop app PIN lock disabled.");
                                }
                            }
                        });
                        ui.horizontal(|ui| {
                            ui.label(
                                RichText::new("Auto-lock after idle (mins):")
                                    .size(TYPE_CAPTION)
                                    .color(pal().text_muted),
                            );
                            ui.add(
                                egui::DragValue::new(&mut self.settings_auto_lock_mins)
                                    .range(0..=240),
                            );
                            ui.label(
                                RichText::new("(0 = startup / manual only)")
                                    .size(TYPE_CAPTION)
                                    .color(pal().text_muted),
                            );
                        });
                    });
                    ui.end_row();

                    ui.label(RichText::new("Memory-Only Key Mode").color(pal().text_muted));
                    let is_zt = self
                        .config
                        .as_ref()
                        .is_some_and(|c| c.zero_trust_ram_only);
                    ui.vertical(|ui| {
                        ui.horizontal_wrapped(|ui| {
                            if is_zt {
                                pill_badge(
                                    ui,
                                    "Active — Keys Kept in Memory Only",
                                    pal().emerald,
                                    true,
                                );
                                if secondary_button(ui, "Use System Keyring Instead").clicked()
                                    && let Some(cfg) = &mut self.config
                                {
                                    match config::disable_zero_trust_mode(&self.paths, cfg) {
                                        Ok(()) => self.set_toast(
                                            false,
                                            "Switched back to OS Keyring V2 encryption.",
                                        ),
                                        Err(e) => self.set_toast(true, e.to_string()),
                                    }
                                }
                            } else {
                                ui.add(
                                    egui::TextEdit::singleline(&mut self.settings_zerotrust_pass)
                                        .password(true)
                                        .hint_text("Master Passphrase (min 12 chars)")
                                        .desired_width(220.0),
                                );
                                if primary_button(ui, "Enable Memory-Only Mode").clicked()
                                    && let Some(cfg) = &mut self.config
                                {
                                    match config::enable_zero_trust_mode(
                                        &self.paths,
                                        cfg,
                                        &self.settings_zerotrust_pass,
                                    ) {
                                        Ok(()) => {
                                            self.settings_zerotrust_pass.clear();
                                            self.set_toast(
                                                false,
                                                "Memory-Only Key Mode active — saved keyring secrets removed from disk.",
                                            );
                                        }
                                        Err(e) => self.set_toast(true, e.to_string()),
                                    }
                                }
                            }
                        });
                        ui.label(
                            RichText::new(format!(
                                "Quantum-Safe Security: Active (ML-KEM-1024 + ML-DSA-87 + Dual-Cipher) • Memory Protection: {}",
                                if self.pq_hardening.dumpable_cleared
                                    && self.pq_hardening.mlock_supported
                                {
                                    "On"
                                } else {
                                    "Partial"
                                }
                            ))
                            .size(TYPE_CAPTION)
                            .color(pal().accent),
                        )
                        .on_hover_text(format!(
                            "dumpable_off={} • mlock={}",
                            self.pq_hardening.dumpable_cleared, self.pq_hardening.mlock_supported
                        ));
                    });
                    ui.end_row();
                });
        });
        }

        // 2b. External Folder Backups (#41)
        if self.settings_tab == 2 {
        full_card(ui, |ui| {
            ui.horizontal(|ui| {
                ui.label(bold_text("External Folder Backups", TYPE_H2, pal().text_primary));
                pill_badge(ui, "Mirrored to Backups/", pal().emerald, false);
            });
            ui.label(
                RichText::new(
                    "Automatically back up folders outside your CryptBox directory (e.g. ~/Documents, ~/Desktop) into your encrypted cloud pool.",
                )
                .color(pal().text_muted)
                .size(TYPE_SM),
            );
            ui.add_space(SPACE_SM);
            let mut remove_idx: Option<usize> = None;
            for (i, folder) in self.settings_backup_folders.iter().enumerate() {
                ui.horizontal(|ui| {
                    ui.label(RichText::new(folder).monospace().size(TYPE_SM));
                    ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                        if danger_button(ui, "Remove").clicked() {
                            remove_idx = Some(i);
                        }
                    });
                });
            }
            if let Some(i) = remove_idx {
                self.settings_backup_folders.remove(i);
            }
            ui.add_space(SPACE_XS);
            if secondary_button(ui, "+ Add External Folder...").clicked()
                && let Some(p) = file_dialog::pick_folder("Select External Folder to Back Up")
            {
                let sync_dir = self
                    .config
                    .as_ref()
                    .map(|c| c.sync_dir.clone())
                    .unwrap_or_else(|| PathBuf::from(self.settings_sync_dir.trim()));
                match sync::validate_backup_folder(&sync_dir, &p) {
                    Ok(canon) => {
                        let s = canon.to_string_lossy().to_string();
                        if !self.settings_backup_folders.contains(&s) {
                            self.settings_backup_folders.push(s);
                        }
                    }
                    Err(e) => self.set_toast(true, e.to_string()),
                }
            }
        });

        ui.add_space(SPACE_MD);

        // 3. Real-Time Push & P2P LAN Sync
        full_card(ui, |ui| {
            ui.label(bold_text("Real-Time Push & P2P LAN Sync", TYPE_H2, pal().text_primary));
            ui.add_space(SPACE_SM);
            egui::Grid::new("settings_push_grid")
                .num_columns(2)
                .spacing([SPACE_MD, 10.0])
                .show(ui, |ui| {
                    ui.label(RichText::new("Instant LAN Push").color(pal().text_muted));
                    ui.checkbox(
                        &mut self.settings_lan_push,
                        "Wake peer devices on your local network immediately after sync",
                    );
                    ui.end_row();

                    ui.label(RichText::new("Encrypted LAN Sync").color(pal().text_muted));
                    ui.checkbox(
                        &mut self.settings_lan_sync,
                        "Transfer new files directly over Wi-Fi/LAN (AES-256-GCM, saves MEGA quota)",
                    );
                    ui.end_row();

                    ui.label(RichText::new("Push Relay URL").color(pal().text_muted));
                    ui.add(
                        egui::TextEdit::singleline(&mut self.settings_relay_url)
                            .hint_text("Optional e.g. https://ntfy.sh (opaque hash only)")
                            .desired_width(300.0),
                    );
                    ui.end_row();
                });
        });

        ui.add_space(SPACE_MD);

        // 4. Smart Sync Virtual Drive
        full_card(ui, |ui| {
            ui.horizontal(|ui| {
                ui.label(bold_text("Smart Sync Virtual Drive", TYPE_H2, pal().text_primary));
                pill_badge(ui, "Online-Only Drive", pal().accent, false);
            });
            ui.add_space(SPACE_SM);
            ui.horizontal(|ui| {
                ui.add(
                    egui::TextEdit::singleline(&mut self.settings_mount_dir)
                        .desired_width(300.0),
                );
                if secondary_button(ui, "Browse...").clicked()
                    && let Some(p) = file_dialog::pick_folder("Select Mount Folder")
                {
                    self.settings_mount_dir = p.to_string_lossy().to_string();
                }
            });
            ui.add_space(SPACE_SM);
            ui.horizontal(|ui| {
                if let Some((_pid, mp)) = crate::mount::active_mount_info(&self.paths) {
                    pill_badge(ui, "Connected", pal().emerald, true);
                    if secondary_button(ui, "Disconnect Drive").clicked() {
                        match crate::mount::stop_smart_mount(&self.paths, &PathBuf::from(mp)) {
                            Ok(()) => self.set_toast(false, "Virtual Drive disconnected."),
                            Err(e) => self.set_toast(true, format!("Unmount error: {e}")),
                        }
                    }
                } else if secondary_button(ui, "Connect Virtual Drive").clicked()
                    && let Some(cfg) = &self.config
                {
                    match crate::mount::start_smart_mount(
                        &self.paths,
                        cfg,
                        &PathBuf::from(self.settings_mount_dir.trim()),
                    ) {
                        Ok(_pid) => {
                            self.set_toast(false, "Virtual Drive connected.")
                        }
                        Err(e) => self.set_toast(true, format!("Mount unavailable: {e}")),
                    }
                }
            });
        });

        ui.add_space(SPACE_MD);

        // 4b. iOS / macOS / LAN WebDAV Gateway (#41)
        full_card(ui, |ui| {
            ui.horizontal(|ui| {
                ui.label(bold_text("iOS / macOS / LAN WebDAV Gateway", TYPE_H2, pal().text_primary));
                pill_badge(ui, "Password Protected", pal().accent, false);
            });
            ui.label(
                RichText::new(
                    "Browse your encrypted vault from iOS Files, macOS Finder, or any device on your Wi-Fi / Tailscale network.",
                )
                .color(pal().text_muted)
                .size(TYPE_SM),
            );
            ui.add_space(SPACE_SM);
            egui::Grid::new("settings_webdav_grid")
                .num_columns(2)
                .spacing([SPACE_MD, 8.0])
                .show(ui, |ui| {
                    ui.label(RichText::new("Network Address").color(pal().text_muted));
                    ui.add(
                        egui::TextEdit::singleline(&mut self.settings_webdav_addr)
                            .hint_text("127.0.0.1:8085 (local only)")
                            .desired_width(240.0),
                    );
                    ui.end_row();

                    ui.label(RichText::new("Username").color(pal().text_muted));
                    ui.add(
                        egui::TextEdit::singleline(&mut self.settings_webdav_user)
                            .desired_width(240.0),
                    );
                    ui.end_row();

                    ui.label(RichText::new("Password").color(pal().text_muted));
                    ui.horizontal(|ui| {
                        ui.add(
                            egui::TextEdit::singleline(&mut self.settings_webdav_pass)
                                .password(true)
                                .hint_text("Min 8 chars")
                                .desired_width(200.0),
                        );
                        if secondary_button(ui, "Generate").clicked() {
                            self.settings_webdav_pass = crate::generate_secret(20);
                        }
                    });
                    ui.end_row();
                });
            let wd_addr = self.settings_webdav_addr.trim();
            if !wd_addr.is_empty()
                && !wd_addr.starts_with("127.0.0.1:")
                && !wd_addr.starts_with("localhost:")
                && !wd_addr.starts_with("[::1]:")
            {
                ui.add_space(SPACE_XS);
                ui.label(
                    RichText::new("Warning: WebDAV uses unencrypted HTTP — bind to 127.0.0.1 or use a VPN/SSH tunnel.")
                        .size(TYPE_CAPTION)
                        .color(pal().amber),
                );
            }
            ui.add_space(SPACE_SM);
            ui.horizontal_wrapped(|ui| {
                if let Some((_pid, url, user)) = crate::mount::active_webdav_info(&self.paths) {
                    pill_badge(
                        ui,
                        &format!("Running • {url} ({user})"),
                        pal().emerald,
                        true,
                    );
                    if secondary_button(ui, "Copy URL").clicked() {
                        ui.ctx().copy_text(url);
                        self.set_toast(false, "Copied WebDAV URL to clipboard.");
                    }
                    if danger_button(ui, "Stop Server").clicked() {
                        let _ = crate::mount::stop_webdav_gateway(&self.paths);
                        self.set_toast(false, "WebDAV gateway stopped.");
                    }
                } else if primary_button(ui, "Start WebDAV Server").clicked()
                    && let Some(cfg) = &self.config
                {
                    let pass = if self.settings_webdav_pass.trim().is_empty() {
                        let generated = crate::generate_secret(20);
                        self.settings_webdav_pass = generated.clone();
                        generated
                    } else {
                        self.settings_webdav_pass.clone()
                    };
                    match crate::mount::start_webdav_gateway(
                        &self.paths,
                        cfg,
                        &self.settings_webdav_addr,
                        &self.settings_webdav_user,
                        &pass,
                    ) {
                        Ok((_pid, url)) => self.set_toast(
                            false,
                            format!("WebDAV server started at {url}"),
                        ),
                        Err(e) => self.set_toast(true, format!("WebDAV error: {e}")),
                    }
                }
            });
        });
        }

        // 5. Advanced Sync Engine (collapsible, closed by default)
        if self.settings_tab == 3 {
        full_card(ui, |ui| {
            let hdr_resp = ui
                .horizontal(|ui| {
                    paint_chevron(ui, self.settings_show_advanced, pal().text_muted);
                    ui.label(bold_text("Advanced Sync Engine", TYPE_H2, pal().text_primary));
                    ui.label(
                        RichText::new("(sync timing, file placement, ignore filters & setup)")
                            .color(pal().text_muted)
                            .size(TYPE_CAPTION),
                    );
                })
                .response;
            if ui
                .interact(
                    hdr_resp.rect,
                    ui.scope_id().with("settings_adv_toggle"),
                    egui::Sense::click(),
                )
                .on_hover_cursor(egui::CursorIcon::PointingHand)
                .clicked()
            {
                self.settings_show_advanced = !self.settings_show_advanced;
            }

            if self.settings_show_advanced {
                ui.add_space(SPACE_SM);
                ui.separator();
                ui.add_space(SPACE_SM);
                egui::Grid::new("settings_adv_grid")
                    .num_columns(2)
                    .spacing([SPACE_MD, 10.0])
                    .show(ui, |ui| {
                        ui.label(RichText::new("Check Cloud Every (sec)").color(pal().text_muted));
                        ui.add(egui::DragValue::new(&mut self.settings_poll_secs).range(10..=3600));
                        ui.end_row();

                        ui.label(RichText::new("Wait Before Uploading Edits (sec)").color(pal().text_muted));
                        ui.add(
                            egui::DragValue::new(&mut self.settings_debounce_secs).range(1..=60),
                        );
                        ui.end_row();

                        ui.label(RichText::new("Where New Files Are Saved").color(pal().text_muted));
                        fn policy_label(p: &str) -> &str {
                            match p {
                                "mfs" => "Most free space (mfs)",
                                "epmfs" => "Existing folder, most free space (epmfs)",
                                "ff" => "First available account (ff)",
                                "rand" => "Random account (rand)",
                                other => other,
                            }
                        }
                        egui::ComboBox::from_id_salt("union_policy")
                            .selected_text(policy_label(&self.settings_create_policy))
                            .show_ui(ui, |ui| {
                                for p in ["mfs", "epmfs", "ff", "rand"] {
                                    ui.selectable_value(
                                        &mut self.settings_create_policy,
                                        p.to_string(),
                                        policy_label(p),
                                    );
                                }
                            });
                        ui.end_row();

                        ui.label(RichText::new("Conflict Resolution").color(pal().text_muted));
                        egui::ComboBox::from_id_salt("conflict_policy")
                            .selected_text(&self.settings_conflict_resolve)
                            .show_ui(ui, |ui| {
                                for p in ["newer", "older", "larger", "smaller", "none"] {
                                    ui.selectable_value(
                                        &mut self.settings_conflict_resolve,
                                        p.to_string(),
                                        p,
                                    );
                                }
                            });
                        ui.end_row();

                        ui.label(RichText::new("Large-File Chunking").color(pal().text_muted));
                        ui.horizontal_wrapped(|ui| {
                            ui.checkbox(
                                &mut self.settings_chunker_enabled,
                                "Split files larger than chunk size across accounts",
                            );
                            egui::ComboBox::from_id_salt("settings_chunk_size_combo")
                                .selected_text(&self.settings_chunk_size)
                                .width(80.0)
                                .show_ui(ui, |ui| {
                                    for sz in ["64M", "128M", "256M", "512M", "1G", "2G"] {
                                        ui.selectable_value(
                                            &mut self.settings_chunk_size,
                                            sz.to_string(),
                                            sz,
                                        );
                                    }
                                });
                        });
                        ui.end_row();

                        ui.label(RichText::new("Ignore Patterns").color(pal().text_muted));
                        ui.add(
                            egui::TextEdit::multiline(&mut self.settings_excludes)
                                .desired_rows(5)
                                .desired_width(340.0),
                        );
                        ui.end_row();
                    });
                ui.add_space(SPACE_SM);
                ui.horizontal_wrapped(|ui| {
                    if secondary_button(ui, "Launch System Tray").clicked() {
                        self.spawn_self("tray");
                    }
                    if secondary_button(ui, "Run Setup Wizard...").clicked() {
                        self.wizard_page = Some(WizardPage::Welcome);
                        self.wizard_can_cancel = true;
                    }
                    #[cfg(target_os = "linux")]
                    if secondary_button(ui, "Pin to File Manager Sidebar").clicked()
                        && let Some(cfg) = &self.config
                    {
                        match crate::pin_nautilus_bookmark(&cfg.sync_dir) {
                            Ok(true) => self.set_toast(false, "Pinned CryptBox to GNOME Files sidebar!"),
                            Ok(false) => self.set_toast(false, "CryptBox is already pinned in GNOME Files."),
                            Err(e) => self.set_toast(true, format!("Bookmark error: {e}")),
                        }
                    }
                    if !self.checking_updates && secondary_button(ui, "Check for Updates").clicked() {
                        self.spawn_check_updates();
                    } else if self.checking_updates {
                        ui.spinner();
                    }
                    if !self.doctor.running && secondary_button(ui, "Run Health Check").clicked() {
                        self.spawn_run_doctor();
                    } else if self.doctor.running {
                        ui.spinner();
                    }
                });
                if let Some(report) = &self.doctor.report {
                    ui.add_space(SPACE_SM);
                    full_mini_card(ui, |ui| {
                        ui.horizontal_wrapped(|ui| {
                            ui.label(bold_text(
                                format!("System Health (v{})", report.version),
                                TYPE_SM,
                                pal().text_primary,
                            ));
                            pill_badge(
                                ui,
                                &format!("{} OK", report.ok_count),
                                pal().emerald,
                                false,
                            );
                            if report.warn_count > 0 {
                                pill_badge(
                                    ui,
                                    &format!("{} Warn", report.warn_count),
                                    pal().amber,
                                    false,
                                );
                            }
                            if report.fail_count > 0 {
                                pill_badge(
                                    ui,
                                    &format!("{} Fail", report.fail_count),
                                    pal().red,
                                    true,
                                );
                            }
                        });
                        ui.add_space(SPACE_XS);
                        for chk in &report.checks {
                            let col = match chk.severity {
                                crate::doctor::CheckSeverity::Ok => pal().emerald,
                                crate::doctor::CheckSeverity::Warn => pal().amber,
                                crate::doctor::CheckSeverity::Fail => pal().red,
                            };
                            ui.horizontal_wrapped(|ui| {
                                ui.label(bold_text(
                                    format!("[{}]", chk.severity.tag()),
                                    TYPE_CAPTION,
                                    col,
                                ));
                                ui.label(bold_text(&chk.label, TYPE_CAPTION, pal().text_primary));
                                ui.label(
                                    RichText::new(&chk.detail)
                                        .color(pal().text_muted)
                                        .size(TYPE_CAPTION),
                                );
                            });
                            if let Some(hint) = &chk.hint {
                                ui.label(
                                    RichText::new(format!("    → {hint}"))
                                        .color(col)
                                        .size(11.0),
                                );
                            }
                        }
                    });
                }
                ui.add_space(SPACE_XS);
                ui.label(
                    RichText::new(format!(
                        "CryptBox v{}  •  {}  •  Encrypted Multi-Cloud",
                        env!("CARGO_PKG_VERSION"),
                        self.rclone_version
                    ))
                    .color(pal().text_muted)
                    .size(TYPE_CAPTION),
                );
                ui.label(
                    RichText::new("Keyboard shortcuts: Ctrl+K Quick Search  •  Ctrl+R Sync Now  •  Ctrl+1..7 Switch Tabs  •  Esc Close")
                        .color(pal().text_muted)
                        .size(TYPE_CAPTION),
                );
            }
        });

        // Smart Sync (1-Click Virtual Drive) & Selective Folder Sync Card (#28, #57)
        if let Some(cfg_snap) = self.config.clone() {
            let active_mount = crate::mount::active_mount_info(&self.paths);
            let default_mp = dirs::home_dir()
                .unwrap_or_else(|| PathBuf::from("."))
                .join("CryptBox-Drive");
            let excluded_cnt = cfg_snap.selective_excluded_folders.len();
            let mut reinclude_folder: Option<String> = None;

            full_card(ui, |ui| {
                ui.horizontal_wrapped(|ui| {
                    ui.label(bold_text(
                        "Smart Sync & Selective Folders",
                        TYPE_H2,
                        pal().text_primary,
                    ));
                    if active_mount.is_some() {
                        pill_badge(ui, "Virtual Drive Connected", pal().emerald, true);
                    } else {
                        pill_badge(ui, "On-Demand Files", pal().accent, false);
                    }
                    if excluded_cnt > 0 {
                        pill_badge(
                            ui,
                            &format!(
                                "{} cloud-only",
                                plural(excluded_cnt, "folder", "folders")
                            ),
                            pal().amber,
                            false,
                        );
                    } else {
                        pill_badge(ui, "All folders synced locally", pal().emerald, false);
                    }
                });
                ui.add_space(SPACE_XS);
                ui.label(
                    RichText::new(
                        "Choose which vault folders sync locally on this PC (per-machine, like Dropbox Selective Sync), or connect your entire vault as an on-demand Virtual Drive.",
                    )
                    .color(pal().text_muted)
                    .size(TYPE_SM),
                );
                ui.add_space(SPACE_SM);

                ui.horizontal_wrapped(|ui| {
                    if primary_button(ui, "Choose Folders to Sync...").clicked() {
                        self.open_selective_sync_modal();
                    }
                    if self.selective.loading {
                        ui.spinner();
                    } else if secondary_button(ui, "Refresh Cloud Folders").clicked() {
                        self.request_selective_folders_async();
                    }
                    if let Some((_pid, mp)) = &active_mount {
                        if secondary_button(ui, "Open Virtual Drive").clicked() {
                            crate::open_folder_in_file_manager(std::path::Path::new(mp));
                        }
                        if danger_button(ui, "Disconnect Drive").clicked() {
                            match crate::mount::stop_smart_mount(
                                &self.paths,
                                std::path::Path::new(mp),
                            ) {
                                Ok(()) => self.set_toast(false, format!("Disconnected Virtual Drive ({mp})")),
                                Err(e) => self.set_toast(true, format!("Unmount failed: {e}")),
                            }
                        }
                    } else if secondary_button(ui, "Connect Virtual Drive").clicked() {
                        match crate::mount::start_smart_mount(&self.paths, &cfg_snap, &default_mp) {
                            Ok(_pid) => self.set_toast(
                                false,
                                format!("Connected Virtual Drive at {}", default_mp.display()),
                            ),
                            Err(e) => self.set_toast(true, format!("Mount failed: {e}")),
                        }
                    }
                });

                if !cfg_snap.selective_excluded_folders.is_empty() {
                    ui.add_space(SPACE_SM);
                    ui.label(
                        RichText::new("Cloud-only on this PC (click to download & sync locally):")
                            .size(TYPE_CAPTION)
                            .strong()
                            .color(pal().text_muted),
                    );
                    ui.add_space(SPACE_XS);
                    ui.horizontal_wrapped(|ui| {
                        for folder in &cfg_snap.selective_excluded_folders {
                            if !self.selective.applying
                                && secondary_button(ui, &format!("{folder}  •  Sync Locally"))
                                    .clicked()
                            {
                                reinclude_folder = Some(folder.clone());
                            }
                        }
                    });
                }
            });
            ui.add_space(SPACE_MD);

            if let Some(folder) = reinclude_folder {
                self.toggle_folder_selective_async(folder, true);
            }
        }
        }

        ui.add_space(SPACE_MD);
        ui.horizontal(|ui| {
            if primary_button(ui, "Save Settings").clicked() {
                do_save = true;
            }
            if dirty {
                ui.label(
                    RichText::new("You have unsaved changes.")
                        .color(pal().amber)
                        .size(TYPE_SM),
                );
            }
        });

        if do_save {
            self.save_settings_from_ui();
        }
    }
    pub(super) fn refresh_search_index(&mut self) {
        self.search_index.clear();
        let Some(cfg) = &self.config else {
            return;
        };
        let root = cfg.sync_dir.clone();
        let mut stack = vec![root.clone()];
        while let Some(dir) = stack.pop() {
            if self.search_index.len() >= 5000 {
                break;
            }
            let Ok(entries) = std::fs::read_dir(&dir) else {
                continue;
            };
            for entry in entries.flatten() {
                let path = entry.path();
                let fname = entry.file_name();
                let name_str = fname.to_string_lossy();
                if name_str.starts_with('.') {
                    continue;
                }
                if path.is_dir() {
                    stack.push(path);
                } else if path.is_file()
                    && let Ok(rel) = path.strip_prefix(&root)
                {
                    let size = entry.metadata().map(|m| m.len()).unwrap_or(0);
                    self.search_index.push((rel.to_string_lossy().to_string(), size));
                }
            }
        }
        self.search_index.sort_by(|a, b| a.0.cmp(&b.0));
    }

    pub(super) fn spawn_check_updates(&mut self) {
        if self.checking_updates {
            return;
        }
        self.checking_updates = true;
        let tx = self.bg_tx.clone();
        let current = env!("CARGO_PKG_VERSION").to_string();
        thread::spawn(move || {
            let out = if cfg!(target_os = "windows") {
                Command::new("powershell")
                    .args([
                        "-NoProfile",
                        "-Command",
                        "(Invoke-RestMethod -Uri 'https://api.github.com/repos/klevinkona/cryptbox/releases/latest').tag_name",
                    ])
                    .output()
            } else {
                Command::new("curl")
                    .args([
                        "-fsSL",
                        "--max-time",
                        "8",
                        "-H",
                        "Accept: application/vnd.github+json",
                        "https://api.github.com/repos/klevinkona/cryptbox/releases/latest",
                    ])
                    .output()
            };
            let ev = match out {
                Ok(o) if o.status.success() => {
                    let body = String::from_utf8_lossy(&o.stdout);
                    let latest = if let Ok(v) = serde_json::from_str::<serde_json::Value>(&body) {
                        v.get("tag_name")
                            .and_then(|t| t.as_str())
                            .unwrap_or("")
                            .trim()
                            .to_string()
                    } else {
                        body.trim().to_string()
                    };
                    let clean_latest = latest.trim_start_matches('v');
                    if clean_latest.is_empty() {
                        BgEvent::UpdateCheckResult {
                            is_err: false,
                            text: format!("Current version: v{current} (no public release tag found)."),
                        }
                    } else if clean_latest == current {
                        BgEvent::UpdateCheckResult {
                            is_err: false,
                            text: format!("You are up to date (CryptBox v{current})."),
                        }
                    } else {
                        BgEvent::UpdateCheckResult {
                            is_err: false,
                            text: format!(
                                "Update available: v{clean_latest} (installed: v{current}) — download from GitHub Releases."
                            ),
                        }
                    }
                }
                _ => BgEvent::UpdateCheckResult {
                    is_err: true,
                    text: format!(
                        "Could not check GitHub Releases (offline or private repo). Installed: v{current}."
                    ),
                },
            };
            let _ = tx.send(ev);
        });
    }

}
