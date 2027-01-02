use super::theme::*;
use super::widgets::*;
use super::*;

impl CryptBoxApp {
    pub(super) fn show_conflicts_card(&mut self, ui: &mut egui::Ui) {
        if self.status.conflicts.is_empty() {
            return;
        }
        let Some(cfg) = self.config.clone() else {
            return;
        };
        let conflicts = self.status.conflicts.clone();
        let mut resolved: Option<(String, ConflictChoice)> = None;

        full_alert(ui, pal().amber, |ui| {
            ui.horizontal_wrapped(|ui| {
                pill_badge(
                    ui,
                    &format!("{} Detected", plural(conflicts.len(), "Conflict", "Conflicts")),
                    pal().amber,
                    true,
                );
                ui.label(
                    RichText::new("Choose which version to keep for each conflicting file:")
                        .color(pal().text_muted)
                        .size(TYPE_SM),
                );
            });
            ui.add_space(8.0);
            for item in &conflicts {
                let inner_w = ui.available_width();
                mini_card_frame().show(ui, |ui| {
                    ui.set_width((inner_w - 26.0).max(160.0));
                    ui.vertical(|ui| {
                        ui.label(RichText::new(&item.original_rel_path).strong().size(TYPE_SM));
                        ui.label(
                            RichText::new(format!(
                                "Conflict copy: {} ({})",
                                item.conflict_rel_path,
                                rclone::format_bytes(item.size_bytes)
                            ))
                            .color(pal().text_muted)
                            .size(TYPE_CAPTION),
                        );
                        ui.add_space(6.0);
                        ui.horizontal_wrapped(|ui| {
                            if primary_button(ui, "Keep Local").clicked() {
                                resolved = Some((
                                    item.conflict_rel_path.clone(),
                                    ConflictChoice::KeepOriginal,
                                ));
                            }
                            if secondary_button(ui, "Keep Cloud Copy").clicked() {
                                resolved = Some((
                                    item.conflict_rel_path.clone(),
                                    ConflictChoice::KeepConflict,
                                ));
                            }
                            if secondary_button(ui, "Keep Both").clicked() {
                                resolved =
                                    Some((item.conflict_rel_path.clone(), ConflictChoice::KeepBoth));
                            }
                        });
                    });
                });
                ui.add_space(4.0);
            }
        });
        ui.add_space(12.0);

        if let Some((rel, choice)) = resolved {
            match sync::resolve_conflict(&cfg.sync_dir, &rel, choice) {
                Ok(()) => {
                    self.status.conflicts = sync::scan_conflicts(&cfg.sync_dir);
                    let _ = self.status.save(&self.paths);
                    self.set_toast(false, format!("Resolved conflict '{rel}'"));
                }
                Err(e) => self.set_toast(true, format!("Conflict resolve failed: {e}")),
            }
        }
    }

    pub(super) fn show_dashboard(&mut self, ui: &mut egui::Ui) {
        let Some(cfg) = self.config.clone() else {
            return;
        };

        let local_empty = self.cached_local_empty;

        // 1. Sentinel Page Header Row
        ui.horizontal(|ui| {
            ui.set_width((ui.available_width() - 6.0).max(240.0));
            ui.vertical(|ui| {
                ui.spacing_mut().item_spacing.y = 3.0;
                ui.label(bold_text("Vault dashboard", TYPE_H1, pal().text_primary));
                let last_line = self
                    .status
                    .last_sync_at
                    .map(|t| format!("Last sync {} • End-to-end encrypted pool", relative_time(t)))
                    .unwrap_or_else(|| "Live status of your encrypted cloud storage.".to_string());
                ui.label(
                    RichText::new(last_line)
                        .size(TYPE_SM)
                        .color(pal().text_muted),
                );
            });
            ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                ui.spacing_mut().item_spacing.x = 8.0;
                if !self.sync_in_flight && primary_button(ui, "Sync now").clicked() {
                    self.trigger_sync(false, false);
                } else if self.sync_in_flight {
                    ui.spinner();
                }
                if local_empty
                    && !self.sync_in_flight
                    && !cfg.enabled_accounts().is_empty()
                    && secondary_button(ui, "Download from Cloud")
                        .on_hover_text("Download all encrypted cloud folders & files as normal readable files in your local CryptBox folder")
                        .clicked()
                {
                    self.trigger_pull_vault_from_cloud();
                }
                if secondary_button(ui, "Open folder").clicked() {
                    crate::open_folder_in_file_manager(&cfg.sync_dir);
                }
                if !cfg.enabled_accounts().is_empty() {
                    if self.preview_loading {
                        ui.spinner();
                    } else if secondary_button(ui, "Preview sync")
                        .on_hover_text("Check pending uploads, downloads, and deletions without modifying any files")
                        .clicked()
                    {
                        self.trigger_sync_preview();
                    }
                }
                if self.duplicates_loading {
                    ui.spinner();
                } else if secondary_button(ui, "Find duplicates")
                    .on_hover_text("Scan local vault for exact duplicate files using size + SHA-256")
                    .clicked()
                {
                    self.trigger_find_duplicates();
                }
            });
        });

        ui.add_space(18.0);

        // 2. Contextual Alerts (only visible when needed)
        self.show_unadopted_crypt_banner(ui);

        if cfg.needs_resync {
            full_alert(ui, pal().accent, |ui| {
                ui.horizontal_wrapped(|ui| {
                    ui.label(
                        RichText::new("Vault settings changed — next sync will automatically re-check all files.")
                            .color(pal().accent_text)
                            .strong()
                            .size(TYPE_SM),
                    );
                    if primary_button(ui, "Re-sync Everything").clicked() {
                        self.trigger_sync(true, false);
                    }
                });
            });
            ui.add_space(10.0);
        }

        if self.status.needs_force_sync {
            full_alert(ui, pal().amber, |ui| {
                ui.vertical(|ui| {
                    ui.label(
                        RichText::new("Large Change Detected — Confirm Sync")
                            .color(pal().amber)
                            .strong(),
                    );
                    ui.label(
                        RichText::new(
                            "Too many files were changed or deleted in a single sync. Confirm these changes are intentional before forcing sync.",
                        )
                        .color(pal().text_primary)
                        .size(TYPE_SM),
                    );
                    ui.add_space(6.0);
                    if primary_button(ui, "Approve & Sync").clicked() {
                        self.trigger_sync(false, true);
                    }
                });
            });
            ui.add_space(10.0);
        }

        if !self.status.integrity_warnings.is_empty() {
            full_alert(ui, pal().red, |ui| {
                ui.vertical(|ui| {
                    ui.label(
                        RichText::new("Security Alert: Unexpected Cloud Change")
                            .color(pal().red)
                            .strong(),
                    );
                    for w in self.status.integrity_warnings.iter().take(4) {
                        ui.label(RichText::new(format!("• {w}")).color(pal().text_primary).size(TYPE_SM));
                    }
                });
            });
            ui.add_space(10.0);
        }

        let mut clear_preview = false;
        if let Some(res) = &self.preview_result {
            full_card(ui, |ui| {
                ui.horizontal(|ui| {
                    ui.label(bold_text("Sync Preview", TYPE_H2, pal().text_primary));
                    ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                        if secondary_button(ui, "Dismiss").clicked() {
                            clear_preview = true;
                        }
                    });
                });
                ui.add_space(4.0);
                match res {
                    Ok(p) => {
                        let total = p.would_upload.len()
                            + p.would_download.len()
                            + p.would_delete_local.len()
                            + p.would_delete_cloud.len();
                        if total == 0 {
                            ui.label(
                                RichText::new("No pending file changes detected (local and cloud are in sync).")
                                    .color(pal().emerald)
                                    .size(TYPE_SM),
                            );
                        } else {
                            ui.label(
                                RichText::new(format!(
                                    "Uploads: {}  ·  Downloads: {}  ·  Local deletes: {}  ·  Cloud deletes: {}",
                                    p.would_upload.len(),
                                    p.would_download.len(),
                                    p.would_delete_local.len(),
                                    p.would_delete_cloud.len(),
                                ))
                                .color(pal().text_primary)
                                .size(TYPE_SM),
                            );
                        }
                    }
                    Err(e) => {
                        ui.label(RichText::new(format!("Preview failed: {e}")).color(pal().red).size(TYPE_SM));
                    }
                }
            });
            ui.add_space(10.0);
        }
        if clear_preview {
            self.preview_result = None;
        }

        let mut clear_dups = false;
        if let Some(res) = &self.duplicates_result {
            full_card(ui, |ui| {
                ui.horizontal(|ui| {
                    ui.label(bold_text("Local Duplicate Finder", TYPE_H2, pal().text_primary));
                    ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                        if secondary_button(ui, "Dismiss").clicked() {
                            clear_dups = true;
                        }
                    });
                });
                ui.add_space(4.0);
                match res {
                    Ok(groups) if groups.is_empty() => {
                        ui.label(
                            RichText::new("No duplicate files found in your local vault.")
                                .color(pal().emerald)
                                .size(TYPE_SM),
                        );
                    }
                    Ok(groups) => {
                        let reclaimable: u64 = groups.iter().map(|g| g.wasted_bytes).sum();
                        ui.label(
                            RichText::new(format!(
                                "Found {} duplicate group(s) ({} reclaimable):",
                                groups.len(),
                                crate::rclone::format_bytes(reclaimable),
                            ))
                            .color(pal().amber)
                            .size(TYPE_SM),
                        );
                        for g in groups.iter().take(6) {
                            ui.label(
                                RichText::new(format!(
                                    "• {} ({} reclaimable): {}",
                                    crate::rclone::format_bytes(g.size_bytes),
                                    crate::rclone::format_bytes(g.wasted_bytes),
                                    g.paths.join(", ")
                                ))
                                .color(pal().text_muted)
                                .size(TYPE_CAPTION),
                            );
                        }
                    }
                    Err(e) => {
                        ui.label(RichText::new(format!("Duplicate scan failed: {e}")).color(pal().red).size(TYPE_SM));
                    }
                }
            });
            ui.add_space(10.0);
        }
        if clear_dups {
            self.duplicates_result = None;
        }

        self.show_conflicts_card(ui);

        let now_utc = chrono::Utc::now();
        let active_cooldowns: Vec<(String, i64)> = self
            .status
            .account_upload_cooldowns
            .iter()
            .filter_map(|(name, exp)| {
                let rem = (*exp - now_utc).num_minutes();
                (rem > 0).then(|| (name.clone(), rem))
            })
            .collect();
        if self.status.quota_limited_banner.is_some() || !active_cooldowns.is_empty() {
            let mut do_resume_quota = false;
            let mut do_pause_mega_sync_others = false;
            let mut do_open_accounts = false;
            let mega_ip_limited = self
                .status
                .quota_limited_banner
                .as_deref()
                .is_some_and(|b| b.contains("MEGA"));
            let mut affected: Vec<String> = active_cooldowns
                .iter()
                .map(|(n, mins)| format!("{n} ({}h {}m)", mins / 60, mins % 60))
                .collect();
            let mut available: Vec<String> = Vec::new();
            for acc in cfg.enabled_accounts() {
                let already_cd = active_cooldowns.iter().any(|(n, _)| n == &acc.name);
                if already_cd {
                    continue;
                }
                if mega_ip_limited && acc.provider.rclone_type() == "mega" {
                    affected.push(format!("{} (MEGA IP limit)", acc.name));
                } else {
                    available.push(format!("{} ({})", acc.name, acc.provider.display_name()));
                }
            }
            full_alert(ui, pal().amber, |ui| {
                ui.vertical(|ui| {
                    ui.horizontal_wrapped(|ui| {
                        pill_badge(ui, "Bandwidth & Transfer Limit", pal().amber, true);
                        if let Some(until) = self.status.paused_until
                            && until > now_utc
                        {
                            let mins = (until - now_utc).num_minutes().max(1);
                            let local_str = chrono::DateTime::<chrono::Local>::from(until)
                                .format("%b %d at %H:%M")
                                .to_string();
                            ui.label(
                                RichText::new(format!(
                                    "Resets in {}h {}m · {local_str}",
                                    mins / 60,
                                    mins % 60
                                ))
                                .color(pal().amber)
                                .strong()
                                .size(TYPE_SM),
                            );
                        }
                    });
                    if let Some(until) = self.status.paused_until
                        && until > now_utc
                    {
                        let rem_secs = (until - now_utc).num_seconds().max(0) as f32;
                        let frac = (1.0 - (rem_secs / (6.0 * 3600.0))).clamp(0.05, 1.0);
                        ui.add_space(6.0);
                        ui.add(
                            egui::ProgressBar::new(frac)
                                .desired_height(6.0)
                                .fill(pal().amber),
                        );
                    }
                    if let Some(banner) = &self.status.quota_limited_banner {
                        ui.add_space(6.0);
                        ui.add(
                            egui::Label::new(
                                RichText::new(banner).color(pal().text_primary).size(TYPE_SM),
                            )
                            .wrap(),
                        );
                    }
                    if !affected.is_empty() {
                        ui.add_space(6.0);
                        ui.horizontal_wrapped(|ui| {
                            ui.label(
                                RichText::new("Limited:")
                                    .color(pal().text_muted)
                                    .size(TYPE_CAPTION),
                            );
                            for item in &affected {
                                pill_badge(ui, item, pal().amber, true);
                            }
                        });
                    }
                    if !available.is_empty() {
                        ui.add_space(4.0);
                        ui.horizontal_wrapped(|ui| {
                            ui.label(
                                RichText::new("Available now:")
                                    .color(pal().text_muted)
                                    .size(TYPE_CAPTION),
                            );
                            for item in &available {
                                pill_badge(ui, item, pal().emerald, false);
                            }
                        });
                    }
                    ui.add_space(8.0);
                    ui.horizontal_wrapped(|ui| {
                        if self.status.paused && primary_button(ui, "Resume now").clicked() {
                            do_resume_quota = true;
                        }
                        if mega_ip_limited
                            && !available.is_empty()
                            && secondary_button(ui, "Pause MEGA & sync others")
                                .on_hover_text("Temporarily disable MEGA accounts and resume syncing your other cloud accounts immediately")
                                .clicked()
                        {
                            do_pause_mega_sync_others = true;
                        }
                        if secondary_button(ui, "Manage accounts").clicked() {
                            do_open_accounts = true;
                        }
                    });
                });
            });
            ui.add_space(10.0);
            if do_resume_quota {
                let _ = crate::ipc::send_request(&self.paths, &crate::ipc::IpcRequest::Resume);
                self.refresh_live_state();
            }
            if do_pause_mega_sync_others
                && let Some(cur_cfg) = self.config.as_mut()
            {
                for acc in &mut cur_cfg.accounts {
                    if acc.provider.rclone_type() == "mega" {
                        acc.enabled = false;
                    }
                }
                if cur_cfg.save(&self.paths).is_ok() {
                    let _ = rclone::write_rclone_config(&self.paths, cur_cfg);
                    let _ = crate::ipc::send_request(
                        &self.paths,
                        &crate::ipc::IpcRequest::ReloadConfig,
                    );
                    let _ = crate::ipc::send_request(&self.paths, &crate::ipc::IpcRequest::Resume);
                    self.set_toast(
                        false,
                        "MEGA accounts paused — syncing your other pool accounts now.",
                    );
                    self.refresh_live_state();
                }
            }
            if do_open_accounts {
                self.active_tab = Tab::Accounts;
            }
        }

        if self.status.state == SyncState::Error {
            let err_text = self
                .status
                .last_error
                .as_deref()
                .unwrap_or(&self.status.message)
                .to_string();
            let mut do_resync = false;
            let mut do_open_logs = false;
            full_alert(ui, pal().red, |ui| {
                ui.vertical(|ui| {
                    pill_badge(ui, "Last Sync Error", pal().red, true);
                    ui.add_space(4.0);
                    ui.add(
                        egui::Label::new(
                            RichText::new(&err_text)
                                .color(pal().text_primary)
                                .size(TYPE_SM),
                        )
                        .wrap(),
                    );
                    ui.add_space(8.0);
                    ui.horizontal_wrapped(|ui| {
                        if primary_button(ui, "Re-sync Everything").clicked() {
                            do_resync = true;
                        }
                        if secondary_button(ui, "View sync logs").clicked() {
                            do_open_logs = true;
                        }
                    });
                });
            });
            ui.add_space(10.0);
            if do_resync {
                self.trigger_sync(true, false);
            }
            if do_open_logs {
                self.active_tab = Tab::Activity;
            }
        }

        let active_nc = self.status.active_nc_accounts(Utc::now());
        if self.status.quota_limited_banner.is_some() || !active_nc.is_empty() {
            let banner_text = self.status.quota_limited_banner.clone().unwrap_or_else(|| {
                let names: Vec<String> = active_nc.iter().cloned().collect();
                format!(
                    "Account(s) {} hit their transfer limit and are temporarily read-only — new uploads automatically go to your other accounts.",
                    names.join(", ")
                )
            });
            let mut resume_now = false;
            let mut open_accounts = false;
            full_alert(ui, pal().amber, |ui| {
                ui.vertical(|ui| {
                    pill_badge(ui, "Bandwidth Limit Cooldown", pal().amber, true);
                    ui.add_space(4.0);
                    ui.label(
                        RichText::new(&banner_text)
                            .color(pal().text_primary)
                            .size(TYPE_SM),
                    );
                    ui.add_space(8.0);
                    ui.horizontal_wrapped(|ui| {
                        if primary_button(ui, "Resume & try now").clicked() {
                            resume_now = true;
                        }
                        if secondary_button(ui, "Add cloud account").clicked() {
                            open_accounts = true;
                        }
                    });
                });
            });
            ui.add_space(10.0);
            if resume_now {
                let _ = sync::clear_pause_and_cooldowns(&self.paths);
                self.refresh_live_state();
                self.trigger_sync(false, false);
            }
            if open_accounts {
                self.active_tab = Tab::Accounts;
            }
        }

        // Live Transfer Progress card
        if self.status.state == SyncState::Syncing
            && let Some(prog) = &self.status.progress
        {
            full_card(ui, |ui| {
                ui.horizontal(|ui| {
                    ui.spinner();
                    ui.label(
                        RichText::new(if prog.current_file.is_empty() {
                            "Syncing encrypted vault..."
                        } else {
                            prog.current_file.as_str()
                        })
                        .strong()
                        .size(TYPE_SM)
                        .color(pal().text_primary),
                    );
                    ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                        let eta_str = prog
                            .eta_secs
                            .map(|s| format!(" • ETA {s}s"))
                            .unwrap_or_default();
                        ui.label(
                            RichText::new(format!(
                                "{:.0}% • {}/s{}",
                                prog.percent,
                                rclone::format_bytes(prog.speed_bps as u64),
                                eta_str
                            ))
                            .monospace()
                            .size(TYPE_CAPTION)
                            .color(pal().accent_text),
                        );
                    });
                });
                ui.add_space(8.0);
                paint_mini_bar(ui, (prog.percent / 100.0).clamp(0.0, 1.0), pal().accent);
            });
            ui.add_space(14.0);
        }

        // 3. Compact Status Summary Strip
        let storage_summary = if let Some(pool) = &self.quota
            && pool.known_count > 0
            && pool.total_bytes > 0
        {
            let pct = (pool.used_bytes as f64 / pool.total_bytes as f64 * 100.0).round() as u32;
            format!(
                "{pct}% used ({} / {}, {} free)",
                rclone::format_bytes(pool.used_bytes),
                rclone::format_bytes(pool.total_bytes),
                rclone::format_bytes(pool.free_bytes),
            )
        } else if self.loading_quota {
            "Checking cloud storage…".to_string()
        } else {
            "Quota not loaded".to_string()
        };
        let (state_word, state_col) = match self.status.state {
            SyncState::Idle if self.status.last_sync_at.is_none() => ("Ready", pal().accent_text),
            SyncState::Idle => (
                if self.daemon_running { "Synced" } else { "Auto-Sync off" },
                if self.daemon_running { pal().emerald } else { pal().amber },
            ),
            SyncState::Syncing => ("Syncing", pal().accent_text),
            SyncState::Paused => ("Paused", pal().amber),
            SyncState::Error => ("Error", pal().red),
            SyncState::Uninitialized => ("Setup", pal().text_muted),
        };
        let avail_w = (ui.available_width() - 6.0).max(240.0);
        let enabled_cnt = cfg.enabled_accounts().len();
        full_card(ui, |ui| {
            ui.horizontal(|ui| {
                paint_status_dot(ui, state_col);
                ui.label(bold_text(state_word, TYPE_H2, state_col));
                ui.label(
                    RichText::new(format!(
                        "•  {storage_summary}  •  {}  •  {} syncs",
                        plural(enabled_cnt, "account", "accounts"),
                        self.status.total_syncs,
                    ))
                    .size(TYPE_SM)
                    .color(pal().text_muted),
                );
                ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                    let is_paused = self.status.paused || self.status.state == SyncState::Paused;
                    let btn_lbl = if is_paused { "Resume" } else { "Pause" };
                    if secondary_button(ui, btn_lbl).clicked() {
                        let req = if is_paused {
                            IpcRequest::Resume
                        } else {
                            IpcRequest::Pause
                        };
                        if ipc::send_request(&self.paths, &req).is_ok() {
                            self.refresh_live_state();
                        }
                    }
                });
            });
        });

        ui.add_space(16.0);

        // 4. Sentinel 2/5 + 3/5 Split Grid (or centered empty onboarding card if brand new)
        let mut do_open_accounts = false;
        let mut do_open_activity = false;
        let mut do_pull_vault = false;
        let mut do_sync_now = false;
        let mut open_rel: Option<String> = None;
        let mut reveal_rel: Option<String> = None;

        if cfg.accounts.is_empty() || (local_empty && self.status.recent_activity.is_empty() && self.status.total_syncs == 0) {
            full_card(ui, |ui| {
                ui.vertical_centered(|ui| {
                    ui.add_space(14.0);
                    paint_vault_logo(ui, 44.0);
                    ui.add_space(12.0);
                    ui.label(bold_text(
                        if cfg.accounts.is_empty() {
                            "No cloud accounts connected yet"
                        } else {
                            "Local folder empty — ready to sync from cloud"
                        },
                        TYPE_H2,
                        pal().text_primary,
                    ));
                    ui.add_space(4.0);
                    ui.add(
                        egui::Label::new(
                            RichText::new(if cfg.accounts.is_empty() {
                                "Connect MEGA, Google Drive, OneDrive, Dropbox, WebDAV, S3, or a local/NAS folder to start your encrypted pool."
                            } else {
                                "Already have files in the cloud? Download your encrypted vault now, or open Accounts to import unencrypted files into CryptBox."
                            })
                            .size(TYPE_SM)
                            .color(pal().text_muted),
                        )
                        .wrap(),
                    );
                    ui.add_space(16.0);
                    ui.horizontal_wrapped(|ui| {
                        if cfg.accounts.is_empty() {
                            if primary_button(ui, "Connect cloud account").clicked() {
                                do_open_accounts = true;
                            }
                        } else {
                            if secondary_button(ui, "Import Unencrypted Files").clicked() {
                                do_open_accounts = true;
                            }
                            if !cfg.enabled_accounts().is_empty()
                                && !self.sync_in_flight
                                && primary_button(ui, "Download from Cloud").clicked()
                            {
                                do_pull_vault = true;
                            }
                        }
                    });
                    ui.add_space(10.0);
                });
            });
        } else {
            let draw_storage_card = |ui: &mut egui::Ui, width: f32, open_acc: &mut bool, app_quota: &Option<PoolQuota>, loading: bool| {
                let inner_w = (width - 42.0).max(180.0);
                egui::Frame::default()
                    .fill(pal().bg_card)
                    .stroke(Stroke::new(1.0, pal().border))
                    .corner_radius(CornerRadius::same(12))
                    .inner_margin(Margin::same(20))
                    .show(ui, |ui| {
                        ui.vertical(|ui| {
                            ui.set_width(inner_w);
                            ui.horizontal(|ui| {
                                ui.vertical(|ui| {
                                    ui.spacing_mut().item_spacing.y = 2.0;
                                    ui.label(bold_text(
                                        "Storage by cloud account",
                                        15.0,
                                        pal().text_primary,
                                    ));
                                    let sub = self
                                        .status
                                        .last_sync_at
                                        .map(|t| format!("Last sync {}", relative_time(t)))
                                        .unwrap_or_else(|| "Pooled capacity breakdown".to_string());
                                    ui.label(
                                        RichText::new(sub)
                                            .size(TYPE_CAPTION)
                                            .color(pal().text_muted),
                                    );
                                });
                                ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                                    if loading {
                                        ui.spinner();
                                    } else if ui
                                        .add(
                                            egui::Button::new(bold_text(
                                                "Manage →",
                                                TYPE_CAPTION,
                                                pal().accent_text,
                                            ))
                                            .frame(false),
                                        )
                                        .on_hover_cursor(egui::CursorIcon::PointingHand)
                                        .clicked()
                                    {
                                        *open_acc = true;
                                    }
                                });
                            });
                            ui.add_space(16.0);

                            for (idx, acc) in cfg.accounts.iter().enumerate() {
                                let bar_col = POOL_COLORS[idx % POOL_COLORS.len()];
                                let q = app_quota
                                    .as_ref()
                                    .and_then(|p| p.accounts.iter().find(|a| a.name == acc.name));
                                let (right_lbl, right_col, frac, fill_col) = if !acc.is_pool_compatible() {
                                    ("Import only".to_string(), pal().amber, 0.0, pal().amber)
                                } else if let Some(q) = q
                                    && let (Some(u), Some(t)) = (q.used_bytes, q.total_bytes)
                                {
                                    (
                                        format!(
                                            "{} / {}",
                                            rclone::format_bytes(u),
                                            rclone::format_bytes(t)
                                        ),
                                        pal().text_primary,
                                        if t > 0 { u as f32 / t as f32 } else { 0.0 },
                                        bar_col,
                                    )
                                } else if let Some(q) = q
                                    && let Some(err) = &q.error
                                {
                                    (err.clone(), pal().red, 0.0, pal().red)
                                } else if q.is_some_and(|x| x.quota_unsupported) {
                                    ("Quota N/A".to_string(), pal().text_muted, 0.0, bar_col)
                                } else {
                                    ("Loading...".to_string(), pal().text_muted, 0.0, bar_col)
                                };

                                ui.horizontal(|ui| {
                                    ui.set_width(inner_w);
                                    ui.spacing_mut().item_spacing.x = 7.0;
                                    let (dr, _) = ui.allocate_exact_size(Vec2::splat(8.0), egui::Sense::hover());
                                    ui.painter().circle_filled(dr.center(), 4.0, bar_col);
                                    ui.add(
                                        egui::Label::new(bold_text(&acc.name, TYPE_SM, pal().text_primary))
                                            .truncate(),
                                    );
                                    ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                                        ui.add(
                                            egui::Label::new(
                                                RichText::new(right_lbl)
                                                    .monospace()
                                                    .size(11.0)
                                                    .color(right_col),
                                            )
                                            .truncate(),
                                        );
                                    });
                                });
                                ui.label(
                                    RichText::new(acc.provider.display_name())
                                        .size(10.5)
                                        .color(pal().text_muted),
                                );
                                ui.add_space(4.0);
                                let (t_rect, _) = ui.allocate_exact_size(Vec2::new(inner_w, 8.0), egui::Sense::hover());
                                ui.painter().rect_filled(t_rect, CornerRadius::same(100), pal().border);
                                if frac > 0.0 {
                                    let fw = (t_rect.width() * frac.clamp(0.0, 1.0)).max(6.0);
                                    let f_rect = Rect::from_min_size(t_rect.min, Vec2::new(fw, t_rect.height()));
                                    ui.painter().rect_filled(f_rect, CornerRadius::same(100), fill_col);
                                }
                                if idx + 1 < cfg.accounts.len() {
                                    ui.add_space(12.0);
                                }
                            }
                        });
                    });
            };

            let draw_activity_card = |ui: &mut egui::Ui,
                                      width: f32,
                                      open_act: &mut bool,
                                      pull_v: &mut bool,
                                      sync_n: &mut bool,
                                      o_rel: &mut Option<String>,
                                      r_rel: &mut Option<String>| {
                let inner_w = (width - 42.0).max(180.0);
                egui::Frame::default()
                    .fill(pal().bg_card)
                    .stroke(Stroke::new(1.0, pal().border))
                    .corner_radius(CornerRadius::same(12))
                    .inner_margin(Margin::same(20))
                    .show(ui, |ui| {
                        ui.vertical(|ui| {
                            ui.set_width(inner_w);
                            ui.horizontal(|ui| {
                                ui.vertical(|ui| {
                                    ui.spacing_mut().item_spacing.y = 2.0;
                                    ui.label(bold_text(
                                        "Recent sync activity",
                                        15.0,
                                        pal().text_primary,
                                    ));
                                    ui.label(
                                        RichText::new("Latest encrypted transfers")
                                            .size(TYPE_CAPTION)
                                            .color(pal().text_muted),
                                    );
                                });
                                ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                                    if ui
                                        .add(
                                            egui::Button::new(bold_text(
                                                "View all →",
                                                TYPE_CAPTION,
                                                pal().accent_text,
                                            ))
                                            .frame(false),
                                        )
                                        .on_hover_cursor(egui::CursorIcon::PointingHand)
                                        .clicked()
                                    {
                                        *open_act = true;
                                    }
                                });
                            });
                            ui.add_space(14.0);

                            if !self.status.recent_activity.is_empty() {
                                for item in self.status.recent_activity.iter().take(5) {
                                    let row_inner_w = (inner_w - 30.0).max(140.0);
                                    egui::Frame::default()
                                        .fill(pal().bg_card_alt)
                                        .stroke(Stroke::new(1.0, pal().border))
                                        .corner_radius(CornerRadius::same(10))
                                        .inner_margin(Margin::symmetric(12, 9))
                                        .show(ui, |ui| {
                                            ui.set_width(row_inner_w);
                                            ui.horizontal(|ui| {
                                                ui.set_width(row_inner_w);
                                                paint_rich_file_icon(ui, &item.file, 20.0);
                                                let text_w = (row_inner_w - 176.0).max(60.0);
                                                ui.allocate_ui_with_layout(
                                                    Vec2::new(text_w, 32.0),
                                                    egui::Layout::top_down(egui::Align::LEFT),
                                                    |ui| {
                                                        ui.spacing_mut().item_spacing.y = 1.0;
                                                        let lbl_resp = ui
                                                            .add(
                                                                egui::Button::new(bold_text(
                                                                    &item.file,
                                                                    TYPE_SM,
                                                                    pal().text_primary,
                                                                ))
                                                                .frame(false)
                                                                .truncate(),
                                                            )
                                                            .on_hover_cursor(egui::CursorIcon::PointingHand)
                                                            .on_hover_text(&item.file);
                                                        if lbl_resp.clicked() {
                                                            *o_rel = Some(item.file.clone());
                                                        }
                                                        ui.label(
                                                            RichText::new(relative_time(item.timestamp))
                                                                .size(11.0)
                                                                .color(pal().text_muted),
                                                        );
                                                    },
                                                );
                                                ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                                                    ui.spacing_mut().item_spacing.x = 8.0;
                                                    if ui
                                                        .add(
                                                            egui::Button::new(bold_text(
                                                                "Reveal",
                                                                TYPE_CAPTION,
                                                                pal().accent_text,
                                                            ))
                                                            .frame(false),
                                                        )
                                                        .on_hover_cursor(egui::CursorIcon::PointingHand)
                                                        .clicked()
                                                    {
                                                        *r_rel = Some(item.file.clone());
                                                    }
                                                    pill_badge(ui, &item.action, pal().text_muted, false);
                                                });
                                            });
                                        });
                                    ui.add_space(6.0);
                                }
                            } else {
                                ui.add_space(10.0);
                                ui.label(
                                    RichText::new(if local_empty {
                                        "Your local CryptBox folder is still empty."
                                    } else {
                                        "No recent sync transfers recorded yet."
                                    })
                                    .size(TYPE_SM)
                                    .color(pal().text_muted),
                                );
                                ui.add_space(12.0);
                                ui.horizontal_wrapped(|ui| {
                                    if !cfg.enabled_accounts().is_empty()
                                        && !self.sync_in_flight
                                        && primary_button(ui, "Download from Cloud").clicked()
                                    {
                                        *pull_v = true;
                                    }
                                    if !self.sync_in_flight && secondary_button(ui, "Sync now").clicked() {
                                        *sync_n = true;
                                    }
                                });
                                ui.add_space(6.0);
                            }
                        });
                    });
            };

            let quota_snap = self.quota.clone();
            let loading_q = self.loading_quota;
            if avail_w >= 700.0 {
                let gap = 16.0;
                let left_w = ((avail_w - gap) * 0.43).floor();
                let right_w = (avail_w - gap) - left_w;
                ui.horizontal_top(|ui| {
                    ui.spacing_mut().item_spacing.x = gap;
                    ui.allocate_ui_with_layout(
                        Vec2::new(left_w, 0.0),
                        egui::Layout::top_down(egui::Align::LEFT),
                        |ui| {
                            draw_storage_card(ui, left_w, &mut do_open_accounts, &quota_snap, loading_q);
                        },
                    );
                    ui.allocate_ui_with_layout(
                        Vec2::new(right_w, 0.0),
                        egui::Layout::top_down(egui::Align::LEFT),
                        |ui| {
                            draw_activity_card(
                                ui,
                                right_w,
                                &mut do_open_activity,
                                &mut do_pull_vault,
                                &mut do_sync_now,
                                &mut open_rel,
                                &mut reveal_rel,
                            );
                        },
                    );
                });
            } else {
                draw_storage_card(ui, avail_w, &mut do_open_accounts, &quota_snap, loading_q);
                ui.add_space(14.0);
                draw_activity_card(
                    ui,
                    avail_w,
                    &mut do_open_activity,
                    &mut do_pull_vault,
                    &mut do_sync_now,
                    &mut open_rel,
                    &mut reveal_rel,
                );
            }
        }

        if do_open_accounts {
            self.active_tab = Tab::Accounts;
        }
        if do_open_activity {
            self.active_tab = Tab::Activity;
        }
        if do_pull_vault {
            self.trigger_pull_vault_from_cloud();
        }
        if do_sync_now {
            self.trigger_sync(false, false);
        }
        if let Some(rel) = open_rel {
            let full = cfg.sync_dir.join(&rel);
            if full.exists() {
                crate::open_file_in_os(&full);
            } else {
                self.set_toast(true, format!("File no longer exists locally: {rel}"));
            }
        }
        if let Some(rel) = reveal_rel {
            let full = cfg.sync_dir.join(&rel);
            let dir = full
                .parent()
                .filter(|p| p.exists())
                .unwrap_or(&cfg.sync_dir);
            crate::open_folder_in_file_manager(dir);
        }
    }
}
