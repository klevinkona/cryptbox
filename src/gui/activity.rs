use super::theme::*;
use super::widgets::*;
use super::*;

impl CryptBoxApp {
    pub(super) fn show_activity(&mut self, ui: &mut egui::Ui) {
        ui.horizontal(|ui| {
            ui.label(bold_text("Activity", TYPE_H1, pal().text_primary));
            ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                if primary_button(ui, "Re-sync Everything").clicked() {
                    self.trigger_sync(true, false);
                }
                if secondary_button(ui, "Refresh").clicked() {
                    self.refresh_live_state();
                }
            });
        });

        ui.add_space(8.0);
        if !self.status.integrity_warnings.is_empty() {
            full_alert(ui, pal().red, |ui| {
                ui.vertical(|ui| {
                    ui.label(
                        RichText::new("Integrity / Rollback Alert")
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

        self.show_conflicts_card(ui);

        // Dedicated Trash & 30-Day Version History Card (#31, #38)
        if let Some(cfg) = self.config.clone() {
            let mut versions = crate::versions::list_versions_for_vault(&self.paths, Some(&cfg.sync_dir));
            if self.versions.cloud_versions_loaded {
                let mut seen: std::collections::BTreeSet<(String, String)> =
                    versions.iter().map(|v| (v.id.clone(), v.rel_path.clone())).collect();
                for cv in &self.versions.cloud_versions {
                    if seen.insert((cv.id.clone(), cv.rel_path.clone())) {
                        versions.push(cv.clone());
                    }
                }
                versions.sort_by(|a, b| b.id.cmp(&a.id).then_with(|| a.rel_path.cmp(&b.rel_path)));
            }
            let rewind_points = crate::versions::list_rewind_points(&versions);
            let deleted_cnt = versions.iter().filter(|v| v.is_deleted).count();
            let prev_cnt = versions.len().saturating_sub(deleted_cnt);
            let total_bytes: u64 = versions.iter().map(|v| v.size_bytes).sum();

            let mut restore_req: Option<(String, String, bool)> = None;
            let mut delete_req: Option<(String, String)> = None;
            let mut do_restore_all = false;
            let mut do_empty_trash = false;
            let mut do_load_cloud = false;
            let mut do_rewind: Option<String> = None;

            full_card(ui, |ui| {
                ui.horizontal_wrapped(|ui| {
                    ui.label(bold_text(
                        "Trash & 30-Day Version History",
                        TYPE_H2,
                        pal().text_primary,
                    ));
                    pill_badge(
                        ui,
                        &plural(versions.len(), "snapshot", "snapshots"),
                        pal().accent,
                        false,
                    );
                    if total_bytes > 0 {
                        pill_badge(ui, &rclone::format_bytes(total_bytes), pal().text_muted, false);
                    }
                    ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                        if !versions.is_empty() {
                            if self.versions.confirm_empty_trash {
                                if secondary_button(ui, "Cancel").clicked() {
                                    self.versions.confirm_empty_trash = false;
                                }
                                if danger_button(ui, "Confirm Empty Trash").clicked() {
                                    do_empty_trash = true;
                                    self.versions.confirm_empty_trash = false;
                                }
                            } else if danger_button(ui, "Empty Trash").clicked() {
                                self.versions.confirm_empty_trash = true;
                            }
                        }
                        if deleted_cnt > 0 && secondary_button(ui, "Restore All Deleted").clicked() {
                            do_restore_all = true;
                        }
                        if secondary_button(
                            ui,
                            if self.versions.cloud_versions_loaded {
                                "Refresh Cloud Trash"
                            } else {
                                "Load Cloud Trash"
                            },
                        )
                        .clicked()
                        {
                            do_load_cloud = true;
                        }
                    });
                });

                ui.add_space(SPACE_SM);

                if versions.is_empty() {
                    ui.label(
                        RichText::new(
                            "No deleted or previous file versions yet. CryptBox automatically keeps 30-day recovery copies here when syncing.",
                        )
                        .color(pal().text_muted)
                        .size(TYPE_SM),
                    );
                } else {
                    ui.horizontal_wrapped(|ui| {
                        ui.add(
                            egui::TextEdit::singleline(&mut self.versions.search)
                                .hint_text("Search deleted files or version history...")
                                .desired_width(260.0),
                        );
                        if ui
                            .selectable_label(self.versions.filter == 0, format!("All ({})", versions.len()))
                            .clicked()
                        {
                            self.versions.filter = 0;
                        }
                        if ui
                            .selectable_label(self.versions.filter == 1, format!("Trash / Deleted ({deleted_cnt})"))
                            .clicked()
                        {
                            self.versions.filter = 1;
                        }
                        if ui
                            .selectable_label(self.versions.filter == 2, format!("Previous Versions ({prev_cnt})"))
                            .clicked()
                        {
                            self.versions.filter = 2;
                        }
                    });
                    ui.add_space(SPACE_SM);

                    if !rewind_points.is_empty() {
                        if self.versions.rewind_selected_id.is_empty()
                            || !rewind_points.iter().any(|(id, _, _)| id == &self.versions.rewind_selected_id)
                        {
                            self.versions.rewind_selected_id = rewind_points[0].0.clone();
                        }
                        let sel_label = rewind_points
                            .iter()
                            .find(|(id, _, _)| id == &self.versions.rewind_selected_id)
                            .map(|(_, ts, n)| format!("{ts} ({n} files)"))
                            .unwrap_or_else(|| self.versions.rewind_selected_id.clone());
                        full_mini_card(ui, |ui| {
                            ui.horizontal_wrapped(|ui| {
                                ui.label(
                                    RichText::new("Restore to Point in Time:")
                                        .size(TYPE_CAPTION)
                                        .strong()
                                        .color(pal().text_primary),
                                );
                                egui::ComboBox::from_id_salt("vault_rewind_combo")
                                    .selected_text(sel_label)
                                    .width(260.0)
                                    .show_ui(ui, |ui| {
                                        for (id, ts, n) in &rewind_points {
                                            ui.selectable_value(
                                                &mut self.versions.rewind_selected_id,
                                                id.clone(),
                                                format!("{ts} ({n} files)"),
                                            );
                                        }
                                    });
                                if self.versions.confirm_rewind {
                                    if secondary_button(ui, "Cancel").clicked() {
                                        self.versions.confirm_rewind = false;
                                    }
                                    if danger_button(ui, "Confirm Restore").clicked() {
                                        do_rewind = Some(self.versions.rewind_selected_id.clone());
                                        self.versions.confirm_rewind = false;
                                    }
                                } else if secondary_button(ui, "Restore to Before This Time").clicked() {
                                    self.versions.confirm_rewind = true;
                                }
                            });
                        });
                        ui.add_space(SPACE_SM);
                    }

                    let q = self.versions.search.trim().to_ascii_lowercase();
                    let filtered: Vec<&crate::versions::VersionSnapshot> = versions
                        .iter()
                        .filter(|v| {
                            if self.versions.filter == 1 && !v.is_deleted {
                                return false;
                            }
                            if self.versions.filter == 2 && v.is_deleted {
                                return false;
                            }
                            if q.is_empty() {
                                return true;
                            }
                            v.rel_path.to_ascii_lowercase().contains(&q)
                                || v.captured_at.to_ascii_lowercase().contains(&q)
                        })
                        .collect();

                    if filtered.is_empty() {
                        ui.label(
                            RichText::new("No snapshots match your filter.")
                                .color(pal().text_muted)
                                .size(TYPE_SM),
                        );
                    } else {
                        egui::ScrollArea::vertical()
                            .id_salt("trash_versions_list")
                            .max_height(260.0)
                            .show(ui, |ui| {
                                for (i, v) in filtered.iter().enumerate() {
                                    if i > 0 {
                                        ui.separator();
                                    }
                                    ui.horizontal_wrapped(|ui| {
                                        paint_file_type_badge(ui, &v.rel_path);
                                        ui.label(
                                            RichText::new(&v.rel_path)
                                                .color(pal().text_primary)
                                                .strong(),
                                        );
                                        if v.is_deleted {
                                            pill_badge(ui, "Deleted", pal().amber, false);
                                        } else {
                                            pill_badge(ui, "Version", pal().accent, false);
                                        }
                                        if v.from_cloud {
                                            pill_badge(ui, "Cloud", pal().emerald, false);
                                        }
                                        ui.label(
                                            RichText::new(format!(
                                                "{}  •  {}",
                                                v.captured_at,
                                                rclone::format_bytes(v.size_bytes)
                                            ))
                                            .color(pal().text_muted)
                                            .size(TYPE_CAPTION),
                                        );
                                        ui.with_layout(
                                            egui::Layout::right_to_left(egui::Align::Center),
                                            |ui| {
                                                if !v.from_cloud
                                                    && ui
                                                        .add(
                                                            egui::Button::new(
                                                                RichText::new("Delete")
                                                                    .color(pal().red)
                                                                    .size(TYPE_CAPTION),
                                                            )
                                                            .frame(false),
                                                        )
                                                        .on_hover_cursor(egui::CursorIcon::PointingHand)
                                                        .clicked()
                                                {
                                                    delete_req = Some((v.id.clone(), v.rel_path.clone()));
                                                }
                                                if secondary_button(ui, "Restore").clicked() {
                                                    restore_req = Some((
                                                        v.id.clone(),
                                                        v.rel_path.clone(),
                                                        v.from_cloud,
                                                    ));
                                                }
                                            },
                                        );
                                    });
                                }
                            });
                    }
                }
            });
            ui.add_space(10.0);

            if do_restore_all {
                match crate::versions::restore_all_deleted(&self.paths, &cfg.sync_dir) {
                    Ok((cnt, bytes)) => self.set_toast(
                        false,
                        format!(
                            "Restored {} deleted file(s) ({}).",
                            cnt,
                            rclone::format_bytes(bytes)
                        ),
                    ),
                    Err(e) => self.set_toast(true, format!("Restore all failed: {e}")),
                }
            }
            if do_empty_trash {
                match crate::versions::empty_trash(&self.paths) {
                    Ok((cnt, bytes)) => self.set_toast(
                        false,
                        format!(
                            "Emptied Trash — reclaimed {} across {}.",
                            rclone::format_bytes(bytes),
                            plural(cnt, "snapshot", "snapshots")
                        ),
                    ),
                    Err(e) => self.set_toast(true, format!("Empty Trash failed: {e}")),
                }
            }
            if do_load_cloud {
                match crate::versions::list_cloud_versions(&self.paths, &cfg) {
                    Ok(items) => {
                        let cnt = items.len();
                        self.versions.cloud_versions = items;
                        self.versions.cloud_versions_loaded = true;
                        self.set_toast(
                            false,
                            format!("Loaded {} from encrypted cloud Trash.", plural(cnt, "snapshot", "snapshots")),
                        );
                    }
                    Err(e) => self.set_toast(true, format!("Cloud Trash load failed: {e}")),
                }
            }
            if let Some(target_id) = do_rewind {
                match crate::versions::rewind_vault_to_snapshot(
                    &self.paths,
                    &cfg,
                    &target_id,
                    self.versions.cloud_versions_loaded,
                ) {
                    Ok(cnt) => self.set_toast(
                        false,
                        format!("Restored {cnt} file(s) to before {target_id}. Syncing changes now."),
                    ),
                    Err(e) => self.set_toast(true, format!("Point-in-time restore failed: {e}")),
                }
            }
            if let Some((snap_id, rel, from_cloud)) = restore_req {
                let res = if from_cloud {
                    crate::versions::restore_cloud_version(&self.paths, &cfg, &snap_id, &rel)
                } else {
                    crate::versions::restore_version(&self.paths, &cfg.sync_dir, &snap_id, &rel)
                };
                match res {
                    Ok(dest) => self.set_toast(false, format!("Restored '{rel}' to {}", dest.display())),
                    Err(e) => self.set_toast(true, format!("Restore failed: {e}")),
                }
            }
            if let Some((snap_id, rel)) = delete_req {
                match crate::versions::delete_version_item(&self.paths, &snap_id, &rel) {
                    Ok(reclaimed) => self.set_toast(
                        false,
                        format!(
                            "Removed snapshot '{rel}' (reclaimed {}).",
                            rclone::format_bytes(reclaimed)
                        ),
                    ),
                    Err(e) => self.set_toast(true, format!("Delete failed: {e}")),
                }
            }
        }

        if let Some(err) = &self.status.last_error {
            alert_frame(pal().red).show(ui, |ui| {
                ui.label(RichText::new(format!("Last Error: {err}")).color(pal().red));
            });
            ui.add_space(8.0);
        }

        full_card(ui, |ui| {
            if !self.status.recent_activity.is_empty() {
                ui.label(bold_text("Recent File Changes", TYPE_H2, pal().text_primary));
                ui.add_space(6.0);
                let mut open_rel: Option<String> = None;
                let mut reveal_rel: Option<String> = None;
                for (i, item) in self.status.recent_activity.iter().take(15).enumerate() {
                    if i > 0 {
                        ui.separator();
                    }
                    ui.horizontal(|ui| {
                        paint_file_type_badge(ui, &item.file);
                        if ui
                            .add(
                                egui::Button::new(
                                    RichText::new(&item.file)
                                        .color(pal().text_primary)
                                        .size(TYPE_BODY),
                                )
                                .frame(false),
                            )
                            .on_hover_cursor(egui::CursorIcon::PointingHand)
                            .on_hover_text("Click to open file")
                            .clicked()
                        {
                            open_rel = Some(item.file.clone());
                        }
                        ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                            if ui
                                .add(
                                    egui::Button::new(
                                        RichText::new("Reveal")
                                            .color(pal().accent)
                                            .size(TYPE_CAPTION),
                                    )
                                    .frame(false),
                                )
                                .on_hover_cursor(egui::CursorIcon::PointingHand)
                                .clicked()
                            {
                                reveal_rel = Some(item.file.clone());
                            }
                            ui.add_space(SPACE_SM);
                            ui.label(
                                RichText::new(relative_time(item.timestamp))
                                    .color(pal().text_muted)
                                    .size(TYPE_SM),
                            );
                            ui.add_space(SPACE_SM);
                            pill_badge(ui, &item.action, pal().emerald, false);
                        });
                    });
                }
                if let Some(sync_dir) = self.config.as_ref().map(|c| c.sync_dir.clone()) {
                    if let Some(rel) = open_rel {
                        let full = sync_dir.join(&rel);
                        if full.exists() {
                            crate::open_file_in_os(&full);
                        } else {
                            self.set_toast(true, format!("File no longer exists locally: {rel}"));
                        }
                    }
                    if let Some(rel) = reveal_rel {
                        let full = sync_dir.join(&rel);
                        let dir = full
                            .parent()
                            .filter(|p| p.exists())
                            .unwrap_or(&sync_dir);
                        crate::open_folder_in_file_manager(dir);
                    }
                }
                ui.add_space(12.0);
                ui.separator();
            }

            ui.horizontal(|ui| {
                ui.label(bold_text("Sync Log", TYPE_H2, pal().text_primary));
                if !self.logs.is_empty() {
                    ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                        if secondary_button(ui, "Copy Logs").clicked() {
                            ui.ctx().copy_text(self.logs.join("\n"));
                            self.set_toast(false, "Copied engine logs to clipboard.");
                        }
                    });
                }
            });
            ui.add_space(6.0);
            if self.logs.is_empty() {
                ui.label(RichText::new("No sync activity recorded yet.").color(pal().text_muted));
            } else {
                mini_card_frame().show(ui, |ui| {
                    ui.set_width((ui.available_width() - 4.0).max(200.0));
                    egui::ScrollArea::vertical()
                        .id_salt("raw_engine_log")
                        .max_height(240.0)
                        .show(ui, |ui| {
                            for line in &self.logs {
                                ui.label(
                                    RichText::new(line)
                                        .monospace()
                                        .color(pal().text_muted)
                                        .size(TYPE_CAPTION),
                                );
                            }
                        });
                });
            }
        });
    }

}
