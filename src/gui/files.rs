use super::theme::*;
use super::widgets::*;
use super::*;
use anyhow::Context;
use std::path::Path;

pub(super) fn copy_path_into_dir(src: &Path, dest_dir: &Path) -> Result<()> {
    let name = src
        .file_name()
        .context("dropped path has no file name")?;
    let dest = dest_dir.join(name);
    if src == dest {
        return Ok(());
    }
    if src.is_dir() {
        std::fs::create_dir_all(&dest)?;
        for entry in std::fs::read_dir(src)?.flatten() {
            copy_path_into_dir(&entry.path(), &dest)?;
        }
    } else if src.is_file() {
        std::fs::create_dir_all(dest_dir)?;
        std::fs::copy(src, &dest)?;
    }
    Ok(())
}

impl CryptBoxApp {
    pub(super) fn current_files_dir(&self) -> Option<PathBuf> {
        let cfg = self.config.as_ref()?;
        let rel = self.files.rel_dir.trim_matches('/');
        if rel.is_empty() {
            return Some(cfg.sync_dir.clone());
        }
        let candidate = cfg.sync_dir.join(rel);
        if candidate.is_dir() && candidate.starts_with(&cfg.sync_dir) {
            Some(candidate)
        } else {
            Some(cfg.sync_dir.clone())
        }
    }

    pub(super) fn show_files(&mut self, ui: &mut egui::Ui) {
        let Some(cfg) = self.config.clone() else {
            return;
        };

        // Sanitize relative path without clearing cloud-only subfolders (#48).
        let cur_rel = self.files.rel_dir.trim_matches('/').replace('\\', "/");
        if !cur_rel.is_empty()
            && !std::path::Path::new(&cur_rel)
                .components()
                .all(|c| matches!(c, std::path::Component::Normal(_)))
        {
            self.files.rel_dir.clear();
        }
        let cur_rel = self.files.rel_dir.trim_matches('/').replace('\\', "/");
        let active_dir = if cur_rel.is_empty() {
            cfg.sync_dir.clone()
        } else {
            cfg.sync_dir.join(&cur_rel)
        };

        if !self.files.cloud_cache_loaded {
            self.files.cloud_cache = Self::load_cloud_dir_cache(&self.paths);
            self.files.cloud_cache_loaded = true;
        }
        let cache_stale = self
            .files
            .cloud_cache
            .get(&cur_rel)
            .is_none_or(|(ts, _)| Utc::now().timestamp().saturating_sub(*ts) > 300);
        if self.should_auto_check_cloud_dir(&cfg, &cur_rel, &active_dir)
            && cache_stale
            && !self.files.cloud_loading_dirs.contains(&cur_rel)
        {
            self.request_cloud_dir_listing(&cur_rel);
        }

        // 1. Header + Actions
        let mut do_upload = false;
        let mut do_create_folder = false;
        let mut do_refresh_cloud = false;
        let mut do_sync_now = false;
        let mut nav_target: Option<String> = None;
        let dir_loading = self.files.cloud_loading_dirs.contains(&cur_rel);

        ui.horizontal_wrapped(|ui| {
            ui.label(bold_text("Files", TYPE_H1, pal().text_primary));
            if dir_loading {
                ui.spinner();
                ui.label(
                    RichText::new("Checking cloud...")
                        .size(TYPE_CAPTION)
                        .color(pal().text_muted),
                );
            }
            ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                let mode_lbl = if self.files.grid_mode { "List View" } else { "Grid View" };
                if secondary_button(ui, mode_lbl).clicked() {
                    self.files.grid_mode = !self.files.grid_mode;
                }
                if !dir_loading && secondary_button(ui, "Refresh Cloud").clicked() {
                    do_refresh_cloud = true;
                }
                if secondary_button(ui, "Selective Sync...").clicked() {
                    self.open_selective_sync_modal();
                }
                if secondary_button(ui, "+ New Folder").clicked() {
                    self.files.new_folder_open = !self.files.new_folder_open;
                    self.files.new_folder_name.clear();
                }
                if primary_button(ui, "+ Upload Files...").clicked() {
                    do_upload = true;
                }
            });
        });

        ui.add_space(SPACE_XS);

        // Breadcrumbs + 1-click Up button
        ui.horizontal_wrapped(|ui| {
            ui.spacing_mut().item_spacing.x = 6.0;
            if !self.files.rel_dir.is_empty() {
                let parent_rel = self
                    .files.rel_dir
                    .trim_matches('/')
                    .rsplit_once('/')
                    .map(|(p, _)| p.to_string())
                    .unwrap_or_default();
                let (up_r, up_resp) =
                    ui.allocate_exact_size(Vec2::new(56.0, 26.0), egui::Sense::click());
                ui.painter().rect_filled(
                    up_r,
                    CornerRadius::same(8),
                    if up_resp.hovered() { pal().hover_btn } else { pal().bg_btn_sec },
                );
                ui.painter().rect_stroke(
                    up_r,
                    CornerRadius::same(8),
                    Stroke::new(1.0, if up_resp.hovered() { pal().accent } else { pal().border }),
                    StrokeKind::Inside,
                );
                ui.scope_builder(egui::UiBuilder::new().max_rect(up_r.shrink2(Vec2::new(7.0, 0.0))), |ui| {
                    ui.horizontal_centered(|ui| {
                        ui.spacing_mut().item_spacing.x = 3.0;
                        paint_up_icon(ui, pal().text_primary);
                        ui.label(RichText::new("Up").size(TYPE_CAPTION).strong().color(pal().text_primary));
                    });
                });
                if up_resp
                    .on_hover_cursor(egui::CursorIcon::PointingHand)
                    .on_hover_text("Go to parent folder")
                    .clicked()
                {
                    nav_target = Some(parent_rel);
                }
            }
            if ui
                .add(
                    egui::Button::new(
                        RichText::new("Vault")
                            .color(if self.files.rel_dir.is_empty() {
                                pal().text_primary
                            } else {
                                pal().accent
                            })
                            .strong(),
                    )
                    .frame(false),
                )
                .on_hover_cursor(egui::CursorIcon::PointingHand)
                .clicked()
            {
                nav_target = Some(String::new());
            }
            let parts: Vec<String> = self
                .files.rel_dir
                .split('/')
                .filter(|s| !s.is_empty())
                .map(ToString::to_string)
                .collect();
            let mut accum = String::new();
            for (idx, part) in parts.iter().enumerate() {
                if !accum.is_empty() {
                    accum.push('/');
                }
                accum.push_str(part);
                let target = accum.clone();
                let is_last = idx + 1 == parts.len();
                ui.label(RichText::new("/").color(pal().text_muted));
                if ui
                    .add(
                        egui::Button::new(
                            RichText::new(part)
                                .color(if is_last {
                                    pal().text_primary
                                } else {
                                    pal().accent
                                })
                                .strong(),
                        )
                        .frame(false),
                    )
                    .on_hover_cursor(egui::CursorIcon::PointingHand)
                    .clicked()
                {
                    nav_target = Some(target);
                }
            }
        });

        ui.add_space(SPACE_SM);

        if self.files.new_folder_open {
            full_mini_card(ui, |ui| {
                ui.horizontal_wrapped(|ui| {
                    ui.label(RichText::new("Folder Name:").color(pal().text_muted).size(TYPE_SM));
                    ui.add(
                        egui::TextEdit::singleline(&mut self.files.new_folder_name)
                            .hint_text("e.g. Taxes 2026")
                            .desired_width(220.0),
                    );
                    if primary_button(ui, "Create").clicked() {
                        do_create_folder = true;
                    }
                    if secondary_button(ui, "Cancel").clicked() {
                        self.files.new_folder_open = false;
                    }
                });
            });
            ui.add_space(SPACE_SM);
        }

        // Merge local disk entries with live encrypted cloud vault entries (#48).
        struct EntryRow {
            name: String,
            rel_path: String,
            abs_path: PathBuf,
            is_dir: bool,
            size_bytes: u64,
            mtime: Option<chrono::DateTime<Utc>>,
            mtime_unix: i64,
            on_local: bool,
            on_cloud: bool,
        }

        let q = self.files.filter.trim().to_ascii_lowercase();
        let cache_fresh = self.files.local_cache_dir.as_deref() == Some(active_dir.as_path())
            && self
                .files.local_cache_at
                .is_some_and(|t| t.elapsed() < Duration::from_millis(1500));
        if !cache_fresh {
            let mut list = Vec::new();
            if active_dir.is_dir()
                && let Ok(rd) = std::fs::read_dir(&active_dir)
            {
                for ent in rd.flatten() {
                    let name = ent.file_name().to_string_lossy().to_string();
                    if name.starts_with(".tmp_") || name.starts_with(".cryptbox_") {
                        continue;
                    }
                    let Ok(ft) = ent.file_type() else {
                        continue;
                    };
                    if ft.is_symlink() {
                        continue;
                    }
                    let abs_path = ent.path();
                    let is_dir = ft.is_dir();
                    let (size_bytes, mtime) = ent
                        .metadata()
                        .map(|m| {
                            let dt = m.modified().ok().map(chrono::DateTime::<Utc>::from);
                            (if is_dir { 0 } else { m.len() }, dt)
                        })
                        .unwrap_or((0, None));
                    let rel_path = abs_path
                        .strip_prefix(&cfg.sync_dir)
                        .map(|p| p.to_string_lossy().replace('\\', "/"))
                        .unwrap_or_else(|_| name.clone());
                    let mtime_unix = mtime.map(|d| d.timestamp()).unwrap_or(0);
                    list.push(CachedLocalEntry {
                        name,
                        rel_path,
                        abs_path,
                        is_dir,
                        size_bytes,
                        mtime,
                        mtime_unix,
                    });
                }
            }
            self.files.local_cache_dir = Some(active_dir.clone());
            self.files.local_cache_at = Some(Instant::now());
            self.files.local_cache_entries = list;
        }
        let mut merged: BTreeMap<String, EntryRow> = BTreeMap::new();
        for item in &self.files.local_cache_entries {
            if !q.is_empty() && !item.name.to_ascii_lowercase().contains(&q) {
                continue;
            }
            merged.insert(
                item.name.clone(),
                EntryRow {
                    name: item.name.clone(),
                    rel_path: item.rel_path.clone(),
                    abs_path: item.abs_path.clone(),
                    is_dir: item.is_dir,
                    size_bytes: item.size_bytes,
                    mtime: item.mtime,
                    mtime_unix: item.mtime_unix,
                    on_local: true,
                    on_cloud: false,
                },
            );
        }
        if let Some((_, cached_cloud)) = self.files.cloud_cache.get(&cur_rel) {
            for cent in cached_cloud {
                if !q.is_empty() && !cent.name.to_ascii_lowercase().contains(&q) {
                    continue;
                }
                if let Some(existing) = merged.get_mut(&cent.name) {
                    existing.on_cloud = true;
                } else {
                    merged.insert(
                        cent.name.clone(),
                        EntryRow {
                            name: cent.name.clone(),
                            rel_path: cent.rel_path.clone(),
                            abs_path: cfg.sync_dir.join(&cent.rel_path),
                            is_dir: cent.is_dir,
                            size_bytes: cent.size_bytes,
                            mtime: cent.mtime,
                            mtime_unix: cent.mtime.map(|d| d.timestamp()).unwrap_or(0),
                            on_local: false,
                            on_cloud: true,
                        },
                    );
                }
            }
        }
        let mut entries: Vec<EntryRow> = merged.into_values().collect();
        let total_folder_bytes: u64 = entries.iter().map(|e| e.size_bytes).sum();
        let cloud_only_cnt = entries.iter().filter(|e| !e.on_local && e.on_cloud).count();
        entries.sort_by(|a, b| {
            b.is_dir
                .cmp(&a.is_dir)
                .then_with(|| a.name.to_ascii_lowercase().cmp(&b.name.to_ascii_lowercase()))
        });

        if let Some(err) = &self.files.cloud_error {
            full_alert(ui, pal().amber, |ui| {
                ui.label(
                    RichText::new(format!("Could not list encrypted cloud folder: {err}"))
                        .color(pal().amber)
                        .size(TYPE_SM),
                );
            });
            ui.add_space(SPACE_SM);
        }

        // 2. Filter Bar + Drag & Drop hint
        full_mini_card(ui, |ui| {
            ui.horizontal_wrapped(|ui| {
                ui.add(
                    egui::TextEdit::singleline(&mut self.files.filter)
                        .hint_text("Filter files in this folder...")
                        .desired_width(240.0),
                );
                ui.label(
                    RichText::new(format!(
                        "{}  •  {}",
                        plural(entries.len(), "item", "items"),
                        rclone::format_bytes(total_folder_bytes)
                    ))
                    .size(TYPE_CAPTION)
                    .color(pal().text_muted),
                );
                if cloud_only_cnt > 0 {
                    pill_badge(
                        ui,
                        &format!("{cloud_only_cnt} cloud-only"),
                        pal().accent,
                        false,
                    );
                    if !self.sync_in_flight && secondary_button(ui, "Download All Files").clicked() {
                        do_sync_now = true;
                    }
                }
                ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                    ui.label(
                        RichText::new("Drag & drop files onto window to encrypt & add")
                            .size(TYPE_CAPTION)
                            .color(pal().text_muted),
                    );
                });
            });
        });

        ui.add_space(SPACE_MD);

        let mut open_file_req: Option<PathBuf> = None;
        let mut reveal_req: Option<PathBuf> = None;
        let mut share_req: Option<PathBuf> = None;
        let mut versions_req: Option<String> = None;
        let mut mirror_toggle: Option<(String, bool)> = None;
        let mut archive_toggle: Option<(String, bool)> = None;
        let mut selective_toggle: Option<(String, bool)> = None;
        let mut download_req: Option<(String, bool, bool)> = None;
        let mut goto_accounts = false;

        if entries.is_empty() {
            full_card(ui, |ui| {
                ui.label(bold_text(
                    if self.files.filter.is_empty() {
                        "This folder is empty"
                    } else {
                        "No files match your filter"
                    },
                    TYPE_H2,
                    pal().text_primary,
                ));
                ui.add_space(SPACE_XS);
                ui.label(
                    RichText::new(
                        "Click '+ Upload Files...' or drag & drop files onto this window to store them in your encrypted vault.",
                    )
                    .size(TYPE_SM)
                    .color(pal().text_muted),
                );
                ui.add_space(SPACE_SM);
                ui.horizontal_wrapped(|ui| {
                    if !cfg.enabled_accounts().is_empty()
                        && !self.sync_in_flight
                        && primary_button(ui, "Download All Files").clicked()
                    {
                        do_sync_now = true;
                    }
                    ui.label(
                        RichText::new(
                            "Already have unencrypted files on MEGA or another cloud account?",
                        )
                        .size(TYPE_CAPTION)
                        .color(pal().text_muted),
                    );
                    if secondary_button(ui, "Open Accounts → Import Files").clicked() {
                        goto_accounts = true;
                    }
                });
            });
        } else if self.files.grid_mode {
            let avail = ui.available_width();
            let cols: usize = if avail >= 760.0 {
                4
            } else if avail >= 520.0 {
                3
            } else {
                2
            };
            let gap = 10.0;
            let tile_w = ((avail - 10.0 - gap * (cols as f32 - 1.0)) / cols as f32).max(160.0);
            let ctx = ui.ctx().clone();

            for row in entries.chunks(cols) {
                ui.horizontal_top(|ui| {
                    ui.spacing_mut().item_spacing.x = gap;
                    for ent in row {
                        let is_top_folder = ent.is_dir && !ent.rel_path.contains('/');
                        let is_mirrored = is_top_folder && cfg.is_folder_mirrored(&ent.rel_path);
                        let tex_id = if ent.on_local
                            && !ent.is_dir
                            && crate::thumbnails::is_decodable_image(&ent.abs_path)
                        {
                            self.get_or_load_thumbnail(
                                &ctx,
                                &ent.abs_path,
                                &ent.rel_path,
                                ent.size_bytes,
                                ent.mtime_unix,
                            )
                        } else {
                            None
                        };

                        egui::Frame::default()
                            .fill(pal().bg_card)
                            .stroke(Stroke::new(1.0, pal().border))
                            .corner_radius(CornerRadius::same(12))
                            .inner_margin(Margin::same(10))
                            .show(ui, |ui| {
                                let inner_w = (tile_w - 22.0).max(120.0);
                                ui.set_width(inner_w);
                                ui.vertical(|ui| {
                                    if let Some(tid) = tex_id {
                                        let img_resp = ui.add(
                                            egui::Image::new((tid, Vec2::new(inner_w, 96.0)))
                                                .fit_to_exact_size(Vec2::new(inner_w, 96.0))
                                                .corner_radius(8),
                                        );
                                        if img_resp
                                            .interact(egui::Sense::click())
                                            .on_hover_cursor(egui::CursorIcon::PointingHand)
                                            .clicked()
                                        {
                                            open_file_req = Some(ent.abs_path.clone());
                                        }
                                        ui.add_space(6.0);
                                    } else {
                                        let hdr = ui.horizontal(|ui| {
                                            if ent.is_dir {
                                                paint_folder_icon(
                                                    ui,
                                                    30.0,
                                                    pal().accent,
                                                    !ent.on_local && ent.on_cloud,
                                                );
                                                if is_mirrored {
                                                    pill_badge(ui, "2x Backup", pal().emerald, false);
                                                }
                                            } else {
                                                paint_rich_file_icon(ui, &ent.name, 26.0);
                                                paint_file_type_badge(ui, &ent.name);
                                            }
                                        });
                                        if ent.is_dir
                                            && hdr
                                                .response
                                                .interact(egui::Sense::click())
                                                .on_hover_cursor(egui::CursorIcon::PointingHand)
                                                .clicked()
                                        {
                                            nav_target = Some(ent.rel_path.clone());
                                        }
                                        ui.add_space(4.0);
                                    }
                                    if ent.is_dir {
                                        if ui
                                            .add(
                                                egui::Button::new(
                                                    RichText::new(&ent.name)
                                                        .size(TYPE_SM)
                                                        .strong()
                                                        .color(pal().text_primary),
                                                )
                                                .frame(false),
                                            )
                                            .on_hover_cursor(egui::CursorIcon::PointingHand)
                                            .clicked()
                                        {
                                            nav_target = Some(ent.rel_path.clone());
                                        }
                                    } else {
                                        ui.label(
                                            RichText::new(&ent.name)
                                                .size(TYPE_SM)
                                                .strong()
                                                .color(pal().text_primary),
                                        );
                                    }
                                    let meta_str = if ent.is_dir {
                                        "Folder".to_string()
                                    } else {
                                        rclone::format_bytes(ent.size_bytes)
                                    };
                                    ui.label(
                                        RichText::new(meta_str)
                                            .size(TYPE_CAPTION)
                                            .color(pal().text_muted),
                                    );
                                    ui.add_space(4.0);
                                    ui.horizontal_wrapped(|ui| {
                                        ui.spacing_mut().item_spacing.x = 6.0;
                                        let is_sel_excluded = ent.is_dir
                                            && cfg.is_folder_selectively_excluded(&ent.rel_path);
                                        if is_sel_excluded {
                                            pill_badge(ui, "Cloud-Only", pal().amber, false);
                                        } else if !ent.on_local && ent.on_cloud {
                                            pill_badge(ui, "Cloud", pal().accent, false);
                                        } else if ent.on_local && ent.on_cloud {
                                            pill_badge(ui, "Synced", pal().emerald, false);
                                        }
                                        if is_sel_excluded {
                                            if !self.selective.applying
                                                && ui
                                                    .add(
                                                        egui::Button::new(
                                                            RichText::new("Sync to PC")
                                                                .color(pal().emerald)
                                                                .size(TYPE_CAPTION)
                                                                .strong(),
                                                        )
                                                        .frame(false),
                                                    )
                                                    .on_hover_cursor(egui::CursorIcon::PointingHand)
                                                    .clicked()
                                            {
                                                selective_toggle = Some((ent.rel_path.clone(), true));
                                            }
                                            return;
                                        }
                                        if !ent.on_local && ent.on_cloud {
                                            if self.files.cloud_downloading.contains(&ent.rel_path) {
                                                ui.spinner();
                                                ui.label(
                                                    RichText::new("Downloading...")
                                                        .color(pal().accent)
                                                        .size(TYPE_CAPTION),
                                                );
                                            } else if ent.is_dir {
                                                if ui
                                                    .add(
                                                        egui::Button::new(
                                                            RichText::new("Open")
                                                                .color(pal().accent)
                                                                .size(TYPE_CAPTION)
                                                                .strong(),
                                                        )
                                                        .frame(false),
                                                    )
                                                    .on_hover_cursor(egui::CursorIcon::PointingHand)
                                                    .clicked()
                                                {
                                                    nav_target = Some(ent.rel_path.clone());
                                                }
                                                if ui
                                                    .add(
                                                        egui::Button::new(
                                                            RichText::new("Download")
                                                                .color(pal().emerald)
                                                                .size(TYPE_CAPTION),
                                                        )
                                                        .frame(false),
                                                    )
                                                    .on_hover_cursor(egui::CursorIcon::PointingHand)
                                                    .clicked()
                                                {
                                                    download_req = Some((ent.rel_path.clone(), true, false));
                                                }
                                            } else if ui
                                                .add(
                                                    egui::Button::new(
                                                        RichText::new("Download & Open")
                                                            .color(pal().accent)
                                                            .size(TYPE_CAPTION)
                                                            .strong(),
                                                    )
                                                    .frame(false),
                                                )
                                                .on_hover_cursor(egui::CursorIcon::PointingHand)
                                                .clicked()
                                            {
                                                download_req = Some((ent.rel_path.clone(), false, true));
                                            }
                                            return;
                                        }
                                        if ui
                                            .add(
                                                egui::Button::new(
                                                    RichText::new("Open")
                                                        .color(pal().accent)
                                                        .size(TYPE_CAPTION)
                                                        .strong(),
                                                )
                                                .frame(false),
                                            )
                                            .on_hover_cursor(egui::CursorIcon::PointingHand)
                                            .clicked()
                                        {
                                            if ent.is_dir {
                                                nav_target = Some(ent.rel_path.clone());
                                            } else {
                                                open_file_req = Some(ent.abs_path.clone());
                                            }
                                        }
                                        if ui
                                            .add(
                                                egui::Button::new(
                                                    RichText::new("Reveal")
                                                        .color(pal().text_muted)
                                                        .size(TYPE_CAPTION),
                                                )
                                                .frame(false),
                                            )
                                            .on_hover_cursor(egui::CursorIcon::PointingHand)
                                            .clicked()
                                        {
                                            reveal_req = Some(if ent.is_dir {
                                                ent.abs_path.clone()
                                            } else {
                                                active_dir.clone()
                                            });
                                        }
                                        if ui
                                            .add(
                                                egui::Button::new(
                                                    RichText::new("Share")
                                                        .color(pal().emerald)
                                                        .size(TYPE_CAPTION),
                                                )
                                                .frame(false),
                                            )
                                            .on_hover_cursor(egui::CursorIcon::PointingHand)
                                            .clicked()
                                        {
                                            share_req = Some(ent.abs_path.clone());
                                        }
                                        if !ent.is_dir {
                                            if ui
                                                .add(
                                                    egui::Button::new(
                                                        RichText::new("Versions")
                                                            .color(pal().text_muted)
                                                            .size(TYPE_CAPTION),
                                                    )
                                                    .frame(false),
                                                )
                                                .on_hover_cursor(egui::CursorIcon::PointingHand)
                                                .clicked()
                                            {
                                                versions_req = Some(ent.rel_path.clone());
                                            }
                                        } else if is_top_folder {
                                            let lbl = if is_mirrored { "Remove 2x" } else { "2x Backup" };
                                            if ui
                                                .add(
                                                    egui::Button::new(
                                                        RichText::new(lbl)
                                                            .color(if is_mirrored {
                                                                pal().amber
                                                            } else {
                                                                pal().emerald
                                                            })
                                                            .size(TYPE_CAPTION),
                                                    )
                                                    .frame(false),
                                                )
                                                .on_hover_cursor(egui::CursorIcon::PointingHand)
                                                .clicked()
                                            {
                                                mirror_toggle = Some((ent.rel_path.clone(), !is_mirrored));
                                            }
                                        }
                                        if ent.is_dir
                                            && ent.on_local
                                            && ent.on_cloud
                                            && !self.selective.applying
                                            && ui
                                                .add(
                                                    egui::Button::new(
                                                        RichText::new("Cloud-Only")
                                                            .color(pal().amber)
                                                            .size(TYPE_CAPTION),
                                                    )
                                                    .frame(false),
                                                )
                                                .on_hover_cursor(egui::CursorIcon::PointingHand)
                                                .clicked()
                                        {
                                            selective_toggle = Some((ent.rel_path.clone(), false));
                                        }
                                    });
                                });
                            });
                    }
                });
                ui.add_space(SPACE_SM);
            }
        } else {
            full_card(ui, |ui| {
                // Vault file table column header
                ui.horizontal(|ui| {
                    ui.label(
                        RichText::new("Name")
                            .size(TYPE_CAPTION)
                            .strong()
                            .color(pal().text_muted),
                    );
                    ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                        ui.label(
                            RichText::new("Modified  ·  Size")
                                .size(TYPE_CAPTION)
                                .strong()
                                .color(pal().text_muted),
                        );
                    });
                });
                ui.separator();
                for (i, ent) in entries.iter().enumerate() {
                    if i > 0 {
                        ui.separator();
                    }
                    let is_top_folder = ent.is_dir && !ent.rel_path.contains('/');
                    let is_mirrored = is_top_folder && cfg.is_folder_mirrored(&ent.rel_path);
                    let is_archived = is_top_folder
                        && cfg
                            .archive_only_folders
                            .iter()
                            .any(|a| a.trim().trim_matches('/') == ent.rel_path);
                    ui.horizontal_wrapped(|ui| {
                        if ent.is_dir {
                            paint_folder_icon(
                                ui,
                                20.0,
                                pal().accent,
                                !ent.on_local && ent.on_cloud,
                            );
                        } else {
                            paint_rich_file_icon(ui, &ent.name, 18.0);
                            paint_file_type_badge(ui, &ent.name);
                        }
                        if ui
                            .add(
                                egui::Button::new(
                                    RichText::new(&ent.name)
                                        .color(pal().text_primary)
                                        .strong(),
                                )
                                .frame(false),
                            )
                            .on_hover_cursor(egui::CursorIcon::PointingHand)
                            .clicked()
                        {
                            if ent.is_dir {
                                nav_target = Some(ent.rel_path.clone());
                            } else {
                                open_file_req = Some(ent.abs_path.clone());
                            }
                        }
                        let is_sel_excluded =
                            ent.is_dir && cfg.is_folder_selectively_excluded(&ent.rel_path);
                        if is_sel_excluded {
                            pill_badge(ui, "Cloud-Only", pal().amber, false);
                        } else if !ent.on_local && ent.on_cloud {
                            pill_badge(ui, "Cloud", pal().accent, false);
                        } else if ent.on_local && ent.on_cloud {
                            pill_badge(ui, "Synced", pal().emerald, false);
                        }
                        if is_mirrored {
                            pill_badge(ui, "2x Backup", pal().emerald, false);
                        }
                        if is_archived {
                            pill_badge(ui, "Archive", pal().accent, false);
                        }
                        ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                            if is_sel_excluded {
                                if !self.selective.applying
                                    && secondary_button(ui, "Sync to PC").clicked()
                                {
                                    selective_toggle = Some((ent.rel_path.clone(), true));
                                }
                                return;
                            }
                            if !ent.on_local && ent.on_cloud {
                                if self.files.cloud_downloading.contains(&ent.rel_path) {
                                    ui.spinner();
                                } else {
                                    let dl_lbl = if ent.is_dir {
                                        "Download Folder"
                                    } else {
                                        "Download & Open"
                                    };
                                    if secondary_button(ui, dl_lbl).clicked() {
                                        download_req = Some((ent.rel_path.clone(), ent.is_dir, !ent.is_dir));
                                    }
                                }
                                if let Some(mt) = ent.mtime {
                                    ui.label(
                                        RichText::new(relative_time(mt))
                                            .color(pal().text_muted)
                                            .size(TYPE_CAPTION),
                                    );
                                }
                                if !ent.is_dir {
                                    ui.label(
                                        RichText::new(rclone::format_bytes(ent.size_bytes))
                                            .color(pal().text_muted)
                                            .size(TYPE_CAPTION),
                                    );
                                }
                                return;
                            }
                            ui.menu_button(
                                RichText::new("⋯")
                                    .size(TYPE_BODY)
                                    .color(pal().text_muted),
                                |ui| {
                                    if ui.button("Show in Folder").clicked() {
                                        reveal_req = Some(if ent.is_dir {
                                            ent.abs_path.clone()
                                        } else {
                                            active_dir.clone()
                                        });
                                        ui.close();
                                    }
                                    if ui.button("Share (.cbshare)").clicked() {
                                        share_req = Some(ent.abs_path.clone());
                                        ui.close();
                                    }
                                    if !ent.is_dir {
                                        if ui.button("Version History").clicked() {
                                            versions_req = Some(ent.rel_path.clone());
                                            ui.close();
                                        }
                                    } else if is_top_folder {
                                        let lbl = if is_mirrored {
                                            "Disable 2x Backup"
                                        } else {
                                            "Enable 2x Backup"
                                        };
                                        if ui.button(lbl).clicked() {
                                            mirror_toggle = Some((ent.rel_path.clone(), !is_mirrored));
                                            ui.close();
                                        }
                                        let is_archive_only = self.config.as_ref().is_some_and(|c| {
                                            c.archive_only_folders
                                                .iter()
                                                .any(|a| a.trim().trim_matches('/') == ent.rel_path)
                                        });
                                        let arch_lbl = if is_archive_only {
                                            "Switch to 2-Way Sync"
                                        } else {
                                            "One-Way Archive (Keep in Cloud)"
                                        };
                                        if ui.button(arch_lbl).clicked() {
                                            archive_toggle =
                                                Some((ent.rel_path.clone(), !is_archive_only));
                                            ui.close();
                                        }
                                    }
                                    if ent.is_dir
                                        && ent.on_local
                                        && ent.on_cloud
                                        && !self.selective.applying
                                        && ui.button("Make Cloud-Only").clicked()
                                    {
                                        selective_toggle = Some((ent.rel_path.clone(), false));
                                        ui.close();
                                    }
                                },
                            );
                            if let Some(mt) = ent.mtime {
                                ui.label(
                                    RichText::new(relative_time(mt))
                                        .color(pal().text_muted)
                                        .size(TYPE_CAPTION),
                                );
                            }
                            if !ent.is_dir {
                                ui.label(
                                    RichText::new(rclone::format_bytes(ent.size_bytes))
                                        .color(pal().text_muted)
                                        .size(TYPE_CAPTION),
                                );
                            }
                        });
                    });
                }
            });
        }

        // Apply deferred actions
        if do_refresh_cloud {
            self.request_cloud_dir_listing(&cur_rel);
        }
        if do_sync_now {
            self.trigger_pull_vault_from_cloud();
        }
        if goto_accounts {
            self.active_tab = Tab::Accounts;
        }
        if let Some((rel, is_dir, open_after)) = download_req {
            self.request_cloud_download(rel, is_dir, open_after);
        }
        if let Some(t) = nav_target {
            let changed = t != self.files.rel_dir;
            self.files.rel_dir = t;
            if changed {
                self.files.cloud_error = None;
            }
        }
        if do_create_folder {
            let name = self.files.new_folder_name.trim().to_string();
            if name.is_empty() || name.contains('/') || name.contains('\\') || name.contains("..") {
                self.set_toast(true, "Invalid folder name.");
            } else {
                match std::fs::create_dir_all(active_dir.join(&name)) {
                    Ok(()) => {
                        self.files.new_folder_open = false;
                        self.files.new_folder_name.clear();
                        self.files.local_cache_at = None;
                        self.cached_local_empty = false;
                        self.set_toast(false, format!("Created folder '{name}'."));
                    }
                    Err(e) => self.set_toast(true, format!("Create folder failed: {e}")),
                }
            }
        }
        if do_upload {
            let picked = file_dialog::pick_multiple_files("Select Files to Add to CryptBox");
            if !picked.is_empty() {
                let mut added = 0usize;
                for src in picked {
                    if copy_path_into_dir(&src, &active_dir).is_ok() {
                        added += 1;
                    }
                }
                self.photos.loaded = false;
                self.files.local_cache_at = None;
                self.cached_local_empty = false;
                self.set_toast(
                    false,
                    format!("Added {} to vault (will encrypt on next sync).", plural(added, "file", "files")),
                );
            }
        }
        if let Some(p) = open_file_req {
            if crate::thumbnails::is_decodable_image(&p)
                && let Ok(rel) = p.strip_prefix(&cfg.sync_dir)
            {
                let rel_s = rel.to_string_lossy().replace('\\', "/");
                let nav: Vec<String> = entries
                    .iter()
                    .filter(|e| !e.is_dir && crate::thumbnails::is_decodable_image(&e.abs_path))
                    .map(|e| e.rel_path.clone())
                    .collect();
                self.open_lightbox(ui.ctx(), rel_s, nav);
            } else {
                crate::open_file_in_os(&p);
            }
        }
        if let Some(p) = reveal_req {
            crate::open_folder_in_file_manager(&p);
        }
        if let Some(p) = share_req {
            self.share.src_file = p.to_string_lossy().to_string();
            self.active_tab = Tab::MultiDevice;
            self.set_toast(false, "Selected file for encrypted sharing (.cbshare / web link).");
        }
        if let Some(rel) = versions_req {
            self.versions.search = rel;
            self.versions.filter = 0;
            self.active_tab = Tab::Activity;
        }
        if let Some((folder, sync_locally)) = selective_toggle {
            self.toggle_folder_selective_async(folder, sync_locally);
        }
        if let Some((folder, enable)) = mirror_toggle
            && let Some(cur_cfg) = self.config.as_mut()
        {
            if enable {
                cur_cfg
                    .mirror_excluded_folders
                    .retain(|e| e.trim().trim_matches('/') != folder);
                if !cur_cfg.auto_mirror_all
                    && !cur_cfg
                        .mirror_folders
                        .iter()
                        .any(|m| m.trim().trim_matches('/') == folder)
                {
                    cur_cfg.mirror_folders.push(folder.clone());
                }
            } else {
                cur_cfg
                    .mirror_folders
                    .retain(|m| m.trim().trim_matches('/') != folder);
                if cur_cfg.auto_mirror_all
                    && !cur_cfg
                        .mirror_excluded_folders
                        .iter()
                        .any(|e| e.trim().trim_matches('/') == folder)
                {
                    cur_cfg.mirror_excluded_folders.push(folder.clone());
                }
            }
            if cur_cfg.save(&self.paths).is_ok() {
                let _ = rclone::write_rclone_config(&self.paths, cur_cfg);
                self.settings_mirror_folders = cur_cfg.mirror_folders.join("\n");
                let _ = ipc::send_request(&self.paths, &IpcRequest::ReloadConfig);
                self.set_toast(
                    false,
                    if enable {
                        format!("Enabled 2x cloud backup for '{folder}' (stored on 2 separate accounts).")
                    } else {
                        format!("Disabled 2x cloud backup for '{folder}'.")
                    },
                );
            }
        }
        if let Some((folder, enable)) = archive_toggle
            && let Some(cur_cfg) = self.config.as_mut()
        {
            if enable {
                if !cur_cfg
                    .archive_only_folders
                    .iter()
                    .any(|a| a.trim().trim_matches('/') == folder)
                {
                    cur_cfg.archive_only_folders.push(folder.clone());
                }
            } else {
                cur_cfg
                    .archive_only_folders
                    .retain(|a| a.trim().trim_matches('/') != folder);
            }
            if cur_cfg.save(&self.paths).is_ok() {
                let _ = cur_cfg.write_filter_file(&self.paths);
                let _ = ipc::send_request(&self.paths, &IpcRequest::ReloadConfig);
                self.set_toast(
                    false,
                    if enable {
                        format!(
                            "Enabled One-Way Archive for '{folder}' (local deletions won't remove cloud files)."
                        )
                    } else {
                        format!("Switched '{folder}' back to 2-way sync.")
                    },
                );
            }
        }
    }
}
