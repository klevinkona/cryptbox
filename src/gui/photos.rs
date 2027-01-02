use super::theme::*;
use super::widgets::*;
use super::*;
use crate::photos::{self, PhotoMetadataStore};

impl CryptBoxApp {
    pub(super) fn refresh_photos_index(&mut self) {
        if let Some(cfg) = &self.config {
            self.photos.items = photos::scan_vault_photos(&cfg.sync_dir);
            self.photos.memories = photos::build_memories(&self.photos.items, Utc::now());
            self.photos.loaded = true;
        }
    }

    pub(super) fn show_photos(&mut self, ui: &mut egui::Ui) {
        let Some(cfg) = self.config.clone() else {
            return;
        };

        if !self.photos.loaded {
            self.refresh_photos_index();
        }
        if !self.system_remotes_scanned && rclone::system_rclone_config_path().is_some() {
            self.scan_system_rclone_remotes();
        }

        let photo_cnt = self.photos.items.iter().filter(|i| !i.is_video).count();
        let video_cnt = self.photos.items.iter().filter(|i| i.is_video).count();
        let fav_cnt = self.photos.items.iter().filter(|i| i.favorite).count();

        ui.horizontal(|ui| {
            ui.vertical(|ui| {
                ui.label(bold_text("Photos", TYPE_H1, pal().text_primary));
                ui.label(
                    RichText::new(format!(
                        "{}  •  {}  •  100% encrypted in {}",
                        plural(photo_cnt, "photo", "photos"),
                        plural(video_cnt, "video", "videos"),
                        cfg.sync_dir
                            .file_name()
                            .and_then(|n| n.to_str())
                            .unwrap_or("CryptBox")
                    ))
                    .size(TYPE_SM)
                    .color(pal().text_muted),
                );
            });
            ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                if secondary_button(ui, "Open Photos Folder").clicked() {
                    let photos_dir = cfg.sync_dir.join(photos::DEFAULT_PHOTOS_SUBDIR);
                    let _ = std::fs::create_dir_all(&photos_dir);
                    crate::open_folder_in_file_manager(&photos_dir);
                }
                if secondary_button(ui, "Refresh").clicked() {
                    self.refresh_photos_index();
                }
            });
        });

        let gphotos_remote = self
            .system_remotes
            .iter()
            .find(|r| matches!(r.remote_type.as_str(), "google photos" | "gphotos"))
            .map(|r| r.name.clone())
            .or_else(|| {
                let s = cfg.gphotos_auto_import_remote.trim();
                if s.is_empty() {
                    None
                } else {
                    Some(s.to_string())
                }
            });
        if let Some(gp_name) = gphotos_remote {
            ui.add_space(SPACE_SM);
            full_card(ui, |ui| {
                ui.horizontal_wrapped(|ui| {
                    let mut enabled = !cfg.gphotos_auto_import_remote.trim().is_empty();
                    if ui
                        .checkbox(
                            &mut enabled,
                            format!("Auto-import from Google Photos ('{gp_name}') → Photos/Google Photos"),
                        )
                        .changed()
                        && let Some(cur_cfg) = self.config.as_mut()
                    {
                        cur_cfg.gphotos_auto_import_remote = if enabled {
                            gp_name.clone()
                        } else {
                            String::new()
                        };
                        if cur_cfg.save(&self.paths).is_ok() {
                            let _ = ipc::send_request(&self.paths, &IpcRequest::ReloadConfig);
                            self.set_toast(
                                false,
                                if enabled {
                                    format!("Enabled automatic Google Photos import from '{gp_name}'.")
                                } else {
                                    "Disabled automatic Google Photos import.".to_string()
                                },
                            );
                        }
                    }
                    ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                        if secondary_button(ui, "Import Google Photos Now").clicked() {
                            let mut run_cfg = cfg.clone();
                            run_cfg.gphotos_auto_import_remote = gp_name.clone();
                            let paths = self.paths.clone();
                            std::thread::spawn(move || {
                                let _ = photos::sync_google_photos_import(&paths, &run_cfg, true);
                            });
                            self.set_toast(
                                false,
                                format!("Importing new media from '{gp_name}' into Photos/Google Photos..."),
                            );
                        }
                    });
                });
            });
        }

        ui.add_space(SPACE_MD);

        // 1. Memories ("On This Day") Carousel — 100% local, zero cloud AI
        if !self.photos.memories.is_empty() {
            let mut open_memory: Option<String> = None;
            full_card(ui, |ui| {
                ui.horizontal(|ui| {
                    ui.label(
                        bold_text("Memories — On This Day", TYPE_H2, pal().text_primary),
                    );
                    pill_badge(ui, "100% Local • Zero Cloud AI", pal().emerald, false);
                });
                ui.add_space(SPACE_SM);
                egui::ScrollArea::horizontal()
                    .id_salt("memories_strip")
                    .show(ui, |ui| {
                        ui.horizontal(|ui| {
                            ui.spacing_mut().item_spacing.x = 12.0;
                            for mem in &self.photos.memories {
                                let first_rel = mem.items.first().map(|i| i.rel_path.clone());
                                let card = egui::Frame::default()
                                    .fill(pal().card_selected)
                                    .stroke(Stroke::new(1.2, pal().accent))
                                    .corner_radius(CornerRadius::same(14))
                                    .inner_margin(Margin::same(14))
                                    .show(ui, |ui| {
                                        ui.set_min_width(210.0);
                                        ui.vertical(|ui| {
                                            pill_badge(ui, &mem.title, pal().accent, false);
                                            ui.add_space(SPACE_SM);
                                            ui.label(bold_text(
                                                plural(mem.items.len(), "memory", "memories"),
                                                TYPE_H2,
                                                pal().text_primary,
                                            ));
                                            if let Some(first) = mem.items.first() {
                                                ui.label(
                                                    RichText::new(&first.filename)
                                                        .size(TYPE_CAPTION)
                                                        .color(pal().text_muted),
                                                );
                                            }
                                        });
                                    });
                                if let Some(rel) = first_rel
                                    && ui
                                        .interact(
                                            card.response.rect,
                                            ui.scope_id().with(&mem.title),
                                            egui::Sense::click(),
                                        )
                                        .on_hover_cursor(egui::CursorIcon::PointingHand)
                                        .on_hover_text("Click to open memory")
                                        .clicked()
                                {
                                    open_memory = Some(rel);
                                }
                            }
                        });
                    });
            });
            ui.add_space(SPACE_MD);
            if let Some(rel) = open_memory {
                let p = cfg.sync_dir.join(&rel);
                if p.exists() {
                    crate::open_file_in_os(&p);
                }
            }
        }

        // 2. Search & Filter Bar
        full_mini_card(ui, |ui| {
            ui.horizontal_wrapped(|ui| {
                ui.add(
                    egui::TextEdit::singleline(&mut self.photos.search)
                        .hint_text("Search by year, month, camera, city/location, album, or filename...")
                        .desired_width(360.0),
                );
                let all_sel = !self.photos.only_favorites && !self.photos.only_videos;
                if ui
                    .selectable_label(all_sel, format!("All ({})", self.photos.items.len()))
                    .clicked()
                {
                    self.photos.only_favorites = false;
                    self.photos.only_videos = false;
                }
                if ui
                    .selectable_label(self.photos.only_favorites, format!("Favorites ({fav_cnt})"))
                    .clicked()
                {
                    self.photos.only_favorites = !self.photos.only_favorites;
                    if self.photos.only_favorites {
                        self.photos.only_videos = false;
                    }
                }
                if ui
                    .selectable_label(self.photos.only_videos, format!("Videos ({video_cnt})"))
                    .clicked()
                {
                    self.photos.only_videos = !self.photos.only_videos;
                    if self.photos.only_videos {
                        self.photos.only_favorites = false;
                    }
                }
            });
        });

        ui.add_space(SPACE_MD);

        // 3. Month-Grouped Timeline Grid
        let filtered = photos::filter_photos(
            &self.photos.items,
            &self.photos.search,
            self.photos.only_favorites,
            self.photos.only_videos,
        );

        if filtered.is_empty() {
            full_card(ui, |ui| {
                ui.vertical(|ui| {
                    ui.label(bold_text(
                        if self.photos.items.is_empty() {
                            "No encrypted photos yet"
                        } else {
                            "No photos match your filter"
                        },
                        TYPE_H2,
                        pal().text_primary,
                    ));
                    ui.add_space(SPACE_XS);
                    ui.label(
                        RichText::new(
                            "Enable Automatic Camera Upload in CryptBox Android (uploads to Photos/Camera/YYYY/MM/) or drop photos into your CryptBox/Photos folder.",
                        )
                        .size(TYPE_SM)
                        .color(pal().text_muted),
                    );
                });
            });
            return;
        }

        let months = photos::group_by_month(&filtered);
        let mut toggle_fav: Option<String> = None;
        let mut open_rel: Option<String> = None;
        let mut reveal_rel: Option<String> = None;

        let avail = ui.available_width();
        let cols: usize = if avail >= 720.0 {
            3
        } else if avail >= 460.0 {
            2
        } else {
            1
        };
        let gap = 10.0;
        let tile_w = ((avail - 10.0 - gap * (cols as f32 - 1.0)) / cols as f32).max(180.0);
        let ctx = ui.ctx().clone();

        for group in months {
            ui.horizontal(|ui| {
                ui.label(bold_text(&group.label, TYPE_H2, pal().text_primary));
                ui.label(
                    RichText::new(plural(group.items.len(), "item", "items"))
                        .size(TYPE_CAPTION)
                        .color(pal().text_muted),
                );
            });
            ui.add_space(SPACE_XS + 2.0);

            for row in group.items.chunks(cols) {
                ui.horizontal_top(|ui| {
                    ui.spacing_mut().item_spacing.x = gap;
                    for item in row {
                        let abs_path = cfg.sync_dir.join(&item.rel_path);
                        let tex_id = if !item.is_video && crate::thumbnails::is_decodable_image(&abs_path) {
                            self.get_or_load_thumbnail(
                                &ctx,
                                &abs_path,
                                &item.rel_path,
                                item.size_bytes,
                                item.mtime_unix,
                            )
                        } else {
                            None
                        };
                        egui::Frame::default()
                            .fill(pal().bg_card)
                            .stroke(Stroke::new(1.0, pal().border))
                            .corner_radius(CornerRadius::same(12))
                            .inner_margin(Margin::same(12))
                            .show(ui, |ui| {
                                let inner_w = (tile_w - 26.0).max(140.0);
                                ui.set_width(inner_w);
                                ui.vertical(|ui| {
                                    if let Some(tid) = tex_id {
                                        let img_resp = ui.add(
                                            egui::Image::new((tid, Vec2::new(inner_w, 118.0)))
                                                .fit_to_exact_size(Vec2::new(inner_w, 118.0))
                                                .corner_radius(8),
                                        );
                                        if img_resp
                                            .interact(egui::Sense::click())
                                            .on_hover_cursor(egui::CursorIcon::PointingHand)
                                            .clicked()
                                        {
                                            open_rel = Some(item.rel_path.clone());
                                        }
                                        ui.add_space(SPACE_XS + 2.0);
                                    }
                                    ui.horizontal(|ui| {
                                        paint_file_type_badge(ui, &item.filename);
                                        pill_badge(
                                            ui,
                                            &item.source_album,
                                            pal().text_muted,
                                            false,
                                        );
                                        ui.with_layout(
                                            egui::Layout::right_to_left(egui::Align::Center),
                                            |ui| {
                                                let fav_lbl = if item.favorite {
                                                    "Saved"
                                                } else {
                                                    "Fav"
                                                };
                                                let fav_col = if item.favorite {
                                                    pal().amber
                                                } else {
                                                    pal().text_muted
                                                };
                                                if ui
                                                    .add(
                                                        egui::Button::new(
                                                            RichText::new(fav_lbl)
                                                                .color(fav_col)
                                                                .size(TYPE_CAPTION)
                                                                .strong(),
                                                        )
                                                        .frame(false),
                                                    )
                                                    .on_hover_cursor(
                                                        egui::CursorIcon::PointingHand,
                                                    )
                                                    .clicked()
                                                {
                                                    toggle_fav = Some(item.rel_path.clone());
                                                }
                                            },
                                        );
                                    });
                                    ui.add_space(SPACE_XS + 2.0);
                                    ui.label(
                                        RichText::new(&item.filename)
                                            .size(TYPE_SM)
                                            .strong()
                                            .color(pal().text_primary),
                                    );
                                    ui.label(
                                        RichText::new(format!(
                                            "{}  •  {}",
                                            item.taken_at.format("%b %d, %Y"),
                                            rclone::format_bytes(item.size_bytes)
                                        ))
                                        .size(TYPE_CAPTION)
                                        .color(pal().text_muted),
                                    );
                                    let mut exif_parts = Vec::new();
                                    if let Some(cam) = &item.camera {
                                        exif_parts.push(cam.clone());
                                    }
                                    if let Some(loc) = &item.location {
                                        exif_parts.push(loc.clone());
                                    }
                                    if let (Some(w), Some(h)) = (item.width, item.height) {
                                        exif_parts.push(format!("{w}×{h}"));
                                    }
                                    if !exif_parts.is_empty() {
                                        ui.label(
                                            RichText::new(exif_parts.join("  •  "))
                                                .size(10.5)
                                                .color(pal().accent),
                                        );
                                    }
                                    ui.add_space(SPACE_XS + 2.0);
                                    ui.horizontal(|ui| {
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
                                            open_rel = Some(item.rel_path.clone());
                                        }
                                        ui.label(
                                            RichText::new("•")
                                                .color(pal().border_control)
                                                .size(TYPE_CAPTION),
                                        );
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
                                            reveal_rel = Some(item.rel_path.clone());
                                        }
                                    });
                                });
                            });
                    }
                });
                ui.add_space(SPACE_SM);
            }
            ui.add_space(SPACE_SM);
        }

        if let Some(rel) = toggle_fav {
            match PhotoMetadataStore::toggle_favorite(&cfg.sync_dir, &rel) {
                Ok(now_fav) => {
                    self.refresh_photos_index();
                    self.set_toast(
                        false,
                        if now_fav {
                            "Added to Favorites"
                        } else {
                            "Removed from Favorites"
                        },
                    );
                }
                Err(e) => self.set_toast(true, format!("Could not update favorite: {e}")),
            }
        }
        if let Some(rel) = open_rel {
            let p = cfg.sync_dir.join(&rel);
            if p.exists() {
                if crate::thumbnails::is_decodable_image(&p) {
                    let nav: Vec<String> = filtered
                        .iter()
                        .filter(|i| !i.is_video)
                        .map(|i| i.rel_path.clone())
                        .collect();
                    self.open_lightbox(&ctx, rel, nav);
                } else {
                    crate::open_file_in_os(&p);
                }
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

    pub(super) fn open_lightbox(
        &mut self,
        ctx: &egui::Context,
        rel_path: String,
        nav_list: Vec<String>,
    ) {
        self.lightbox.rel_path = Some(rel_path.clone());
        self.lightbox.nav_list = if nav_list.is_empty() {
            vec![rel_path.clone()]
        } else {
            nav_list
        };
        self.lightbox.zoom = 1.0;
        self.request_lightbox_decode(ctx, &rel_path);
    }

    pub(super) fn close_lightbox(&mut self) {
        self.lightbox.rel_path = None;
        self.lightbox.loading = None;
        self.lightbox.texture = None;
    }

    fn request_lightbox_decode(&mut self, ctx: &egui::Context, rel_path: &str) {
        let Some(cfg) = &self.config else {
            return;
        };
        if self
            .lightbox.texture
            .as_ref()
            .is_some_and(|(k, _, _, _)| k == rel_path)
            || self.lightbox.loading.as_deref() == Some(rel_path)
        {
            return;
        }
        let abs = cfg.sync_dir.join(rel_path);
        if !abs.is_file() {
            return;
        }
        let rel_owned = rel_path.to_string();
        self.lightbox.loading = Some(rel_owned.clone());
        let tx = self.bg_tx.clone();
        let ctx_c = ctx.clone();
        thread::spawn(move || {
            if let Ok(img) = image::open(&abs) {
                let resized = if img.width() > 1600 || img.height() > 1600 {
                    img.thumbnail(1600, 1600)
                } else {
                    img
                };
                let rgba_img = resized.to_rgba8();
                let (w, h) = rgba_img.dimensions();
                let _ = tx.send(BgEvent::LightboxLoaded {
                    rel_path: rel_owned,
                    width: w,
                    height: h,
                    rgba: rgba_img.into_raw(),
                });
                ctx_c.request_repaint();
            }
        });
    }

    pub(super) fn show_photo_lightbox_modal(&mut self, ctx: &egui::Context) {
        let Some(cur_rel) = self.lightbox.rel_path.clone() else {
            return;
        };
        let Some(cfg) = self.config.clone() else {
            self.close_lightbox();
            return;
        };

        let (left_pressed, right_pressed) = ctx.input(|i| {
            (
                i.key_pressed(egui::Key::ArrowLeft),
                i.key_pressed(egui::Key::ArrowRight),
            )
        });
        let cur_idx = self
            .lightbox.nav_list
            .iter()
            .position(|p| p == &cur_rel)
            .unwrap_or(0);
        let total = self.lightbox.nav_list.len();
        let mut step_to: Option<String> = None;
        if left_pressed && total > 1 {
            let prev = if cur_idx == 0 { total - 1 } else { cur_idx - 1 };
            step_to = Some(self.lightbox.nav_list[prev].clone());
        } else if right_pressed && total > 1 {
            let next = (cur_idx + 1) % total;
            step_to = Some(self.lightbox.nav_list[next].clone());
        }

        let photo_meta = self.photos.items.iter().find(|p| p.rel_path == cur_rel).cloned();
        let abs_path = cfg.sync_dir.join(&cur_rel);
        let fname = abs_path
            .file_name()
            .and_then(|n| n.to_str())
            .unwrap_or(&cur_rel)
            .to_string();

        let mut do_close = false;
        let mut do_share = false;
        let mut do_open_ext = false;
        let mut do_toggle_fav = false;

        let win_size = (ctx.content_rect().size() - Vec2::new(64.0, 64.0))
            .max(Vec2::new(480.0, 360.0));

        egui::Window::new(format!("Preview — {fname}"))
            .collapsible(false)
            .resizable(false)
            .anchor(egui::Align2::CENTER_CENTER, Vec2::ZERO)
            .fixed_size(win_size)
            .show(ctx, |ui| {
                ui.horizontal_wrapped(|ui| {
                    if total > 1 {
                        if secondary_button(ui, "← Previous").clicked() {
                            let prev = if cur_idx == 0 { total - 1 } else { cur_idx - 1 };
                            step_to = Some(self.lightbox.nav_list[prev].clone());
                        }
                        ui.label(
                            RichText::new(format!("{} / {total}", cur_idx + 1))
                                .size(TYPE_CAPTION)
                                .color(pal().text_muted),
                        );
                        if secondary_button(ui, "Next →").clicked() {
                            let next = (cur_idx + 1) % total;
                            step_to = Some(self.lightbox.nav_list[next].clone());
                        }
                    }
                    if secondary_button(ui, "-").clicked() {
                        self.lightbox.zoom = (self.lightbox.zoom - 0.25).max(0.5);
                    }
                    if secondary_button(ui, &format!("{:.0}%", self.lightbox.zoom * 100.0)).clicked()
                    {
                        self.lightbox.zoom = 1.0;
                    }
                    if secondary_button(ui, "+").clicked() {
                        self.lightbox.zoom = (self.lightbox.zoom + 0.25).min(4.0);
                    }
                    ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                        if danger_button(ui, "Close").clicked() {
                            do_close = true;
                        }
                        if secondary_button(ui, "Open in Default App").clicked() {
                            do_open_ext = true;
                        }
                        if secondary_button(ui, "Share").clicked() {
                            do_share = true;
                        }
                        if let Some(meta) = &photo_meta
                            && secondary_button(ui, if meta.favorite { "Unfavorite" } else { "Favorite" })
                                .clicked()
                        {
                            do_toggle_fav = true;
                        }
                    });
                });
                ui.add_space(SPACE_XS);
                if let Some(meta) = &photo_meta {
                    let mut chips = vec![
                        meta.taken_at.format("%b %d, %Y").to_string(),
                        rclone::format_bytes(meta.size_bytes),
                    ];
                    if let Some(cam) = &meta.camera {
                        chips.push(cam.clone());
                    }
                    if let Some(loc) = &meta.location {
                        chips.push(loc.clone());
                    }
                    if let (Some(w), Some(h)) = (meta.width, meta.height) {
                        chips.push(format!("{w}×{h}"));
                    }
                    ui.label(
                        RichText::new(chips.join("  •  "))
                            .size(TYPE_CAPTION)
                            .color(pal().accent),
                    );
                }
                ui.separator();

                let avail = ui.available_size();
                if let Some((k, tex, tw, th)) = &self.lightbox.texture
                    && k == &cur_rel
                {
                    let base_scale = (avail.x / (*tw as f32).max(1.0))
                        .min((avail.y - 12.0) / (*th as f32).max(1.0))
                        .min(1.0);
                    let disp = Vec2::new(
                        (*tw as f32) * base_scale * self.lightbox.zoom,
                        (*th as f32) * base_scale * self.lightbox.zoom,
                    );
                    egui::ScrollArea::both().show(ui, |ui| {
                        ui.centered_and_justified(|ui| {
                            ui.add(egui::Image::new((tex.id(), disp)).fit_to_exact_size(disp));
                        });
                    });
                } else {
                    ui.centered_and_justified(|ui| {
                        ui.spinner();
                    });
                }
            });

        if do_toggle_fav
            && PhotoMetadataStore::toggle_favorite(&cfg.sync_dir, &cur_rel).is_ok()
        {
            self.refresh_photos_index();
        }
        if do_open_ext {
            crate::open_file_in_os(&abs_path);
        }
        if do_share {
            self.share.src_file = abs_path.to_string_lossy().to_string();
            self.active_tab = Tab::MultiDevice;
            do_close = true;
        }
        if do_close {
            self.close_lightbox();
        } else if let Some(next_rel) = step_to {
            self.lightbox.rel_path = Some(next_rel.clone());
            self.lightbox.zoom = 1.0;
            self.request_lightbox_decode(ctx, &next_rel);
        }
    }
}
