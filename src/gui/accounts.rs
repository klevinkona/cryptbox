use super::theme::*;
use super::widgets::*;
use super::*;

impl CryptBoxApp {
    pub(super) fn open_remove_account_modal(&mut self, name: &str) {
        self.pending_remove_account = Some(name.to_string());
        let other_enabled = self
            .config
            .as_ref()
            .map(|c| {
                c.accounts
                    .iter()
                    .filter(|a| a.enabled && a.name != name)
                    .count()
            })
            .unwrap_or(0);
        self.remove_migrate_files = other_enabled > 0;
        self.remove_purge_remote = false;
        self.remove_usage_loading = true;
        self.remove_usage_info = None;
        self.remove_confirm_input.clear();

        if let Some(cfg) = self.config.clone() {
            let paths = self.paths.clone();
            let name_c = name.to_string();
            let tx = self.bg_tx.clone();
            thread::spawn(move || {
                let res = rclone::query_account_vault_usage(&paths, &cfg, &name_c)
                    .map_err(|e| e.to_string());
                let _ = tx.send(BgEvent::AccountVaultUsageLoaded {
                    name: name_c,
                    result: res,
                });
            });
        } else {
            self.remove_usage_loading = false;
        }
    }

    pub(super) fn show_remove_confirmation_modal(&mut self, ctx: &egui::Context) {
        let Some(name) = self.pending_remove_account.clone() else {
            return;
        };
        let other_enabled = self
            .config
            .as_ref()
            .map(|c| {
                c.accounts
                    .iter()
                    .filter(|a| a.enabled && a.name != name)
                    .count()
            })
            .unwrap_or(0);
        let rem_free: Option<u64> = self.quota.as_ref().and_then(|p| {
            let matching: Vec<&rclone::AccountQuota> = p
                .accounts
                .iter()
                .filter(|q| q.enabled && q.name != name)
                .collect();
            if !matching.is_empty() && matching.iter().all(|q| q.free_bytes.is_some()) {
                Some(matching.iter().filter_map(|q| q.free_bytes).sum())
            } else {
                None
            }
        });

        let mut close = false;
        let mut confirm = false;
        egui::Window::new("Remove Cloud Account")
            .collapsible(false)
            .resizable(false)
            .anchor(egui::Align2::CENTER_CENTER, Vec2::ZERO)
            .show(ctx, |ui| {
                ui.set_max_width(480.0);
                alert_frame(pal().amber).show(ui, |ui| {
                    ui.label(
                        RichText::new(format!("Removing '{name}' from your encrypted pool"))
                            .color(pal().amber)
                            .strong(),
                    );
                    ui.add_space(4.0);
                    if self.remove_usage_loading {
                        ui.horizontal(|ui| {
                            ui.spinner();
                            ui.label(
                                RichText::new(format!("Checking encrypted files stored on '{name}'..."))
                                    .color(pal().text_muted)
                                    .size(TYPE_SM),
                            );
                        });
                    } else if let Some(Ok((cnt, bytes))) = &self.remove_usage_info {
                        ui.label(
                            RichText::new(format!(
                                "Encrypted vault files on '{name}': {} ({})",
                                plural(*cnt as usize, "file", "files"),
                                rclone::format_bytes(*bytes)
                            ))
                            .color(pal().text_primary)
                            .size(TYPE_SM)
                            .strong(),
                        );
                    } else if let Some(Err(err)) = &self.remove_usage_info {
                        ui.label(
                            RichText::new(format!("Could not inspect remote usage: {err}"))
                                .color(pal().red)
                                .size(TYPE_CAPTION),
                        );
                    }
                    if let Some(free) = rem_free {
                        ui.label(
                            RichText::new(format!(
                                "Free space across remaining enabled accounts: {}",
                                rclone::format_bytes(free)
                            ))
                            .color(pal().emerald)
                            .size(TYPE_CAPTION),
                        );
                    }
                });
                ui.add_space(10.0);

                ui.add_enabled(
                    other_enabled > 0 && !self.removing_account_in_flight,
                    egui::Checkbox::new(
                        &mut self.remove_migrate_files,
                        "Move files to your other cloud accounts before removing (Recommended)",
                    ),
                );
                if other_enabled == 0 {
                    ui.label(
                        RichText::new(
                            "No other active accounts — add or enable another account first to move files.",
                        )
                        .color(pal().text_muted)
                        .size(TYPE_CAPTION),
                    );
                }
                ui.add_enabled(
                    !self.removing_account_in_flight,
                    egui::Checkbox::new(
                        &mut self.remove_purge_remote,
                        format!("Also delete encrypted vault folder from '{name}' (frees cloud space on '{name}')"),
                    ),
                );
                if !self.remove_migrate_files {
                    ui.add_space(4.0);
                    ui.label(
                        RichText::new(
                            "Without moving them, cloud files on this account won't be available in CryptBox until re-added or re-synced from local copies.",
                        )
                        .color(pal().red)
                        .size(TYPE_CAPTION),
                    );
                }

                let has_files_or_unknown = match &self.remove_usage_info {
                    Some(Ok((cnt, _))) => *cnt > 0,
                    _ => true,
                };
                let needs_double_confirm =
                    has_files_or_unknown && (!self.remove_migrate_files || self.remove_purge_remote);
                if needs_double_confirm && !self.remove_usage_loading {
                    ui.add_space(6.0);
                    ui.label(
                        RichText::new(format!(
                            "Double check: type '{name}' to confirm removing this account with files at risk:"
                        ))
                        .color(pal().amber)
                        .strong()
                        .size(TYPE_CAPTION),
                    );
                    ui.add_space(4.0);
                    ui.add_enabled(
                        !self.removing_account_in_flight,
                        egui::TextEdit::singleline(&mut self.remove_confirm_input)
                            .hint_text(name.as_str()),
                    );
                }

                ui.add_space(12.0);
                if self.removing_account_in_flight {
                    ui.horizontal(|ui| {
                        ui.spinner();
                        ui.label(
                            RichText::new("Moving files & updating storage...")
                                .color(pal().accent)
                                .size(TYPE_SM),
                        );
                    });
                } else {
                    let can_confirm = !self.remove_usage_loading
                        && (!needs_double_confirm || self.remove_confirm_input.trim() == name);
                    ui.horizontal(|ui| {
                        let btn_lbl = if self.remove_usage_loading {
                            "Checking files..."
                        } else if self.remove_migrate_files && other_enabled > 0 {
                            "Move Files & Remove"
                        } else {
                            "Remove Account"
                        };
                        ui.add_enabled_ui(can_confirm, |ui| {
                            if danger_button(ui, btn_lbl).clicked() {
                                confirm = true;
                            }
                        });
                        if secondary_button(ui, "Cancel").clicked() {
                            close = true;
                        }
                    });
                }
            });

        if confirm
            && let Some(mut cfg) = self.config.clone()
        {
            let do_migrate = self.remove_migrate_files && other_enabled > 0;
            let do_purge = self.remove_purge_remote;
            let paths = self.paths.clone();
            let tx = self.bg_tx.clone();
            self.removing_account_in_flight = true;
            thread::spawn(move || {
                let res = rclone::evacuate_and_remove_account(
                    &paths,
                    &mut cfg,
                    &name,
                    do_migrate,
                    do_purge,
                )
                .map(|report| {
                    let _ = crate::devices::publish_pool_config_to_cloud(&paths, &cfg);
                    (cfg, report)
                })
                .map_err(|e| e.to_string());
                let _ = tx.send(BgEvent::AccountRemoveFinished(Box::new(res)));
            });
        }
        if close && !self.removing_account_in_flight {
            self.pending_remove_account = None;
            self.remove_usage_info = None;
            self.remove_confirm_input.clear();
        }
    }

    pub(super) fn open_edit_account_modal(&mut self, acc: &CloudAccount) {
        self.editing_account_orig = Some(acc.name.clone());
        self.edit_acc_name = acc.name.clone();
        self.edit_acc_provider = acc.provider.clone();
        self.edit_acc_subdir = acc.remote_subdir.clone();
        self.edit_acc_mega_user = acc.options.get("user").cloned().unwrap_or_default();
        self.edit_acc_mega_pass.clear();
        self.edit_acc_mega_2fa = acc.options.get("2fa").cloned().unwrap_or_default();
        self.edit_acc_custom_type = acc.provider.rclone_type().to_string();
        self.edit_acc_is_oauth = matches!(&acc.provider, AccountProvider::Generic(t) if OAUTH_PROVIDERS.iter().any(|(k, _)| k == t))
            || acc.options.contains_key("token");
        let mut lines = Vec::new();
        for (k, v) in &acc.options {
            if k == "token" && self.edit_acc_is_oauth {
                continue;
            }
            lines.push(format!("{k}={v}"));
        }
        self.edit_acc_custom_opts = lines.join("\n");
    }

    pub(super) fn show_edit_account_modal(&mut self, ctx: &egui::Context) {
        let Some(orig_name) = self.editing_account_orig.clone() else {
            return;
        };
        let mut close = false;
        let mut save = false;
        let mut reauth = false;

        egui::Window::new(format!("Edit Account: {orig_name}"))
            .collapsible(false)
            .resizable(false)
            .anchor(egui::Align2::CENTER_CENTER, Vec2::ZERO)
            .show(ctx, |ui| {
                ui.set_min_width(420.0);
                egui::Grid::new("edit_acc_grid")
                    .num_columns(2)
                    .spacing([10.0, 8.0])
                    .show(ui, |ui| {
                        ui.label(RichText::new("Name").color(pal().text_muted));
                        ui.add(
                            egui::TextEdit::singleline(&mut self.edit_acc_name)
                                .desired_width(280.0),
                        );
                        ui.end_row();

                        match &self.edit_acc_provider {
                            AccountProvider::Mega => {
                                ui.label(RichText::new("Email").color(pal().text_muted));
                                ui.add(
                                    egui::TextEdit::singleline(&mut self.edit_acc_mega_user)
                                        .desired_width(280.0),
                                );
                                ui.end_row();
                                ui.label(RichText::new("New Password").color(pal().text_muted));
                                ui.add(
                                    egui::TextEdit::singleline(&mut self.edit_acc_mega_pass)
                                        .password(true)
                                        .hint_text("Leave blank to keep current password")
                                        .desired_width(280.0),
                                );
                                ui.end_row();
                                ui.label(RichText::new("2FA Code").color(pal().text_muted));
                                ui.add(
                                    egui::TextEdit::singleline(&mut self.edit_acc_mega_2fa)
                                        .hint_text("Optional 6-digit TOTP")
                                        .desired_width(280.0),
                                );
                                ui.end_row();
                                ui.label(RichText::new("Subfolder").color(pal().text_muted));
                                ui.add(
                                    egui::TextEdit::singleline(&mut self.edit_acc_subdir)
                                        .desired_width(280.0),
                                );
                                ui.end_row();
                            }
                            AccountProvider::Local => {
                                ui.label(RichText::new("Directory").color(pal().text_muted));
                                ui.horizontal(|ui| {
                                    ui.add(
                                        egui::TextEdit::singleline(&mut self.edit_acc_subdir)
                                            .desired_width(200.0),
                                    );
                                    if secondary_button(ui, "Browse...").clicked()
                                        && let Some(p) =
                                            file_dialog::pick_folder("Select Storage Folder")
                                    {
                                        self.edit_acc_subdir = p.to_string_lossy().to_string();
                                    }
                                });
                                ui.end_row();
                            }
                            AccountProvider::Generic(_) if self.edit_acc_is_oauth => {
                                ui.label(RichText::new("Provider").color(pal().text_muted));
                                ui.label(
                                    RichText::new(self.edit_acc_provider.display_name()).strong(),
                                );
                                ui.end_row();
                                ui.label(RichText::new("Subfolder").color(pal().text_muted));
                                ui.add(
                                    egui::TextEdit::singleline(&mut self.edit_acc_subdir)
                                        .desired_width(280.0),
                                );
                                ui.end_row();
                                ui.label(RichText::new("Token").color(pal().text_muted));
                                if self.oauth_in_flight {
                                    ui.horizontal(|ui| {
                                        ui.spinner();
                                        ui.label(
                                            RichText::new("Waiting for browser...")
                                                .color(pal().accent)
                                                .size(TYPE_CAPTION),
                                        );
                                    });
                                } else if secondary_button(ui, "Re-Authorize in Browser").clicked()
                                {
                                    reauth = true;
                                }
                                ui.end_row();
                            }
                            AccountProvider::Generic(_) => {
                                ui.label(RichText::new("Cloud Service").color(pal().text_muted));
                                ui.add(
                                    egui::TextEdit::singleline(&mut self.edit_acc_custom_type)
                                        .desired_width(280.0),
                                );
                                ui.end_row();
                                ui.label(RichText::new("Subfolder").color(pal().text_muted));
                                ui.add(
                                    egui::TextEdit::singleline(&mut self.edit_acc_subdir)
                                        .desired_width(280.0),
                                );
                                ui.end_row();
                                ui.label(RichText::new("Options").color(pal().text_muted));
                                ui.vertical(|ui| {
                                    ui.add(
                                        egui::TextEdit::multiline(&mut self.edit_acc_custom_opts)
                                            .desired_rows(4)
                                            .desired_width(280.0),
                                    );
                                    ui.label(
                                        RichText::new("Tip: use *_plain=SECRET (e.g. pass_plain=) to automatically encrypt passwords.")
                                            .color(pal().text_muted)
                                            .size(TYPE_CAPTION),
                                    );
                                });
                                ui.end_row();
                            }
                        }
                    });

                ui.add_space(12.0);
                ui.horizontal(|ui| {
                    if primary_button(ui, "Save Changes").clicked() {
                        save = true;
                    }
                    if secondary_button(ui, "Cancel").clicked() {
                        close = true;
                    }
                });
            });

        if reauth && !self.oauth_in_flight {
            let new_name = self.edit_acc_name.trim().to_string();
            let provider = self.edit_acc_provider.rclone_type().to_string();
            let subdir = self.edit_acc_subdir.trim().to_string();
            let paths = self.paths.clone();
            let tx = self.bg_tx.clone();
            self.oauth_in_flight = true;
            self.set_toast(false, format!("Opening browser to re-authorize '{provider}'..."));
            thread::spawn(move || match rclone::authorize_oauth(Some(&paths), &provider) {
                Ok(token) => {
                    let _ = tx.send(BgEvent::OAuthReauthFinished {
                        ok: true,
                        orig_name,
                        new_name,
                        provider,
                        subdir,
                        payload: token,
                    });
                }
                Err(e) => {
                    let _ = tx.send(BgEvent::OAuthReauthFinished {
                        ok: false,
                        orig_name,
                        new_name,
                        provider,
                        subdir,
                        payload: e.to_string(),
                    });
                }
            });
            return;
        }

        if save
            && let Some(cfg) = &mut self.config
            && let Some(existing) = cfg.accounts.iter().find(|a| a.name == orig_name).cloned()
        {
            let new_name = self.edit_acc_name.trim().to_string();
            if let Err(e) = config::validate_account_name(&new_name) {
                self.set_toast(true, e.to_string());
                return;
            }
            let updated_res: Result<CloudAccount> = match &self.edit_acc_provider {
                AccountProvider::Mega => {
                    let mut opts = existing.options.clone();
                    if self.edit_acc_mega_user.trim().is_empty() {
                        Err(anyhow::anyhow!("MEGA email is required"))
                    } else {
                        opts.insert("user".to_string(), self.edit_acc_mega_user.trim().to_string());
                        if !self.edit_acc_mega_pass.is_empty() {
                            match rclone::obscure_password(Some(&self.paths), &self.edit_acc_mega_pass) {
                                Ok(obs) => {
                                    opts.insert("pass".to_string(), obs);
                                }
                                Err(e) => {
                                    self.set_toast(true, format!("Password error: {e}"));
                                    return;
                                }
                            }
                        }
                        if self.edit_acc_mega_2fa.trim().is_empty() {
                            opts.remove("2fa");
                        } else {
                            opts.insert("2fa".to_string(), self.edit_acc_mega_2fa.trim().to_string());
                        }
                        Ok(CloudAccount {
                            name: new_name.clone(),
                            provider: AccountProvider::Mega,
                            enabled: existing.enabled,
                            remote_subdir: self.edit_acc_subdir.trim().to_string(),
                            options: opts,
                        })
                    }
                }
                AccountProvider::Local => {
                    let raw = self.edit_acc_subdir.trim();
                    if raw.is_empty() {
                        Err(anyhow::anyhow!("Storage folder path is required"))
                    } else {
                        let p = PathBuf::from(raw);
                        std::fs::create_dir_all(&p)
                            .map_err(|e| anyhow::anyhow!("cannot create dir: {e}"))
                            .map(|_| {
                                let abs = std::fs::canonicalize(&p).unwrap_or(p);
                                CloudAccount {
                                    name: new_name.clone(),
                                    provider: AccountProvider::Local,
                                    enabled: existing.enabled,
                                    remote_subdir: abs.to_string_lossy().to_string(),
                                    options: BTreeMap::new(),
                                }
                            })
                    }
                }
                AccountProvider::Generic(_) if self.edit_acc_is_oauth => Ok(CloudAccount {
                    name: new_name.clone(),
                    provider: existing.provider,
                    enabled: existing.enabled,
                    remote_subdir: self.edit_acc_subdir.trim().to_string(),
                    options: existing.options,
                }),
                AccountProvider::Generic(_) => {
                    let rtype = self.edit_acc_custom_type.trim().to_string();
                    if rtype.is_empty() {
                        Err(anyhow::anyhow!("Cloud service type is required"))
                    } else {
                        let mut opts = BTreeMap::new();
                        let mut err = None;
                        for line in self.edit_acc_custom_opts.lines() {
                            let t = line.trim();
                            if t.is_empty() || t.starts_with('#') {
                                continue;
                            }
                            if let Some((k, v)) = t.split_once('=') {
                                let key = k.trim();
                                let val = v.trim();
                                if let Some(real_key) = key.strip_suffix("_plain") {
                                    match rclone::obscure_password(Some(&self.paths), val) {
                                        Ok(obs) => {
                                            opts.insert(real_key.to_string(), obs);
                                        }
                                        Err(e) => err = Some(e),
                                    }
                                } else {
                                    opts.insert(key.to_string(), val.to_string());
                                }
                            }
                        }
                        if let Some(e) = err {
                            Err(e)
                        } else {
                            Ok(CloudAccount {
                                name: new_name.clone(),
                                provider: AccountProvider::Generic(rtype),
                                enabled: existing.enabled,
                                remote_subdir: self.edit_acc_subdir.trim().to_string(),
                                options: opts,
                            })
                        }
                    }
                }
            };

            match updated_res {
                Ok(updated) => match cfg.update_account(&orig_name, updated).and_then(|changed| {
                    if changed {
                        let _ = sync::reset_bisync_state(&self.paths);
                    }
                    cfg.save(&self.paths)?;
                    rclone::write_rclone_config(&self.paths, cfg)
                }) {
                    Ok(()) => {
                        self.editing_account_orig = None;
                        self.edit_acc_mega_pass.clear();
                        let _ = ipc::send_request(&self.paths, &IpcRequest::ReloadConfig);
                        self.set_toast(false, format!("Updated account '{new_name}'!"));
                        self.refresh_quota_async();
                        self.publish_pool_snapshot_bg();
                    }
                    Err(e) => self.set_toast(true, format!("Update failed: {e}")),
                },
                Err(e) => self.set_toast(true, e.to_string()),
            }
        }
        if close && !self.oauth_in_flight {
            self.editing_account_orig = None;
        }
    }


    pub(super) fn spawn_test_account(&mut self, acc: CloudAccount) {
        self.testing_account = Some(acc.name.clone());
        let paths = self.paths.clone();
        let cfg_opt = self.config.clone();
        let tx = self.bg_tx.clone();
        self.set_toast(false, format!("Testing '{}'...", acc.name));
        thread::spawn(move || {
            if let Some(cfg) = cfg_opt {
                let _ = rclone::write_rclone_config(&paths, &cfg);
            }
            match rclone::test_account(&paths, &acc) {
                Ok(()) => {
                    let _ = tx.send(BgEvent::Toast {
                        is_err: false,
                        text: format!("Connection OK for '{}'", acc.name),
                    });
                }
                Err(e) => {
                    let _ = tx.send(BgEvent::Toast {
                        is_err: true,
                        text: e.to_string(),
                    });
                }
            }
        });
    }


    pub(super) fn show_add_account_card(&mut self, ui: &mut egui::Ui, width: f32) {
        card_frame().show(ui, |ui| {
            ui.set_width((width - 38.0).max(200.0));
            ui.label(bold_text("Add Cloud Account", TYPE_H2, pal().text_primary));
            ui.add_space(8.0);

            ui.horizontal_wrapped(|ui| {
                for (kind, label) in [
                    (NewAccountKind::Mega, "MEGA"),
                    (NewAccountKind::OAuth, "OAuth"),
                    (NewAccountKind::Local, "Local/NAS"),
                    (NewAccountKind::Custom, "Custom"),
                ] {
                    let active = self.new_kind == kind;
                    let btn = egui::Button::new(
                        RichText::new(label)
                            .color(if active { pal().accent_fg } else { pal().text_muted })
                            .strong(),
                    )
                    .fill(if active { pal().accent } else { pal().bg_input })
                    .corner_radius(CornerRadius::same(7));
                    if ui.add(btn).clicked() {
                        self.new_kind = kind;
                    }
                }
            });
            ui.add_space(10.0);

            let field_w = (width - 155.0).max(120.0);
            egui::Grid::new("add_acc_grid")
                .num_columns(2)
                .spacing([10.0, 8.0])
                .show(ui, |ui| {
                    ui.label(RichText::new("Name").color(pal().text_muted));
                    ui.add(
                        egui::TextEdit::singleline(&mut self.new_name)
                            .hint_text("e.g. mega3, gdrive1")
                            .desired_width(field_w),
                    );
                    ui.end_row();

                    match self.new_kind {
                        NewAccountKind::Mega => {
                            ui.label(RichText::new("Email").color(pal().text_muted));
                            ui.add(
                                egui::TextEdit::singleline(&mut self.new_mega_user)
                                    .hint_text("user@example.com")
                                    .desired_width(field_w),
                            );
                            ui.end_row();

                            ui.label(RichText::new("Password").color(pal().text_muted));
                            ui.add(
                                egui::TextEdit::singleline(&mut self.new_mega_pass)
                                    .password(true)
                                    .desired_width(field_w),
                            );
                            ui.end_row();

                            ui.label(RichText::new("2FA Code").color(pal().text_muted));
                            ui.add(
                                egui::TextEdit::singleline(&mut self.new_mega_2fa)
                                    .hint_text("Optional 6-digit TOTP")
                                    .desired_width(field_w),
                            );
                            ui.end_row();
                        }
                        NewAccountKind::OAuth => {
                            ui.label(RichText::new("Provider").color(pal().text_muted));
                            let current_lbl = OAUTH_PROVIDERS
                                .iter()
                                .find(|(k, _)| *k == self.new_oauth_provider)
                                .map(|(_, l)| *l)
                                .unwrap_or(&self.new_oauth_provider);
                            egui::ComboBox::from_id_salt("oauth_provider_combo")
                                .selected_text(current_lbl)
                                .show_ui(ui, |ui| {
                                    for (key, lbl) in OAUTH_PROVIDERS {
                                        ui.selectable_value(
                                            &mut self.new_oauth_provider,
                                            (*key).to_string(),
                                            *lbl,
                                        );
                                    }
                                });
                            ui.end_row();

                            ui.label(RichText::new("Subfolder").color(pal().text_muted));
                            ui.add(
                                egui::TextEdit::singleline(&mut self.new_subdir)
                                    .desired_width(field_w),
                            );
                            ui.end_row();
                        }
                        NewAccountKind::Local => {
                            ui.label(RichText::new("Directory").color(pal().text_muted));
                            ui.horizontal(|ui| {
                                ui.add(
                                    egui::TextEdit::singleline(&mut self.new_local_path)
                                        .hint_text("/mnt/nas/cloud1")
                                        .desired_width((field_w - 86.0).max(80.0)),
                                );
                                if secondary_button(ui, "Browse...").clicked()
                                    && let Some(p) =
                                        file_dialog::pick_folder("Select Storage Folder")
                                {
                                    self.new_local_path = p.to_string_lossy().to_string();
                                }
                            });
                            ui.end_row();
                        }
                        NewAccountKind::Custom => {
                            ui.label(RichText::new("Preset").color(pal().text_muted));
                            let prev_preset = self.new_custom_preset;
                            let preset_lbl = CUSTOM_PRESETS
                                .get(self.new_custom_preset)
                                .map(|(l, _, _)| *l)
                                .unwrap_or("Other cloud service (68+)");
                            egui::ComboBox::from_id_salt("custom_preset_combo")
                                .selected_text(preset_lbl)
                                .width(field_w)
                                .show_ui(ui, |ui| {
                                    for (idx, (lbl, _, _)) in CUSTOM_PRESETS.iter().enumerate() {
                                        ui.selectable_value(&mut self.new_custom_preset, idx, *lbl);
                                    }
                                });
                            if self.new_custom_preset != prev_preset
                                && let Some((_, rtype, template)) =
                                    CUSTOM_PRESETS.get(self.new_custom_preset)
                            {
                                self.new_custom_type = (*rtype).to_string();
                                self.new_custom_opts = (*template).to_string();
                            }
                            ui.end_row();

                            ui.label(RichText::new("Cloud Service").color(pal().text_muted));
                            ui.add(
                                egui::TextEdit::singleline(&mut self.new_custom_type)
                                    .hint_text("webdav, s3, b2, sftp, protondrive...")
                                    .desired_width(field_w),
                            );
                            ui.end_row();

                            ui.label(RichText::new("Subfolder").color(pal().text_muted));
                            ui.add(
                                egui::TextEdit::singleline(&mut self.new_subdir)
                                    .desired_width(field_w),
                            );
                            ui.end_row();

                            ui.label(RichText::new("Options").color(pal().text_muted));
                            ui.vertical(|ui| {
                                ui.add(
                                    egui::TextEdit::multiline(&mut self.new_custom_opts)
                                        .desired_rows(4)
                                        .desired_width(field_w),
                                );
                                ui.label(
                                    RichText::new(
                                        "Tip: use *_plain=SECRET (e.g. pass_plain=) to automatically encrypt passwords.",
                                    )
                                    .color(pal().text_muted)
                                    .size(TYPE_CAPTION),
                                );
                            });
                            ui.end_row();
                        }
                    }
                });

            ui.add_space(12.0);
            if self.new_kind == NewAccountKind::OAuth {
                if self.oauth_in_flight {
                    ui.horizontal(|ui| {
                        ui.spinner();
                        ui.label(RichText::new("Waiting for browser OAuth sign-in...").color(pal().accent));
                    });
                } else if primary_button_wide(ui, "Authorize in Browser", ui.available_width())
                    .clicked()
                {
                    self.start_oauth_flow();
                }
            } else if primary_button_wide(ui, "Add to Pool", ui.available_width()).clicked() {
                self.submit_add_account();
            }
        });
    }

    pub(super) fn show_accounts(&mut self, ui: &mut egui::Ui) {
        let Some(cfg_snapshot) = self.config.clone() else {
            return;
        };

        ui.horizontal(|ui| {
            ui.vertical(|ui| {
                ui.label(bold_text("Accounts", TYPE_H1, pal().text_primary));
                ui.label(
                    RichText::new(format!(
                        "{} merged into your encrypted storage pool",
                        plural(cfg_snapshot.enabled_accounts().len(), "active account", "active accounts")
                    ))
                    .color(pal().text_muted)
                    .size(TYPE_SM),
                );
            });
            ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                if !self.loading_quota && secondary_button(ui, "Refresh Quotas").clicked() {
                    self.refresh_quota_async();
                } else if self.loading_quota {
                    ui.spinner();
                }
                if !self.pool_update_checking && secondary_button(ui, "Check Pool Updates").clicked() {
                    self.pool_update_checking = true;
                    let paths = self.paths.clone();
                    let cfg = cfg_snapshot.clone();
                    let (tx, rx) = mpsc::channel();
                    self.pool_update_rx = Some(rx);
                    thread::spawn(move || {
                        let res = crate::devices::check_cloud_pool_update(&paths, &cfg)
                            .map_err(|e| format!("{e:#}"));
                        let _ = tx.send(res);
                    });
                } else if self.pool_update_checking {
                    ui.spinner();
                }
                if cfg_snapshot.enabled_accounts().len() >= 2 {
                    if self.rebalance_in_flight {
                        ui.spinner();
                    } else if secondary_button(ui, "Balance Storage")
                        .on_hover_text("Move encrypted files from nearly full accounts (85%+) to accounts with free space")
                        .clicked()
                    {
                        self.trigger_rebalance_pool();
                    }
                }
            });
        });

        ui.add_space(12.0);

        if let Some(upd) = self.pending_pool_update.clone() {
            let mut apply_upd = false;
            let mut dismiss_upd = false;
            full_card(ui, |ui| {
                ui.horizontal_wrapped(|ui| {
                    ui.label(bold_text(
                        format!("Pool Update Available from {}", upd.origin_hostname),
                        TYPE_H2,
                        pal().accent,
                    ));
                    pill_badge(ui, "HMAC-SHA512 Verified", pal().emerald, false);
                });
                ui.add_space(4.0);
                let mut parts = Vec::new();
                if !upd.added_accounts.is_empty() {
                    parts.push(format!("Added: {}", upd.added_accounts.join(", ")));
                }
                if !upd.updated_accounts.is_empty() {
                    parts.push(format!("Updated: {}", upd.updated_accounts.join(", ")));
                }
                if !upd.removed_accounts.is_empty() {
                    parts.push(format!("Removed: {}", upd.removed_accounts.join(", ")));
                }
                ui.label(RichText::new(parts.join("  •  ")).color(pal().text_primary).size(TYPE_SM));
                ui.add_space(8.0);
                ui.horizontal(|ui| {
                    if primary_button(ui, "Apply Update").clicked() {
                        apply_upd = true;
                    }
                    if secondary_button(ui, "Dismiss").clicked() {
                        dismiss_upd = true;
                    }
                });
            });
            ui.add_space(10.0);
            if apply_upd {
                if let Some(cfg) = &mut self.config {
                    match crate::devices::apply_cloud_pool_update(&self.paths, cfg, &upd) {
                        Ok(n) => {
                            let _ = sync::reset_bisync_state(&self.paths);
                            let _ = ipc::send_request(&self.paths, &IpcRequest::ReloadConfig);
                            self.pending_pool_update = None;
                            self.set_toast(false, format!("Applied {n} cloud account(s) from {}", upd.origin_hostname));
                            self.refresh_quota_async();
                        }
                        Err(e) => self.set_toast(true, format!("Apply pool update failed: {e}")),
                    }
                }
            } else if dismiss_upd {
                self.pending_pool_update = None;
            }
        }

        let mut action_toggle: Option<String> = None;
        let mut action_test: Option<CloudAccount> = None;
        let mut action_edit: Option<CloudAccount> = None;
        let mut action_remove: Option<String> = None;
        let mut action_browse: Option<String> = None;
        let mut action_pull: Option<String> = None;

        if cfg_snapshot.accounts.is_empty() {
            full_card(ui, |ui| {
                ui.label(
                    RichText::new("No cloud accounts connected yet. Add MEGA, OAuth cloud, Local/NAS, or custom rclone remotes below.")
                        .color(pal().text_muted),
                );
            });
        } else {
            for (i, acc) in cfg_snapshot.accounts.iter().enumerate() {
                let q = self
                    .quota
                    .as_ref()
                    .and_then(|p| p.accounts.iter().find(|a| a.name == acc.name));
                let bar_col = POOL_COLORS[i % POOL_COLORS.len()];
                let is_compat = acc.is_pool_compatible();
                full_card(ui, |ui| {
                    ui.vertical(|ui| {
                        let card_w = ui.available_width();
                        // Row 1: Identity left + quota summary right
                        ui.horizontal(|ui| {
                            ui.set_width(card_w);
                            paint_provider_badge(ui, acc.provider.rclone_type());
                            ui.add_space(4.0);
                            ui.label(bold_text(&acc.name, TYPE_H2, pal().text_primary));
                            if !is_compat {
                                pill_badge(
                                    ui,
                                    "Media-Only (Import Only)",
                                    pal().amber,
                                    false,
                                );
                            } else {
                                pill_badge(ui, &acc.provider.display_name(), pal().accent, false);
                            }
                            let now_utc = chrono::Utc::now();
                            if let Some(exp) = self.status.account_upload_cooldowns.get(&acc.name)
                                && *exp > now_utc
                            {
                                let mins = (*exp - now_utc).num_minutes().max(1);
                                pill_badge(
                                    ui,
                                    &format!("Cooldown ({}h {}m)", mins / 60, mins % 60),
                                    pal().amber,
                                    true,
                                );
                            } else if acc.provider.rclone_type() == "mega"
                                && self
                                    .status
                                    .quota_limited_banner
                                    .as_deref()
                                    .is_some_and(|b| b.contains("MEGA"))
                                && let Some(until) = self.status.paused_until
                                && until > now_utc
                            {
                                let mins = (until - now_utc).num_minutes().max(1);
                                pill_badge(
                                    ui,
                                    &format!("MEGA IP limit ({}h {}m)", mins / 60, mins % 60),
                                    pal().amber,
                                    true,
                                );
                            }
                            if let Some(email) = acc.account_email() {
                                ui.label(
                                    RichText::new(email)
                                        .color(pal().text_muted)
                                        .size(TYPE_CAPTION),
                                );
                            }
                            ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                                if !is_compat {
                                    ui.label(
                                        RichText::new("Excluded from encrypted pool")
                                            .color(pal().text_muted)
                                            .size(TYPE_CAPTION),
                                    );
                                } else if let Some(q) = q
                                    && let (Some(u), Some(t)) = (q.used_bytes, q.total_bytes)
                                {
                                    let free = q.free_bytes.unwrap_or_else(|| t.saturating_sub(u));
                                    let pct_full = if t > 0 {
                                        (u as f64 / t as f64 * 100.0).round() as u32
                                    } else {
                                        0
                                    };
                                    let pool_total = self
                                        .quota
                                        .as_ref()
                                        .map(|p| p.total_bytes)
                                        .unwrap_or(0);
                                    let share_note = if pool_total > 0 {
                                        let share = (t as f64 / pool_total as f64 * 100.0).round() as u32;
                                        format!(" • {share}% of pool")
                                    } else {
                                        String::new()
                                    };
                                    ui.label(
                                        RichText::new(format!(
                                            "{} free{}",
                                            rclone::format_bytes(free),
                                            share_note
                                        ))
                                        .size(TYPE_CAPTION)
                                        .color(pal().emerald),
                                    );
                                    ui.label(
                                        RichText::new(format!(
                                            "{} / {} ({pct_full}%)",
                                            rclone::format_bytes(u),
                                            rclone::format_bytes(t)
                                        ))
                                        .monospace()
                                        .size(TYPE_SM)
                                        .color(pal().text_primary),
                                    );
                                } else if let Some(q) = q
                                    && q.quota_unsupported
                                    && q.error.is_none()
                                {
                                    ui.label(
                                        RichText::new("Quota not reported by provider")
                                            .color(pal().text_muted)
                                            .size(TYPE_CAPTION),
                                    );
                                } else if let Some(q) = q
                                    && let Some(err) = &q.error
                                {
                                    ui.label(RichText::new(err).color(pal().red).size(TYPE_CAPTION));
                                } else {
                                    ui.label(
                                        RichText::new("Cloud account")
                                            .color(pal().text_muted)
                                            .size(TYPE_CAPTION),
                                    );
                                }
                            });
                        });

                        // Progress bar spanning full card width
                        if is_compat {
                            ui.add_space(6.0);
                            let frac = if let Some(q) = q
                                && let (Some(u), Some(t)) = (q.used_bytes, q.total_bytes)
                                && t > 0
                            {
                                u as f32 / t as f32
                            } else {
                                0.0
                            };
                            paint_mini_bar(ui, frac, bar_col);
                        }

                        ui.add_space(10.0);

                        // Row 2: Truncated remote/path subtitle left + action buttons right
                        ui.horizontal(|ui| {
                            ui.set_width(card_w);
                            let max_path_w = (card_w - 445.0).max(80.0);
                            ui.allocate_ui_with_layout(
                                Vec2::new(max_path_w, 28.0),
                                egui::Layout::left_to_right(egui::Align::Center),
                                |ui| {
                                    ui.add(
                                        egui::Label::new(
                                            RichText::new(acc.upstream_spec())
                                                .monospace()
                                                .color(pal().text_muted)
                                                .size(TYPE_CAPTION),
                                        )
                                        .truncate(),
                                    )
                                    .on_hover_text(acc.upstream_spec());
                                },
                            );
                            ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                                ui.spacing_mut().item_spacing.x = 6.0;
                                if danger_button(ui, "Remove").clicked() {
                                    action_remove = Some(acc.name.clone());
                                }
                                if is_compat {
                                    if toggle_switch(ui, acc.enabled).clicked() {
                                        action_toggle = Some(acc.name.clone());
                                    }
                                    if secondary_button(ui, "Edit").clicked() {
                                        action_edit = Some(acc.clone());
                                    }
                                    if self.testing_account.as_deref() == Some(acc.name.as_str()) {
                                        ui.horizontal(|ui| {
                                            ui.spinner();
                                            ui.label(
                                                RichText::new("Testing...")
                                                    .size(TYPE_CAPTION)
                                                    .color(pal().accent),
                                            );
                                        });
                                    } else if secondary_button(ui, "Test").clicked() {
                                        action_test = Some(acc.clone());
                                    }
                                }
                                if secondary_button(ui, "Browse").clicked() {
                                    action_browse = Some(acc.name.clone());
                                }
                                let is_root_crypt = acc.is_pool_compatible()
                                    && acc.provider != AccountProvider::Local
                                    && acc.remote_subdir.trim_matches('/').is_empty();
                                let wrapped_by_crypt = rclone::find_crypt_remote_wrapping_account(
                                    &self.system_remotes,
                                    &acc.name,
                                );
                                if !is_root_crypt
                                    && wrapped_by_crypt.is_none()
                                    && !self.sync_in_flight
                                    && secondary_button(ui, "Import Files")
                                        .on_hover_text("Import existing unencrypted folders & files from this account into your local CryptBox folder")
                                        .clicked()
                                {
                                    action_pull = Some(acc.name.clone());
                                }
                            });
                        });
                    });
                });
                ui.add_space(10.0);
            }
        }

        if let Some(name) = action_browse {
            self.request_raw_account_dir(&name, "");
        }
        if let Some(name) = action_pull {
            self.trigger_pull_plain_account(name, true);
        }
        if let Some(name) = action_toggle
            && let Some(cfg) = &mut self.config
        {
            if let Some(acc) = cfg.accounts.iter_mut().find(|a| a.name == name) {
                acc.enabled = !acc.enabled;
                cfg.needs_resync = true;
            }
            let _ = sync::reset_bisync_state(&self.paths);
            let _ = cfg.save(&self.paths);
            let _ = rclone::write_rclone_config(&self.paths, cfg);
            let _ = ipc::send_request(&self.paths, &IpcRequest::ReloadConfig);
            self.set_toast(false, format!("Updated account '{name}' (re-sync scheduled)"));
            self.refresh_quota_async();
            self.publish_pool_snapshot_bg();
        }

        if let Some(acc) = action_edit {
            self.open_edit_account_modal(&acc);
        }
        if let Some(name) = action_remove {
            self.open_remove_account_modal(&name);
        }
        if let Some(acc) = action_test {
            self.spawn_test_account(acc);
        }

        let no_accounts = self
            .config
            .as_ref()
            .map(|c| c.accounts.is_empty())
            .unwrap_or(true);

        ui.add_space(12.0);
        egui::CollapsingHeader::new(bold_text(
            "Import Existing Cloud Accounts",
            TYPE_H2,
            pal().text_primary,
        ))
        .default_open(no_accounts)
        .show(ui, |ui| {
            self.show_system_rclone_import_card(ui);
        });

        ui.add_space(12.0);
        egui::CollapsingHeader::new(bold_text(
            "Add Cloud Account",
            TYPE_H2,
            pal().text_primary,
        ))
        .default_open(no_accounts)
        .show(ui, |ui| {
            self.show_add_account_card(ui, ui.available_width());
        });
    }

    pub(super) fn show_system_rclone_import_card(&mut self, ui: &mut egui::Ui) {
        let Some(cfg_snapshot) = self.config.clone() else {
            return;
        };

        // Auto-discover existing system rclone.conf remotes on first visit
        if !self.system_remotes_scanned && rclone::system_rclone_config_path().is_some() {
            self.scan_system_rclone_remotes();
        }

        let mut import_one: Option<rclone::SystemRcloneRemote> = None;
        let mut import_for_browse: Option<rclone::SystemRcloneRemote> = None;
        let mut adopt_one: Option<rclone::SystemRcloneRemote> = None;
        let mut import_all = false;
        full_card(ui, |ui| {
            ui.horizontal(|ui| {
                ui.vertical(|ui| {
                    ui.label(
                        bold_text("Detected Cloud Accounts", TYPE_H2, pal().text_primary),
                    );
                    let src_label = rclone::system_rclone_config_path()
                        .map(|p| format!("Detected from {}", p.display()))
                        .unwrap_or_else(|| {
                            "No system rclone.conf found (~/.config/rclone/rclone.conf)".to_string()
                        });
                    ui.label(
                        RichText::new(src_label)
                            .size(TYPE_CAPTION)
                            .color(pal().text_muted),
                    );
                });
                ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                    if !self.loading_system_remotes
                        && secondary_button(ui, "Scan & Check Space").clicked()
                    {
                        self.scan_system_rclone_remotes();
                    } else if self.loading_system_remotes {
                        ui.spinner();
                    }
                    let unadded_count = self
                        .system_remotes
                        .iter()
                        .filter(|r| {
                            !r.is_virtual
                                && !r.is_pool_incompatible
                                && !cfg_snapshot.accounts.iter().any(|a| a.name == r.name)
                        })
                        .count();
                    if unadded_count > 0
                        && primary_button(
                            ui,
                            &format!("Add All ({unadded_count}) to Pool"),
                        )
                        .clicked()
                    {
                        import_all = true;
                    }
                });
            });

            if self.system_rclone_encrypted {
                ui.add_space(SPACE_SM);
                full_alert(ui, pal().amber, |ui| {
                    ui.vertical(|ui| {
                        ui.label(
                            RichText::new("Your system rclone.conf is password-encrypted.")
                                .color(pal().amber)
                                .strong()
                                .size(TYPE_SM),
                        );
                        ui.label(
                            RichText::new(
                                "Enter your rclone config password below to read your existing remotes and check their space (never saved to disk).",
                            )
                            .color(pal().text_muted)
                            .size(TYPE_CAPTION),
                        );
                        ui.add_space(SPACE_XS);
                        ui.horizontal(|ui| {
                            let resp = ui.add(
                                egui::TextEdit::singleline(&mut self.system_rclone_pass)
                                    .password(true)
                                    .hint_text("rclone.conf password")
                                    .desired_width(240.0),
                            );
                            let enter = resp.lost_focus()
                                && ui.input(|i| i.key_pressed(egui::Key::Enter));
                            if (primary_button(ui, "Unlock & Scan").clicked() || enter)
                                && !self.system_rclone_pass.trim().is_empty()
                            {
                                self.scan_system_rclone_remotes();
                            }
                        });
                    });
                });
            }

            if !self.system_remotes.is_empty() {
                // Only sum raw cloud storage remotes (!is_virtual) to avoid double-counting union/crypt wrappers
                let mut sum_used = 0u64;
                let mut sum_total = 0u64;
                let mut sum_free = 0u64;
                let mut known = 0usize;
                for r in self
                    .system_remotes
                    .iter()
                    .filter(|r| !r.is_virtual && !r.is_pool_incompatible)
                {
                    if let Some(t) = r.total_bytes {
                        known += 1;
                        let u = r.used_bytes.unwrap_or(0);
                        let f = r.free_bytes.unwrap_or_else(|| t.saturating_sub(u));
                        sum_total = sum_total.saturating_add(t);
                        sum_used = sum_used.saturating_add(u);
                        sum_free = sum_free.saturating_add(f);
                    }
                }
                ui.add_space(SPACE_SM);
                if known > 0 && sum_total > 0 {
                    full_mini_card(ui, |ui| {
                        ui.horizontal_wrapped(|ui| {
                            ui.label(
                                RichText::new(format!(
                                    "Combined raw storage ({}):",
                                    plural(known, "account", "accounts")
                                ))
                                .size(TYPE_SM)
                                .strong()
                                .color(pal().text_primary),
                            );
                            ui.label(
                                RichText::new(format!(
                                    "{} used / {} total",
                                    rclone::format_bytes(sum_used),
                                    rclone::format_bytes(sum_total)
                                ))
                                .size(TYPE_SM)
                                .color(pal().text_muted),
                            );
                            pill_badge(
                                ui,
                                &format!("{} Free", rclone::format_bytes(sum_free)),
                                pal().emerald,
                                false,
                            );
                        });
                    });
                    ui.add_space(SPACE_SM);
                }

                let mut member_of: std::collections::BTreeMap<String, Vec<String>> =
                    std::collections::BTreeMap::new();
                for r in self.system_remotes.iter().filter(|r| r.is_virtual) {
                    if let Some(s) = rclone::describe_virtual_remote(&self.system_remotes, r)
                        && s.is_merged_pool
                    {
                        for acc_name in s.backing_accounts {
                            let list = member_of.entry(acc_name).or_default();
                            if !list.contains(&r.name) {
                                if r.remote_type == "crypt" {
                                    list.insert(0, r.name.clone());
                                } else {
                                    list.push(r.name.clone());
                                }
                            }
                        }
                    }
                }

                for (idx, rem) in self.system_remotes.iter().enumerate() {
                    let already_in = cfg_snapshot.accounts.iter().any(|a| a.name == rem.name);
                    let bar_col = POOL_COLORS[idx % POOL_COLORS.len()];
                    let v_summary = if rem.is_virtual {
                        rclone::describe_virtual_remote(&self.system_remotes, rem)
                    } else {
                        None
                    };
                    let email = rem
                        .options
                        .get("user")
                        .or_else(|| rem.options.get("email"))
                        .or_else(|| rem.options.get("username"))
                        .map(|s| s.trim())
                        .filter(|s| !s.is_empty());
                    full_mini_card(ui, |ui| {
                        ui.horizontal(|ui| {
                            ui.vertical(|ui| {
                                ui.set_min_width(210.0);
                                ui.horizontal(|ui| {
                                    paint_provider_badge(ui, &rem.remote_type);
                                    ui.label(
                                        RichText::new(&rem.name)
                                            .strong()
                                            .size(TYPE_BODY)
                                            .color(pal().text_primary),
                                    );
                                    if rem.is_virtual {
                                        if rem.remote_type == "crypt" {
                                            if let Some(s) = &v_summary
                                                && s.is_merged_pool
                                            {
                                                pill_badge(
                                                    ui,
                                                    &format!("Encrypted Pool ({} accounts)", s.backing_accounts.len()),
                                                    pal().emerald,
                                                    false,
                                                );
                                            } else {
                                                pill_badge(ui, "Existing Encrypted Vault", pal().amber, false);
                                            }
                                        } else if let Some(s) = &v_summary
                                            && s.is_merged_pool
                                        {
                                            pill_badge(
                                                ui,
                                                &format!("Merged Pool ({} accounts)", s.backing_accounts.len()),
                                                pal().accent,
                                                false,
                                            );
                                        } else {
                                            pill_badge(ui, "Combined Drive", pal().amber, false);
                                        }
                                    } else if rem.is_pool_incompatible {
                                        pill_badge(
                                            ui,
                                            "Media-Only (Import Only)",
                                            pal().amber,
                                            false,
                                        );
                                    } else {
                                        pill_badge(ui, &rem.display_provider, pal().accent, false);
                                    }
                                });
                                if let Some(em) = email {
                                    ui.label(
                                        RichText::new(em)
                                            .size(TYPE_CAPTION)
                                            .color(pal().accent),
                                    );
                                }
                                if rem.is_virtual {
                                    let detail = v_summary
                                        .as_ref()
                                        .map(|s| s.format_detail())
                                        .unwrap_or_else(|| {
                                            "Combines other accounts — skipped automatically so space isn't counted twice".to_string()
                                        });
                                    ui.label(
                                        RichText::new(detail)
                                            .size(10.5)
                                            .color(pal().text_muted),
                                    );
                                } else if rem.is_pool_incompatible {
                                    ui.label(
                                        RichText::new(
                                            "Cannot store encrypted vault files — use Browse to import photos & videos instead",
                                        )
                                        .size(10.5)
                                        .color(pal().text_muted),
                                    );
                                } else if let Some(pools) = member_of.get(&rem.name)
                                    && let Some(primary_pool) = pools.first()
                                {
                                    let membership_msg = if already_in {
                                        format!("Part of '{primary_pool}' — already in active config")
                                    } else {
                                        format!("Part of merged pool '{primary_pool}'")
                                    };
                                    ui.label(
                                        RichText::new(membership_msg)
                                            .size(10.5)
                                            .color(if already_in {
                                                pal().emerald
                                            } else {
                                                pal().text_muted
                                            }),
                                    );
                                }
                            });
                            ui.add_space(12.0);
                            ui.vertical(|ui| {
                                ui.set_width((ui.available_width() - 140.0).max(100.0));
                                let virtual_quota = if rem.is_virtual && rem.total_bytes.is_none() {
                                    v_summary.as_ref().and_then(|s| {
                                        let mut vu = 0u64;
                                        let mut vt = 0u64;
                                        let mut vf = 0u64;
                                        for bn in &s.backing_accounts {
                                            if let Some(br) = self.system_remotes.iter().find(|r| &r.name == bn)
                                                && let Some(bt) = br.total_bytes
                                            {
                                                let bu = br.used_bytes.unwrap_or(0);
                                                let bf = br.free_bytes.unwrap_or_else(|| bt.saturating_sub(bu));
                                                vt = vt.saturating_add(bt);
                                                vu = vu.saturating_add(bu);
                                                vf = vf.saturating_add(bf);
                                            }
                                        }
                                        (vt > 0).then_some((vu, vt, vf))
                                    })
                                } else {
                                    None
                                };
                                if rem.is_pool_incompatible {
                                    ui.label(
                                        RichText::new("Quota not reported by Google Photos API")
                                            .size(TYPE_CAPTION)
                                            .color(pal().text_muted),
                                    );
                                } else if let Some((u, t, f)) = virtual_quota.or_else(|| {
                                    rem.total_bytes.map(|t| {
                                        let u = rem.used_bytes.unwrap_or(0);
                                        let f = rem.free_bytes.unwrap_or_else(|| t.saturating_sub(u));
                                        (u, t, f)
                                    })
                                }) {
                                    ui.label(
                                        RichText::new(format!(
                                            "{} / {}  •  {} free",
                                            rclone::format_bytes(u),
                                            rclone::format_bytes(t),
                                            rclone::format_bytes(f)
                                        ))
                                        .size(TYPE_CAPTION)
                                        .color(pal().text_primary),
                                    );
                                    paint_mini_bar(
                                        ui,
                                        if t > 0 { u as f32 / t as f32 } else { 0.0 },
                                        if rem.is_virtual { pal().amber } else { bar_col },
                                    );
                                } else if rem.quota_unsupported && rem.error.is_none() {
                                    ui.label(
                                        RichText::new("Quota not reported by provider")
                                            .size(TYPE_CAPTION)
                                            .color(pal().text_muted),
                                    );
                                } else if let Some(err) = &rem.error {
                                    ui.label(
                                        RichText::new(err)
                                            .size(TYPE_CAPTION)
                                            .color(pal().text_muted),
                                    );
                                } else {
                                    ui.label(
                                        RichText::new(if rem.is_virtual {
                                            "Combined Drive"
                                        } else {
                                            "Ready to import"
                                        })
                                        .size(TYPE_CAPTION)
                                        .color(pal().text_muted),
                                    );
                                }
                            });
                            ui.with_layout(
                                egui::Layout::right_to_left(egui::Align::Center),
                                |ui| {
                                    if rem.remote_type == "crypt" {
                                        if rclone::crypt_remote_matches_config(Some(&self.paths), rem, &cfg_snapshot) {
                                            pill_badge(ui, "Active Vault", pal().emerald, false);
                                        } else if primary_button(ui, "Connect Vault").clicked() {
                                            adopt_one = Some(rem.clone());
                                        }
                                    } else if rem.is_virtual {
                                        let all_members_active = v_summary.as_ref().is_some_and(|s| {
                                            !s.backing_accounts.is_empty()
                                                && s.backing_accounts
                                                    .iter()
                                                    .all(|bn| cfg_snapshot.accounts.iter().any(|a| &a.name == bn))
                                        });
                                        if all_members_active {
                                            pill_badge(ui, "In Active Pool", pal().emerald, false);
                                        } else {
                                            pill_badge(ui, "Excluded", pal().text_muted, false);
                                        }
                                    } else if rem.is_pool_incompatible {
                                        if already_in {
                                            pill_badge(ui, "Import Source", pal().amber, false);
                                        } else if secondary_button(ui, "Add for Import").clicked() {
                                            import_for_browse = Some(rem.clone());
                                        }
                                    } else if already_in {
                                        pill_badge(ui, "In Pool", pal().emerald, false);
                                    } else if primary_button(ui, "Add to Pool").clicked() {
                                        import_one = Some(rem.clone());
                                    }
                                },
                            );
                        });
                    });
                    ui.add_space(4.0);
                }
            }
        });

        if let Some(crypt_rem) = adopt_one {
            self.adopt_crypt_remote_into_vault(&crypt_rem);
        } else if let Some(rem) = import_for_browse
            && let Some(cfg) = &mut self.config
        {
            let name = rem.name.clone();
            match cfg
                .add_account(rclone::system_remote_to_account(&rem))
                .and_then(|_| cfg.save(&self.paths))
                .and_then(|_| rclone::write_rclone_config(&self.paths, cfg))
            {
                Ok(()) => {
                    self.set_toast(
                        false,
                        format!("Added '{name}' as an import-only media source (excluded from pool)."),
                    );
                    self.request_raw_account_dir(&name, "");
                }
                Err(e) => self.set_toast(true, format!("Could not add '{name}': {e}")),
            }
        } else if import_all {
            let to_add: Vec<_> = self
                .system_remotes
                .iter()
                .filter(|r| {
                    !r.is_virtual
                        && !r.is_pool_incompatible
                        && !cfg_snapshot.accounts.iter().any(|a| a.name == r.name)
                })
                .cloned()
                .collect();
            if let Some(cfg) = &mut self.config {
                let mut added = 0usize;
                for rem in to_add {
                    if cfg.add_account(rclone::system_remote_to_account(&rem)).is_ok() {
                        added += 1;
                    }
                }
                if added > 0
                    && cfg.save(&self.paths).is_ok()
                    && rclone::write_rclone_config(&self.paths, cfg).is_ok()
                {
                    let _ = ipc::send_request(&self.paths, &IpcRequest::ReloadConfig);
                    self.set_toast(
                        false,
                        format!(
                            "Merged {} into your encrypted CryptBox pool!",
                            plural(added, "cloud account", "cloud accounts")
                        ),
                    );
                    self.refresh_quota_async();
                }
            }
        } else if let Some(rem) = import_one
            && let Some(cfg) = &mut self.config
        {
            let name = rem.name.clone();
            match cfg
                .add_account(rclone::system_remote_to_account(&rem))
                .and_then(|_| cfg.save(&self.paths))
                .and_then(|_| rclone::write_rclone_config(&self.paths, cfg))
            {
                Ok(()) => {
                    let _ = ipc::send_request(&self.paths, &IpcRequest::ReloadConfig);
                    self.set_toast(false, format!("Added '{name}' to your encrypted pool!"));
                    self.refresh_quota_async();
                }
                Err(e) => self.set_toast(true, format!("Could not add '{name}': {e}")),
            }
        }
    }

    pub(super) fn submit_add_account(&mut self) {
        let Some(cfg) = &mut self.config else {
            return;
        };
        let name = self.new_name.trim().to_string();
        if let Err(e) = config::validate_account_name(&name) {
            self.set_toast(true, e.to_string());
            return;
        }

        let account_res: Result<CloudAccount> = match self.new_kind {
            NewAccountKind::Mega => {
                if self.new_mega_user.trim().is_empty() || self.new_mega_pass.is_empty() {
                    Err(anyhow::anyhow!("MEGA email and password are required"))
                } else {
                    rclone::obscure_password(Some(&self.paths), &self.new_mega_pass).map(|pass| {
                        let mut options = BTreeMap::new();
                        options.insert("user".to_string(), self.new_mega_user.trim().to_string());
                        options.insert("pass".to_string(), pass);
                        if !self.new_mega_2fa.trim().is_empty() {
                            options.insert("2fa".to_string(), self.new_mega_2fa.trim().to_string());
                        }
                        CloudAccount {
                            name: name.clone(),
                            provider: AccountProvider::Mega,
                            enabled: true,
                            remote_subdir: self.new_subdir.trim().to_string(),
                            options,
                        }
                    })
                }
            }
            NewAccountKind::OAuth => Err(anyhow::anyhow!("Use 'Authorize in Browser' for OAuth providers")),
            NewAccountKind::Local => {
                let raw = self.new_local_path.trim();
                if raw.is_empty() {
                    Err(anyhow::anyhow!("Storage folder path is required"))
                } else {
                    let p = PathBuf::from(raw);
                    std::fs::create_dir_all(&p)
                        .map_err(|e| anyhow::anyhow!("cannot create dir: {e}"))
                        .map(|_| {
                            let abs = std::fs::canonicalize(&p).unwrap_or(p);
                            CloudAccount {
                                name: name.clone(),
                                provider: AccountProvider::Local,
                                enabled: true,
                                remote_subdir: abs.to_string_lossy().to_string(),
                                options: BTreeMap::new(),
                            }
                        })
                }
            }
            NewAccountKind::Custom => {
                let rtype = self.new_custom_type.trim().to_string();
                if rtype.is_empty() {
                    Err(anyhow::anyhow!("Cloud service type is required"))
                } else {
                    let mut options = BTreeMap::new();
                    let mut err = None;
                    for line in self.new_custom_opts.lines() {
                        let t = line.trim();
                        if t.is_empty() || t.starts_with('#') {
                            continue;
                        }
                        if let Some((k, v)) = t.split_once('=') {
                            let key = k.trim();
                            let val = v.trim();
                            if let Some(real_key) = key.strip_suffix("_plain") {
                                match rclone::obscure_password(Some(&self.paths), val) {
                                    Ok(obs) => {
                                        options.insert(real_key.to_string(), obs);
                                    }
                                    Err(e) => err = Some(e),
                                }
                            } else {
                                options.insert(key.to_string(), val.to_string());
                            }
                        }
                    }
                    if let Some(e) = err {
                        Err(e)
                    } else {
                        Ok(CloudAccount {
                            name: name.clone(),
                            provider: AccountProvider::Generic(rtype),
                            enabled: true,
                            remote_subdir: self.new_subdir.trim().to_string(),
                            options,
                        })
                    }
                }
            }
        };

        match account_res {
            Ok(acc) => {
                if let Err(e) = cfg.add_account(acc) {
                    self.set_toast(true, e.to_string());
                    return;
                }
                if let Err(e) = cfg
                    .save(&self.paths)
                    .and_then(|_| rclone::write_rclone_config(&self.paths, cfg))
                {
                    self.set_toast(true, format!("Save failed: {e}"));
                    return;
                }
                let _ = ipc::send_request(&self.paths, &IpcRequest::ReloadConfig);
                self.new_name.clear();
                self.new_mega_user.clear();
                self.new_mega_pass.clear();
                self.new_mega_2fa.clear();
                self.new_local_path.clear();
                self.set_toast(false, format!("Added '{name}' to encrypted pool!"));
                self.refresh_quota_async();
                self.publish_pool_snapshot_bg();
            }
            Err(e) => self.set_toast(true, e.to_string()),
        }
    }

    fn publish_pool_snapshot_bg(&self) {
        if let Some(cfg) = self.config.clone() {
            let paths = self.paths.clone();
            thread::spawn(move || {
                let _ = crate::devices::publish_pool_config_to_cloud(&paths, &cfg);
            });
        }
    }

    pub(super) fn show_raw_account_browser_modal(&mut self, ctx: &egui::Context) {
        let Some(acc_name) = self.files.raw_browser_account.clone() else {
            return;
        };
        let vault_subdir = self
            .config
            .as_ref()
            .and_then(|c| c.accounts.iter().find(|a| a.name == acc_name))
            .map(|a| a.remote_subdir.trim_matches('/').to_string())
            .unwrap_or_default();

        let mut close = false;
        let mut nav_to: Option<String> = None;
        let mut import_req: Option<(String, bool)> = None;
        let mut pull_all_now = false;

        egui::Window::new(format!("Browse Raw Account — {acc_name}"))
            .collapsible(false)
            .resizable(true)
            .anchor(egui::Align2::CENTER_CENTER, Vec2::ZERO)
            .default_size(Vec2::new(620.0, 440.0))
            .show(ctx, |ui| {
                ui.horizontal_wrapped(|ui| {
                    if !self.files.raw_browser_rel_dir.is_empty() {
                        let parent_rel = self
                            .files.raw_browser_rel_dir
                            .trim_matches('/')
                            .rsplit_once('/')
                            .map(|(p, _)| p.to_string())
                            .unwrap_or_default();
                        let (up_r, up_resp) =
                            ui.allocate_exact_size(Vec2::new(54.0, 24.0), egui::Sense::click());
                        ui.painter().rect_filled(
                            up_r,
                            CornerRadius::same(7),
                            if up_resp.hovered() { pal().hover_btn } else { pal().bg_btn_sec },
                        );
                        ui.painter().rect_stroke(
                            up_r,
                            CornerRadius::same(7),
                            Stroke::new(1.0, if up_resp.hovered() { pal().accent } else { pal().border }),
                            StrokeKind::Inside,
                        );
                        ui.scope_builder(egui::UiBuilder::new().max_rect(up_r.shrink2(Vec2::new(6.0, 0.0))), |ui| {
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
                            nav_to = Some(parent_rel);
                        }
                    }
                    if ui
                        .add(egui::Button::new(RichText::new(format!("{acc_name}:")).color(pal().accent).strong()).frame(false))
                        .on_hover_cursor(egui::CursorIcon::PointingHand)
                        .clicked()
                    {
                        nav_to = Some(String::new());
                    }
                    let cur = self.files.raw_browser_rel_dir.clone();
                    let mut accum = String::new();
                    for part in cur.split('/').filter(|s| !s.is_empty()) {
                        if !accum.is_empty() {
                            accum.push('/');
                        }
                        accum.push_str(part);
                        let target = accum.clone();
                        ui.label(RichText::new("/").color(pal().text_muted));
                        if ui
                            .add(egui::Button::new(RichText::new(part).color(pal().text_primary)).frame(false))
                            .clicked()
                        {
                            nav_to = Some(target);
                        }
                    }
                    ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                        if secondary_button(ui, "Close").clicked() {
                            close = true;
                        }
                        if !self.files.raw_browser_loading && secondary_button(ui, "Refresh").clicked() {
                            nav_to = Some(self.files.raw_browser_rel_dir.clone());
                        }
                        let raw_is_crypt_btn = rclone::find_crypt_remote_wrapping_account(
                            &self.system_remotes,
                            &acc_name,
                        )
                        .is_some()
                            || rclone::listing_looks_like_ciphertext(&self.files.raw_browser_entries);
                        if !self.sync_in_flight
                            && !raw_is_crypt_btn
                            && primary_button(ui, "Pull All to Local").clicked()
                        {
                            pull_all_now = true;
                        }
                    });
                });
                let raw_is_crypt = rclone::find_crypt_remote_wrapping_account(
                    &self.system_remotes,
                    &acc_name,
                )
                .is_some()
                    || rclone::listing_looks_like_ciphertext(&self.files.raw_browser_entries);
                if raw_is_crypt {
                    ui.label(
                        RichText::new("This account stores encrypted (unreadable) vault files. Don't import them raw — connect your encrypted vault and use Dashboard → Download from Cloud to download normal readable files.")
                            .size(TYPE_CAPTION)
                            .color(pal().amber),
                    );
                } else {
                    ui.label(
                        RichText::new("Import any plain (unencrypted) files into your CryptBox vault to encrypt and sync them across devices.")
                            .size(TYPE_CAPTION)
                            .color(pal().text_muted),
                    );
                }
                ui.separator();

                if self.files.raw_browser_loading {
                    ui.horizontal(|ui| {
                        ui.spinner();
                        ui.label(RichText::new("Loading remote directory...").color(pal().text_muted));
                    });
                } else if let Some(err) = &self.files.raw_browser_error {
                    ui.label(RichText::new(err).color(pal().red).size(TYPE_SM));
                } else if self.files.raw_browser_entries.is_empty() {
                    ui.label(RichText::new("This remote folder is empty.").color(pal().text_muted));
                } else {
                    let entries = self.files.raw_browser_entries.clone();
                    egui::ScrollArea::vertical().max_height(330.0).show(ui, |ui| {
                        for (i, ent) in entries.iter().enumerate() {
                            if i > 0 {
                                ui.separator();
                            }
                            let is_vault_dir = ent.is_dir
                                && !vault_subdir.is_empty()
                                && ent.rel_path.trim_matches('/') == vault_subdir;
                            ui.horizontal_wrapped(|ui| {
                                if ent.is_dir {
                                    paint_folder_icon(ui, 18.0, pal().accent, true);
                                } else {
                                    paint_rich_file_icon(ui, &ent.name, 18.0);
                                    paint_file_type_badge(ui, &ent.name);
                                }
                                if ent.is_dir {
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
                                        nav_to = Some(ent.rel_path.clone());
                                    }
                                } else {
                                    ui.label(RichText::new(&ent.name).color(pal().text_primary));
                                }
                                if is_vault_dir {
                                    pill_badge(ui, "Encrypted Vault Folder", pal().emerald, false);
                                }
                                ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                                    if !is_vault_dir
                                        && secondary_button(ui, "Import into Vault").clicked()
                                    {
                                        import_req = Some((ent.rel_path.clone(), ent.is_dir));
                                    }
                                    if !ent.is_dir {
                                        ui.label(
                                            RichText::new(rclone::format_bytes(ent.size_bytes))
                                                .size(TYPE_CAPTION)
                                                .color(pal().text_muted),
                                        );
                                    }
                                });
                            });
                        }
                    });
                }
            });

        if pull_all_now {
            self.trigger_pull_plain_account(acc_name, true);
            self.files.raw_browser_account = None;
            self.files.raw_browser_entries.clear();
            self.files.raw_browser_error = None;
            return;
        }
        if let Some(target) = nav_to {
            self.request_raw_account_dir(&acc_name, &target);
        }
        if let Some((rel, is_dir)) = import_req {
            self.request_raw_account_import(acc_name, rel, is_dir);
        }
        if close {
            self.files.raw_browser_account = None;
            self.files.raw_browser_entries.clear();
            self.files.raw_browser_error = None;
        }
    }

}
