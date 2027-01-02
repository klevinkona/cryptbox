use super::theme::*;
use super::widgets::*;
use super::*;

impl CryptBoxApp {
    pub(super) fn show_multi_device(&mut self, ui: &mut egui::Ui) {
        ui.label(bold_text(
            "Devices, Recovery & Sharing",
            TYPE_H1,
            pal().text_primary,
        ));
        ui.label(
            RichText::new("Connect your other devices, back up recovery keys, or share encrypted files.")
                .color(pal().text_muted),
        );
        ui.add_space(12.0);

        // Easy 10-Second LAN / QR Pairing Card (v0.3.0)
        full_card(ui, |ui| {
            ui.horizontal_wrapped(|ui| {
                ui.label(bold_text("Easy 10-Second Device Pairing (LAN / QR)", TYPE_H2, pal().text_primary));
                pill_badge(ui, "Single-Use • ML-KEM-1024 + X25519 (PQ)", pal().accent, false);
            });
            ui.label(
                RichText::new("Scan the QR code from CryptBox Android or enter the 6-digit code on another PC — no USB or file copy needed.")
                    .color(pal().text_muted)
                    .size(TYPE_SM),
            );
            ui.add_space(10.0);

            if let Some(handle) = self.pairing_server.as_ref() {
                let (info, redeemed, expired, failed) = (
                    handle.info.clone(),
                    handle.is_redeemed(),
                    handle.is_expired(),
                    handle.failed_attempts(),
                );
                let secs_left = (info.expires_at - Utc::now()).num_seconds().max(0);
                let mut copied_uri = false;
                let mut stop_server = false;

                ui.horizontal_wrapped(|ui| {
                    if let Some((sz, mods)) = &self.pairing_qr {
                        paint_qr_code(ui, *sz, mods, 164.0);
                        ui.add_space(14.0);
                    }
                    ui.vertical(|ui| {
                        if redeemed {
                            pill_badge(ui, "Paired Successfully!", pal().emerald, true);
                        } else if failed >= 3 {
                            pill_badge(ui, "Locked Out (3 Wrong Tries)", pal().red, true);
                        } else if expired {
                            pill_badge(ui, "Session Expired", pal().amber, true);
                        } else {
                            pill_badge(ui, &format!("Listening ({secs_left}s left)"), pal().accent, true);
                        }
                        ui.add_space(8.0);
                        ui.label(RichText::new("6-Digit Code").color(pal().text_muted).size(TYPE_CAPTION));
                        ui.label(
                            RichText::new(&info.code)
                                .monospace()
                                .size(28.0)
                                .strong()
                                .color(pal().text_primary),
                        );
                        ui.add_space(4.0);
                        ui.label(
                            RichText::new(format!("Host: {}", info.addr))
                                .monospace()
                                .size(TYPE_SM)
                                .color(pal().text_muted),
                        );
                        ui.add_space(8.0);
                        ui.horizontal(|ui| {
                            if secondary_button(ui, "Copy Link").clicked() {
                                ui.ctx().copy_text(info.qr_uri.clone());
                                copied_uri = true;
                            }
                    if secondary_button(ui, "Stop").clicked() {
                        stop_server = true;
                    }
                });
            });
            });
            if copied_uri {
                self.set_toast(false, "Copied pairing link to clipboard.");
            }
            if stop_server {
                if let Some(h) = self.pairing_server.take() {
                    h.cancel();
                }
                self.pairing_qr = None;
            }
        } else {
                ui.horizontal_wrapped(|ui| {
                    if primary_button(ui, "Start Pairing Code & QR").clicked() {
                        match crate::pairing::start_pairing_server(self.paths.clone(), None, 120) {
                            Ok(handle) => {
                                self.pairing_qr =
                                    crate::pairing::render_qr_matrix(&handle.info.qr_uri).ok();
                                self.pairing_server = Some(handle);
                                self.set_toast(false, "LAN pairing session started (expires in 120s).");
                            }
                            Err(e) => self.set_toast(true, format!("Pairing server failed: {e}")),
                        }
                    }
                    ui.add(
                        egui::TextEdit::singleline(&mut self.cloud_backup_pass)
                            .password(true)
                            .hint_text("Backup passphrase")
                            .desired_width(210.0),
                    );
                    if secondary_button(ui, "Backup Profile to Cloud").clicked()
                        && let Some(cfg) = self.config.clone()
                    {
                        match crate::pairing::push_cloud_profile(
                            &self.paths,
                            &cfg,
                            &self.cloud_backup_pass,
                        ) {
                            Ok(dest) => {
                                self.cloud_backup_pass.clear();
                                self.set_toast(false, format!("Backed up encrypted profile to {dest}"));
                            }
                            Err(e) => self.set_toast(true, format!("Cloud backup failed: {e}")),
                        }
                    }
                });
            }
        });

        ui.add_space(14.0);

        // Connected Devices Registry & Key Rotation (#33)
        if self.config.is_some() {
            let local_id = crate::devices::local_device_id(&self.paths).unwrap_or_default();
            let reg = crate::devices::DeviceRegistry::load(&self.paths);
            let mut toggle_revoke: Option<(String, bool)> = None;
            let mut remove_dev: Option<String> = None;
            let mut do_rotate_keys = false;

            full_card(ui, |ui| {
                ui.horizontal_wrapped(|ui| {
                    ui.label(bold_text(
                        "Connected Devices & Key Rotation",
                        TYPE_H2,
                        pal().text_primary,
                    ));
                    pill_badge(
                        ui,
                        &plural(reg.devices.len(), "Device", "Devices"),
                        pal().accent,
                        false,
                    );
                    ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                        if self.confirm_rotate_keys {
                            if secondary_button(ui, "Cancel").clicked() {
                                self.confirm_rotate_keys = false;
                            }
                            if danger_button(ui, "Confirm Key Rotation").clicked() {
                                do_rotate_keys = true;
                                self.confirm_rotate_keys = false;
                            }
                        } else if secondary_button(ui, "Rotate Vault Keys").clicked() {
                            self.confirm_rotate_keys = true;
                        }
                    });
                });
                ui.label(
                    RichText::new(
                        "Synced inside your encrypted vault (.cryptbox_devices.json). Revoke a lost device to block future syncs, then rotate vault keys.",
                    )
                    .color(pal().text_muted)
                    .size(TYPE_SM),
                );
                ui.add_space(SPACE_SM);

                if reg.devices.is_empty() {
                    ui.label(
                        RichText::new("No devices recorded yet — run a sync to register this device.")
                            .color(pal().text_muted)
                            .size(TYPE_SM),
                    );
                } else {
                    for (i, dev) in reg.devices.iter().enumerate() {
                        if i > 0 {
                            ui.separator();
                        }
                        let is_self = !local_id.is_empty() && dev.device_id == local_id;
                        ui.horizontal_wrapped(|ui| {
                            ui.label(
                                RichText::new(&dev.hostname)
                                    .color(pal().text_primary)
                                    .strong(),
                            );
                            pill_badge(ui, &dev.os, pal().text_muted, false);
                            if is_self {
                                pill_badge(ui, "This Device", pal().emerald, false);
                            }
                            if dev.revoked {
                                pill_badge(ui, "Revoked", pal().red, true);
                            }
                            ui.label(
                                RichText::new(format!(
                                    "v{}  •  Last synced {}",
                                    dev.app_version,
                                    relative_time(dev.last_sync_at)
                                ))
                                .color(pal().text_muted)
                                .size(TYPE_CAPTION),
                            );
                            ui.with_layout(
                                egui::Layout::right_to_left(egui::Align::Center),
                                |ui| {
                                    if !is_self && danger_button(ui, "Remove").clicked() {
                                        remove_dev = Some(dev.device_id.clone());
                                    }
                                    if dev.revoked {
                                        if secondary_button(ui, "Restore").clicked() {
                                            toggle_revoke = Some((dev.device_id.clone(), false));
                                        }
                                    } else if !is_self && secondary_button(ui, "Revoke").clicked() {
                                        toggle_revoke = Some((dev.device_id.clone(), true));
                                    }
                                },
                            );
                        });
                    }
                }
            });
            ui.add_space(14.0);

            if let Some((dev_id, revoked)) = toggle_revoke {
                match crate::devices::DeviceRegistry::set_device_revoked(&self.paths, &dev_id, revoked) {
                    Ok(true) => self.set_toast(
                        false,
                        if revoked {
                            "Device revoked — rotate vault keys to re-encrypt cloud data."
                        } else {
                            "Device restored."
                        },
                    ),
                    Ok(false) => self.set_toast(true, "Device not found in registry."),
                    Err(e) => self.set_toast(true, format!("Registry update failed: {e}")),
                }
            }
            if let Some(dev_id) = remove_dev {
                match crate::devices::DeviceRegistry::remove_device(&self.paths, &dev_id) {
                    Ok(true) => self.set_toast(false, "Removed device from registry."),
                    Ok(false) => self.set_toast(true, "Device not found in registry."),
                    Err(e) => self.set_toast(true, format!("Remove failed: {e}")),
                }
            }
            if do_rotate_keys
                && let Some(cur_cfg) = self.config.as_mut()
            {
                match crate::devices::rotate_vault_keys(&self.paths, cur_cfg, None, None) {
                    Ok((new_pw, new_salt)) => {
                        self.revealed_recovery = Some((new_pw, new_salt));
                        let _ = ipc::send_request(&self.paths, &IpcRequest::ReloadConfig);
                        self.set_toast(
                            false,
                            "Rotated vault encryption keys — save your new Recovery Kit below!",
                        );
                    }
                    Err(e) => self.set_toast(true, format!("Key rotation failed: {e}")),
                }
            }
        }

        // Recovery Kit card
        full_card(ui, |ui| {
            ui.horizontal(|ui| {
                ui.label(bold_text("Vault Recovery Kit", TYPE_H2, pal().text_primary));
                pill_badge(ui, "XSalsa20/Poly1305 + AES-256-EME", pal().accent, false);
            });
            ui.label(
                RichText::new("Your local vault keys and config are encrypted with your OS Keyring (or a protected local keyfile) when encryption is enabled in Settings.")
                    .color(pal().text_muted)
                    .size(TYPE_SM),
            );
            ui.add_space(8.0);

            if let Some((pw, salt)) = self.revealed_recovery.clone()
                && let Some(cfg) = self.config.clone()
            {
                let mut pw_disp = pw.clone();
                let mut salt_disp = salt.clone();
                egui::Grid::new("reveal_kit_grid")
                    .num_columns(2)
                    .spacing([12.0, 6.0])
                    .show(ui, |ui| {
                        ui.label(RichText::new("Vault Password").color(pal().text_muted));
                        ui.add(
                            egui::TextEdit::singleline(&mut pw_disp)
                                .font(egui::TextStyle::Monospace)
                                .desired_width(380.0),
                        );
                        ui.end_row();
                        ui.label(RichText::new("Vault Salt").color(pal().text_muted));
                        ui.add(
                            egui::TextEdit::singleline(&mut salt_disp)
                                .font(egui::TextStyle::Monospace)
                                .desired_width(380.0),
                        );
                        ui.end_row();
                    });
                ui.add_space(8.0);
                let kit = format_recovery_kit(&cfg, &pw, &salt);
                ui.horizontal(|ui| {
                    if primary_button(ui, "Copy Kit").clicked() {
                        ui.ctx().copy_text(kit.clone());
                        self.clipboard_clear_at = Some(Instant::now() + Duration::from_secs(60));
                        self.set_toast(false, "Copied Recovery Kit (clipboard auto-clears in 60s).");
                    }
                    if secondary_button(ui, "Save .txt...").clicked()
                        && let Some(out) = file_dialog::save_recovery_file("cryptbox-recovery-kit.txt")
                    {
                        match std::fs::write(&out, &kit) {
                            Ok(()) => {
                                crate::set_private_permissions(&out, 0o600);
                                self.set_toast(false, format!("Saved Recovery Kit to {}", out.display()));
                            }
                            Err(e) => self.set_toast(true, format!("Save failed: {e}")),
                        }
                    }
                    if secondary_button(ui, "Hide Keys").clicked() {
                        self.revealed_recovery = None;
                    }
                });
            } else if secondary_button(ui, "Reveal Vault Password & Salt").clicked()
                && let Some(cfg) = &self.config
            {
                match (
                    rclone::reveal_password(Some(&self.paths), &cfg.crypt_password_obscured),
                    rclone::reveal_password(Some(&self.paths), &cfg.crypt_salt_obscured),
                ) {
                    (Ok(pw), Ok(salt)) => self.revealed_recovery = Some((pw, salt)),
                    (Err(e), _) | (_, Err(e)) => {
                        self.set_toast(true, format!("Could not reveal keys: {e}"));
                    }
                }
            }
        });

        ui.add_space(14.0);

        full_card(ui, |ui| {
            ui.horizontal(|ui| {
                ui.label(bold_text("Export Profile Bundle", TYPE_H2, pal().text_primary));
                pill_badge(ui, "Argon2id + AES-256-GCM", pal().emerald, false);
            });
            ui.add_space(10.0);
            egui::Grid::new("export_grid")
                .num_columns(2)
                .spacing([12.0, 10.0])
                .show(ui, |ui| {
                    ui.label(RichText::new("Output File").color(pal().text_muted));
                    ui.horizontal(|ui| {
                        ui.add(egui::TextEdit::singleline(&mut self.export_path).desired_width(320.0));
                        if secondary_button(ui, "Browse...").clicked()
                            && let Some(p) = file_dialog::save_bundle_file("cryptbox-profile.cryptbox")
                        {
                            self.export_path = p.to_string_lossy().to_string();
                        }
                    });
                    ui.end_row();

                    ui.label(RichText::new("Passphrase").color(pal().text_muted));
                    ui.add(
                        egui::TextEdit::singleline(&mut self.export_passphrase)
                            .password(true)
                            .hint_text("Minimum 8 characters")
                            .desired_width(320.0),
                    );
                    ui.end_row();
                });
            ui.add_space(SPACE_SM + SPACE_XS);
            ui.horizontal_wrapped(|ui| {
                if secondary_button(ui, "Export Encrypted Bundle").clicked() {
                    match bundle::export_bundle(
                        &self.paths,
                        &self.export_passphrase,
                        &PathBuf::from(self.export_path.trim()),
                    ) {
                        Ok(()) => {
                            self.export_passphrase.clear();
                            self.set_toast(false, format!("Exported encrypted bundle to {}", self.export_path));
                        }
                        Err(e) => self.set_toast(true, format!("Export failed: {e}")),
                    }
                }
                if primary_button(ui, "Share Over HTTP LAN (QR)").clicked() {
                    match bundle::start_http_bundle_server(
                        self.paths.clone(),
                        &self.export_passphrase,
                        None,
                        120,
                    ) {
                        Ok(handle) => {
                            self.http_bundle_qr =
                                crate::pairing::render_qr_matrix(&handle.info.url).ok();
                            self.http_bundle_server = Some(handle);
                            self.export_passphrase.clear();
                            self.set_toast(
                                false,
                                "Serving encrypted .cryptbox over HTTP LAN (120s). Scan the QR on your phone.",
                            );
                        }
                        Err(e) => self.set_toast(true, format!("HTTP LAN share failed: {e}")),
                    }
                }
            });
            if let Some(handle) = self.http_bundle_server.as_ref() {
                let (info, expired, downloads) = (
                    handle.info.clone(),
                    handle.is_expired(),
                    handle.downloads(),
                );
                let secs_left = (info.expires_at - Utc::now()).num_seconds().max(0);
                if !expired {
                    ui.ctx().request_repaint_after(std::time::Duration::from_secs(1));
                }
                let mut copied_url = false;
                let mut stop_http = false;
                ui.add_space(12.0);
                ui.horizontal_wrapped(|ui| {
                    if let Some((sz, mods)) = &self.http_bundle_qr {
                        paint_qr_code(ui, *sz, mods, 152.0);
                        ui.add_space(14.0);
                    }
                    ui.vertical(|ui| {
                        ui.horizontal_wrapped(|ui| {
                            if expired {
                                pill_badge(ui, "Session Expired", pal().amber, true);
                            } else {
                                pill_badge(ui, &format!("Listening ({secs_left}s left)"), pal().accent, true);
                            }
                            if downloads > 0 {
                                pill_badge(ui, &format!("Downloaded {downloads}×"), pal().emerald, true);
                            }
                        });
                        ui.add_space(6.0);
                        ui.label(
                            RichText::new("Scan this QR in CryptBox Android (or paste URL). You will enter your bundle passphrase on the phone.")
                                .color(pal().text_muted)
                                .size(TYPE_SM),
                        );
                        ui.add_space(4.0);
                        ui.label(
                            RichText::new(&info.url)
                                .monospace()
                                .size(TYPE_CAPTION)
                                .color(pal().text_primary),
                        );
                        ui.add_space(8.0);
                        ui.horizontal(|ui| {
                            if secondary_button(ui, "Copy URL").clicked() {
                                ui.ctx().copy_text(info.url.clone());
                                copied_url = true;
                            }
                            if secondary_button(ui, "Stop").clicked() {
                                stop_http = true;
                            }
                        });
                    });
                });
                if copied_url {
                    self.set_toast(false, "Copied HTTP LAN .cryptbox URL to clipboard.");
                }
                if stop_http {
                    if let Some(h) = self.http_bundle_server.take() {
                        h.cancel();
                    }
                    self.http_bundle_qr = None;
                }
            }
        });

        ui.add_space(14.0);

        full_card(ui, |ui| {
            ui.label(bold_text("Import Profile Bundle", TYPE_H2, pal().text_primary));
            ui.add_space(10.0);
            egui::Grid::new("import_grid")
                .num_columns(2)
                .spacing([12.0, 10.0])
                .show(ui, |ui| {
                    ui.label(RichText::new("Bundle File / HTTP URL").color(pal().text_muted));
                    ui.horizontal(|ui| {
                        ui.add(
                            egui::TextEdit::singleline(&mut self.import_file)
                                .hint_text("Path to .cryptbox or http://LAN-IP:PORT/.../vault.cryptbox")
                                .desired_width(320.0),
                        );
                        if secondary_button(ui, "Browse...").clicked()
                            && let Some(p) = file_dialog::pick_bundle_file()
                        {
                            self.import_file = p.to_string_lossy().to_string();
                        }
                    });
                    ui.end_row();

                    ui.label(RichText::new("Passphrase").color(pal().text_muted));
                    ui.add(
                        egui::TextEdit::singleline(&mut self.import_passphrase)
                            .password(true)
                            .desired_width(320.0),
                    );
                    ui.end_row();

                    ui.label(RichText::new("Local Sync Folder").color(pal().text_muted));
                    ui.horizontal(|ui| {
                        ui.add(
                            egui::TextEdit::singleline(&mut self.import_dir_override)
                                .desired_width(320.0),
                        );
                        if secondary_button(ui, "Browse...").clicked()
                            && let Some(p) = file_dialog::pick_folder("Select Local Sync Folder")
                        {
                            self.import_dir_override = p.to_string_lossy().to_string();
                        }
                    });
                    ui.end_row();
                });
            ui.add_space(12.0);
            if secondary_button(ui, "Import Bundle").clicked() {
                let ov = if self.import_dir_override.trim().is_empty() {
                    None
                } else {
                    Some(PathBuf::from(self.import_dir_override.trim()))
                };
                let src_trim = self.import_file.trim();
                let src_lower = src_trim.to_ascii_lowercase();
                let res = if src_lower.starts_with("http://") || src_lower.starts_with("cryptbox://bundle?") {
                    bundle::import_bundle_from_http_lan(
                        src_trim,
                        &self.import_passphrase,
                        &self.paths,
                        ov,
                    )
                } else {
                    bundle::import_bundle(
                        &PathBuf::from(src_trim),
                        &self.import_passphrase,
                        &self.paths,
                        ov,
                    )
                };
                match res {
                    Ok(cfg) => {
                        self.config = Some(cfg);
                        self.revealed_recovery = None;
                        self.sync_settings_from_config();
                        let _ = ipc::send_request(&self.paths, &IpcRequest::ReloadConfig);
                        self.import_passphrase.clear();
                        self.refresh_quota_async();
                        self.set_toast(false, "Imported bundle successfully!");
                    }
                    Err(e) => self.set_toast(true, format!("Import failed: {e}")),
                }
            }
        });

        ui.add_space(SPACE_MD);

        // 1-to-1 Post-Quantum Encrypted File Sharing (.cbshare v2/v3 & Web Share)
        full_card(ui, |ui| {
            ui.horizontal_wrapped(|ui| {
                ui.label(bold_text("Encrypted 1-to-1 File & Folder Sharing (.cbshare)", TYPE_H2, pal().text_primary));
                pill_badge(ui, "ML-KEM-1024 + Dual-Cipher (XChaCha20 + AES-256-GCM)", pal().emerald, false);
            });
            ui.label(
                RichText::new("Send password-protected Dual-Cipher shares (128 MiB Argon2id) or zero-password Post-Quantum public-key shares (`cbpq1:...`).")
                    .color(pal().text_muted)
                    .size(TYPE_SM),
            );
            ui.add_space(SPACE_XS);
            if let Ok(pq_id) = crate::share::get_or_create_pq_share_identity(&self.paths) {
                full_mini_card(ui, |ui| {
                    ui.horizontal_wrapped(|ui| {
                        ui.label(
                            RichText::new(format!("Your Quantum-Safe Share Fingerprint: {}", pq_id.fingerprint_hex))
                                .monospace()
                                .size(TYPE_CAPTION)
                                .strong()
                                .color(pal().accent),
                        );
                        if secondary_button(ui, "Copy My Quantum-Safe Share Key").clicked() {
                            ui.ctx().copy_text(pq_id.public_key);
                            self.set_toast(false, "Copied your ML-KEM-1024 public share key.");
                        }
                    });
                });
                ui.add_space(SPACE_XS);
            }
            ui.add_space(SPACE_SM);
            egui::Grid::new("share_create_grid")
                .num_columns(2)
                .spacing([12.0, 8.0])
                .show(ui, |ui| {
                    ui.label(RichText::new("File or Folder").color(pal().text_muted));
                    ui.horizontal_wrapped(|ui| {
                        ui.add(egui::TextEdit::singleline(&mut self.share.src_file).desired_width(260.0));
                        if secondary_button(ui, "File...").clicked()
                            && let Some(p) = file_dialog::pick_any_file("Select File to Encrypt & Share")
                        {
                            self.share.src_file = p.to_string_lossy().to_string();
                        }
                        if secondary_button(ui, "Folder...").clicked()
                            && let Some(p) = file_dialog::pick_folder("Select Folder to Bundle & Share")
                        {
                            self.share.src_file = p.to_string_lossy().to_string();
                        }
                    });
                    ui.end_row();

                    ui.label(RichText::new("Share Passphrase").color(pal().text_muted));
                    ui.add(
                        egui::TextEdit::singleline(&mut self.share.passphrase)
                            .password(true)
                            .hint_text("Minimum 8 chars (unused for PQ pubkey share)")
                            .desired_width(280.0),
                    );
                    ui.end_row();

                    ui.label(RichText::new("Recipient Share Key").color(pal().text_muted));
                    ui.add(
                        egui::TextEdit::singleline(&mut self.share.recipient_pq_key)
                            .hint_text("Optional cbpq1:... for zero-password ML-KEM-1024 share")
                            .desired_width(340.0),
                    );
                    ui.end_row();

                    ui.label(RichText::new("Expires (hours)").color(pal().text_muted));
                    ui.horizontal(|ui| {
                        ui.add(egui::DragValue::new(&mut self.share.expires_hours).range(0..=8760));
                        ui.label(RichText::new("(0 = never expires)").color(pal().text_muted).size(TYPE_CAPTION));
                    });
                    ui.end_row();

                    ui.label(RichText::new("Public Host URL").color(pal().text_muted));
                    ui.add(
                        egui::TextEdit::singleline(&mut self.share.web_share_base_url)
                            .hint_text("Optional: https://share.example.com/files (blank = local file:// link)")
                            .desired_width(340.0),
                    );
                    ui.end_row();

                    ui.label(RichText::new("Upload & Get Link").color(pal().text_muted));
                    let sel_lbl = if self.share.web_share_upload_account.is_empty() {
                        "Local HTML file only".to_string()
                    } else {
                        format!("Upload to '{}' & create link", self.share.web_share_upload_account)
                    };
                    egui::ComboBox::from_id_salt("web_share_upload_acc")
                        .selected_text(sel_lbl)
                        .width(280.0)
                        .show_ui(ui, |ui| {
                            ui.selectable_value(
                                &mut self.share.web_share_upload_account,
                                String::new(),
                                "Local HTML file only",
                            );
                            if let Some(cfg) = &self.config {
                                for acc in cfg.enabled_accounts() {
                                    ui.selectable_value(
                                        &mut self.share.web_share_upload_account,
                                        acc.name.clone(),
                                        format!("{} ({})", acc.name, acc.provider.display_name()),
                                    );
                                }
                            }
                        });
                    ui.end_row();
                });
            ui.add_space(SPACE_SM);
            ui.horizontal_wrapped(|ui| {
                if !self.share.recipient_pq_key.trim().is_empty()
                    && primary_button(ui, "Share with Recipient's Key (No Password)...").clicked()
                {
                    let src = PathBuf::from(self.share.src_file.trim());
                    let default_out = format!(
                        "{}.pq.cbshare",
                        src.file_name()
                            .and_then(|n| n.to_str())
                            .unwrap_or("shared-file")
                    );
                    if let Some(out) = file_dialog::save_share_file(&default_out) {
                        let exp = if self.share.expires_hours == 0 {
                            None
                        } else {
                            Some(self.share.expires_hours)
                        };
                        match crate::share::create_pq_share(
                            &src,
                            &out,
                            &self.share.recipient_pq_key,
                            exp,
                        ) {
                            Ok(sz) => self.set_toast(
                                false,
                                format!(
                                    "Created passwordless ML-KEM-1024 share ({}) at {}",
                                    rclone::format_bytes(sz),
                                    out.display()
                                ),
                            ),
                            Err(e) => self.set_toast(true, format!("PQ share error: {e}")),
                        }
                    }
                }
                if secondary_button(ui, "Create Encrypted .cbshare...").clicked() {
                    let src = PathBuf::from(self.share.src_file.trim());
                    let default_out = format!(
                        "{}.cbshare",
                        src.file_name()
                            .and_then(|n| n.to_str())
                            .unwrap_or("shared-file")
                    );
                    if let Some(out) = file_dialog::save_share_file(&default_out) {
                        let exp = if self.share.expires_hours == 0 {
                            None
                        } else {
                            Some(self.share.expires_hours)
                        };
                        match crate::share::create_share(&src, &out, &self.share.passphrase, exp) {
                            Ok(sz) => {
                                self.share.passphrase.clear();
                                self.set_toast(
                                    false,
                                    format!(
                                        "Created encrypted share ({}) at {}",
                                        rclone::format_bytes(sz),
                                        out.display()
                                    ),
                                );
                            }
                            Err(e) => self.set_toast(true, format!("Share error: {e}")),
                        }
                    }
                }
                if primary_button(ui, "Create Private Web Link...").clicked() {
                    let src = PathBuf::from(self.share.src_file.trim());
                    let default_out = format!(
                        "{}.cbshare.html",
                        src.file_name()
                            .and_then(|n| n.to_str())
                            .unwrap_or("shared-file")
                    );
                    if let Some(out) = file_dialog::save_web_share_file(&default_out) {
                        let exp = if self.share.expires_hours == 0 {
                            None
                        } else {
                            Some(self.share.expires_hours)
                        };
                        let base = if self.share.web_share_base_url.trim().is_empty() {
                            None
                        } else {
                            Some(self.share.web_share_base_url.trim())
                        };
                        let extra_pw = if self.share.passphrase.trim().is_empty() {
                            None
                        } else {
                            Some(self.share.passphrase.as_str())
                        };
                        match crate::share::create_web_share(&src, &out, base, extra_pw, exp) {
                            Ok(created) => {
                                self.share.passphrase.clear();
                                let final_link = if !self.share.web_share_upload_account.is_empty()
                                    && let Some(cfg) = &self.config
                                {
                                    match crate::share::publish_web_share_to_account(
                                        &self.paths,
                                        cfg,
                                        &self.share.web_share_upload_account,
                                        &created.html_path,
                                        &created.fragment_key,
                                    ) {
                                        Ok(u) => u,
                                        Err(e) => {
                                            self.set_toast(true, format!("Cloud publish failed (local link kept): {e}"));
                                            created.share_url
                                        }
                                    }
                                } else {
                                    created.share_url
                                };
                                self.share.last_web_share_url = final_link;
                                self.set_toast(
                                    false,
                                    format!(
                                        "Created zero-knowledge web share ({}) — copy the #fragment link below.",
                                        rclone::format_bytes(created.size_bytes)
                                    ),
                                );
                            }
                            Err(e) => self.set_toast(true, format!("Web share error: {e}")),
                        }
                    }
                }
            });
            if !self.share.last_web_share_url.is_empty() {
                ui.add_space(SPACE_SM);
                full_mini_card(ui, |ui| {
                    ui.label(
                        RichText::new("Private Share Link (decryption key stays in the link — never sent to the server)")
                            .size(TYPE_CAPTION)
                            .strong()
                            .color(pal().emerald),
                    );
                    ui.add_space(SPACE_XS);
                    ui.horizontal(|ui| {
                        let mut url_disp = self.share.last_web_share_url.clone();
                        ui.add(
                            egui::TextEdit::singleline(&mut url_disp)
                                .font(egui::TextStyle::Monospace)
                                .desired_width(380.0),
                        );
                        if secondary_button(ui, "Copy Secret Link").clicked() {
                            ui.ctx().copy_text(self.share.last_web_share_url.clone());
                            self.clipboard_clear_at = Some(Instant::now() + Duration::from_secs(60));
                            self.set_toast(false, "Copied secret share link (clipboard auto-clears in 60s).");
                        }
                    });
                });
            }

            ui.add_space(SPACE_SM);
            ui.separator();
            ui.add_space(SPACE_SM);
            ui.label(RichText::new("Open a Received .cbshare File").size(TYPE_BODY).strong());
            ui.add_space(SPACE_XS);
            egui::Grid::new("share_open_grid")
                .num_columns(2)
                .spacing([12.0, 8.0])
                .show(ui, |ui| {
                    ui.label(RichText::new(".cbshare File").color(pal().text_muted));
                    ui.horizontal(|ui| {
                        ui.add(egui::TextEdit::singleline(&mut self.share.open_file).desired_width(300.0));
                        if secondary_button(ui, "Browse...").clicked()
                            && let Some(p) = file_dialog::pick_share_file()
                        {
                            self.share.open_file = p.to_string_lossy().to_string();
                        }
                    });
                    ui.end_row();

                    ui.label(RichText::new("Extract To Folder").color(pal().text_muted));
                    ui.horizontal(|ui| {
                        ui.add(egui::TextEdit::singleline(&mut self.share.open_dir).desired_width(300.0));
                        if secondary_button(ui, "Browse...").clicked()
                            && let Some(p) = file_dialog::pick_folder("Select Destination Folder")
                        {
                            self.share.open_dir = p.to_string_lossy().to_string();
                        }
                    });
                    ui.end_row();

                    ui.label(RichText::new("Passphrase").color(pal().text_muted));
                    ui.add(
                        egui::TextEdit::singleline(&mut self.share.open_passphrase)
                            .password(true)
                            .desired_width(260.0),
                    );
                    ui.end_row();
                });
            ui.add_space(SPACE_SM);
            if secondary_button(ui, "Decrypt & Extract Share").clicked() {
                let share_p = PathBuf::from(self.share.open_file.trim());
                let out_d = PathBuf::from(self.share.open_dir.trim());
                let res = if crate::share::is_pq_share_file(&share_p) {
                    crate::share::open_pq_share(&self.paths, &share_p, &out_d)
                } else {
                    crate::share::open_share(&share_p, &out_d, &self.share.open_passphrase)
                };
                match res {
                    Ok(opened) => {
                        self.share.open_passphrase.clear();
                        self.set_toast(
                            false,
                            format!(
                                "Decrypted '{}' to {}",
                                opened.filename,
                                opened.output_path.display()
                            ),
                        );
                    }
                    Err(e) => self.set_toast(true, format!("Open share failed: {e}")),
                }
            }
        });
    }

}
