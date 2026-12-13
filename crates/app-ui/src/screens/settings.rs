//! Settings: live theme preview, persisted log level, read-only paths, privacy.

use egui::RichText;
use rustsec_configuration::{LogLevel, Theme};
use rustsec_core::OpRequest;

use crate::{SuiteApp, theme, widgets};

impl SuiteApp {
    // Layout code reads better as one linear block than as scattered helpers.
    #[allow(clippy::too_many_lines)]
    pub(crate) fn settings_screen(&mut self, ui: &mut egui::Ui) {
        let Some(mut draft) = self.settings.take() else {
            self.screen = crate::app::Screen::Launcher;
            return;
        };
        let mut back = false;
        let idle = self.pending == 0;

        egui::ScrollArea::vertical()
            .auto_shrink([false; 2])
            .show(ui, |ui| {
                if ui.button("< Back").clicked() {
                    back = true;
                }
                ui.add_space(8.0);
                ui.vertical(|ui| {
                    widgets::eyebrow(ui, "Preferences");
                    ui.heading("Settings");
                    widgets::muted(ui, "Local application behavior only.");
                });
                ui.add_space(12.0);

                widgets::card(ui, |ui| {
                    ui.label(RichText::new("Appearance").strong());
                    ui.add_space(4.0);
                    ui.horizontal(|ui| {
                        ui.label("Theme");
                        let before = draft.config.ui.theme;
                        egui::ComboBox::from_id_salt("theme")
                            .selected_text(draft.config.ui.theme.label())
                            .show_ui(ui, |ui| {
                                ui.selectable_value(
                                    &mut draft.config.ui.theme,
                                    Theme::Dark,
                                    "Dark",
                                );
                                ui.selectable_value(
                                    &mut draft.config.ui.theme,
                                    Theme::Light,
                                    "Light",
                                );
                            });
                        if draft.config.ui.theme != before {
                            ui.ctx().request_repaint();
                        }
                        widgets::muted(ui, "Applied immediately; persisted on Save.");
                    });
                });
                ui.add_space(10.0);

                widgets::card(ui, |ui| {
                    ui.label(RichText::new("Diagnostics").strong());
                    ui.add_space(4.0);
                    ui.horizontal(|ui| {
                        ui.label("Log level");
                        egui::ComboBox::from_id_salt("log_level")
                            .selected_text(draft.config.logging.level.label())
                            .show_ui(ui, |ui| {
                                for level in [
                                    LogLevel::Error,
                                    LogLevel::Warn,
                                    LogLevel::Info,
                                    LogLevel::Debug,
                                    LogLevel::Trace,
                                ] {
                                    ui.selectable_value(
                                        &mut draft.config.logging.level,
                                        level,
                                        level.label(),
                                    );
                                }
                            });
                        widgets::muted(ui, "Takes effect after restart.");
                    });
                });
                ui.add_space(10.0);

                widgets::card(ui, |ui| {
                    ui.label(RichText::new("Storage").strong());
                    ui.add_space(4.0);
                    widgets::mono_muted(
                        ui,
                        format!("config: {}", self.paths.config_file().display()),
                    );
                    widgets::mono_muted(ui, format!("data: {}", self.paths.data_dir().display()));
                    widgets::mono_muted(ui, format!("logs: {}", self.paths.logs_dir().display()));
                });
                ui.add_space(10.0);

                widgets::card(ui, |ui| {
                    ui.label(RichText::new("TLS interception").strong());
                    ui.add_space(4.0);
                    match &self.ca_info {
                        None => {
                            widgets::muted(
                                ui,
                                "No local CA generated. HTTPS traffic is tunneled opaquely and cannot be inspected.",
                            );
                            ui.add_space(6.0);
                            if widgets::primary_button(ui, "Generate CA").clicked() {
                                self.submit(OpRequest::GenerateCa { replace: false });
                            }
                        }
                        Some(info) => {
                            widgets::mono_muted(ui, format!("Fingerprint {}", info.fingerprint));
                            widgets::mono_muted(ui, format!("Created {}", info.created_at));
                            widgets::muted(
                                ui,
                                "Install this certificate into your browser or OS trust store to inspect HTTPS. Upstream certificates are always verified.",
                            );
                            ui.add_space(6.0);
                            ui.horizontal(|ui| {
                                if let Some(pem) = &self.ca_cert_pem
                                    && ui.button("Copy certificate").clicked()
                                {
                                    ui.ctx().copy_text(pem.clone());
                                }
                                if self.confirm_ca_replace {
                                    if ui.button("Confirm replace CA").clicked() {
                                        self.confirm_ca_replace = false;
                                        self.submit(OpRequest::GenerateCa { replace: true });
                                    }
                                    if ui.button("Cancel").clicked() {
                                        self.confirm_ca_replace = false;
                                    }
                                } else if ui.button("Replace CA...").clicked() {
                                    self.confirm_ca_replace = true;
                                }
                            });
                            if self.confirm_ca_replace {
                                ui.colored_label(
                                    theme::WARNING,
                                    "Replacing the CA invalidates trust in every client that installed the old certificate.",
                                );
                            }
                        }
                    }
                    ui.add_space(8.0);
                    let mut enabled = self.tls_interception_enabled;
                    let response = ui.add_enabled(
                        self.ca_info.is_some(),
                        egui::Checkbox::new(&mut enabled, "Enable TLS interception"),
                    );
                    if response.changed() {
                        self.submit(OpRequest::SetTlsInterception { enabled });
                    }
                    widgets::muted(
                        ui,
                        "Applies immediately to the running proxy. Without a CA, HTTPS stays an opaque tunnel.",
                    );
                });
                ui.add_space(10.0);

                widgets::card(ui, |ui| {
                    ui.label(RichText::new("Privacy").strong());
                    widgets::muted(
                        ui,
                        "RustSec Suite runs entirely on this machine. No telemetry, no cloud \
                         calls, and no background network traffic. The proxy listener runs \
                         only while the user starts it.",
                    );
                });

                if let Some(error) = &draft.error {
                    ui.add_space(8.0);
                    ui.colored_label(theme::ERROR, error);
                }
                ui.add_space(12.0);

                let changed = draft.config != self.config;
                ui.horizontal(|ui| {
                    let save_widget = widgets::primary_button_widget(ui, "Save settings");
                    if ui.add_enabled(idle && changed, save_widget).clicked() {
                        // The TLS flag is applied immediately via its own op and
                        // kept in self.config; never let a stale draft revert it.
                        draft.config.security.tls_interception_enabled =
                            self.tls_interception_enabled;
                        match draft.config.validate() {
                            Ok(()) => {
                                draft.error = None;
                                self.submit(OpRequest::SaveConfig {
                                    config: draft.config.clone(),
                                });
                            }
                            Err(error) => draft.error = Some(error.to_string()),
                        }
                    }
                    if ui
                        .add_enabled(changed, egui::Button::new("Reset"))
                        .clicked()
                    {
                        draft.config = self.config.clone();
                        draft.error = None;
                    }
                    if !changed {
                        widgets::muted(ui, "No unsaved changes.");
                    }
                });
            });

        if back {
            self.settings = None;
            self.screen = if self.open_project.is_some() {
                crate::app::Screen::Project
            } else {
                crate::app::Screen::Launcher
            };
        } else {
            self.settings = Some(draft);
        }
    }
}
