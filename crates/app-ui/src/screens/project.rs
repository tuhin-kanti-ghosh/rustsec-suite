//! Project overview: metadata, session activity, rename and close.

use egui::{Align, Layout, RichText};
use rustsec_common::ProxyState;
use rustsec_core::OpRequest;

use crate::{SuiteApp, widgets};

impl SuiteApp {
    pub(crate) fn project_screen(&mut self, ui: &mut egui::Ui) {
        let Some(project) = self.open_project.clone() else {
            self.screen = crate::app::Screen::Launcher;
            return;
        };
        egui::ScrollArea::vertical()
            .auto_shrink([false; 2])
            .show(ui, |ui| {
                if ui.button("< All projects").clicked() {
                    self.go_projects();
                }
                ui.add_space(8.0);
                ui.horizontal(|ui| {
                    ui.vertical(|ui| {
                        widgets::eyebrow(ui, "Project");
                        ui.heading(project.name.as_str());
                        widgets::muted(
                            ui,
                            "Local workspace overview with the capture proxy for authorized testing.",
                        );
                    });
                    ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                        let idle = self.pending == 0;
                        if ui
                            .add_enabled(idle, egui::Button::new("Close project"))
                            .clicked()
                        {
                            self.submit(OpRequest::CloseProject { id: project.id });
                        }
                        if ui.add_enabled(idle, egui::Button::new("Rename")).clicked() {
                            self.open_rename_dialog(&project);
                        }
                    });
                });
                ui.add_space(12.0);

                widgets::card(ui, |ui| {
                    egui::Grid::new("project_metadata")
                        .num_columns(2)
                        .spacing([24.0, 8.0])
                        .show(ui, |ui| {
                            meta_row(ui, "Project id", &project.id.to_string());
                            meta_row(ui, "Created", &project.created_at.to_string());
                            let opened = project
                                .last_opened_at
                                .map_or_else(|| "Never opened".to_owned(), |at| at.to_string());
                            meta_row(ui, "Last opened", &opened);
                            meta_row(ui, "Database", &project.path.display().to_string());
                        });
                });
                ui.add_space(10.0);
                self.proxy_card(ui, &project);
                ui.add_space(10.0);
                self.plugins_card(ui, &project);
                ui.add_space(10.0);

                widgets::card(ui, |ui| {
                    ui.label(RichText::new("Activity").strong());
                    widgets::muted(ui, "Session events emitted by the core.");
                    ui.add_space(6.0);
                    let entries: Vec<_> = self
                        .activities
                        .iter()
                        .rev()
                        .filter(|entry| entry.project_id == Some(project.id))
                        .take(10)
                        .collect();
                    if entries.is_empty() {
                        widgets::mono_muted(ui, "No activity yet.");
                    } else {
                        for entry in entries {
                            let line = format!("> {}", entry.text);
                            ui.label(
                                RichText::new(line)
                                    .monospace()
                                    .small()
                                    .color(ui.visuals().weak_text_color()),
                            );
                        }
                    }
                });
                ui.add_space(4.0);
                widgets::mono_muted(ui, format!("Project id {}", project.id));
            });
    }
}

impl SuiteApp {
    fn plugins_card(&mut self, ui: &mut egui::Ui, project: &rustsec_common::ProjectSummary) {
        widgets::card(ui, |ui| {
            ui.label(RichText::new("Plugins").strong());
            widgets::muted(
                ui,
                "WASM plugins run in a sandbox (no filesystem or network) and transform Repeater request headers.",
            );
            ui.add_space(6.0);
            if self.plugins.is_empty() {
                let mut path = std::mem::take(&mut self.plugin_path_input);
                ui.horizontal(|ui| {
                    ui.add(
                        egui::TextEdit::singleline(&mut path)
                            .hint_text("Path to .wasm file")
                            .desired_width(320.0),
                    );
                    if ui.button("Import").clicked() && !path.trim().is_empty() {
                        self.submit(OpRequest::ImportPlugin {
                            project_id: project.id,
                            source_path: path.trim().to_owned(),
                            hook: rustsec_common::PluginHook::TransformRequestHeaders,
                        });
                    }
                });
                self.plugin_path_input = path;
                widgets::mono_muted(ui, "No plugins imported yet.");
                return;
            }
            let mut toggle: Option<(rustsec_common::PluginId, bool)> = None;
            let mut delete_id = None;
            for plugin in &self.plugins {
                ui.horizontal(|ui| {
                    let mut enabled = plugin.enabled;
                    if ui.checkbox(&mut enabled, "").changed() {
                        toggle = Some((plugin.id, enabled));
                    }
                    ui.label(RichText::new(&plugin.name).monospace().small());
                    widgets::mono_muted(ui, "transform headers");
                    ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                        if ui.button("Delete").clicked() {
                            delete_id = Some(plugin.id);
                        }
                    });
                });
            }
            if let Some((plugin_id, enabled)) = toggle {
                self.submit(OpRequest::SetPluginEnabled {
                    project_id: project.id,
                    plugin_id,
                    enabled,
                });
            }
            if let Some(plugin_id) = delete_id {
                self.submit(OpRequest::DeletePlugin {
                    project_id: project.id,
                    plugin_id,
                });
            }
            ui.add_space(6.0);
            let mut path = std::mem::take(&mut self.plugin_path_input);
            ui.horizontal(|ui| {
                ui.add(
                    egui::TextEdit::singleline(&mut path)
                        .hint_text("Path to .wasm file")
                        .desired_width(320.0),
                );
                if ui.button("Import").clicked() && !path.trim().is_empty() {
                    self.submit(OpRequest::ImportPlugin {
                        project_id: project.id,
                        source_path: path.trim().to_owned(),
                        hook: rustsec_common::PluginHook::TransformRequestHeaders,
                    });
                }
            });
            self.plugin_path_input = path;
        });
    }

    fn proxy_card(&mut self, ui: &mut egui::Ui, project: &rustsec_common::ProjectSummary) {
        widgets::card(ui, |ui| {
            ui.horizontal(|ui| {
                let (color, label) = match &self.proxy_state {
                    ProxyState::Running { addr } => {
                        (crate::theme::SUCCESS, format!("Listening on {addr}"))
                    }
                    ProxyState::Failed { message } => {
                        (crate::theme::ERROR, format!("Failed: {message}"))
                    }
                    ProxyState::Stopped => (ui.visuals().weak_text_color(), "Stopped".to_owned()),
                };
                ui.label(RichText::new("*").size(18.0).color(color));
                ui.vertical(|ui| {
                    ui.label(RichText::new("HTTP proxy").strong());
                    ui.label(RichText::new(label).small().color(color));
                });
                ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                    let running = matches!(self.proxy_state, ProxyState::Running { .. });
                    if ui
                        .add_enabled(!running, egui::Button::new("Start"))
                        .clicked()
                    {
                        self.submit(OpRequest::StartProxy {
                            project_id: project.id,
                        });
                    }
                    if ui.add_enabled(running, egui::Button::new("Stop")).clicked() {
                        self.submit(OpRequest::StopProxy);
                    }
                    if ui.button("HTTP history").clicked() {
                        self.open_history();
                    }
                    if ui.button("Repeater").clicked() {
                        self.open_repeater_blank();
                    }
                    if ui.button("Site map").clicked() {
                        self.open_target();
                    }
                    if ui.button("Intruder").clicked() {
                        self.screen = crate::app::Screen::Intruder;
                    }
                    if ui.button("Intercept").clicked() {
                        self.open_intercept();
                    }
                    if ui.button("Auth profiles").clicked() {
                        self.open_auth();
                    }
                    if ui.button("Scope").clicked() {
                        self.open_scope();
                    }
                });
            });
            ui.add_space(8.0);
            let metrics = &self.proxy_metrics;
            widgets::mono_muted(
                ui,
                format!(
                    "active {} \u{00b7} accepted {} \u{00b7} requests {} \u{00b7} blocked {} \u{00b7} rejected {} \u{00b7} storage errors {} \u{00b7} errors {} \u{00b7} up {} B \u{00b7} down {} B",
                    metrics.active_connections,
                    metrics.accepted_connections,
                    metrics.completed_exchanges,
                    metrics.blocked_requests,
                    metrics.rejected_malformed,
                    metrics.storage_errors,
                    metrics.errors,
                    metrics.bytes_up,
                    metrics.bytes_down,
                ),
            );
            if self.tls_interception_enabled {
                widgets::mono_muted(ui, "TLS interception: on (local CA)");
            }
            if self.proxy_warnings > 0 {
                widgets::mono_muted(
                    ui,
                    format!("{} proxy warning(s) this session", self.proxy_warnings),
                );
            }
        });
    }
}

fn meta_row(ui: &mut egui::Ui, key: &str, value: &str) {
    ui.label(
        RichText::new(key)
            .small()
            .color(ui.visuals().weak_text_color()),
    );
    ui.label(RichText::new(value).monospace().small());
    ui.end_row();
}
