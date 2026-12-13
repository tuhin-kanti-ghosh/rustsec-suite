//! Launcher: recent projects, empty state, and core failure state.

use egui::{Align, Layout, RichText};
use rustsec_core::OpRequest;

use crate::{SuiteApp, widgets};

impl SuiteApp {
    // Layout code reads better as one linear block than as scattered helpers.
    #[allow(clippy::too_many_lines)]
    pub(crate) fn launcher(&mut self, ui: &mut egui::Ui) {
        egui::ScrollArea::vertical()
            .auto_shrink([false; 2])
            .show(ui, |ui| {
                ui.add_space(8.0);
                ui.horizontal(|ui| {
                    ui.vertical(|ui| {
                        widgets::eyebrow(ui, "Workspace");
                        ui.heading("Projects");
                        widgets::muted(ui, "Authorized targets, stored on this machine.");
                    });
                    ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                        if widgets::primary_button(ui, "New project").clicked() {
                            self.open_new_project_dialog();
                        }
                        let idle = self.pending == 0;
                        if ui.add_enabled(idle, egui::Button::new("Refresh")).clicked() {
                            self.refresh_projects();
                        }
                    });
                });
                ui.add_space(14.0);

                if let Some(message) = self.fatal.clone() {
                    widgets::card(ui, |ui| {
                        ui.colored_label(crate::theme::ERROR, "Core engine unavailable");
                        widgets::muted(ui, message);
                        ui.add_space(4.0);
                        widgets::mono_muted(
                            ui,
                            format!("Logs: {}", self.paths.logs_dir().display()),
                        );
                    });
                    return;
                }

                if !self.core_ready {
                    ui.add_space(40.0);
                    let accent = crate::theme::accent(ui);
                    ui.horizontal(|ui| {
                        ui.add(egui::Spinner::new().size(16.0).color(accent));
                        widgets::muted(ui, "Starting core engine...");
                    });
                    return;
                }

                if self.projects.is_empty() {
                    widgets::card(ui, |ui| {
                        ui.vertical_centered(|ui| {
                            ui.add_space(26.0);
                            ui.label(RichText::new("No projects yet").strong().size(18.0));
                            widgets::muted(
                                ui,
                                "Create a project to start an authorized engagement.",
                            );
                            ui.add_space(10.0);
                            if widgets::primary_button(ui, "Create the first project").clicked() {
                                self.open_new_project_dialog();
                            }
                            ui.add_space(26.0);
                        });
                    });
                    return;
                }

                let idle = self.pending == 0;
                let mut open = None;
                for project in &self.projects {
                    widgets::card(ui, |ui| {
                        ui.horizontal(|ui| {
                            ui.vertical(|ui| {
                                ui.label(RichText::new(&project.name).strong().size(16.0));
                                if project.description.is_empty() {
                                    ui.label(
                                        RichText::new("No description")
                                            .italics()
                                            .color(ui.visuals().weak_text_color()),
                                    );
                                } else {
                                    ui.label(
                                        RichText::new(&project.description)
                                            .color(ui.visuals().weak_text_color()),
                                    );
                                }
                                let created = project.created_at;
                                let opened_at = project.last_opened_at.map_or_else(
                                    || format!("Created {created}"),
                                    |at| format!("Last opened {at}"),
                                );
                                ui.label(
                                    RichText::new(opened_at)
                                        .small()
                                        .color(ui.visuals().weak_text_color()),
                                );
                                ui.label(
                                    RichText::new(project.path.display().to_string())
                                        .monospace()
                                        .small()
                                        .color(ui.visuals().weak_text_color()),
                                );
                            });
                            ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                                if ui.add_enabled(idle, egui::Button::new("Open")).clicked() {
                                    open = Some(project.id);
                                }
                            });
                        });
                    });
                    ui.add_space(6.0);
                }
                if let Some(id) = open {
                    self.submit(OpRequest::OpenProject { id });
                }
            });
    }
}
