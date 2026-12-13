//! Project overview: metadata, session activity, rename and close.

use egui::{Align, Layout, RichText};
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
                            "Local workspace overview. No target traffic in Phase 1.",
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

fn meta_row(ui: &mut egui::Ui, key: &str, value: &str) {
    ui.label(
        RichText::new(key)
            .small()
            .color(ui.visuals().weak_text_color()),
    );
    ui.label(RichText::new(value).monospace().small());
    ui.end_row();
}
