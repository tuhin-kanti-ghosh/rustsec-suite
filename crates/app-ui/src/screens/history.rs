//! Captured HTTP history: filters, paging, and navigation to exchange detail.

use std::time::Duration;

use egui::{Align, Layout, RichText};
use rustsec_common::{HistoryFilter, ScopeStatus};
use rustsec_core::OpRequest;

use crate::{SuiteApp, widgets};

impl SuiteApp {
    #[allow(clippy::too_many_lines)]
    pub(crate) fn history_screen(&mut self, ui: &mut egui::Ui) {
        let Some(project) = self.open_project.clone() else {
            self.screen = crate::app::Screen::Launcher;
            return;
        };

        // Auto-refresh a dirty first page at most once per second.
        if self.history.dirty
            && self
                .history
                .last_refresh
                .is_none_or(|at| at.elapsed() >= Duration::from_secs(1))
        {
            self.history.last_refresh = Some(std::time::Instant::now());
            self.submit(OpRequest::ListExchanges {
                project_id: project.id,
                offset: self.history.offset,
                filter: self.history.filter.clone(),
            });
        }

        egui::ScrollArea::vertical()
            .auto_shrink([false; 2])
            .show(ui, |ui| {
                if ui.button("< Project").clicked() {
                    self.go_project();
                }
                ui.add_space(8.0);
                widgets::eyebrow(ui, "Capture");
                ui.heading("HTTP history");
                widgets::muted(ui, "Newest traffic first. Rows open the stored exchange.");
                ui.add_space(12.0);

                if self.history.dirty {
                    ui.horizontal(|ui| {
                        widgets::muted(ui, "New captures available.");
                        if ui.button("Refresh").clicked() {
                            self.refresh_history(project.id);
                        }
                    });
                    ui.add_space(8.0);
                }

                widgets::card(ui, |ui| {
                    ui.horizontal_wrapped(|ui| {
                        ui.label("Host contains");
                        ui.add(
                            egui::TextEdit::singleline(&mut self.history.host_input)
                                .desired_width(140.0),
                        );
                        ui.label("Method");
                        ui.add(
                            egui::TextEdit::singleline(&mut self.history.method_input)
                                .desired_width(80.0),
                        );
                        ui.label("Status");
                        ui.add(
                            egui::TextEdit::singleline(&mut self.history.status_input)
                                .desired_width(70.0),
                        );
                        if widgets::primary_button(ui, "Apply").clicked() {
                            self.apply_history_filter(project.id);
                        }
                        if ui.button("Reset").clicked() {
                            self.history.host_input.clear();
                            self.history.method_input.clear();
                            self.history.status_input.clear();
                            self.history.status_error = None;
                            self.history.filter = HistoryFilter::default();
                            self.history.offset = 0;
                            self.submit(OpRequest::ListExchanges {
                                project_id: project.id,
                                offset: 0,
                                filter: HistoryFilter::default(),
                            });
                        }
                        if ui.button("Refresh").clicked() {
                            self.refresh_history(project.id);
                        }
                    });
                    if let Some(error) = &self.history.status_error {
                        ui.colored_label(crate::theme::ERROR, error);
                    }
                });
                ui.add_space(10.0);

                if self.history.rows.is_empty() {
                    widgets::card(ui, |ui| {
                        widgets::mono_muted(
                            ui,
                            "No captured exchanges yet. Start the proxy on the project screen and send traffic through it.",
                        );
                    });
                } else {
                    let mut open_id = None;
                    widgets::card(ui, |ui| {
                        egui::Grid::new("history_table")
                            .num_columns(8)
                            .spacing([14.0, 6.0])
                            .striped(true)
                            .show(ui, |ui| {
                                for label in [
                                    "Time",
                                    "Method",
                                    "Host",
                                    "Target",
                                    "Status",
                                    "Duration",
                                    "Scope",
                                    "",
                                ] {
                                    ui.label(
                                        RichText::new(label)
                                            .small()
                                            .strong()
                                            .color(ui.visuals().weak_text_color()),
                                    );
                                }
                                ui.end_row();
                                for row in &self.history.rows {
                                    let time = row.started_at.format("%H:%M:%S").to_string();
                                    let status = row.status.map_or_else(
                                        || "\u{2014}".to_owned(),
                                        |s| s.to_string(),
                                    );
                                    let scope = match row.scope {
                                        ScopeStatus::InScope => "in scope",
                                        ScopeStatus::OutOfScope => "blocked",
                                        ScopeStatus::Unknown => "\u{2014}",
                                    };
                                    let target = row.target.clone();
                                    ui.label(RichText::new(time).monospace().small());
                                    ui.label(RichText::new(&row.method).monospace().small());
                                    ui.label(
                                        RichText::new(format!("{}:{}", row.host, row.port))
                                            .monospace()
                                            .small(),
                                    );
                                    ui.label(RichText::new(target).monospace().small());
                                    ui.label(RichText::new(status).monospace().small());
                                    ui.label(
                                        RichText::new(format!(
                                            "{} ms",
                                            row.duration.as_millis()
                                        ))
                                        .monospace()
                                        .small(),
                                    );
                                    let scope_color = match row.scope {
                                        ScopeStatus::InScope => crate::theme::SUCCESS,
                                        ScopeStatus::OutOfScope => crate::theme::ERROR,
                                        ScopeStatus::Unknown => ui.visuals().weak_text_color(),
                                    };
                                    ui.label(
                                        RichText::new(scope).small().strong().color(scope_color),
                                    );
                                    if ui.button("View").clicked() {
                                        open_id = Some(row.id);
                                    }
                                    ui.end_row();
                                    if let Some(error) = &row.error {
                                        ui.label("");
                                        ui.label(
                                            RichText::new(error)
                                                .small()
                                                .color(crate::theme::ERROR),
                                        );
                                        for _ in 0..6 {
                                            ui.label("");
                                        }
                                        ui.end_row();
                                    }
                                }
                            });
                    });
                    if let Some(id) = open_id {
                        self.open_exchange(id);
                    }
                    ui.add_space(8.0);
                }

                ui.horizontal(|ui| {
                    let can_prev = self.history.offset > 0;
                    if ui.add_enabled(can_prev, egui::Button::new("Previous")).clicked() {
                        self.history.offset = self.history.offset.saturating_sub(50);
                        self.refresh_history(project.id);
                    }
                    let can_next = self.history.has_more;
                    if ui.add_enabled(can_next, egui::Button::new("Next")).clicked() {
                        self.history.offset += 50;
                        self.refresh_history(project.id);
                    }
                    ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                        if self.history.confirm_clear {
                            if ui
                                .button("Confirm clear history")
                                .clicked()
                            {
                                self.submit(OpRequest::ClearHistory {
                                    project_id: project.id,
                                });
                            }
                            if ui.button("Cancel").clicked() {
                                self.history.confirm_clear = false;
                            }
                        } else if ui.button("Clear history").clicked() {
                            self.history.confirm_clear = true;
                        }
                    });
                });
            });
    }

    fn refresh_history(&mut self, project_id: rustsec_common::ProjectId) {
        self.submit(OpRequest::ListExchanges {
            project_id,
            offset: self.history.offset,
            filter: self.history.filter.clone(),
        });
    }

    fn apply_history_filter(&mut self, project_id: rustsec_common::ProjectId) {
        let status_text = self.history.status_input.trim();
        let parsed_status = status_text.parse::<u16>();
        if !status_text.is_empty() && parsed_status.is_err() {
            self.history.status_error = Some("Status must be a number between 0 and 65535.".into());
            return;
        }
        let status = parsed_status.ok().filter(|_| !status_text.is_empty());
        self.history.status_error = None;
        let host = self.history.host_input.trim();
        let method = self.history.method_input.trim();
        self.history.filter = HistoryFilter {
            host: (!host.is_empty()).then(|| host.to_ascii_lowercase()),
            method: (!method.is_empty()).then(|| method.to_ascii_uppercase()),
            status,
        };
        self.history.offset = 0;
        self.refresh_history(project_id);
    }
}
