//! Intruder: fuzz one template with a payload list (Sniper: `{{payload}}`).

use std::time::Duration;

use egui::RichText;
use rustsec_common::DirectRequest;
use rustsec_core::OpRequest;

use crate::{SuiteApp, theme, widgets};

use super::{
    auth::{auth_profile_picker, selected_auth_profile_hint},
    repeater::parse_header_lines,
};

impl SuiteApp {
    #[allow(clippy::too_many_lines)]
    pub(crate) fn intruder_screen(&mut self, ui: &mut egui::Ui) {
        let Some(project) = self.open_project.clone() else {
            self.screen = crate::app::Screen::Launcher;
            return;
        };

        // Poll status while a run is active; fetch results once it finishes.
        if self.intruder.running
            && self
                .intruder
                .last_poll
                .is_none_or(|at| at.elapsed() >= Duration::from_millis(500))
        {
            self.intruder.last_poll = Some(std::time::Instant::now());
            self.submit(OpRequest::IntruderStatus);
            ui.ctx().request_repaint_after(Duration::from_millis(500));
        }
        if !self.intruder.running
            && let Some(run_id) = self.intruder.run_id
            && self.intruder.results_loaded_for != Some(run_id)
        {
            self.intruder.results_loaded_for = Some(run_id);
            self.submit(OpRequest::ListIntruderResults {
                project_id: project.id,
                run_id,
            });
        }

        egui::ScrollArea::vertical()
            .auto_shrink([false; 2])
            .show(ui, |ui| {
                if ui.button("< Project").clicked() {
                    self.go_project();
                }
                ui.add_space(8.0);
                widgets::eyebrow(ui, "Fuzzing");
                ui.heading("Intruder");
                widgets::muted(
                    ui,
                    "Replace {{payload}} in the template with each payload line and send. Every attempt is scope-checked and recorded.",
                );
                ui.add_space(12.0);

                let validation_error = self.intruder_validation_error();
                widgets::card(ui, |ui| {
                    egui::Grid::new("intruder_fields")
                        .num_columns(2)
                        .spacing([16.0, 8.0])
                        .show(ui, |ui| {
                            ui.label("Scheme");
                            let was_https = self.intruder.scheme_https;
                            egui::ComboBox::from_id_salt("intruder_scheme")
                                .selected_text(if was_https { "https" } else { "http" })
                                .show_ui(ui, |ui| {
                                    ui.selectable_value(&mut self.intruder.scheme_https, false, "http");
                                    ui.selectable_value(&mut self.intruder.scheme_https, true, "https");
                                });
                            if self.intruder.scheme_https != was_https {
                                self.intruder.port_text = if self.intruder.scheme_https {
                                    "443".into()
                                } else {
                                    "80".into()
                                };
                            }
                            ui.end_row();
                            ui.label("Host");
                            ui.add(egui::TextEdit::singleline(&mut self.intruder.host).desired_width(260.0));
                            ui.end_row();
                            ui.label("Port");
                            ui.add(egui::TextEdit::singleline(&mut self.intruder.port_text).desired_width(90.0));
                            ui.end_row();
                            ui.label("Method");
                            ui.add(egui::TextEdit::singleline(&mut self.intruder.method).desired_width(120.0));
                            ui.end_row();
                            ui.label("Path");
                            ui.add(egui::TextEdit::singleline(&mut self.intruder.path).desired_width(420.0));
                            ui.end_row();
                            ui.label("Auth profile");
                            auth_profile_picker(
                                ui,
                                "intruder_auth_profile",
                                &self.auth.profiles,
                                &mut self.intruder.auth_profile_id,
                            );
                            ui.end_row();
                        });
                    if let Some(hint) = selected_auth_profile_hint(
                        &self.auth.profiles,
                        self.intruder.auth_profile_id,
                    ) {
                        widgets::muted(ui, hint);
                    }
                    ui.add_space(8.0);
                    ui.label(RichText::new("Headers").strong());
                    ui.add(
                        egui::TextEdit::multiline(&mut self.intruder.headers_text)
                            .desired_rows(4)
                            .desired_width(f32::INFINITY)
                            .font(egui::FontId::monospace(13.0)),
                    );
                    ui.add_space(8.0);
                    ui.label(RichText::new("Body").strong());
                    ui.add(
                        egui::TextEdit::multiline(&mut self.intruder.body_text)
                            .desired_rows(3)
                            .desired_width(f32::INFINITY)
                            .font(egui::FontId::monospace(13.0)),
                    );
                    ui.add_space(8.0);
                    ui.label(RichText::new("Payloads (one per line)").strong());
                    ui.add(
                        egui::TextEdit::multiline(&mut self.intruder.payloads_text)
                            .desired_rows(5)
                            .desired_width(f32::INFINITY)
                            .font(egui::FontId::monospace(13.0)),
                    );
                    if let Some(error) = &validation_error {
                        ui.colored_label(theme::ERROR, error);
                    }
                    ui.add_space(8.0);
                    ui.horizontal(|ui| {
                        if self.intruder.running {
                            ui.label(
                                RichText::new(format!(
                                    "Running: {} / {}",
                                    self.intruder.completed, self.intruder.total
                                ))
                                .strong(),
                            );
                            if widgets::primary_button(ui, "Stop").clicked() {
                                self.submit(OpRequest::CancelIntruder);
                            }
                        } else if widgets::primary_button(ui, "Start attack").clicked()
                            && validation_error.is_none()
                            && let Some((template, payloads)) = self.build_intruder_request()
                        {
                            self.intruder.rows.clear();
                            self.intruder.results_loaded_for = None;
                            self.submit(OpRequest::StartIntruder {
                                project_id: project.id,
                                template,
                                payloads,
                                auth_profile_id: self.intruder.auth_profile_id,
                            });
                        }
                    });
                });
                ui.add_space(10.0);

                if self.intruder.run_id.is_some() {
                    let mut open_id = None;
                    widgets::card(ui, |ui| {
                        ui.horizontal(|ui| {
                            ui.label(RichText::new("Results").strong());
                            ui.label("Status filter");
                            ui.add(
                                egui::TextEdit::singleline(&mut self.intruder.status_filter)
                                    .desired_width(70.0),
                            );
                        });
                        ui.add_space(6.0);
                        let filter = self.intruder.status_filter.trim().to_owned();
                        let mut rows: Vec<_> = self
                            .intruder
                            .rows
                            .iter()
                            .filter(|row| {
                                filter.is_empty()
                                    || row
                                        .status
                                        .map_or_else(String::new, |s| s.to_string())
                                        .contains(&filter)
                            })
                            .collect();
                        if rows.is_empty() {
                            widgets::mono_muted(ui, "No results yet.");
                        } else {
                            egui::Grid::new("intruder_results")
                                .num_columns(6)
                                .spacing([14.0, 6.0])
                                .striped(true)
                                .show(ui, |ui| {
                                    for label in ["Payload", "Status", "Length", "Duration", "Error", ""] {
                                        ui.label(
                                            RichText::new(label)
                                                .small()
                                                .strong()
                                                .color(ui.visuals().weak_text_color()),
                                        );
                                    }
                                    ui.end_row();
                                    for row in &mut rows {
                                        let status = row.status.map_or_else(
                                            || "\u{2014}".to_owned(),
                                            |s| s.to_string(),
                                        );
                                        ui.label(RichText::new(&row.payload).monospace().small());
                                        ui.label(RichText::new(status).monospace().small());
                                        ui.label(
                                            RichText::new(row.response_length.to_string())
                                                .monospace()
                                                .small(),
                                        );
                                        ui.label(
                                            RichText::new(format!("{} ms", row.duration_ms))
                                                .monospace()
                                                .small(),
                                        );
                                        ui.label(
                                            RichText::new(row.error.as_deref().unwrap_or(""))
                                                .small()
                                                .color(theme::ERROR),
                                        );
                                        if let Some(exchange_id) = row.exchange_id
                                            && ui.button("View").clicked()
                                        {
                                            open_id = Some(exchange_id);
                                        } else {
                                            ui.label("");
                                        }
                                        ui.end_row();
                                    }
                                });
                        }
                    });
                    if let Some(id) = open_id {
                        self.open_exchange(id);
                    }
                }
            });
    }

    fn intruder_validation_error(&self) -> Option<String> {
        if self.intruder.host.trim().is_empty() {
            return Some("Host must not be empty.".into());
        }
        match self.intruder.port_text.trim().parse::<u16>() {
            Ok(0) | Err(_) => {
                return Some("Port must be a number between 1 and 65535.".into());
            }
            Ok(_) => {}
        }
        if !self.intruder.path.trim().starts_with('/')
            && !self.intruder.path.contains("{{payload}}")
        {
            return Some("Path must start with '/'.".into());
        }
        if parse_header_lines(&self.intruder.headers_text).is_err() {
            return Some("Headers must look like `Name: value` per line.".into());
        }
        let payload_count = self.intruder.payloads().len();
        if payload_count == 0 {
            return Some("Add at least one payload.".into());
        }
        // Mirrors rustsec_proxy::MAX_PAYLOADS (engine enforces the same cap).
        if payload_count > 5000 {
            return Some("Payload list exceeds the maximum of 5000.".into());
        }
        let marker_in_fields = self.intruder.host.contains("{{payload}}")
            || self.intruder.method.contains("{{payload}}")
            || self.intruder.path.contains("{{payload}}")
            || self.intruder.headers_text.contains("{{payload}}")
            || self.intruder.body_text.contains("{{payload}}");
        if !marker_in_fields {
            return Some("Template contains no {{payload}} marker.".into());
        }
        None
    }

    fn build_intruder_request(&self) -> Option<(DirectRequest, Vec<String>)> {
        let port = self.intruder.port_text.trim().parse().ok()?;
        let headers = parse_header_lines(&self.intruder.headers_text).ok()?;
        Some((
            DirectRequest {
                scheme: if self.intruder.scheme_https {
                    "https".into()
                } else {
                    "http".into()
                },
                host: self.intruder.host.trim().to_owned(),
                port,
                method: self.intruder.method.trim().to_owned(),
                origin_form: self.intruder.path.trim().to_owned(),
                headers,
                body: self.intruder.body_text.clone().into_bytes(),
            },
            self.intruder.payloads(),
        ))
    }
}

impl crate::app::IntruderState {
    fn payloads(&self) -> Vec<String> {
        self.payloads_text
            .lines()
            .filter(|line| !line.is_empty())
            .map(ToOwned::to_owned)
            .collect()
    }
}
