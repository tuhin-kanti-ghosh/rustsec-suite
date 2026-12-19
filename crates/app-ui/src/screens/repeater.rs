//! Repeater: compose or load a request, edit it, and send it directly.
//! Every send is scope-checked by the core and recorded in history.

use egui::RichText;
use rustsec_common::{DirectRequest, HeaderField, ScopeStatus, normalize_saved_item_name};
use rustsec_core::OpRequest;

use crate::{
    SuiteApp,
    screens::{
        auth::{auth_profile_picker, selected_auth_profile_hint},
        exchange::{body_notice, body_preview, headers_text},
    },
    theme, widgets,
};

pub(crate) fn parse_header_lines(text: &str) -> Result<Vec<HeaderField>, String> {
    let mut headers = Vec::new();
    for (index, line) in text.lines().enumerate() {
        let line = line.trim();
        if line.is_empty() {
            continue;
        }
        let Some((name, value)) = line.split_once(':') else {
            return Err(format!(
                "Header line {} must look like `Name: value`.",
                index + 1
            ));
        };
        let name = name.trim();
        if name.is_empty() || name.chars().any(char::is_whitespace) {
            return Err(format!("Header line {} has an invalid name.", index + 1));
        }
        headers.push(HeaderField {
            name: name.to_owned(),
            value: value.trim().as_bytes().to_vec(),
        });
    }
    Ok(headers)
}

impl SuiteApp {
    #[allow(clippy::too_many_lines)]
    pub(crate) fn repeater_screen(&mut self, ui: &mut egui::Ui) {
        let Some(project) = self.open_project.clone() else {
            self.screen = crate::app::Screen::Launcher;
            return;
        };

        egui::ScrollArea::vertical()
            .auto_shrink([false; 2])
            .show(ui, |ui| {
                if ui.button("< Project").clicked() {
                    self.go_project();
                }
                ui.add_space(8.0);
                widgets::eyebrow(ui, "Manual testing");
                ui.heading("Repeater");
                widgets::muted(
                    ui,
                    "Send an edited request directly. Scope rules still apply, and every send is recorded in HTTP history.",
                );
                ui.add_space(12.0);

                if let Some(source_id) = self.repeater.source_exchange_id {
                    widgets::mono_muted(
                        ui,
                        format!(
                            "Loaded from exchange {source_id}. Sending creates a new record; the original is retained."
                        ),
                    );
                    ui.add_space(6.0);
                }

                let validation_error = self.repeater_validation_error();
                widgets::card(ui, |ui| {
                    egui::Grid::new("repeater_fields")
                        .num_columns(2)
                        .spacing([16.0, 8.0])
                        .show(ui, |ui| {
                            ui.label("Scheme");
                            let was_https = self.repeater.scheme_https;
                            egui::ComboBox::from_id_salt("repeater_scheme")
                                .selected_text(if was_https { "https" } else { "http" })
                                .show_ui(ui, |ui| {
                                    ui.selectable_value(&mut self.repeater.scheme_https, false, "http");
                                    ui.selectable_value(&mut self.repeater.scheme_https, true, "https");
                                });
                            if self.repeater.scheme_https != was_https {
                                self.repeater.port_text = if self.repeater.scheme_https {
                                    "443".into()
                                } else {
                                    "80".into()
                                };
                            }
                            ui.end_row();

                            ui.label("Host");
                            ui.add(
                                egui::TextEdit::singleline(&mut self.repeater.host)
                                    .desired_width(260.0),
                            );
                            ui.end_row();

                            ui.label("Port");
                            ui.add(
                                egui::TextEdit::singleline(&mut self.repeater.port_text)
                                    .desired_width(90.0),
                            );
                            ui.end_row();

                            ui.label("Method");
                            ui.add(
                                egui::TextEdit::singleline(&mut self.repeater.method)
                                    .desired_width(120.0),
                            );
                            ui.end_row();

                            ui.label("Path");
                            ui.add(
                                egui::TextEdit::singleline(&mut self.repeater.path)
                                    .desired_width(420.0),
                            );
                            ui.end_row();

                            ui.label("Auth profile");
                            auth_profile_picker(
                                ui,
                                "repeater_auth_profile",
                                &self.auth.profiles,
                                &mut self.repeater.auth_profile_id,
                            );
                            ui.end_row();
                        });

                    if let Some(hint) = selected_auth_profile_hint(
                        &self.auth.profiles,
                        self.repeater.auth_profile_id,
                    ) {
                        widgets::muted(ui, hint);
                    }
                    ui.add_space(8.0);
                    ui.label(RichText::new("Headers").strong());
                    ui.add(
                        egui::TextEdit::multiline(&mut self.repeater.headers_text)
                            .desired_rows(5)
                            .desired_width(f32::INFINITY)
                            .font(egui::FontId::monospace(13.0)),
                    );
                    ui.add_space(8.0);
                    ui.label(RichText::new("Body").strong());
                    let body_before = self.repeater.body_text.clone();
                    ui.add(
                        egui::TextEdit::multiline(&mut self.repeater.body_text)
                            .desired_rows(5)
                            .desired_width(f32::INFINITY)
                            .font(egui::FontId::monospace(13.0)),
                    );
                    if self.repeater.body_text != body_before {
                        self.repeater.captured_body = None;
                    }
                    if self.repeater.captured_body.is_some() {
                        widgets::muted(
                            ui,
                            "Binary captured body loaded. Sending now sends those bytes verbatim; editing the body above switches to the edited text.",
                        );
                    }
                    if self.repeater.source_body_truncated {
                        widgets::muted(
                            ui,
                            "The captured body was truncated at the storage cap; the loaded bytes may be a prefix of the original.",
                        );
                    }
                    if let Some(error) = &validation_error {
                        ui.colored_label(theme::ERROR, error);
                    }
                    if let Some(error) = &self.repeater.error {
                        ui.colored_label(theme::ERROR, error);
                    }
                    ui.add_space(8.0);
                    let can_send = validation_error.is_none() && self.pending == 0;
                    ui.horizontal(|ui| {
                        if widgets::primary_button(ui, "Send").clicked()
                            && can_send
                            && let Some(request) = self.build_repeater_request()
                        {
                            self.repeater.result = None;
                            self.repeater.error = None;
                            self.submit(OpRequest::SendRepeater {
                                project_id: project.id,
                                request,
                                auth_profile_id: self.repeater.auth_profile_id,
                            });
                        }
                        if ui.button("Reset").clicked() {
                            self.repeater = crate::app::RepeaterState::default();
                        }
                        if ui.button("Send to Intruder").clicked() {
                            self.copy_repeater_to_intruder();
                            self.open_intruder();
                        }
                    });
                });
                ui.add_space(10.0);
                self.repeater_saved_panel(ui, project.id);
                ui.add_space(10.0);

                if let Some(result) = &self.repeater.result.clone() {
                    self.repeater_result(ui, result);
                }
            });
    }

    fn repeater_saved_panel(&mut self, ui: &mut egui::Ui, project_id: rustsec_common::ProjectId) {
        widgets::card(ui, |ui| {
            ui.label(RichText::new("Saved requests").strong());
            widgets::muted(
                ui,
                "Store the current request in this project, or load a saved one. Bodies are stored verbatim.",
            );
            ui.add_space(6.0);
            let selected_label = self
                .repeater
                .saved_id
                .and_then(|id| self.saved_requests.iter().find(|saved| saved.id == id))
                .map_or_else(
                    || "Select a saved request".to_owned(),
                    |saved| saved.name.clone(),
                );
            let can_use = self
                .repeater
                .saved_id
                .is_some_and(|id| self.saved_requests.iter().any(|saved| saved.id == id));
            let mut load_clicked = false;
            let mut delete_clicked = false;
            ui.horizontal(|ui| {
                ui.label("Saved");
                egui::ComboBox::from_id_salt("repeater_saved_request")
                    .selected_text(selected_label)
                    .show_ui(ui, |ui| {
                        if self.saved_requests.is_empty() {
                            ui.label("No saved requests yet.");
                        }
                        for saved in &self.saved_requests {
                            ui.selectable_value(
                                &mut self.repeater.saved_id,
                                Some(saved.id),
                                &saved.name,
                            );
                        }
                    });
                if ui.add_enabled(can_use, egui::Button::new("Load")).clicked() {
                    load_clicked = true;
                }
                if ui
                    .add_enabled(can_use, egui::Button::new("Delete"))
                    .clicked()
                {
                    delete_clicked = true;
                }
            });
            let can_save = self.pending == 0
                && self.repeater_validation_error().is_none()
                && !self.repeater.save_name.trim().is_empty();
            let mut save_clicked = false;
            ui.horizontal(|ui| {
                ui.label("Name");
                ui.add(
                    egui::TextEdit::singleline(&mut self.repeater.save_name)
                        .hint_text("e.g. Login flow")
                        .desired_width(260.0),
                );
                if ui
                    .add_enabled(can_save, widgets::primary_button_widget(ui, "Save request"))
                    .clicked()
                {
                    save_clicked = true;
                }
            });
            if save_clicked {
                self.save_repeater_request(project_id);
            }
            if load_clicked
                && let Some(saved) = self
                    .repeater
                    .saved_id
                    .and_then(|id| self.saved_requests.iter().find(|saved| saved.id == id))
                    .cloned()
            {
                self.load_saved_request(&saved);
            }
            if delete_clicked && let Some(saved_request_id) = self.repeater.saved_id {
                self.repeater.error = None;
                self.submit(OpRequest::DeleteSavedRequest {
                    project_id,
                    saved_request_id,
                });
            }
        });
    }

    fn save_repeater_request(&mut self, project_id: rustsec_common::ProjectId) {
        self.repeater.error = None;
        let name = match normalize_saved_item_name(&self.repeater.save_name) {
            Ok(name) => name,
            Err(error) => {
                self.repeater.error = Some(error.to_string());
                return;
            }
        };
        let Some(request) = self.build_repeater_request() else {
            self.repeater.error = Some("Request fields are invalid.".into());
            return;
        };
        self.submit(OpRequest::AddSavedRequest {
            project_id,
            name,
            request,
            auth_profile_id: self.repeater.auth_profile_id,
        });
    }

    fn repeater_validation_error(&self) -> Option<String> {
        if self.repeater.host.trim().is_empty() {
            return Some("Host must not be empty.".into());
        }
        match self.repeater.port_text.trim().parse::<u16>() {
            Ok(0) | Err(_) => {
                return Some("Port must be a number between 1 and 65535.".into());
            }
            Ok(_) => {}
        }
        if self.repeater.method.trim().is_empty() {
            return Some("Method must not be empty.".into());
        }
        if !self.repeater.path.trim().starts_with('/') {
            return Some("Path must start with '/'.".into());
        }
        parse_header_lines(&self.repeater.headers_text).err()
    }

    fn build_repeater_request(&self) -> Option<DirectRequest> {
        let port = self.repeater.port_text.trim().parse().ok()?;
        let headers = parse_header_lines(&self.repeater.headers_text).ok()?;
        let body = match &self.repeater.captured_body {
            Some(bytes) if self.repeater.body_text.is_empty() => bytes.clone(),
            _ => self.repeater.body_text.clone().into_bytes(),
        };
        Some(DirectRequest {
            scheme: if self.repeater.scheme_https {
                "https".into()
            } else {
                "http".into()
            },
            host: self.repeater.host.trim().to_owned(),
            port,
            method: self.repeater.method.trim().to_owned(),
            origin_form: self.repeater.path.trim().to_owned(),
            headers,
            body,
        })
    }

    fn repeater_result(&self, ui: &mut egui::Ui, exchange: &rustsec_common::CapturedExchange) {
        widgets::card(ui, |ui| {
            ui.label(RichText::new("Response").strong());
            ui.add_space(4.0);
            if let Some(error) = &exchange.error {
                ui.colored_label(theme::ERROR, error);
                ui.add_space(4.0);
            }
            let status = exchange
                .response
                .as_ref()
                .and_then(|response| response.status)
                .map_or_else(|| "\u{2014}".to_owned(), |s| s.to_string());
            widgets::mono_muted(
                ui,
                format!(
                    "{} \u{00b7} {} ms \u{00b7} up {} B \u{00b7} down {} B \u{00b7} {}",
                    status,
                    exchange.timing.duration.as_millis(),
                    exchange.bytes_sent,
                    exchange.bytes_received,
                    match exchange.scope {
                        ScopeStatus::InScope => "in scope",
                        ScopeStatus::OutOfScope => "out of scope",
                        ScopeStatus::Unknown => "\u{2014}",
                    }
                ),
            );
            match &exchange.response {
                None => {
                    widgets::muted(ui, "No origin response received.");
                }
                Some(response) if response.status.is_none() => {
                    ui.colored_label(
                        theme::WARNING,
                        "Malformed origin response. Raw head preserved:",
                    );
                    egui::ScrollArea::vertical()
                        .id_salt("repeater-result-raw")
                        .max_height(140.0)
                        .auto_shrink([false, false])
                        .show(ui, |ui| {
                            ui.label(
                                RichText::new(String::from_utf8_lossy(&response.raw_head))
                                    .monospace()
                                    .small(),
                            );
                        });
                }
                Some(response) => {
                    egui::ScrollArea::vertical()
                        .id_salt("repeater-result-head")
                        .max_height(160.0)
                        .auto_shrink([false, false])
                        .show(ui, |ui| {
                            ui.label(
                                RichText::new(headers_text(&response.headers, self.reveal_secrets))
                                    .monospace()
                                    .small(),
                            );
                        });
                    ui.add_space(6.0);
                    body_notice(ui, &response.body, false);
                    egui::ScrollArea::vertical()
                        .id_salt("repeater-result-body")
                        .max_height(180.0)
                        .auto_shrink([false, false])
                        .show(ui, |ui| {
                            ui.label(
                                RichText::new(body_preview(&response.body.captured))
                                    .monospace()
                                    .small(),
                            );
                        });
                }
            }
        });
    }
}
