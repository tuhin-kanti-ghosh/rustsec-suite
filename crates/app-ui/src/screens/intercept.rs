//! Live interception: pause requests or responses, edit them, and manage
//! automatic match-and-replace rules.

use egui::RichText;
use rustsec_common::{
    InterceptAction, InterceptDirection, InterceptEdit, InterceptPart, InterceptStage,
    MAX_INTERCEPT_BODY, MAX_INTERCEPT_HOLD_SECS, MAX_INTERCEPT_RULES, MIN_INTERCEPT_BODY,
    MIN_INTERCEPT_HOLD_SECS, MatchReplaceRule, PendingIntercept,
};
use rustsec_core::OpRequest;

use super::exchange::{headers_text, hex_preview};
use super::repeater::parse_header_lines;
use crate::{SuiteApp, theme, widgets};

impl SuiteApp {
    /// Replaces the paused list and keeps the editor pointing at a live row.
    pub(crate) fn sync_intercept_pending(&mut self, rows: Vec<PendingIntercept>) {
        self.intercept.pending = rows;
        self.refresh_intercept_editor();
    }

    pub(crate) fn refresh_intercept_editor(&mut self) {
        let selected = self.intercept.editing.as_ref().map(|row| row.id);
        if selected.is_some_and(|id| !self.intercept.pending.iter().any(|row| row.id == id)) {
            self.intercept.editing = None;
            self.intercept.body.clear();
            self.intercept.headers.clear();
            self.intercept.error = None;
        }
        if self.intercept.editing.is_none()
            && let Some(row) = self.intercept.pending.first().cloned()
        {
            self.load_intercept_editor(row);
        }
    }

    fn load_intercept_editor(&mut self, row: PendingIntercept) {
        let headers = headers_text(&row.headers, true);
        let (body, body_editable) = match std::str::from_utf8(&row.body) {
            Ok(text) if !text.contains('\0') => (text.to_owned(), true),
            _ => (String::new(), false),
        };
        self.intercept.method.clone_from(&row.method);
        self.intercept.target.clone_from(&row.target);
        self.intercept.status = row
            .status
            .map(|status| status.to_string())
            .unwrap_or_default();
        self.intercept.headers = headers;
        self.intercept.body = body;
        self.intercept.body_editable = body_editable;
        self.intercept.error = None;
        self.intercept.editing = Some(row);
    }

    pub(crate) fn intercept_screen(&mut self, ui: &mut egui::Ui) {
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
                ui.heading("Intercept");
                widgets::muted(
                    ui,
                    "Pause HTTP requests or responses at the proxy, edit them, then forward or drop. Automatic rules rewrite traffic without pausing.",
                );
                ui.add_space(12.0);
                self.intercept_settings_card(ui);
                ui.add_space(10.0);
                self.intercept_rules_card(ui);
                ui.add_space(10.0);
                self.intercept_pending_card(ui, project.id);
            });
    }

    fn intercept_settings_card(&mut self, ui: &mut egui::Ui) {
        widgets::card(ui, |ui| {
            ui.horizontal(|ui| {
                ui.label(RichText::new("Interception").strong());
                ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                    if ui.button("Apply settings").clicked() {
                        self.apply_intercept_settings();
                    }
                });
            });
            widgets::muted(
                ui,
                "Settings apply to the running proxy and are saved to the configuration.",
            );
            ui.add_space(6.0);
            ui.checkbox(
                &mut self.config.proxy.intercept.requests,
                "Pause requests before they reach the server",
            );
            ui.checkbox(
                &mut self.config.proxy.intercept.responses,
                "Pause responses before they reach the client",
            );
            ui.horizontal(|ui| {
                ui.label("Body limit");
                ui.add(
                    egui::DragValue::new(&mut self.config.proxy.intercept.max_body_bytes)
                        .range(MIN_INTERCEPT_BODY..=MAX_INTERCEPT_BODY)
                        .speed(1024)
                        .suffix(" B"),
                );
            });
            ui.horizontal(|ui| {
                ui.label("Hold timeout");
                ui.add(
                    egui::DragValue::new(&mut self.config.proxy.intercept.hold_timeout_secs)
                        .range(MIN_INTERCEPT_HOLD_SECS..=MAX_INTERCEPT_HOLD_SECS)
                        .speed(1)
                        .suffix(" s"),
                );
            });
            widgets::mono_muted(
                ui,
                "A paused message is forwarded unchanged when the hold timeout expires. Chunked bodies are paused while they fit the body limit; close-delimited and oversized bodies pass through without pausing. WebSocket traffic is not intercepted.",
            );
            if let Some(error) = self.intercept.error.clone() {
                ui.label(RichText::new(error).small().color(theme::ERROR));
            }
        });
    }

    fn intercept_rules_card(&mut self, ui: &mut egui::Ui) {
        widgets::card(ui, |ui| {
            ui.horizontal(|ui| {
                ui.label(RichText::new("Match and replace").strong());
                ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                    let full = self.config.proxy.intercept.rules.len() >= MAX_INTERCEPT_RULES;
                    if ui
                        .add_enabled(!full, egui::Button::new("Add rule"))
                        .clicked()
                    {
                        self.config
                            .proxy
                            .intercept
                            .rules
                            .push(MatchReplaceRule::default());
                    }
                });
            });
            widgets::muted(
                ui,
                "Search text is literal and replaced in every matching header value or body, in rule order. Framing headers are recomputed and never rewritten.",
            );
            ui.add_space(6.0);

            if self.config.proxy.intercept.rules.is_empty() {
                widgets::mono_muted(ui, "No rules configured.");
                return;
            }

            let mut remove = None;
            for (index, rule) in self.config.proxy.intercept.rules.iter_mut().enumerate() {
                ui.push_id(index, |ui| {
                    ui.horizontal_wrapped(|ui| {
                        ui.checkbox(&mut rule.enabled, "On");
                        egui::ComboBox::from_id_salt(("rule_direction", index))
                            .selected_text(rule.direction.label())
                            .show_ui(ui, |ui| {
                                ui.selectable_value(
                                    &mut rule.direction,
                                    InterceptDirection::Request,
                                    "Request",
                                );
                                ui.selectable_value(
                                    &mut rule.direction,
                                    InterceptDirection::Response,
                                    "Response",
                                );
                            });
                        egui::ComboBox::from_id_salt(("rule_part", index))
                            .selected_text(rule.part.label())
                            .show_ui(ui, |ui| {
                                ui.selectable_value(
                                    &mut rule.part,
                                    InterceptPart::Headers,
                                    "Headers",
                                );
                                ui.selectable_value(&mut rule.part, InterceptPart::Body, "Body");
                            });
                        ui.add(
                            egui::TextEdit::singleline(&mut rule.search)
                                .hint_text("search")
                                .desired_width(160.0),
                        );
                        ui.add(
                            egui::TextEdit::singleline(&mut rule.replacement)
                                .hint_text("replacement")
                                .desired_width(160.0),
                        );
                        if ui.button("Remove").clicked() {
                            remove = Some(index);
                        }
                    });
                });
            }
            if let Some(index) = remove {
                self.config.proxy.intercept.rules.remove(index);
            }
            if self
                .config
                .proxy
                .intercept
                .rules
                .iter()
                .any(|rule| rule.search.is_empty())
            {
                ui.label(
                    RichText::new("Every rule needs search text before settings can be applied.")
                        .small()
                        .color(theme::WARNING),
                );
            }
            ui.add_space(4.0);
            if ui.button("Apply rules").clicked() {
                self.apply_intercept_settings();
            }
        });
    }

    fn intercept_pending_card(&mut self, ui: &mut egui::Ui, project_id: rustsec_common::ProjectId) {
        widgets::card(ui, |ui| {
            ui.horizontal(|ui| {
                ui.label(RichText::new("Paused messages").strong());
                ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                    if ui.button("Refresh").clicked() {
                        self.submit(OpRequest::ListIntercepts { project_id });
                    }
                    widgets::mono_muted(ui, format!("{} waiting", self.intercept.pending.len()));
                    let any = !self.intercept.pending.is_empty();
                    if ui.add_enabled(any, egui::Button::new("Drop all")).clicked() {
                        self.intercept.error = None;
                        self.submit(OpRequest::ResolveAllIntercepts {
                            project_id,
                            drop: true,
                        });
                    }
                    if ui
                        .add_enabled(any, egui::Button::new("Forward all"))
                        .clicked()
                    {
                        self.intercept.error = None;
                        self.submit(OpRequest::ResolveAllIntercepts {
                            project_id,
                            drop: false,
                        });
                    }
                });
            });
            ui.add_space(6.0);

            if self.intercept.pending.is_empty() {
                widgets::mono_muted(
                    ui,
                    match self.proxy_state {
                        rustsec_common::ProxyState::Running { .. } => {
                            "Nothing is paused. Enable requests or responses above."
                        }
                        _ => "The proxy is stopped; start it from the project screen.",
                    },
                );
                return;
            }

            let rows: Vec<(rustsec_common::RequestId, String)> = self
                .intercept
                .pending
                .iter()
                .take(50)
                .map(|row| (row.id, format!("{}  {}", row.stage.label(), row.label())))
                .collect();
            for (id, label) in rows {
                let selected = self
                    .intercept
                    .editing
                    .as_ref()
                    .is_some_and(|row| row.id == id);
                let next = ui
                    .selectable_label(selected, RichText::new(label).monospace())
                    .clicked()
                    .then(|| {
                        self.intercept
                            .pending
                            .iter()
                            .find(|row| row.id == id)
                            .cloned()
                    })
                    .flatten();
                if let Some(row) = next {
                    self.load_intercept_editor(row);
                }
            }

            ui.add_space(10.0);
            self.intercept_editor(ui, project_id);
        });
    }

    #[allow(clippy::too_many_lines)]
    fn intercept_editor(&mut self, ui: &mut egui::Ui, project_id: rustsec_common::ProjectId) {
        let Some(row) = self.intercept.editing.clone() else {
            return;
        };
        widgets::eyebrow(ui, "Selected message");
        widgets::mono_muted(ui, row.label());
        ui.add_space(4.0);

        if row.stage == InterceptStage::Request {
            ui.horizontal(|ui| {
                ui.label("Method");
                ui.add(
                    egui::TextEdit::singleline(&mut self.intercept.method)
                        .desired_width(90.0)
                        .code_editor(),
                );
                ui.label("Path");
                ui.add(
                    egui::TextEdit::singleline(&mut self.intercept.target)
                        .desired_width(360.0)
                        .code_editor(),
                );
            });
            widgets::mono_muted(
                ui,
                format!(
                    "Destination is fixed: {}://{}:{}",
                    row.scheme, row.host, row.port
                ),
            );
        } else {
            ui.horizontal(|ui| {
                ui.label("Status");
                ui.add(
                    egui::TextEdit::singleline(&mut self.intercept.status)
                        .desired_width(70.0)
                        .code_editor(),
                );
                ui.label(
                    RichText::new(format!("{} {}", row.method, row.target))
                        .monospace()
                        .small(),
                );
            });
        }

        ui.label(RichText::new("Headers").small().strong());
        ui.add(
            egui::TextEdit::multiline(&mut self.intercept.headers)
                .code_editor()
                .desired_rows(6)
                .desired_width(f32::INFINITY),
        );

        ui.label(RichText::new("Body").small().strong());
        if self.intercept.body_editable {
            ui.add(
                egui::TextEdit::multiline(&mut self.intercept.body)
                    .code_editor()
                    .desired_rows(6)
                    .desired_width(f32::INFINITY),
            );
        } else {
            widgets::mono_muted(
                ui,
                "Binary body: it is forwarded unchanged. Match-and-replace rules can still rewrite it on the wire.",
            );
            egui::ScrollArea::vertical()
                .id_salt("intercept_binary_body")
                .max_height(120.0)
                .show(ui, |ui| {
                    ui.label(
                        RichText::new(hex_preview(&row.body, 256))
                            .monospace()
                            .small(),
                    );
                });
        }

        if let Some(error) = self.intercept.error.clone() {
            ui.label(RichText::new(error).small().color(theme::ERROR));
        }

        ui.add_space(6.0);
        ui.horizontal(|ui| {
            if ui.button("Drop").clicked() {
                self.intercept.error = None;
                self.submit(OpRequest::ResolveIntercept {
                    project_id,
                    request_id: row.id,
                    action: InterceptAction::Drop,
                });
            }
            if ui.button("Forward").clicked() {
                match self.build_intercept_edit(&row) {
                    Ok(edit) => {
                        self.intercept.error = None;
                        self.submit(OpRequest::ResolveIntercept {
                            project_id,
                            request_id: row.id,
                            action: InterceptAction::Forward(edit),
                        });
                    }
                    Err(error) => self.intercept.error = Some(error),
                }
            }
        });
    }

    fn build_intercept_edit(&self, row: &PendingIntercept) -> Result<InterceptEdit, String> {
        let headers = if self.intercept.headers == headers_text(&row.headers, true) {
            row.headers.clone()
        } else {
            parse_header_lines(&self.intercept.headers)?
        };
        let body = if self.intercept.body_editable {
            self.intercept.body.clone().into_bytes()
        } else {
            row.body.clone()
        };
        if row.stage == InterceptStage::Response {
            let status = self
                .intercept
                .status
                .trim()
                .parse::<u16>()
                .map_err(|_| "Status must be a number between 100 and 599.".to_owned())?;
            return Ok(InterceptEdit {
                method: row.method.clone(),
                target: row.target.clone(),
                status: Some(status),
                headers,
                body,
            });
        }
        let method = self.intercept.method.trim().to_owned();
        if method.is_empty() {
            return Err("Method must not be empty.".into());
        }
        Ok(InterceptEdit {
            method,
            target: self.intercept.target.trim().to_owned(),
            status: None,
            headers,
            body,
        })
    }

    fn apply_intercept_settings(&mut self) {
        if let Err(error) = self.config.proxy.intercept.validate() {
            self.intercept.error = Some(error);
            return;
        }
        self.intercept.error = None;
        self.submit(OpRequest::SaveConfig {
            config: self.config.clone(),
        });
    }
}
