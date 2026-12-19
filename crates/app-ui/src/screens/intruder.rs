//! Intruder: fuzz one request template with payload sets.

use std::time::Duration;

use egui::RichText;
use rustsec_common::{DirectRequest, IntruderMode, normalize_saved_item_name};
use rustsec_core::{
    INTRUDER_MARKER, MAX_INTRUDER_PAYLOAD_SETS, MAX_INTRUDER_PAYLOADS, OpRequest,
    intruder_marker_count,
};

use crate::{SuiteApp, theme, widgets};

use super::{
    auth::{auth_profile_picker, selected_auth_profile_hint},
    repeater::parse_header_lines,
};

fn mode_label(mode: IntruderMode) -> &'static str {
    match mode {
        IntruderMode::Sniper => "Sniper",
        IntruderMode::BatteringRam => "Battering ram",
        IntruderMode::Pitchfork => "Pitchfork",
        IntruderMode::ClusterBomb => "Cluster bomb",
    }
}

fn mode_hint(mode: IntruderMode) -> &'static str {
    match mode {
        IntruderMode::Sniper => {
            "One marker and one payload set: each payload replaces the marker once."
        }
        IntruderMode::BatteringRam => {
            "One payload set: each payload replaces every marker in the template."
        }
        IntruderMode::Pitchfork => {
            "One payload set per marker: sets advance in lockstep and stop at the shortest."
        }
        IntruderMode::ClusterBomb => {
            "One payload set per marker: every combination of payloads is sent."
        }
    }
}

fn parse_payloads(text: &str) -> Vec<String> {
    text.lines()
        .filter(|line| !line.is_empty())
        .map(ToOwned::to_owned)
        .collect()
}

fn payload_count(text: &str) -> usize {
    text.lines().filter(|line| !line.is_empty()).count()
}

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
                    format!(
                        "Mark insertion points with {INTRUDER_MARKER} and send attempts from up to {MAX_INTRUDER_PAYLOAD_SETS} payload sets. Every attempt is scope-checked and recorded."
                    ),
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
                            ui.label("Mode");
                            egui::ComboBox::from_id_salt("intruder_mode")
                                .selected_text(mode_label(self.intruder.mode))
                                .show_ui(ui, |ui| {
                                    for mode in IntruderMode::ALL {
                                        ui.selectable_value(
                                            &mut self.intruder.mode,
                                            mode,
                                            mode_label(mode),
                                        );
                                    }
                                });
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
                    widgets::muted(ui, mode_hint(self.intruder.mode));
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
                    self.intruder_payload_editors(ui);
                    if let Some(error) = &validation_error {
                        ui.colored_label(theme::ERROR, error);
                    }
                    if let Some(error) = &self.intruder.error {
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
                            && let Some(template) = self.build_intruder_request()
                        {
                            self.intruder.rows.clear();
                            self.intruder.results_loaded_for = None;
                            self.intruder.error = None;
                            self.submit(OpRequest::StartIntruder {
                                project_id: project.id,
                                template,
                                mode: self.intruder.mode,
                                payload_sets: self.intruder.active_payload_sets(),
                                auth_profile_id: self.intruder.auth_profile_id,
                            });
                        }
                    });
                });
                ui.add_space(10.0);
                self.intruder_saved_panel(ui, project.id);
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
                                    for label in ["Payloads", "Status", "Length", "Duration", "Error", ""] {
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
                                        let payloads = row.payloads.join(" | ");
                                        ui.label(RichText::new(payloads).monospace().small());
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

    fn intruder_saved_panel(&mut self, ui: &mut egui::Ui, project_id: rustsec_common::ProjectId) {
        widgets::card(ui, |ui| {
            ui.label(RichText::new("Attack presets").strong());
            widgets::muted(
                ui,
                "Store the current template, mode, payload sets, and auth profile in this project.",
            );
            ui.add_space(6.0);
            let selected_label = self
                .intruder
                .saved_id
                .and_then(|id| self.intruder_attacks.iter().find(|attack| attack.id == id))
                .map_or_else(
                    || "Select an attack preset".to_owned(),
                    |attack| attack.name.clone(),
                );
            let can_use = self
                .intruder
                .saved_id
                .is_some_and(|id| self.intruder_attacks.iter().any(|attack| attack.id == id));
            let mut load_clicked = false;
            let mut delete_clicked = false;
            ui.horizontal(|ui| {
                ui.label("Saved");
                egui::ComboBox::from_id_salt("intruder_saved_attack")
                    .selected_text(selected_label)
                    .show_ui(ui, |ui| {
                        if self.intruder_attacks.is_empty() {
                            ui.label("No attack presets yet.");
                        }
                        for attack in &self.intruder_attacks {
                            ui.selectable_value(
                                &mut self.intruder.saved_id,
                                Some(attack.id),
                                &attack.name,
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
                && self.intruder_validation_error().is_none()
                && !self.intruder.save_name.trim().is_empty();
            let mut save_clicked = false;
            ui.horizontal(|ui| {
                ui.label("Name");
                ui.add(
                    egui::TextEdit::singleline(&mut self.intruder.save_name)
                        .hint_text("e.g. Login fuzz")
                        .desired_width(260.0),
                );
                if ui
                    .add_enabled(can_save, widgets::primary_button_widget(ui, "Save preset"))
                    .clicked()
                {
                    save_clicked = true;
                }
            });
            if save_clicked {
                self.save_intruder_attack(project_id);
            }
            if load_clicked
                && let Some(attack) = self
                    .intruder
                    .saved_id
                    .and_then(|id| self.intruder_attacks.iter().find(|attack| attack.id == id))
                    .cloned()
            {
                self.load_intruder_attack(&attack);
            }
            if delete_clicked && let Some(attack_id) = self.intruder.saved_id {
                self.intruder.error = None;
                self.submit(OpRequest::DeleteIntruderAttack {
                    project_id,
                    attack_id,
                });
            }
        });
    }

    fn save_intruder_attack(&mut self, project_id: rustsec_common::ProjectId) {
        self.intruder.error = None;
        let name = match normalize_saved_item_name(&self.intruder.save_name) {
            Ok(name) => name,
            Err(error) => {
                self.intruder.error = Some(error.to_string());
                return;
            }
        };
        let Some(template) = self.build_intruder_request() else {
            self.intruder.error = Some("Template fields are invalid.".into());
            return;
        };
        self.submit(OpRequest::AddIntruderAttack {
            project_id,
            name,
            template,
            mode: self.intruder.mode,
            payload_sets: self.intruder.active_payload_sets(),
            auth_profile_id: self.intruder.auth_profile_id,
        });
    }

    fn intruder_payload_editors(&mut self, ui: &mut egui::Ui) {
        match self.intruder.mode {
            IntruderMode::Sniper | IntruderMode::BatteringRam => {
                if self.intruder.payload_sets.is_empty() {
                    self.intruder.payload_sets.push(String::new());
                }
                ui.label(RichText::new("Payloads (one per line)").strong());
                if let Some(text) = self.intruder.payload_sets.first_mut() {
                    ui.add(
                        egui::TextEdit::multiline(text)
                            .desired_rows(5)
                            .desired_width(f32::INFINITY)
                            .font(egui::FontId::monospace(13.0)),
                    );
                }
            }
            IntruderMode::Pitchfork | IntruderMode::ClusterBomb => {
                ui.label(
                    RichText::new("Payload sets (one per marker, in template order)").strong(),
                );
                let mut remove = None;
                let set_count = self.intruder.payload_sets.len();
                for (index, text) in self.intruder.payload_sets.iter_mut().enumerate() {
                    ui.horizontal(|ui| {
                        ui.label(RichText::new(format!("Set {}", index + 1)).strong());
                        if set_count > 1 && ui.small_button("Remove").clicked() {
                            remove = Some(index);
                        }
                    });
                    ui.add(
                        egui::TextEdit::multiline(text)
                            .desired_rows(3)
                            .desired_width(f32::INFINITY)
                            .font(egui::FontId::monospace(13.0)),
                    );
                    ui.add_space(4.0);
                }
                if let Some(index) = remove {
                    self.intruder.payload_sets.remove(index);
                }
                if self.intruder.payload_sets.len() < MAX_INTRUDER_PAYLOAD_SETS
                    && ui.button("Add payload set").clicked()
                {
                    self.intruder.payload_sets.push(String::new());
                }
            }
        }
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
            && !self.intruder.path.contains(INTRUDER_MARKER)
        {
            return Some("Path must start with '/'.".into());
        }
        if parse_header_lines(&self.intruder.headers_text).is_err() {
            return Some("Headers must look like `Name: value` per line.".into());
        }
        let Some(template) = self.build_intruder_request() else {
            return Some("Template fields are invalid.".into());
        };
        let markers = intruder_marker_count(&template);
        if markers == 0 {
            return Some(format!("Template contains no {INTRUDER_MARKER} marker."));
        }
        if markers > MAX_INTRUDER_PAYLOAD_SETS {
            return Some(format!(
                "Template has {markers} markers; the maximum is {MAX_INTRUDER_PAYLOAD_SETS}."
            ));
        }
        match self.intruder.mode {
            IntruderMode::Sniper => {
                if markers != 1 {
                    return Some(format!(
                        "Sniper mode needs exactly one {INTRUDER_MARKER} marker. Use Battering ram for multiple markers."
                    ));
                }
                self.single_payload_set_error()
            }
            IntruderMode::BatteringRam => self.single_payload_set_error(),
            IntruderMode::Pitchfork | IntruderMode::ClusterBomb => {
                let sets = &self.intruder.payload_sets;
                if sets.len() != markers {
                    return Some(format!(
                        "{} needs one payload set per marker ({markers} markers, {} sets).",
                        mode_label(self.intruder.mode),
                        sets.len()
                    ));
                }
                for (index, text) in sets.iter().enumerate() {
                    let count = payload_count(text);
                    if count == 0 {
                        return Some(format!("Payload set {} is empty.", index + 1));
                    }
                    if count > MAX_INTRUDER_PAYLOADS {
                        return Some(format!(
                            "Payload set {} exceeds the maximum of {MAX_INTRUDER_PAYLOADS}.",
                            index + 1
                        ));
                    }
                }
                if self.intruder.mode == IntruderMode::ClusterBomb {
                    let mut total = 1usize;
                    for text in sets {
                        total = total.saturating_mul(payload_count(text));
                        if total > MAX_INTRUDER_PAYLOADS {
                            return Some(format!(
                                "Cluster bomb would exceed the maximum of {MAX_INTRUDER_PAYLOADS} attempts."
                            ));
                        }
                    }
                }
                None
            }
        }
    }

    fn single_payload_set_error(&self) -> Option<String> {
        let count = self
            .intruder
            .payload_sets
            .first()
            .map_or(0, |text| payload_count(text));
        if count == 0 {
            return Some("Add at least one payload.".into());
        }
        if count > MAX_INTRUDER_PAYLOADS {
            return Some(format!(
                "Payload list exceeds the maximum of {MAX_INTRUDER_PAYLOADS}."
            ));
        }
        None
    }

    fn build_intruder_request(&self) -> Option<DirectRequest> {
        let port = self.intruder.port_text.trim().parse().ok()?;
        let headers = parse_header_lines(&self.intruder.headers_text).ok()?;
        Some(DirectRequest {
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
        })
    }
}

impl crate::app::IntruderState {
    fn active_payload_sets(&self) -> Vec<Vec<String>> {
        match self.mode {
            IntruderMode::Sniper | IntruderMode::BatteringRam => self
                .payload_sets
                .first()
                .map(|text| vec![parse_payloads(text)])
                .unwrap_or_default(),
            IntruderMode::Pitchfork | IntruderMode::ClusterBomb => self
                .payload_sets
                .iter()
                .map(|text| parse_payloads(text))
                .collect(),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use rustsec_configuration::{AppConfig, AppPaths};
    use rustsec_core::CoreOps;
    use rustsec_event_system::EventBus;

    fn configured(
        mode: IntruderMode,
        path: &str,
        payload_sets: &[&str],
    ) -> (tempfile::TempDir, SuiteApp) {
        let dir = tempfile::tempdir().unwrap();
        let paths = AppPaths::from_dirs(dir.path().join("config"), dir.path().join("data"));
        let bus = EventBus::new(16);
        let ops = CoreOps::start(paths.clone(), AppConfig::default(), bus.clone()).unwrap();
        let mut app = SuiteApp::new(AppConfig::default(), paths, ops, &bus);
        app.intruder.host = "127.0.0.1".into();
        app.intruder.port_text = "8080".into();
        app.intruder.path = path.into();
        app.intruder.mode = mode;
        app.intruder.payload_sets = payload_sets.iter().map(|text| (*text).to_owned()).collect();
        (dir, app)
    }

    #[test]
    fn sniper_requires_one_marker_and_one_nonempty_payload_set() {
        let (_dir, app) = configured(IntruderMode::Sniper, "/{{payload}}/{{payload}}", &["a"]);
        assert!(
            app.intruder_validation_error()
                .unwrap()
                .contains("exactly one")
        );

        let (_dir, app) = configured(IntruderMode::Sniper, "/{{payload}}", &[""]);
        assert!(
            app.intruder_validation_error()
                .unwrap()
                .contains("at least one")
        );

        let (_dir, app) = configured(IntruderMode::Sniper, "/{{payload}}", &["a\nb"]);
        assert_eq!(app.intruder_validation_error(), None);
        assert_eq!(
            app.intruder.active_payload_sets(),
            vec![payload_list(&["a", "b"])]
        );
    }

    #[test]
    fn multi_marker_modes_require_one_nonempty_set_per_marker() {
        let (_dir, app) = configured(
            IntruderMode::Pitchfork,
            "/{{payload}}/{{payload}}",
            &["a\nb"],
        );
        assert!(
            app.intruder_validation_error()
                .unwrap()
                .contains("one payload set per marker")
        );

        let (_dir, app) = configured(
            IntruderMode::Pitchfork,
            "/{{payload}}/{{payload}}",
            &["a", ""],
        );
        assert!(app.intruder_validation_error().unwrap().contains("set 2"));

        let (_dir, app) = configured(
            IntruderMode::Pitchfork,
            "/{{payload}}/{{payload}}",
            &["a\nb", "1"],
        );
        assert_eq!(app.intruder_validation_error(), None);
        assert_eq!(
            app.intruder.active_payload_sets(),
            vec![payload_list(&["a", "b"]), payload_list(&["1"])]
        );

        let (_dir, app) = configured(
            IntruderMode::BatteringRam,
            "/{{payload}}/{{payload}}",
            &["x", "ignored"],
        );
        assert_eq!(app.intruder_validation_error(), None);
        assert_eq!(
            app.intruder.active_payload_sets(),
            vec![payload_list(&["x"])]
        );
    }

    #[test]
    fn cluster_bomb_rejects_combinations_over_the_attempt_cap() {
        let left = (0..71).map(|i| format!("p{i}")).collect::<Vec<_>>();
        let right = (0..71).map(|i| format!("q{i}")).collect::<Vec<_>>();
        let left_text = left.join("\n");
        let right_text = right.join("\n");
        let (_dir, app) = configured(
            IntruderMode::ClusterBomb,
            "/{{payload}}/{{payload}}",
            &[&left_text, &right_text],
        );
        assert!(
            app.intruder_validation_error()
                .unwrap()
                .contains("maximum of 5000")
        );
    }

    fn payload_list(values: &[&str]) -> Vec<String> {
        values.iter().map(|value| (*value).to_owned()).collect()
    }
}
