//! Auth profiles: named reusable header sets applied to Repeater and Intruder.

use egui::{Align, Layout, RichText};
use rustsec_common::{
    AuthProfile, AuthProfileId, HeaderField, normalize_auth_profile_name,
    validate_auth_profile_headers,
};
use rustsec_core::OpRequest;

use super::repeater::parse_header_lines;
use crate::{SuiteApp, theme, widgets};

pub(crate) fn validate_auth_profile_input(
    name: &str,
    headers_text: &str,
) -> Result<(String, Vec<HeaderField>), String> {
    let name = normalize_auth_profile_name(name).map_err(|error| error.to_string())?;
    let headers = parse_header_lines(headers_text)?;
    validate_auth_profile_headers(&headers).map_err(|error| error.to_string())?;
    Ok((name, headers))
}

pub(crate) fn profile_headers_text(profile: &AuthProfile, reveal: bool) -> String {
    profile
        .headers
        .iter()
        .map(|header| {
            if reveal {
                format!(
                    "{}: {}",
                    header.name,
                    String::from_utf8_lossy(&header.value)
                )
            } else {
                format!("{}: ********", header.name)
            }
        })
        .collect::<Vec<_>>()
        .join("\n")
}

pub(crate) fn auth_profile_picker(
    ui: &mut egui::Ui,
    id_salt: &str,
    profiles: &[AuthProfile],
    selected: &mut Option<AuthProfileId>,
) {
    let selected_text = selected
        .and_then(|id| profiles.iter().find(|profile| profile.id == id))
        .map_or("None", |profile| profile.name.as_str());
    egui::ComboBox::from_id_salt(id_salt)
        .selected_text(selected_text)
        .show_ui(ui, |ui| {
            ui.selectable_value(selected, None, "None");
            for profile in profiles {
                ui.selectable_value(selected, Some(profile.id), &profile.name);
            }
        });
}

pub(crate) fn selected_auth_profile_hint(
    profiles: &[AuthProfile],
    selected: Option<AuthProfileId>,
) -> Option<String> {
    let profile = selected.and_then(|id| profiles.iter().find(|profile| profile.id == id))?;
    Some(format!(
        "Auth profile \"{}\" adds {} header(s) at send time, replacing request headers with the same name.",
        profile.name,
        profile.headers.len()
    ))
}

impl SuiteApp {
    #[allow(clippy::too_many_lines)]
    pub(crate) fn auth_screen(&mut self, ui: &mut egui::Ui) {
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
                widgets::eyebrow(ui, "Credentials");
                ui.heading("Auth profiles");
                widgets::muted(
                    ui,
                    "Named header sets for Repeater and Intruder. Select a profile in either tool and its headers are added at send time, replacing request headers with the same name.",
                );
                ui.add_space(12.0);

                widgets::card(ui, |ui| {
                    ui.label(RichText::new("Add profile").strong());
                    ui.add_space(4.0);
                    ui.label("Name");
                    ui.add(
                        egui::TextEdit::singleline(&mut self.auth.name_input)
                            .hint_text("e.g. Staging bearer token")
                            .desired_width(320.0),
                    );
                    ui.add_space(6.0);
                    ui.label("Headers");
                    ui.add(
                        egui::TextEdit::multiline(&mut self.auth.headers_input)
                            .hint_text("Authorization: Bearer token\nCookie: session=abc")
                            .desired_rows(4)
                            .desired_width(f32::INFINITY)
                            .font(egui::FontId::monospace(13.0)),
                    );
                    widgets::muted(
                        ui,
                        "One `Name: value` per line. Names must be unique; framing headers are canonicalized at send time.",
                    );
                    if let Some(error) = &self.auth.error {
                        ui.colored_label(theme::ERROR, error);
                    }
                    ui.add_space(8.0);
                    let can_add = self.pending == 0
                        && !self.auth.name_input.trim().is_empty()
                        && !self.auth.headers_input.trim().is_empty();
                    if ui
                        .add_enabled(
                            can_add,
                            widgets::primary_button_widget(ui, "Add profile"),
                        )
                        .clicked()
                    {
                        match validate_auth_profile_input(
                            &self.auth.name_input,
                            &self.auth.headers_input,
                        ) {
                            Ok((name, headers)) => {
                                self.auth.error = None;
                                self.submit(OpRequest::AddAuthProfile {
                                    project_id: project.id,
                                    name,
                                    headers,
                                });
                            }
                            Err(error) => self.auth.error = Some(error),
                        }
                    }
                });
                ui.add_space(10.0);

                widgets::card(ui, |ui| {
                    ui.horizontal(|ui| {
                        ui.label(RichText::new("Profiles").strong());
                        ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                            let mut reveal = self.reveal_secrets;
                            if ui.checkbox(&mut reveal, "Reveal secrets").changed() {
                                self.reveal_secrets = reveal;
                            }
                        });
                    });
                    widgets::muted(
                        ui,
                        "Values stay masked until revealed. Profiles live in the project database.",
                    );
                    ui.add_space(6.0);
                    let mut delete_id = None;
                    if self.auth.profiles.is_empty() {
                        widgets::mono_muted(ui, "No auth profiles yet.");
                    } else {
                        for profile in &self.auth.profiles {
                            ui.horizontal(|ui| {
                                ui.label(RichText::new(&profile.name).strong().small());
                                ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                                    if ui.button("Delete").clicked() {
                                        delete_id = Some(profile.id);
                                    }
                                });
                            });
                            ui.label(
                                RichText::new(profile_headers_text(profile, self.reveal_secrets))
                                    .monospace()
                                    .small(),
                            );
                            ui.add_space(4.0);
                        }
                    }
                    if let Some(profile_id) = delete_id {
                        self.submit(OpRequest::DeleteAuthProfile {
                            project_id: project.id,
                            profile_id,
                        });
                    }
                });
            });
    }
}

#[cfg(test)]
mod tests {
    use chrono::Utc;

    use super::*;

    #[test]
    fn profile_headers_stay_masked_until_revealed() {
        let profile = AuthProfile {
            id: AuthProfileId::generate(),
            name: "demo".into(),
            headers: vec![
                HeaderField {
                    name: "Authorization".into(),
                    value: b"Bearer secret".to_vec(),
                },
                HeaderField {
                    name: "Cookie".into(),
                    value: b"sid=secret".to_vec(),
                },
            ],
            created_at: Utc::now(),
        };
        assert_eq!(
            profile_headers_text(&profile, false),
            "Authorization: ********\nCookie: ********"
        );
        assert_eq!(
            profile_headers_text(&profile, true),
            "Authorization: Bearer secret\nCookie: sid=secret"
        );
    }

    #[test]
    fn input_validation_rejects_bad_profiles() {
        assert!(validate_auth_profile_input("", "Authorization: Bearer t").is_err());
        assert!(validate_auth_profile_input("x", "not-a-header").is_err());
        assert!(validate_auth_profile_input("x", "X-A: 1\nX-A: 2").is_err());
        assert!(validate_auth_profile_input("x", "X-A: one\rtwo").is_err());
        assert!(validate_auth_profile_input("x", "   ").is_err());

        let (name, headers) =
            validate_auth_profile_input("  staging ", "Authorization: Bearer t\nCookie: sid=1")
                .unwrap();
        assert_eq!(name, "staging");
        assert_eq!(
            headers,
            vec![
                HeaderField {
                    name: "Authorization".into(),
                    value: b"Bearer t".to_vec(),
                },
                HeaderField {
                    name: "Cookie".into(),
                    value: b"sid=1".to_vec(),
                },
            ]
        );
    }
}
