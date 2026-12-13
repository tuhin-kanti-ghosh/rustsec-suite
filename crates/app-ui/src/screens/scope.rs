//! Project scope: include/exclude rules and the private-target opt-in.

use egui::RichText;
use rustsec_common::{ScopeKind, ScopeSpec};
use rustsec_core::OpRequest;

use crate::{SuiteApp, theme, widgets};

impl SuiteApp {
    #[allow(clippy::too_many_lines)]
    pub(crate) fn scope_screen(&mut self, ui: &mut egui::Ui) {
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
                widgets::eyebrow(ui, "Authorization");
                ui.heading("Scope");
                widgets::muted(
                    ui,
                    "Only listed targets may be proxied. An empty include list blocks all traffic, and excludes always win.",
                );
                ui.add_space(12.0);

                widgets::card(ui, |ui| {
                    ui.label(RichText::new("Add rule").strong());
                    ui.add_space(4.0);
                    ui.horizontal_wrapped(|ui| {
                        ui.add(
                            egui::TextEdit::singleline(&mut self.scope.pattern)
                                .hint_text("example.com, *.example.com:8443, 10.0.0.0/8")
                                .desired_width(320.0),
                        );
                        egui::ComboBox::from_id_salt("scope_kind")
                            .selected_text(self.scope.kind.as_str())
                            .show_ui(ui, |ui| {
                                ui.selectable_value(
                                    &mut self.scope.kind,
                                    ScopeKind::Include,
                                    "include",
                                );
                                ui.selectable_value(
                                    &mut self.scope.kind,
                                    ScopeKind::Exclude,
                                    "exclude",
                                );
                            });
                        let parse_error = if self.scope.pattern.trim().is_empty() {
                            None
                        } else {
                            ScopeSpec::parse(&self.scope.pattern, self.scope.kind)
                                .err()
                                .map(|e| e.to_string())
                        };
                        let can_add = parse_error.is_none()
                            && !self.scope.pattern.trim().is_empty();
                        if widgets::primary_button(ui, "Add").clicked() && can_add {
                            self.submit(OpRequest::AddScopeRule {
                                project_id: project.id,
                                pattern: self.scope.pattern.trim().to_owned(),
                                kind: self.scope.kind,
                            });
                        }
                    });
                    let live_error = if self.scope.pattern.trim().is_empty() {
                        None
                    } else {
                        ScopeSpec::parse(&self.scope.pattern, self.scope.kind)
                            .err()
                            .map(|e| e.to_string())
                    };
                    if let Some(error) = live_error.or_else(|| self.scope.error.clone()) {
                        ui.colored_label(theme::ERROR, error);
                    }
                    ui.add_space(6.0);
                    let mut allow = self.scope.allow_private_targets;
                    if ui
                        .checkbox(
                            &mut allow,
                            "Allow private and loopback targets (needed for local labs)",
                        )
                        .changed()
                    {
                        self.submit(OpRequest::SetAllowPrivateTargets {
                            project_id: project.id,
                            allow,
                        });
                    }
                    widgets::muted(
                        ui,
                        "When off, loopback, private, link-local, and metadata addresses are blocked even when the host is listed.",
                    );
                });
                ui.add_space(10.0);

                widgets::card(ui, |ui| {
                    ui.label(RichText::new("Rules").strong());
                    ui.add_space(6.0);
                    if self.scope.rules.is_empty() {
                        widgets::mono_muted(
                            ui,
                            "No rules yet. Every request will be blocked until an include rule matches.",
                        );
                    } else {
                        let mut remove_id = None;
                        for rule in &self.scope.rules {
                            ui.horizontal(|ui| {
                                let (label, color) = match rule.spec.kind {
                                    ScopeKind::Include => ("include", theme::SUCCESS),
                                    ScopeKind::Exclude => ("exclude", theme::ERROR),
                                };
                                ui.label(RichText::new(label).strong().color(color));
                                ui.label(
                                    RichText::new(&rule.spec.pattern).monospace().small(),
                                );
                                widgets::mono_muted(
                                    ui,
                                    format!(
                                        "host {} \u{00b7} port {}",
                                        rule.spec.host,
                                        rule.spec
                                            .port
                                            .map_or_else(|| "any".into(), |p| p.to_string())
                                    ),
                                );
                                ui.with_layout(
                                    egui::Layout::right_to_left(egui::Align::Center),
                                    |ui| {
                                        if ui.button("Remove").clicked() {
                                            remove_id = Some(rule.id);
                                        }
                                    },
                                );
                            });
                        }
                        if let Some(rule_id) = remove_id {
                            self.submit(OpRequest::DeleteScopeRule {
                                project_id: project.id,
                                rule_id,
                            });
                        }
                    }
                });
            });
    }
}
