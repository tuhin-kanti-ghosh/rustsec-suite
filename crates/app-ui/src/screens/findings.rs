//! Findings: triage list for scanner results.

use egui::{Align, Layout, RichText};
use rustsec_common::{
    DEFAULT_REPORT_TEMPLATE, Finding, FindingStatus, REPORT_TEMPLATE_PLACEHOLDERS, Severity,
    normalize_report_template_name, validate_report_template_body,
};
use rustsec_core::OpRequest;

use crate::{SuiteApp, theme, widgets};

pub(crate) fn validate_report_template_input(
    name: &str,
    body: &str,
) -> Result<(String, String), String> {
    let name = normalize_report_template_name(name).map_err(|error| error.to_string())?;
    validate_report_template_body(body).map_err(|error| error.to_string())?;
    Ok((name, body.to_owned()))
}

fn severity_color(severity: Severity, ui: &egui::Ui) -> egui::Color32 {
    match severity {
        Severity::Info => ui.visuals().weak_text_color(),
        Severity::Low => theme::accent(ui),
        Severity::Medium => theme::WARNING,
        Severity::High => theme::ERROR,
    }
}

impl SuiteApp {
    #[allow(clippy::too_many_lines)]
    pub(crate) fn findings_screen(&mut self, ui: &mut egui::Ui) {
        let Some(project) = self.open_project.clone() else {
            self.screen = crate::app::Screen::Launcher;
            return;
        };

        if let Some(selected) = self.findings.selected.clone() {
            self.ensure_notes_loaded(rustsec_common::NoteParent::Finding(selected.id));
        }

        egui::ScrollArea::vertical()
            .auto_shrink([false; 2])
            .show(ui, |ui| {
                if ui.button("< Target").clicked() {
                    self.open_target();
                }
                ui.add_space(8.0);
                widgets::eyebrow(ui, "Scanner");
                ui.heading("Findings");
                widgets::muted(ui, "Observations from passive and active checks. Evidence states exactly what was observed.");
                ui.add_space(12.0);

                let before_severity = self.findings.severity_filter;
                let before_status = self.findings.status_filter;
                widgets::card(ui, |ui| {
                    ui.horizontal(|ui| {
                        ui.label("Severity");
                        egui::ComboBox::from_id_salt("findings_severity")
                            .selected_text(match self.findings.severity_filter {
                                None => "All severities",
                                Some(Severity::Info) => "Info",
                                Some(Severity::Low) => "Low",
                                Some(Severity::Medium) => "Medium",
                                Some(Severity::High) => "High",
                            })
                            .show_ui(ui, |ui| {
                                ui.selectable_value(&mut self.findings.severity_filter, None, "All severities");
                                ui.selectable_value(&mut self.findings.severity_filter, Some(Severity::Info), "Info");
                                ui.selectable_value(&mut self.findings.severity_filter, Some(Severity::Low), "Low");
                                ui.selectable_value(&mut self.findings.severity_filter, Some(Severity::Medium), "Medium");
                                ui.selectable_value(&mut self.findings.severity_filter, Some(Severity::High), "High");
                            });
                        ui.label("Status");
                        egui::ComboBox::from_id_salt("findings_status")
                            .selected_text(match self.findings.status_filter {
                                None => "All statuses",
                                Some(FindingStatus::Open) => "Open",
                                Some(FindingStatus::Acknowledged) => "Acknowledged",
                                Some(FindingStatus::FalsePositive) => "False positive",
                            })
                            .show_ui(ui, |ui| {
                                ui.selectable_value(&mut self.findings.status_filter, None, "All statuses");
                                ui.selectable_value(&mut self.findings.status_filter, Some(FindingStatus::Open), "Open");
                                ui.selectable_value(&mut self.findings.status_filter, Some(FindingStatus::Acknowledged), "Acknowledged");
                                ui.selectable_value(&mut self.findings.status_filter, Some(FindingStatus::FalsePositive), "False positive");
                            });
                        if ui.button("Refresh").clicked() {
                            self.submit(OpRequest::ListFindings {
                                project_id: project.id,
                                severity: self.findings.severity_filter,
                                status: self.findings.status_filter,
                            });
                        }
                    });
                });
                if self.findings.severity_filter != before_severity
                    || self.findings.status_filter != before_status
                {
                    self.submit(OpRequest::ListFindings {
                        project_id: project.id,
                        severity: self.findings.severity_filter,
                        status: self.findings.status_filter,
                    });
                }
                ui.add_space(10.0);
                widgets::card(ui, |ui| {
                    ui.horizontal_wrapped(|ui| {
                        let selected_label = self
                            .report_templates
                            .selected_id
                            .and_then(|id| {
                                self.report_templates
                                    .rows
                                    .iter()
                                    .find(|template| template.id == id)
                            })
                            .map_or_else(|| "Built-in layout".to_owned(), |t| t.name.clone());
                        ui.label("Template");
                        egui::ComboBox::from_id_salt("findings_report_template")
                            .selected_text(selected_label)
                            .show_ui(ui, |ui| {
                                ui.selectable_value(
                                    &mut self.report_templates.selected_id,
                                    None,
                                    "Built-in layout",
                                );
                                for template in &self.report_templates.rows {
                                    ui.selectable_value(
                                        &mut self.report_templates.selected_id,
                                        Some(template.id),
                                        &template.name,
                                    );
                                }
                            });
                        let mut include_fp = self.include_false_positives;
                        if ui
                            .checkbox(&mut include_fp, "Include false positives")
                            .changed()
                        {
                            self.include_false_positives = include_fp;
                        }
                        if widgets::primary_button(ui, "Export report").clicked() {
                            self.report_templates.error = None;
                            self.submit(OpRequest::GenerateReport {
                                project_id: project.id,
                                include_false_positives: self.include_false_positives,
                                template_id: self.report_templates.selected_id,
                            });
                        }
                    });
                    widgets::muted(
                        ui,
                        "Writes a self-contained HTML report into the project reports/ directory.",
                    );
                });
                ui.add_space(10.0);

                widgets::card(ui, |ui| {
                    egui::CollapsingHeader::new(
                        RichText::new(format!(
                            "Report templates ({})",
                            self.report_templates.rows.len()
                        ))
                        .strong(),
                    )
                    .id_salt("findings_report_templates")
                    .default_open(!self.report_templates.rows.is_empty())
                    .show(ui, |ui| {
                        widgets::muted(
                            ui,
                            "Templates are raw HTML saved with this project. Placeholders are replaced at export with escaped data; {{findings}} is required.",
                        );
                        let placeholders = REPORT_TEMPLATE_PLACEHOLDERS
                            .iter()
                            .map(|name| format!("{{{{{name}}}}}"))
                            .collect::<Vec<_>>()
                            .join(" ");
                        widgets::mono_muted(ui, format!("Placeholders: {placeholders}"));
                        ui.add_space(6.0);
                        let mut delete_id = None;
                        if self.report_templates.rows.is_empty() {
                            widgets::mono_muted(ui, "No custom templates yet.");
                        } else {
                            for template in &self.report_templates.rows {
                                ui.horizontal(|ui| {
                                    ui.label(RichText::new(&template.name).strong().small());
                                    ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                                        if ui.button("Delete").clicked() {
                                            delete_id = Some(template.id);
                                        }
                                    });
                                });
                            }
                        }
                        if let Some(template_id) = delete_id {
                            self.submit(OpRequest::DeleteReportTemplate {
                                project_id: project.id,
                                template_id,
                            });
                        }
                        ui.add_space(8.0);
                        ui.label(RichText::new("Add template").strong());
                        ui.label("Name");
                        ui.add(
                            egui::TextEdit::singleline(&mut self.report_templates.name_input)
                                .hint_text("e.g. Client-facing summary")
                                .desired_width(320.0),
                        );
                        ui.add_space(4.0);
                        ui.horizontal(|ui| {
                            ui.label("HTML template");
                            if ui.button("Load built-in layout").clicked() {
                                DEFAULT_REPORT_TEMPLATE
                                    .clone_into(&mut self.report_templates.body_input);
                            }
                        });
                        ui.add(
                            egui::TextEdit::multiline(&mut self.report_templates.body_input)
                                .hint_text("<!DOCTYPE html> ... {{findings}} ...")
                                .desired_rows(6)
                                .desired_width(f32::INFINITY)
                                .font(egui::FontId::monospace(12.0)),
                        );
                        if let Some(error) = &self.report_templates.error {
                            ui.colored_label(theme::ERROR, error);
                        }
                        ui.add_space(6.0);
                        let can_add = self.pending == 0
                            && !self.report_templates.name_input.trim().is_empty()
                            && !self.report_templates.body_input.trim().is_empty();
                        if ui
                            .add_enabled(
                                can_add,
                                widgets::primary_button_widget(ui, "Add template"),
                            )
                            .clicked()
                        {
                            match validate_report_template_input(
                                &self.report_templates.name_input,
                                &self.report_templates.body_input,
                            ) {
                                Ok((name, body)) => {
                                    self.report_templates.error = None;
                                    self.submit(OpRequest::AddReportTemplate {
                                        project_id: project.id,
                                        name,
                                        body,
                                    });
                                }
                                Err(error) => self.report_templates.error = Some(error),
                            }
                        }
                    });
                });
                ui.add_space(10.0);

                if self.findings.rows.is_empty() {
                    widgets::card(ui, |ui| {
                        widgets::mono_muted(
                            ui,
                            "No findings match. Run a passive or active scan from the Target screen.",
                        );
                    });
                    return;
                }

                let mut selected_id = None;
                widgets::card(ui, |ui| {
                    egui::Grid::new("findings_table")
                        .num_columns(5)
                        .spacing([14.0, 6.0])
                        .striped(true)
                        .show(ui, |ui| {
                            for label in ["Severity", "Check", "Target", "Status", "Found"] {
                                ui.label(
                                    RichText::new(label)
                                        .small()
                                        .strong()
                                        .color(ui.visuals().weak_text_color()),
                                );
                            }
                            ui.end_row();
                            for finding in &self.findings.rows {
                                let is_selected = self
                                    .findings
                                    .selected
                                    .as_ref()
                                    .is_some_and(|s| s.id == finding.id);
                                let label = format!("{} {}", severity_label(finding.severity), finding.check_id);
                                if ui
                                    .selectable_label(is_selected, label)
                                    .clicked()
                                {
                                    selected_id = Some(finding.id);
                                }
                                ui.label(RichText::new(&finding.title).small());
                                ui.label(
                                    RichText::new(format!(
                                        "{}://{}:{}{}",
                                        finding.scheme, finding.host, finding.port, finding.path
                                    ))
                                    .monospace()
                                    .small(),
                                );
                                ui.label(RichText::new(finding.status.as_str()).small());
                                ui.label(
                                    RichText::new(finding.created_at.format("%m-%d %H:%M").to_string())
                                        .monospace()
                                        .small(),
                                );
                                ui.end_row();
                            }
                        });
                });
                if let Some(id) = selected_id
                    && let Some(finding) =
                        self.findings.rows.iter().find(|row| row.id == id).cloned()
                {
                    self.findings.selected = Some(finding);
                }
                ui.add_space(10.0);

                if let Some(finding) = self.findings.selected.clone() {
                    self.finding_detail(ui, project.id, &finding);
                }
            });
    }

    fn finding_detail(
        &mut self,
        ui: &mut egui::Ui,
        project_id: rustsec_common::ProjectId,
        finding: &Finding,
    ) {
        widgets::card(ui, |ui| {
            ui.horizontal(|ui| {
                ui.label(
                    RichText::new(severity_label(finding.severity))
                        .strong()
                        .color(severity_color(finding.severity, ui)),
                );
                ui.label(RichText::new(&finding.title).strong());
                ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                    if let Some(exchange_id) = finding.exchange_id
                        && ui.button("View exchange").clicked()
                    {
                        self.open_exchange(exchange_id);
                    }
                });
            });
            ui.add_space(6.0);
            widgets::mono_muted(
                ui,
                format!(
                    "{} \u{00b7} {} \u{00b7} {}://{}:{}{}",
                    finding.check_id,
                    finding.status.as_str(),
                    finding.scheme,
                    finding.host,
                    finding.port,
                    finding.path
                ),
            );
            ui.add_space(6.0);
            egui::ScrollArea::vertical()
                .id_salt("finding-evidence")
                .max_height(120.0)
                .auto_shrink([false, false])
                .show(ui, |ui| {
                    ui.label(RichText::new(&finding.evidence).monospace().small());
                });
            ui.add_space(8.0);
            ui.horizontal(|ui| {
                let set_status = |app: &mut SuiteApp, status: FindingStatus| {
                    app.submit(OpRequest::SetFindingStatus {
                        project_id,
                        finding_id: finding.id,
                        status,
                    });
                };
                if finding.status != FindingStatus::Acknowledged
                    && ui.button("Acknowledge").clicked()
                {
                    set_status(self, FindingStatus::Acknowledged);
                }
                if finding.status != FindingStatus::FalsePositive
                    && ui.button("Mark false positive").clicked()
                {
                    set_status(self, FindingStatus::FalsePositive);
                }
                if finding.status != FindingStatus::Open && ui.button("Reopen").clicked() {
                    set_status(self, FindingStatus::Open);
                }
            });
            ui.add_space(10.0);
            let notes = self.finding_notes.clone();
            self.notes_section(
                ui,
                project_id,
                rustsec_common::NoteParent::Finding(finding.id),
                &notes,
            );
        });
    }
}

fn severity_label(severity: Severity) -> &'static str {
    match severity {
        Severity::Info => "INFO",
        Severity::Low => "LOW",
        Severity::Medium => "MED",
        Severity::High => "HIGH",
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn report_template_input_is_validated_before_submit() {
        let (name, body) =
            validate_report_template_input("  Client audit  ", " <p>{{findings}}</p> ").unwrap();
        assert_eq!(name, "Client audit");
        assert_eq!(body, " <p>{{findings}}</p> ");

        assert!(
            validate_report_template_input("", "<p>{{findings}}</p>")
                .unwrap_err()
                .contains("name")
        );
        assert!(
            validate_report_template_input("x", "   ")
                .unwrap_err()
                .contains("body")
        );
        assert!(
            validate_report_template_input("x", "<p>{{secret}}</p>")
                .unwrap_err()
                .contains("unknown placeholder")
        );
        assert!(
            validate_report_template_input("x", "<p>static</p>")
                .unwrap_err()
                .contains("findings")
        );
    }
}
