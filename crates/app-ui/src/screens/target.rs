//! Target: site map derived from captured history plus scan controls.

use std::{collections::BTreeMap, time::Duration};

use egui::RichText;
use rustsec_common::ScanMode;
use rustsec_core::OpRequest;

use crate::{SuiteApp, widgets};

impl SuiteApp {
    #[allow(clippy::too_many_lines)]
    pub(crate) fn target_screen(&mut self, ui: &mut egui::Ui) {
        let Some(project) = self.open_project.clone() else {
            self.screen = crate::app::Screen::Launcher;
            return;
        };

        if self.target.scan_running
            && self
                .target
                .last_poll
                .is_none_or(|at| at.elapsed() >= Duration::from_millis(500))
        {
            self.target.last_poll = Some(std::time::Instant::now());
            self.submit(OpRequest::ScanStatus);
            ui.ctx().request_repaint_after(Duration::from_millis(500));
        }

        egui::ScrollArea::vertical()
            .auto_shrink([false; 2])
            .show(ui, |ui| {
                if ui.button("< Project").clicked() {
                    self.go_project();
                }
                ui.add_space(8.0);
                widgets::eyebrow(ui, "Attack surface");
                ui.heading("Target site map");
                widgets::muted(
                    ui,
                    "Derived from captured traffic. Passive scans send nothing; active scans send bounded probes and record them.",
                );
                ui.add_space(12.0);

                widgets::card(ui, |ui| {
                    ui.horizontal_wrapped(|ui| {
                        if widgets::primary_button(ui, "Run passive scan").clicked()
                            && !self.target.scan_running
                        {
                            self.submit(OpRequest::StartScan {
                                project_id: project.id,
                                mode: ScanMode::Passive,
                            });
                        }
                        if ui
                            .add_enabled(!self.target.scan_running, egui::Button::new("Run active scan"))
                            .clicked()
                        {
                            self.submit(OpRequest::StartScan {
                                project_id: project.id,
                                mode: ScanMode::Active,
                            });
                        }
                        if self.target.scan_running
                            && ui.button("Stop scan").clicked()
                        {
                            self.submit(OpRequest::CancelScan);
                        }
                        if ui.button("Findings").clicked() {
                            self.open_findings();
                        }
                    });
                    if self.target.scan_running {
                        widgets::mono_muted(
                            ui,
                            format!(
                                "Active scan running: {} / {} targets checked",
                                self.target.scan_checked, self.target.scan_total
                            ),
                        );
                    }
                });
                ui.add_space(10.0);

                if self.target.nodes.is_empty() {
                    widgets::card(ui, |ui| {
                        widgets::mono_muted(
                            ui,
                            "No traffic captured yet. Start the proxy or send a Repeater request to build the map.",
                        );
                    });
                    return;
                }

                let mut groups: BTreeMap<(String, String, u16), Vec<usize>> = BTreeMap::new();
                for (index, node) in self.target.nodes.iter().enumerate() {
                    groups
                        .entry((node.scheme.clone(), node.host.clone(), node.port))
                        .or_default()
                        .push(index);
                }
                for ((scheme, host, port), indices) in &groups {
                    let total: u32 = indices
                        .iter()
                        .map(|&i| self.target.nodes[i].exchange_count)
                        .sum();
                    egui::CollapsingHeader::new(
                        RichText::new(format!("{scheme}://{host}:{port}"))
                            .strong()
                            .monospace(),
                    )
                    .id_salt(format!("host-{scheme}-{host}-{port}"))
                    .default_open(true)
                    .show(ui, |ui| {
                        widgets::mono_muted(ui, format!("{total} exchange(s)"));
                        egui::Grid::new(format!("site-{scheme}-{host}-{port}"))
                            .num_columns(4)
                            .spacing([14.0, 6.0])
                            .striped(true)
                            .show(ui, |ui| {
                                for label in ["Path", "Exchanges", "Last status", "Last seen"] {
                                    ui.label(
                                        RichText::new(label)
                                            .small()
                                            .strong()
                                            .color(ui.visuals().weak_text_color()),
                                    );
                                }
                                ui.end_row();
                                for &index in indices {
                                    let node = &self.target.nodes[index];
                                    ui.label(RichText::new(&node.path).monospace().small());
                                    ui.label(
                                        RichText::new(node.exchange_count.to_string())
                                            .monospace()
                                            .small(),
                                    );
                                    ui.label(
                                        RichText::new(
                                            node.last_status.map_or_else(
                                                || "\u{2014}".to_owned(),
                                                |s| s.to_string(),
                                            ),
                                        )
                                        .monospace()
                                        .small(),
                                    );
                                    ui.label(
                                        RichText::new(node.last_seen.format("%m-%d %H:%M").to_string())
                                            .monospace()
                                            .small(),
                                    );
                                    ui.end_row();
                                }
                            });
                    });
                    ui.add_space(6.0);
                }
            });
    }
}
