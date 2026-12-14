//! Exchange detail: heads with secret masking, body previews, copy actions.

use egui::RichText;
use rustsec_common::{ExchangeDetail, HeaderField, ScopeStatus};

use crate::{SuiteApp, theme, widgets};

const SENSITIVE_HEADERS: [&str; 5] = [
    "authorization",
    "cookie",
    "set-cookie",
    "proxy-authorization",
    "x-api-key",
];

pub(crate) fn mask_header_value(name: &str, value: &str, reveal: bool) -> String {
    if reveal || !SENSITIVE_HEADERS.contains(&name.to_ascii_lowercase().as_str()) {
        value.to_owned()
    } else {
        "********".to_owned()
    }
}

pub(crate) fn hex_preview(bytes: &[u8], max: usize) -> String {
    let take = bytes.len().min(max);
    bytes[..take]
        .chunks(16)
        .map(|chunk| {
            chunk
                .iter()
                .map(|b| format!("{b:02x}"))
                .collect::<Vec<_>>()
                .join(" ")
        })
        .collect::<Vec<_>>()
        .join("\n")
}

pub(crate) fn headers_text(headers: &[HeaderField], reveal: bool) -> String {
    headers
        .iter()
        .map(|header| {
            let value = String::from_utf8_lossy(&header.value);
            format!(
                "{}: {}",
                header.name,
                mask_header_value(&header.name, &value, reveal)
            )
        })
        .collect::<Vec<_>>()
        .join("\n")
}

pub(crate) fn body_preview(bytes: &[u8]) -> String {
    match std::str::from_utf8(bytes) {
        Ok(text) if !text.contains('\0') => text.to_owned(),
        _ => hex_preview(bytes, 512),
    }
}

fn mono_block(ui: &mut egui::Ui, id: &str, text: &str, max_height: f32) {
    egui::ScrollArea::vertical()
        .id_salt(id)
        .max_height(max_height)
        .auto_shrink([false, false])
        .show(ui, |ui| {
            ui.label(RichText::new(text).monospace().small());
        });
}

impl SuiteApp {
    #[allow(clippy::too_many_lines)]
    pub(crate) fn exchange_screen(&mut self, ui: &mut egui::Ui) {
        let Some(detail) = self.selected_exchange.clone() else {
            self.go_history();
            return;
        };
        let exchange = &detail.exchange;
        self.ensure_notes_loaded(rustsec_common::NoteParent::Exchange(exchange.id));

        egui::ScrollArea::vertical()
            .auto_shrink([false; 2])
            .show(ui, |ui| {
                ui.horizontal(|ui| {
                    if ui.button("< History").clicked() {
                        self.go_history();
                    }
                    if ui.button("Send to Repeater").clicked() {
                        let detail = detail.clone();
                        self.load_repeater_from_exchange(&detail);
                    }
                });
                ui.add_space(8.0);
                widgets::eyebrow(ui, "Exchange");
                ui.heading(format!(
                    "{} {}://{}:{}{}",
                    exchange.request.method,
                    exchange.scheme,
                    exchange.host,
                    exchange.port,
                    exchange.request.target
                ));
                if exchange.scheme == "https" && exchange.request.method != "CONNECT" {
                    widgets::muted(
                        ui,
                        "TLS intercepted with the local CA. Heads and bodies below are the decrypted bytes.",
                    );
                }
                ui.add_space(10.0);

                let mut reveal = self.reveal_secrets;
                if ui.checkbox(&mut reveal, "Reveal secrets").changed() {
                    self.reveal_secrets = reveal;
                }
                widgets::muted(
                    ui,
                    "Sensitive header values stay masked until revealed. Copy actions always copy the raw stored bytes.",
                );
                ui.add_space(10.0);

                exchange_meta(ui, &detail);
                ui.add_space(10.0);

                // Request
                widgets::card(ui, |ui| {
                    ui.horizontal(|ui| {
                        ui.label(RichText::new("Request head").strong());
                        ui.with_layout(
                            egui::Layout::right_to_left(egui::Align::Center),
                            |ui| {
                                if ui.button("Copy").clicked() {
                                    ui.ctx().copy_text(
                                        String::from_utf8_lossy(&exchange.request.raw_head)
                                            .into_owned(),
                                    );
                                }
                            },
                        );
                    });
                    ui.add_space(4.0);
                    mono_block(
                        ui,
                        "exchange-request-head",
                        &headers_text(&exchange.request.headers, self.reveal_secrets),
                        160.0,
                    );
                    ui.add_space(8.0);
                    ui.label(RichText::new("Request body").strong());
                    body_notice(ui, &exchange.request.body, detail.request_preview_truncated);
                    mono_block(ui, "exchange-request-body", &body_preview(&exchange.request.body.captured), 200.0);
                    if ui.button("Copy request body").clicked() {
                        ui.ctx()
                            .copy_text(body_preview(&exchange.request.body.captured));
                    }
                });
                ui.add_space(10.0);

                // Response
                widgets::card(ui, |ui| {
                    ui.label(RichText::new("Response").strong());
                    ui.add_space(4.0);
                    match &exchange.response {
                        None => {
                            if exchange.request.method == "CONNECT" {
                                widgets::muted(
                                    ui,
                                    "CONNECT tunnel established. The encrypted payload is not inspected or stored.",
                                );
                            } else {
                                widgets::muted(
                                    ui,
                                    "Response generated by proxy. No origin response was received.",
                                );
                            }
                        }
                        Some(response) if response.status.is_none() => {
                            ui.colored_label(
                                theme::WARNING,
                                "Malformed origin response. Raw head preserved:",
                            );
                            ui.add_space(4.0);
                            if ui.button("Copy raw head").clicked() {
                                ui.ctx().copy_text(
                                    String::from_utf8_lossy(&response.raw_head).into_owned(),
                                );
                            }
                            mono_block(
                                ui,
                                "exchange-response-raw",
                                &String::from_utf8_lossy(&response.raw_head),
                                160.0,
                            );
                        }
                        Some(response) => {
                            ui.horizontal(|ui| {
                                ui.label(RichText::new("Response head").strong());
                                ui.with_layout(
                                    egui::Layout::right_to_left(egui::Align::Center),
                                    |ui| {
                                        if ui.button("Copy").clicked() {
                                            ui.ctx().copy_text(
                                                String::from_utf8_lossy(&response.raw_head)
                                                    .into_owned(),
                                            );
                                        }
                                    },
                                );
                            });
                            ui.add_space(4.0);
                            mono_block(
                                ui,
                                "exchange-response-head",
                                &headers_text(&response.headers, self.reveal_secrets),
                                160.0,
                            );
                            ui.add_space(8.0);
                            ui.label(RichText::new("Response body").strong());
                            body_notice(
                                ui,
                                &response.body,
                                detail.response_preview_truncated,
                            );
                            mono_block(ui, "exchange-response-body", &body_preview(&response.body.captured), 200.0);
                            if ui.button("Copy response body").clicked() {
                                ui.ctx().copy_text(body_preview(&response.body.captured));
                            }
                        }
                    }
                });
                if exchange.response.as_ref().and_then(|r| r.status) == Some(101) {
                    self.ensure_ws_frames_loaded(exchange.id);
                    ui.add_space(10.0);
                    let frames = self.ws_frames.clone();
                    widgets::card(ui, |ui| {
                        ui.label(RichText::new("WebSocket frames").strong());
                        widgets::muted(
                            ui,
                            "Payloads are not stored. Frame metadata only.",
                        );
                        ui.add_space(6.0);
                        if frames.is_empty() {
                            widgets::mono_muted(ui, "No frames recorded.");
                        } else {
                            egui::Grid::new("ws_frames_table")
                                .num_columns(5)
                                .spacing([14.0, 6.0])
                                .striped(true)
                                .show(ui, |ui| {
                                    for label in ["Time", "Direction", "Opcode", "Length", "Masked"] {
                                        ui.label(
                                            RichText::new(label)
                                                .small()
                                                .strong()
                                                .color(ui.visuals().weak_text_color()),
                                        );
                                    }
                                    ui.end_row();
                                    for frame in &frames {
                                        ui.label(
                                            RichText::new(
                                                frame.created_at.format("%H:%M:%S").to_string(),
                                            )
                                            .monospace()
                                            .small(),
                                        );
                                        ui.label(RichText::new(frame.direction.as_str()).small());
                                        ui.label(
                                            RichText::new(opcode_label(frame.opcode))
                                                .monospace()
                                                .small(),
                                        );
                                        ui.label(
                                            RichText::new(frame.payload_len.to_string())
                                                .monospace()
                                                .small(),
                                        );
                                        ui.label(
                                            RichText::new(if frame.masked { "yes" } else { "no" })
                                                .small(),
                                        );
                                        ui.end_row();
                                    }
                                });
                        }
                    });
                }
                ui.add_space(10.0);
                if let Some(project) = self.open_project.clone() {
                    let notes = self.exchange_notes.clone();
                    let parent_id = exchange.id;
                    widgets::card(ui, |ui| {
                        self.notes_section(
                            ui,
                            project.id,
                            rustsec_common::NoteParent::Exchange(parent_id),
                            &notes,
                        );
                    });
                }
            });
    }
}

pub(crate) fn body_notice(
    ui: &mut egui::Ui,
    body: &rustsec_common::BodyRef,
    preview_truncated: bool,
) {
    let mut notes = format!(
        "{} captured \u{00b7} {} observed",
        human_bytes(body.captured.len() as u64),
        human_bytes(body.observed_len)
    );
    if body.truncated {
        notes.push_str(" \u{00b7} capture truncated at the configured cap");
    }
    if preview_truncated {
        notes.push_str(" \u{00b7} preview truncated at 256 KiB");
    }
    widgets::mono_muted(ui, notes);
}

pub(crate) fn human_bytes(value: u64) -> String {
    if value < 1024 {
        format!("{value} B")
    } else if value < 1024 * 1024 {
        format!("{}.{} KiB", value / 1024, (value % 1024) * 10 / 1024)
    } else {
        let mib = value / (1024 * 1024);
        let rem = value % (1024 * 1024);
        format!("{}.{} MiB", mib, rem * 10 / (1024 * 1024))
    }
}

fn exchange_meta(ui: &mut egui::Ui, detail: &ExchangeDetail) {
    let exchange = &detail.exchange;
    widgets::card(ui, |ui| {
        egui::Grid::new("exchange_meta")
            .num_columns(2)
            .spacing([24.0, 8.0])
            .show(ui, |ui| {
                meta(ui, "Started", &exchange.started_at.to_string());
                meta(
                    ui,
                    "Status",
                    &exchange
                        .response
                        .as_ref()
                        .and_then(|r| r.status)
                        .map_or_else(|| "\u{2014}".into(), |s| s.to_string()),
                );
                meta(
                    ui,
                    "Duration",
                    &format!("{} ms", exchange.timing.duration.as_millis()),
                );
                meta(
                    ui,
                    "Scope",
                    match exchange.scope {
                        ScopeStatus::InScope => "in scope",
                        ScopeStatus::OutOfScope => "out of scope",
                        ScopeStatus::Unknown => "\u{2014}",
                    },
                );
                meta(
                    ui,
                    "Bytes",
                    &format!(
                        "up {} \u{00b7} down {}",
                        human_bytes(exchange.bytes_sent),
                        human_bytes(exchange.bytes_received)
                    ),
                );
                if let Some(error) = &exchange.error {
                    ui.label(
                        RichText::new("Error")
                            .small()
                            .color(ui.visuals().weak_text_color()),
                    );
                    ui.label(RichText::new(error).small().color(theme::ERROR));
                    ui.end_row();
                }
            });
    });
}

fn meta(ui: &mut egui::Ui, key: &str, value: &str) {
    ui.label(
        RichText::new(key)
            .small()
            .color(ui.visuals().weak_text_color()),
    );
    ui.label(RichText::new(value).monospace().small());
    ui.end_row();
}

fn opcode_label(opcode: u8) -> String {
    match opcode {
        0 => "continuation".into(),
        1 => "text".into(),
        2 => "binary".into(),
        8 => "close".into(),
        9 => "ping".into(),
        10 => "pong".into(),
        other => format!("opcode {other}"),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn masks_secret_headers_until_revealed() {
        for name in ["Authorization", "cookie", "SET-COOKIE", "x-api-key"] {
            assert_eq!(mask_header_value(name, "super-secret", false), "********");
            assert_eq!(
                mask_header_value(name, "super-secret", true),
                "super-secret"
            );
        }
        assert_eq!(
            mask_header_value("Content-Type", "text/plain", false),
            "text/plain"
        );
    }

    #[test]
    fn hex_preview_is_bounded_and_formatted() {
        let preview = hex_preview(&[0xde, 0xad, 0xbe, 0xef], 4);
        assert!(preview.contains("de ad be ef"));
        assert!(hex_preview(&vec![0u8; 1024], 16).lines().count() <= 1);
    }
}
