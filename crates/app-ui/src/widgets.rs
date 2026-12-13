//! Small shared widgets so the screens share one visual language.

use egui::{Color32, RichText, Stroke, Ui};

use crate::theme;

pub(crate) fn eyebrow(ui: &mut Ui, text: &str) {
    ui.label(
        RichText::new(text.to_uppercase())
            .small()
            .strong()
            .color(theme::accent(ui)),
    );
}

pub(crate) fn muted(ui: &mut Ui, text: impl Into<String>) {
    ui.label(RichText::new(text.into()).color(ui.visuals().weak_text_color()));
}

pub(crate) fn mono_muted(ui: &mut Ui, text: impl Into<String>) {
    ui.label(
        RichText::new(text.into())
            .monospace()
            .small()
            .color(ui.visuals().weak_text_color()),
    );
}

pub(crate) fn primary_button_widget(ui: &Ui, text: &str) -> egui::Button<'static> {
    let text_color = if ui.visuals().dark_mode {
        Color32::BLACK
    } else {
        Color32::WHITE
    };
    egui::Button::new(RichText::new(text.to_owned()).strong().color(text_color))
        .fill(theme::accent(ui))
        .stroke(Stroke::NONE)
        .corner_radius(egui::CornerRadius::same(8))
        .min_size(egui::vec2(0.0, 30.0))
}

pub(crate) fn primary_button(ui: &mut Ui, text: &str) -> egui::Response {
    let widget = primary_button_widget(ui, text);
    ui.add(widget)
}

pub(crate) fn card<R>(ui: &mut Ui, add: impl FnOnce(&mut Ui) -> R) -> R {
    egui::Frame::NONE
        .fill(theme::card_fill(ui))
        .stroke(Stroke::new(1.0, theme::card_stroke(ui)))
        .corner_radius(10)
        .inner_margin(egui::Margin::same(16))
        .show(ui, add)
        .inner
}
