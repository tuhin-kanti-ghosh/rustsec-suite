//! Visual identity: a dark, instrument-panel palette with a cyan accent.

use egui::{
    Color32, CornerRadius, FontFamily, FontId, Stroke, TextStyle, Theme as EguiTheme,
    ThemePreference, Visuals,
};
use rustsec_configuration::Theme;

pub(crate) const SURFACE: Color32 = Color32::from_rgb(0x15, 0x1a, 0x21);
pub(crate) const STROKE: Color32 = Color32::from_rgb(0x2a, 0x33, 0x40);
const BG: Color32 = Color32::from_rgb(0x0d, 0x10, 0x14);
const INPUT: Color32 = Color32::from_rgb(0x10, 0x14, 0x19);
const TEXT: Color32 = Color32::from_rgb(0xd9, 0xe2, 0xec);
pub(crate) const ACCENT: Color32 = Color32::from_rgb(0x4d, 0xc9, 0xff);

const LIGHT_BG: Color32 = Color32::from_rgb(0xf3, 0xf5, 0xf8);
const LIGHT_INPUT: Color32 = Color32::from_rgb(0xf8, 0xfa, 0xfc);
const LIGHT_STROKE: Color32 = Color32::from_rgb(0x2c, 0x35, 0x41);
const LIGHT_ACCENT: Color32 = Color32::from_rgb(0x0b, 0x82, 0xc4);

pub(crate) const SUCCESS: Color32 = Color32::from_rgb(0x5d, 0xd6, 0x8a);
pub(crate) const WARNING: Color32 = Color32::from_rgb(0xf2, 0xb8, 0x4b);
pub(crate) const ERROR: Color32 = Color32::from_rgb(0xff, 0x6b, 0x6b);

pub fn apply_theme(ctx: &egui::Context, theme: Theme) {
    ctx.set_theme(match theme {
        Theme::Dark => ThemePreference::Dark,
        Theme::Light => ThemePreference::Light,
    });
    ctx.set_visuals_of(EguiTheme::Dark, dark_visuals());
    ctx.set_visuals_of(EguiTheme::Light, light_visuals());
    ctx.all_styles_mut(|style| {
        style.spacing.item_spacing = egui::vec2(8.0, 8.0);
        style.spacing.button_padding = egui::vec2(12.0, 6.0);
        style.spacing.interact_size.y = 30.0;
        style.spacing.window_margin = egui::Margin::same(14);
        style.text_styles.insert(
            TextStyle::Heading,
            FontId::new(26.0, FontFamily::Proportional),
        );
        style
            .text_styles
            .insert(TextStyle::Body, FontId::new(14.0, FontFamily::Proportional));
        style.text_styles.insert(
            TextStyle::Button,
            FontId::new(14.0, FontFamily::Proportional),
        );
        style.text_styles.insert(
            TextStyle::Small,
            FontId::new(11.0, FontFamily::Proportional),
        );
        style.text_styles.insert(
            TextStyle::Monospace,
            FontId::new(12.5, FontFamily::Monospace),
        );
    });
}

pub(crate) fn accent(ui: &egui::Ui) -> Color32 {
    if ui.visuals().dark_mode {
        ACCENT
    } else {
        LIGHT_ACCENT
    }
}

pub(crate) fn card_fill(ui: &egui::Ui) -> Color32 {
    if ui.visuals().dark_mode {
        SURFACE
    } else {
        Color32::WHITE
    }
}

pub(crate) fn card_stroke(ui: &egui::Ui) -> Color32 {
    if ui.visuals().dark_mode {
        STROKE
    } else {
        Color32::from_rgb(0xd7, 0xdd, 0xe6)
    }
}

fn dark_visuals() -> Visuals {
    let mut visuals = Visuals::dark();
    visuals.panel_fill = BG;
    visuals.window_fill = SURFACE;
    visuals.extreme_bg_color = INPUT;
    visuals.faint_bg_color = Color32::from_rgb(0x1b, 0x22, 0x2b);
    visuals.window_stroke = Stroke::new(1.0, STROKE);
    visuals.window_corner_radius = CornerRadius::same(10);
    visuals.menu_corner_radius = CornerRadius::same(8);
    visuals.hyperlink_color = ACCENT;
    visuals.selection.bg_fill = Color32::from_rgba_unmultiplied(0x4d, 0xc9, 0xff, 96);
    visuals.selection.stroke = Stroke::new(1.0, Color32::WHITE);
    visuals.warn_fg_color = WARNING;
    visuals.error_fg_color = ERROR;
    tune_widgets(&mut visuals, TEXT, SURFACE, STROKE, ACCENT);
    visuals
}

fn light_visuals() -> Visuals {
    let mut visuals = Visuals::light();
    visuals.panel_fill = LIGHT_BG;
    visuals.window_fill = Color32::WHITE;
    visuals.extreme_bg_color = LIGHT_INPUT;
    visuals.faint_bg_color = Color32::from_rgb(0xec, 0xef, 0xf4);
    visuals.window_stroke = Stroke::new(1.0, Color32::from_rgb(0xd7, 0xdd, 0xe6));
    visuals.window_corner_radius = CornerRadius::same(10);
    visuals.menu_corner_radius = CornerRadius::same(8);
    visuals.hyperlink_color = LIGHT_ACCENT;
    visuals.selection.bg_fill = Color32::from_rgba_unmultiplied(0x0b, 0x82, 0xc4, 90);
    visuals.selection.stroke = Stroke::new(1.0, Color32::WHITE);
    visuals.warn_fg_color = LIGHT_STROKE;
    visuals.error_fg_color = Color32::from_rgb(0xc0, 0x2b, 0x2b);
    tune_widgets(
        &mut visuals,
        LIGHT_STROKE,
        Color32::from_rgb(0xec, 0xef, 0xf4),
        Color32::from_rgb(0xd7, 0xdd, 0xe6),
        LIGHT_ACCENT,
    );
    visuals
}

fn tune_widgets(
    visuals: &mut Visuals,
    text: Color32,
    inactive_fill: Color32,
    border: Color32,
    accent: Color32,
) {
    let widgets = &mut visuals.widgets;
    widgets.noninteractive.bg_fill = inactive_fill;
    widgets.noninteractive.weak_bg_fill = inactive_fill;
    widgets.noninteractive.bg_stroke = Stroke::new(1.0, border);
    widgets.noninteractive.fg_stroke = Stroke::new(1.0, text);
    widgets.noninteractive.corner_radius = CornerRadius::same(8);

    widgets.inactive.bg_fill = inactive_fill;
    widgets.inactive.weak_bg_fill = inactive_fill;
    widgets.inactive.bg_stroke = Stroke::new(1.0, border);
    widgets.inactive.fg_stroke = Stroke::new(1.0, text);
    widgets.inactive.corner_radius = CornerRadius::same(8);

    widgets.hovered.bg_fill = if visuals.dark_mode {
        Color32::from_rgb(0x20, 0x29, 0x34)
    } else {
        Color32::from_rgb(0xe3, 0xe8, 0xee)
    };
    widgets.hovered.weak_bg_fill = widgets.hovered.bg_fill;
    widgets.hovered.bg_stroke = Stroke::new(1.0, accent);
    widgets.hovered.fg_stroke = Stroke::new(1.0, text);
    widgets.hovered.corner_radius = CornerRadius::same(8);

    widgets.active.bg_fill = if visuals.dark_mode {
        Color32::from_rgb(0x27, 0x32, 0x40)
    } else {
        Color32::from_rgb(0xd9, 0xdf, 0xe8)
    };
    widgets.active.weak_bg_fill = widgets.active.bg_fill;
    widgets.active.bg_stroke = Stroke::new(1.0, accent);
    widgets.active.fg_stroke = Stroke::new(1.0, text);
    widgets.active.corner_radius = CornerRadius::same(8);

    widgets.open.bg_fill = widgets.active.bg_fill;
    widgets.open.weak_bg_fill = widgets.active.bg_fill;
    widgets.open.bg_stroke = Stroke::new(1.0, accent);
    widgets.open.fg_stroke = Stroke::new(1.0, text);
    widgets.open.corner_radius = CornerRadius::same(8);
}
