//! Colors, spacing and the few widgets that egui doesn't have.

use eframe::egui::{
    self, Button, Color32, CornerRadius, FontId, Frame, Margin, RichText, Stroke, TextStyle, Theme,
    Ui, vec2,
};

const GREEN: Color32 = Color32::from_rgb(0x1b, 0x7a, 0x3d);

pub fn apply(ctx: &egui::Context) {
    ctx.all_styles_mut(|style| {
        style.spacing.item_spacing = vec2(8.0, 8.0);
        style.spacing.button_padding = vec2(12.0, 6.0);
        style.spacing.interact_size.y = 28.0;
        style
            .text_styles
            .insert(TextStyle::Heading, FontId::proportional(22.0));
        for style_name in [TextStyle::Body, TextStyle::Button] {
            style
                .text_styles
                .insert(style_name, FontId::proportional(14.5));
        }
        let widgets = &mut style.visuals.widgets;
        for widget in [
            &mut widgets.noninteractive,
            &mut widgets.inactive,
            &mut widgets.hovered,
            &mut widgets.active,
            &mut widgets.open,
        ] {
            widget.corner_radius = CornerRadius::same(6);
        }
    });
    for (theme, background, card, field, text) in [
        (Theme::Light, 0xf6, 0xff, 0xec, 0x20),
        (Theme::Dark, 0x1a, 0x24, 0x0c, 0xdc),
    ] {
        let [background, card, field, text] =
            [background, card, field, text].map(Color32::from_gray);
        let mut visuals = theme.default_visuals();
        visuals.panel_fill = background;
        visuals.faint_bg_color = card;
        visuals.extreme_bg_color = field;
        visuals.text_edit_bg_color = Some(field);
        visuals.weak_text_alpha = 0.75;
        visuals.widgets.noninteractive.fg_stroke.color = text;
        visuals.selection.bg_fill = GREEN;
        visuals.selection.stroke = Stroke::new(1.0, Color32::WHITE);
        for widget in [
            &mut visuals.widgets.noninteractive,
            &mut visuals.widgets.inactive,
            &mut visuals.widgets.hovered,
            &mut visuals.widgets.active,
            &mut visuals.widgets.open,
        ] {
            widget.corner_radius = CornerRadius::same(6);
        }
        ctx.set_visuals_of(theme, visuals);
    }
}

pub fn nav_item(ui: &mut Ui, label: &str, selected: bool) -> bool {
    let button = Button::selectable(selected, label);
    ui.add_sized([ui.available_width(), 32.0], button).clicked()
}

/// The button for the main action of a screen or dialog.
pub fn primary_button(ui: &mut Ui, label: &str) -> bool {
    let text = RichText::new(label).color(Color32::WHITE);
    ui.add(Button::new(text).fill(GREEN)).clicked()
}

/// The scrollable main area of the window. The scroll bar is at the window's
/// edge and has its own space next to the content.
pub fn page(ui: &mut Ui, content: impl FnOnce(&mut Ui)) {
    let mut outer = Margin::same(12);
    outer.right = 0;
    let mut inner = Margin::ZERO;
    inner.right = 20;
    let frame = Frame::central_panel(ui.style()).inner_margin(outer);
    egui::CentralPanel::default().frame(frame).show(ui, |ui| {
        egui::ScrollArea::vertical().show(ui, |ui| {
            Frame::new().inner_margin(inner).show(ui, |ui| {
                ui.take_available_width();
                content(ui);
            });
        });
    });
}

pub fn card<R>(ui: &mut Ui, content: impl FnOnce(&mut Ui) -> R) -> R {
    Frame::new()
        .fill(ui.visuals().faint_bg_color)
        .stroke(ui.visuals().widgets.noninteractive.bg_stroke)
        .corner_radius(8)
        .inner_margin(Margin::same(14))
        .show(ui, |ui| {
            ui.set_width(ui.available_width());
            content(ui)
        })
        .inner
}

/// Shows a dialog above everything else. The user can close it with Escape or a
/// click next to it, see [`egui::ModalResponse::should_close`].
pub fn dialog(
    ctx: &egui::Context,
    title: &str,
    content: impl FnOnce(&mut Ui),
) -> egui::ModalResponse<()> {
    let frame = Frame::popup(&ctx.global_style()).inner_margin(Margin::same(18));
    let modal = egui::Modal::new(egui::Id::unique("dialog")).frame(frame);
    modal.show(ctx, |ui| {
        ui.set_width(460.0);
        ui.heading(title);
        ui.add_space(8.0);
        content(ui);
    })
}

/// A titled section of a page.
pub fn section<R>(ui: &mut Ui, title: &str, content: impl FnOnce(&mut Ui) -> R) -> R {
    ui.add_space(6.0);
    ui.strong(title);
    card(ui, content)
}

/// One of several entries inside a card.
pub fn group(ui: &mut Ui, content: impl FnOnce(&mut Ui)) {
    ui.group(|ui| {
        ui.take_available_width();
        content(ui);
    });
}

/// A less prominent explanation.
pub fn hint(ui: &mut Ui, text: &str) {
    ui.label(RichText::new(text).weak());
}

/// A value that people compare or copy character by character, e.g. an ID.
pub fn code(ui: &mut Ui, text: &str) {
    ui.add(egui::Label::new(RichText::new(text).monospace()).wrap());
}

/// An editor for YAML and other text where every space counts.
pub fn code_editor(ui: &mut Ui, text: &mut String, rows: usize) {
    let editor = egui::TextEdit::multiline(text).code_editor();
    ui.add(editor.desired_width(f32::INFINITY).desired_rows(rows));
}
