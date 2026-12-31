//! Layout helpers and the few widgets that egui doesn't have.

use super::material::{self, Colors};
use crate::texts;
use eframe::egui::class::HasClasses;
use eframe::egui::{
    self, Align, Button, Checkbox, Color32, Frame, Layout, Margin, RichText, Sense, Stroke,
    TextStyle, TextWrapMode, Ui, WidgetInfo, WidgetText, pos2, vec2,
};

pub fn nav_item(ui: &mut Ui, label: &str, selected: bool) -> bool {
    let button = Button::selectable(selected, label);
    let button = button.with_class(material::NAVIGATION);
    let size = [ui.available_width(), 44.0];
    ui.add_sized(size, button.right_text(())).clicked()
}

/// The button for the main action of a screen or dialog.
pub fn primary_button(ui: &mut Ui, label: &str) -> bool {
    let button = Button::new(label).with_class(material::FILLED);
    ui.add(button).clicked()
}

/// A less prominent button, e.g. to cancel or to remove something.
pub fn text_button(ui: &mut Ui, label: &str) -> bool {
    let button = Button::new(label).with_class(material::TEXT_ONLY);
    ui.add(button).clicked()
}

/// Like [`text_button`] for something that deletes data or access.
pub fn danger_button(ui: &mut Ui, label: &str) -> bool {
    let button = Button::new(label).with_class(material::DANGER);
    ui.add(button).clicked()
}

/// A card with a name and details that opens a page when the user clicks it.
pub fn list_entry(ui: &mut Ui, name: &str, details: impl FnOnce(&mut Ui)) -> bool {
    const CHEVRON: egui::Vec2 = vec2(6.0, 12.0);
    let id = ui.scope_id().with(name);
    let colors = Colors::of(ui.style());
    let is_active = ui
        .ctx()
        .read_response(id)
        .is_some_and(|response| response.hovered() || response.has_focus());
    let content = ui.scope(|ui| {
        // Selecting text would get in the way of clicking.
        ui.style_mut().interaction.selectable_labels = false;
        card(ui, |ui| {
            ui.set_max_width(ui.available_width() - CHEVRON.x - 16.0);
            ui.label(name);
            details(ui);
        });
    });
    let rect = content.response.rect;
    let response = ui.interact(rect, id, Sense::click());
    response.widget_info(|| {
        let role = egui::accesskit::Role::Button;
        WidgetInfo::labeled(role, ui.is_enabled(), name)
    });
    if is_active {
        let highlight = colors.on_surface.gamma_multiply(0.08);
        ui.painter().rect_filled(rect, 12, highlight);
    }
    let area = rect.shrink2(vec2(16.0, 0.0));
    let chevron = egui::Align2::RIGHT_CENTER.align_size_within_rect(CHEVRON, area);
    let points = vec![
        chevron.left_top(),
        chevron.right_center(),
        chevron.left_bottom(),
    ];
    let line = Stroke::new(2.0, colors.on_surface_variant);
    ui.painter().line(points, line);
    response
        .on_hover_cursor(egui::CursorIcon::PointingHand)
        .clicked()
}

/// Turns a setting on or off. Returns whether the user changed it.
pub fn switch(ui: &mut Ui, on: &mut bool, label: &str) -> bool {
    switch_with_hint(ui, on, label, "")
}

/// Like [`switch`] with an explanation right below the label.
pub fn switch_with_hint(ui: &mut Ui, on: &mut bool, label: &str, hint: &str) -> bool {
    const TRACK: egui::Vec2 = vec2(44.0, 26.0);
    let colors = Colors::of(ui.style());
    let width = ui.available_width();
    let text_width = width - TRACK.x - 16.0;
    let text = WidgetText::from(label);
    let text = text.into_galley(ui, Some(TextWrapMode::Wrap), text_width, TextStyle::Body);
    let hint = WidgetText::from(hint);
    let hint = hint.into_galley(ui, Some(TextWrapMode::Wrap), text_width, TextStyle::Body);
    let text_height = if hint.is_empty() {
        text.size().y
    } else {
        text.size().y + 2.0 + hint.size().y
    };
    let size = vec2(width, text_height.max(36.0));
    let (rect, response) = ui.allocate_exact_size(size, Sense::click());
    if response.clicked() {
        *on = !*on;
    }
    response.widget_info(|| {
        WidgetInfo::selected(egui::accesskit::Role::Switch, ui.is_enabled(), *on, label)
    });
    let position = ui.ctx().animate_bool_responsive(response.id, *on);
    let painter = ui.painter();
    let text_top = rect.center().y - text_height / 2.0;
    let hint_top = text_top + text.size().y + 2.0;
    painter.galley(pos2(rect.left(), text_top), text, colors.on_surface);
    painter.galley(pos2(rect.left(), hint_top), hint, colors.on_surface_variant);
    let track = egui::Align2::RIGHT_CENTER.align_size_within_rect(TRACK, rect);
    let (fill, border, thumb) = if *on {
        (colors.primary, colors.primary, colors.on_primary)
    } else {
        (
            colors.surface_container_highest,
            colors.outline,
            colors.outline,
        )
    };
    let border = Stroke::new(2.0, border);
    let radius = TRACK.y / 2.0;
    painter.rect(track, radius, fill, border, egui::StrokeKind::Inside);
    let center = egui::lerp(track.left() + radius..=track.right() - radius, position);
    let center = pos2(center, track.center().y);
    if response.hovered() || response.has_focus() {
        painter.circle_filled(center, 17.0, colors.on_surface.gamma_multiply(0.08));
    }
    painter.circle_filled(center, egui::lerp(6.5..=9.0, position), thumb);
    response.clicked()
}

/// Chooses one of several items. Returns whether the user changed it.
pub fn checkbox(ui: &mut Ui, checked: &mut bool, label: &str) -> bool {
    let is_checked = *checked;
    let checkbox = Checkbox::new(checked, label);
    ui.add(checkbox.with_class_if(material::CHECKED, is_checked))
        .changed()
}

/// One of several values that exclude each other.
pub fn radio<T: PartialEq>(ui: &mut Ui, value: &mut T, option: T, label: &str) {
    let colors = Colors::of(ui.style());
    let selected = *value == option;
    let color = if selected {
        colors.primary
    } else {
        colors.on_surface_variant
    };
    let clicked = ui.scope(|ui| {
        let widgets = &mut ui.visuals_mut().widgets;
        for widget in [
            &mut widgets.inactive,
            &mut widgets.hovered,
            &mut widgets.active,
        ] {
            widget.bg_fill = Color32::TRANSPARENT;
            widget.bg_stroke = Stroke::new(2.0, color);
            widget.fg_stroke.color = color;
        }
        ui.spacing_mut().interact_size.y = 32.0;
        ui.spacing_mut().icon_width = 16.0;
        let label = RichText::new(label).color(colors.on_surface);
        ui.radio(selected, label).clicked()
    });
    if clicked.inner {
        *value = option;
    }
}

/// The scrollable main area of the window. The scroll bar is at the window's
/// edge and has its own space next to the content.
pub fn page(ui: &mut Ui, content: impl FnOnce(&mut Ui)) {
    let mut outer = Margin::same(20);
    outer.right = 0;
    outer.bottom = 0;
    let mut inner = Margin::ZERO;
    inner.right = 24;
    inner.bottom = 20;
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

/// The title of a page.
pub fn title(ui: &mut Ui, title: &str) {
    ui.heading(title);
    ui.add_space(4.0);
}

/// The title of a card or of a part of it.
pub fn subtitle(ui: &mut Ui, title: &str) {
    ui.label(RichText::new(title).size(16.0));
}

pub fn card<R>(ui: &mut Ui, content: impl FnOnce(&mut Ui) -> R) -> R {
    let card = Frame::new()
        .fill(Colors::of(ui.style()).surface_container)
        .corner_radius(12)
        .inner_margin(Margin::same(16));
    let response = card.show(ui, |ui| {
        ui.set_width(ui.available_width());
        content(ui)
    });
    response.inner
}

/// Shows a dialog above everything else. The user can close it with Escape or a
/// click next to it, see [`egui::ModalResponse::should_close`].
pub fn dialog(
    ctx: &egui::Context,
    title: &str,
    content: impl FnOnce(&mut Ui),
) -> egui::ModalResponse<()> {
    let style = ctx.global_style();
    let frame = Frame::popup(&style)
        .corner_radius(style.visuals.window_corner_radius)
        .inner_margin(Margin::same(24));
    let modal = egui::Modal::new(egui::Id::unique("dialog")).frame(frame);
    modal.show(ctx, |ui| {
        ui.set_width(460.0);
        ui.heading(title);
        ui.add_space(8.0);
        content(ui);
    })
}

/// The buttons of a dialog, from right to left.
pub fn dialog_buttons(ui: &mut Ui, buttons: impl FnOnce(&mut Ui)) {
    ui.add_space(12.0);
    let size = vec2(ui.available_width(), 36.0);
    let layout = Layout::right_to_left(Align::Center);
    ui.allocate_ui_with_layout(size, layout, buttons);
}

/// The link to the page above the current one.
pub fn back(ui: &mut Ui, to: &str) -> bool {
    text_button(ui, &format!("‹ {to}"))
}

/// Shows `line` with a "?" behind it that opens and closes the explanation
/// `help`, which can have several paragraphs.
pub fn with_help(ui: &mut Ui, help: &[&str], line: impl FnOnce(&mut Ui)) {
    help_with(ui, help, line, |ui| {
        for paragraph in help {
            ui.label(*paragraph);
        }
    });
}

/// Like [`with_help`] for help that isn't only text. `id` tells it from other
/// help in the same place.
pub fn help_with(
    ui: &mut Ui,
    id: impl std::hash::Hash + std::fmt::Debug,
    line: impl FnOnce(&mut Ui),
    help: impl FnOnce(&mut Ui),
) {
    const SIZE: f32 = 24.0;
    let id = ui.scope_id().with(id);
    let mut open = ui.data(|data| data.get_temp(id).unwrap_or(false));
    ui.horizontal(|ui| {
        let width = ui.available_width() - SIZE - ui.spacing().item_spacing.x;
        ui.scope(|ui| {
            ui.set_max_width(width);
            line(ui);
        });
        if help_button(ui, SIZE, open) {
            open = !open;
            ui.data_mut(|data| data.insert_temp(id, open));
        }
    });
    if open {
        help_box(ui, help);
    }
}

fn help_button(ui: &mut Ui, size: f32, open: bool) -> bool {
    let colors = Colors::of(ui.style());
    let (rect, response) = ui.allocate_exact_size(vec2(size, size), Sense::click());
    response.widget_info(|| {
        let role = egui::accesskit::Role::Button;
        WidgetInfo::selected(role, ui.is_enabled(), open, texts::help())
    });
    let painter = ui.painter();
    if open || response.hovered() || response.has_focus() {
        painter.circle_filled(rect.center(), size / 2.0, colors.secondary_container);
    }
    let border = Stroke::new(1.0, colors.outline);
    painter.circle_stroke(rect.center(), size / 2.0 - 1.0, border);
    painter.text(
        rect.center(),
        egui::Align2::CENTER_CENTER,
        "?",
        egui::FontId::proportional(13.0),
        colors.on_surface_variant,
    );
    response.clicked()
}

fn help_box(ui: &mut Ui, content: impl FnOnce(&mut Ui)) {
    let frame = Frame::new()
        .fill(Colors::of(ui.style()).surface)
        .corner_radius(8)
        .inner_margin(Margin::same(12));
    frame.show(ui, |ui| {
        ui.take_available_width();
        content(ui);
    });
}

/// A text field with its label above and an optional explanation below.
pub fn field(ui: &mut Ui, label: &str, text: &mut String, example: &str, description: &str) {
    let label = ui.label(label);
    let field = egui::TextEdit::singleline(text).hint_text(example);
    ui.add(field.desired_width(f32::INFINITY))
        .labelled_by(label.id);
    if !description.is_empty() {
        hint(ui, description);
    }
}

/// One of several values that exclude each other, as a button.
pub fn choice<T: PartialEq>(ui: &mut Ui, value: &mut T, option: T, label: &str) {
    let class = if *value == option {
        material::FILLED
    } else {
        material::TONAL
    };
    if ui.add(Button::new(label).with_class(class)).clicked() {
        *value = option;
    }
}

/// Shows the value of a setting that is edited elsewhere. Returns whether the
/// user clicked `button`.
pub fn setting(ui: &mut Ui, name: &str, value: &str, button: &str) -> bool {
    let sides = egui::Sides::new().shrink_left().wrap();
    let (_, clicked) = sides.show(
        ui,
        |ui| {
            ui.vertical(|ui| {
                ui.label(name);
                hint(ui, value);
            });
        },
        |ui| ui.button(button).clicked(),
    );
    clicked
}

/// Rarely needed options, hidden until the user opens them.
pub fn advanced(ui: &mut Ui, open: bool, content: impl FnOnce(&mut Ui)) {
    egui::CollapsingHeader::new(texts::advanced())
        .default_open(open)
        .show_unindented(ui, content);
}

/// A short property of an entry in a list.
pub fn badge(ui: &mut Ui, text: &str) {
    let colors = Colors::of(ui.style());
    let text = RichText::new(text)
        .size(12.0)
        .color(colors.on_secondary_container);
    let text = WidgetText::from(text);
    let text = text.into_galley(ui, Some(TextWrapMode::Extend), 0.0, TextStyle::Body);
    let (rect, response) = ui.allocate_exact_size(text.size() + vec2(16.0, 6.0), Sense::hover());
    response.widget_info(|| WidgetInfo::labeled(egui::accesskit::Role::Label, true, text.text()));
    let painter = ui.painter();
    painter.rect_filled(rect, rect.height() / 2.0, colors.secondary_container);
    let position = rect.min + vec2(8.0, 3.0);
    painter.galley(position, text, colors.on_secondary_container);
}

/// What is wrong with the input.
pub fn error(ui: &mut Ui, text: &str) {
    ui.colored_label(ui.visuals().error_fg_color, text);
}

/// A titled section of a page.
pub fn section<R>(ui: &mut Ui, title: &str, content: impl FnOnce(&mut Ui) -> R) -> R {
    ui.add_space(8.0);
    card(ui, |ui| {
        subtitle(ui, title);
        content(ui)
    })
}

/// One of several entries inside a card.
pub fn group(ui: &mut Ui, content: impl FnOnce(&mut Ui)) {
    let frame = Frame::new()
        .stroke(Stroke::new(1.0, Colors::of(ui.style()).outline_variant))
        .corner_radius(12)
        .inner_margin(Margin::same(12));
    frame.show(ui, |ui| {
        ui.take_available_width();
        content(ui);
    });
}

/// A short message at the bottom of the window. Returns whether the user
/// dismissed it.
pub fn snackbar(ui: &mut Ui, text: &str, is_error: bool) -> bool {
    let colors = Colors::of(ui.style());
    let (fill, content) = if is_error {
        (colors.error_container, colors.on_error_container)
    } else {
        (colors.inverse_surface, colors.inverse_on_surface)
    };
    let frame = Frame::new()
        .fill(fill)
        .corner_radius(4)
        .inner_margin(Margin::symmetric(16, 6));
    let dismissed = frame.show(ui, |ui| {
        let sides = egui::Sides::new().shrink_left().wrap();
        let (_, dismissed) = sides.show(
            ui,
            |ui| ui.colored_label(content, text),
            |ui| {
                let button = Button::new(RichText::new(texts::dismiss()).color(content));
                ui.add(button.with_class(material::TEXT_ONLY)).clicked()
            },
        );
        dismissed
    });
    dismissed.inner
}

/// A problem that is shown across the window until it's solved. Returns whether
/// the user clicked `button`.
pub fn warning_bar(ui: &mut Ui, text: &str, button: Option<&str>) -> bool {
    let colors = Colors::of(ui.style());
    let content = colors.on_error_container;
    let frame = Frame::new()
        .fill(colors.error_container)
        .inner_margin(Margin::symmetric(16, 6));
    let clicked = frame.show(ui, |ui| {
        let sides = egui::Sides::new().height(36.0).shrink_left().wrap();
        let (_, clicked) = sides.show(
            ui,
            |ui| ui.colored_label(content, text),
            |ui| {
                button.is_some_and(|label| {
                    let button = Button::new(RichText::new(label).color(content));
                    ui.add(button.with_class(material::TEXT_ONLY)).clicked()
                })
            },
        );
        clicked
    });
    clicked.inner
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
