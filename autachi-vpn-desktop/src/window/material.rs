//! The Material 3 look of egui's widgets. The mobile apps use the same colors,
//! see Theme.kt.

use eframe::egui::class::HasClasses;
use eframe::egui::epaint::Shadow;
use eframe::egui::theme::StyleProvider;
use eframe::egui::widget_style::{
    AtomLayoutStyle, ButtonStyle, CheckboxStyle, StyleArgs, TextEditStyle, TextVisuals, WidgetState,
};
use eframe::egui::{
    Align2, Button, Color32, ComboBox, Context, CornerRadius, DragValue, FontData, FontDefinitions,
    FontFamily, FontId, Frame, Margin, Stroke, Style, TextStyle, Theme, Vec2, vec2,
};
use std::sync::Arc;

/// Classes of buttons. Buttons without one are outlined.
pub const FILLED: &str = "filled";
/// For values that aren't chosen.
pub const TONAL: &str = "tonal";
pub const TEXT_ONLY: &str = "text-only";
/// Like [`TEXT_ONLY`] in the color of errors.
pub const DANGER: &str = "danger";
pub const NAVIGATION: &str = "navigation";
/// A checkbox that is on.
pub const CHECKED: &str = "checked";

/// Fully round ends.
const PILL: CornerRadius = CornerRadius::same(255);
/// Of text fields and menus.
const FIELD_RADIUS: CornerRadius = CornerRadius::same(4);
const CONTROL_HEIGHT: f32 = 36.0;

/// The color roles of Material 3 that this app needs. Only controls are green.
/// Material would also tint the backgrounds, but neutral ones look cleaner.
pub struct Colors {
    pub primary: Color32,
    pub on_primary: Color32,
    pub secondary_container: Color32,
    pub on_secondary_container: Color32,
    pub error: Color32,
    pub error_container: Color32,
    pub on_error_container: Color32,
    pub surface: Color32,
    pub on_surface: Color32,
    pub on_surface_variant: Color32,
    pub outline: Color32,
    pub outline_variant: Color32,
    /// Cards.
    pub surface_container: Color32,
    /// Dialogs and menus.
    pub surface_container_high: Color32,
    pub surface_container_highest: Color32,
    /// Short messages.
    pub inverse_surface: Color32,
    pub inverse_on_surface: Color32,
}

const LIGHT: Colors = Colors {
    primary: Color32::from_rgb(0x1b, 0x7a, 0x3d),
    on_primary: Color32::WHITE,
    secondary_container: Color32::from_rgb(0xce, 0xea, 0xd2),
    on_secondary_container: Color32::from_rgb(0x35, 0x4c, 0x39),
    error: Color32::from_rgb(0xc0, 0x00, 0x20),
    error_container: Color32::from_rgb(0xff, 0xda, 0xd5),
    on_error_container: Color32::from_rgb(0x93, 0x00, 0x16),
    surface: Color32::from_rgb(0xf5, 0xf5, 0xf5),
    on_surface: Color32::from_rgb(0x1b, 0x1b, 0x1b),
    on_surface_variant: Color32::from_rgb(0x47, 0x47, 0x47),
    outline: Color32::from_rgb(0x77, 0x77, 0x77),
    outline_variant: Color32::from_rgb(0xcc, 0xcc, 0xcc),
    surface_container: Color32::WHITE,
    surface_container_high: Color32::WHITE,
    surface_container_highest: Color32::from_rgb(0xe4, 0xe4, 0xe4),
    inverse_surface: Color32::from_rgb(0x30, 0x30, 0x30),
    inverse_on_surface: Color32::from_rgb(0xf2, 0xf2, 0xf2),
};

const DARK: Colors = Colors {
    primary: Color32::from_rgb(0x85, 0xd9, 0x97),
    on_primary: Color32::from_rgb(0x00, 0x39, 0x16),
    secondary_container: Color32::from_rgb(0x35, 0x4c, 0x39),
    on_secondary_container: Color32::from_rgb(0xce, 0xea, 0xd2),
    error: Color32::from_rgb(0xff, 0xb4, 0xaa),
    error_container: Color32::from_rgb(0x93, 0x00, 0x16),
    on_error_container: Color32::from_rgb(0xff, 0xda, 0xd5),
    surface: Color32::from_rgb(0x12, 0x12, 0x12),
    on_surface: Color32::from_rgb(0xe3, 0xe3, 0xe3),
    on_surface_variant: Color32::from_rgb(0xc4, 0xc4, 0xc4),
    outline: Color32::from_rgb(0x8e, 0x8e, 0x8e),
    outline_variant: Color32::from_rgb(0x44, 0x44, 0x44),
    surface_container: Color32::from_rgb(0x1e, 0x1e, 0x1e),
    surface_container_high: Color32::from_rgb(0x2a, 0x2a, 0x2a),
    surface_container_highest: Color32::from_rgb(0x36, 0x36, 0x36),
    inverse_surface: Color32::from_rgb(0xe3, 0xe3, 0xe3),
    inverse_on_surface: Color32::from_rgb(0x30, 0x30, 0x30),
};

impl Colors {
    pub fn of(style: &Style) -> &'static Self {
        Self::for_theme(style.visuals.dark_mode)
    }

    fn for_theme(is_dark: bool) -> &'static Self {
        if is_dark { &DARK } else { &LIGHT }
    }
}

/// Sets the look of the whole window.
pub fn apply(ctx: &Context) {
    let mut fonts = FontDefinitions::default();
    let roboto = FontData::from_static(include_bytes!("../../assets/Roboto-Regular.ttf"));
    fonts.font_data.insert("Roboto".into(), Arc::new(roboto));
    let family = fonts.families.entry(FontFamily::Proportional).or_default();
    family.insert(0, "Roboto".into());
    ctx.set_fonts(fonts);

    ctx.all_styles_mut(|style| {
        style.spacing.item_spacing = vec2(8.0, 8.0);
        style.spacing.button_padding = vec2(16.0, 8.0);
        style.spacing.interact_size.y = CONTROL_HEIGHT;
        style.spacing.icon_width = 18.0;
        style.spacing.icon_width_inner = 15.0;
        style.spacing.icon_spacing = 10.0;
        for (name, size) in [
            (TextStyle::Heading, 24.0),
            (TextStyle::Body, 14.0),
            (TextStyle::Button, 14.0),
        ] {
            style.text_styles.insert(name, FontId::proportional(size));
        }
    });
    for theme in [Theme::Light, Theme::Dark] {
        ctx.set_visuals_of(theme, visuals(theme));
    }
    ctx.add_widget_theme::<ButtonStyle>(Material);
    ctx.add_widget_theme::<TextEditStyle>(Material);
    ctx.add_widget_theme::<CheckboxStyle>(Material);
}

fn visuals(theme: Theme) -> eframe::egui::Visuals {
    let mut visuals = theme.default_visuals();
    let colors = Colors::for_theme(visuals.dark_mode);
    visuals.panel_fill = colors.surface;
    visuals.window_fill = colors.surface_container_high;
    visuals.window_stroke = Stroke::NONE;
    visuals.window_corner_radius = CornerRadius::same(28);
    visuals.menu_corner_radius = FIELD_RADIUS;
    visuals.popup_shadow = Shadow {
        offset: [0, 2],
        blur: 8,
        spread: 0,
        color: Color32::from_black_alpha(70),
    };
    visuals.faint_bg_color = colors.surface_container;
    visuals.extreme_bg_color = colors.surface;
    visuals.weak_text_color = Some(colors.on_surface_variant);
    visuals.hyperlink_color = colors.primary;
    visuals.error_fg_color = colors.error;
    visuals.indent_has_left_vline = false;
    visuals.selection.bg_fill = colors.secondary_container;
    visuals.selection.stroke = Stroke::new(2.0, colors.primary);
    let widgets = &mut visuals.widgets;
    for widget in [
        &mut widgets.noninteractive,
        &mut widgets.inactive,
        &mut widgets.hovered,
        &mut widgets.active,
        &mut widgets.open,
    ] {
        widget.expansion = 0.0;
        widget.corner_radius = FIELD_RADIUS;
        widget.fg_stroke = Stroke::new(1.5, colors.on_surface);
        widget.bg_stroke = Stroke::new(1.0, colors.outline);
        widget.bg_fill = colors.surface_container_highest;
        widget.weak_bg_fill = Color32::TRANSPARENT;
    }
    widgets.noninteractive.bg_stroke.color = colors.outline_variant;
    visuals
}

/// Material marks the state of a control with a thin layer of the text's color.
fn state_layer(background: Color32, content: Color32, state: WidgetState) -> Color32 {
    let opacity = match state {
        WidgetState::Noninteractive | WidgetState::Inactive => return background,
        WidgetState::Hovered => 0.08,
        WidgetState::Active => 0.12,
    };
    background.blend(content.gamma_multiply(opacity))
}

struct Material;

impl StyleProvider<ButtonStyle> for Material {
    fn style(&mut self, args: &StyleArgs<'_>) -> ButtonStyle {
        let colors = Colors::of(args.style);
        let has = |class: &str| args.classes.has_class(class);
        let is_selected = has(Button::CLASS_SELECTED.as_str());
        let is_entry = has(Button::CLASS_HIDE_FRAME_WHEN_INACTIVE.as_str());
        let mut padding = Margin::symmetric(16, 8);
        let mut radius = PILL;
        let mut stroke = Stroke::NONE;
        let mut fill = Color32::TRANSPARENT;
        let mut content = colors.primary;
        if has(FILLED) {
            [fill, content] = [colors.primary, colors.on_primary];
        } else if has(TONAL) {
            [fill, content] = [colors.secondary_container, colors.on_secondary_container];
        } else if has(TEXT_ONLY) || has(DANGER) {
            padding = Margin::symmetric(12, 8);
            if has(DANGER) {
                content = colors.error;
            }
        } else if has(ComboBox::CLASS.as_str()) || has(DragValue::CLASS.as_str()) {
            // They look like the text fields next to them.
            padding = Margin::symmetric(12, 8);
            radius = FIELD_RADIUS;
            content = colors.on_surface;
            stroke = Stroke::new(1.0, colors.outline);
        } else if is_selected || is_entry {
            // An entry of a list.
            if !has(NAVIGATION) {
                padding = Margin::symmetric(12, 8);
                radius = FIELD_RADIUS;
            }
            content = colors.on_surface;
            if is_selected {
                [fill, content] = [colors.secondary_container, colors.on_secondary_container];
            }
        } else {
            stroke = Stroke::new(1.0, colors.outline);
        }
        let mut min_size = vec2(0.0, CONTROL_HEIGHT);
        if has(Button::CLASS_SMALL.as_str()) {
            padding = Margin::symmetric(8, 0);
            min_size = Vec2::splat(28.0);
        }
        let frame = Frame {
            fill: state_layer(fill, content, args.state),
            corner_radius: radius,
            inner_margin: padding,
            ..Frame::default()
        };
        ButtonStyle {
            atom_layout: AtomLayoutStyle {
                min_size,
                gap: 12.0,
                frame: frame.apply_stroke_and_expansion_without_layout_shift(stroke, 0.0),
                text_style: TextVisuals::new(args.style, TextStyle::Button, content),
                image_tint: content,
                ..AtomLayoutStyle::default()
            },
        }
    }
}

impl StyleProvider<TextEditStyle> for Material {
    fn style(&mut self, args: &StyleArgs<'_>) -> TextEditStyle {
        let colors = Colors::of(args.style);
        let stroke = match args.state {
            WidgetState::Active => Stroke::new(2.0, colors.primary),
            WidgetState::Hovered => Stroke::new(1.0, colors.on_surface),
            _ => Stroke::new(1.0, colors.outline),
        };
        let frame = Frame {
            corner_radius: FIELD_RADIUS,
            inner_margin: Margin::symmetric(12, 10),
            ..Frame::default()
        };
        TextEditStyle {
            atom_layout: AtomLayoutStyle {
                align2: Some(Align2::LEFT_TOP),
                min_size: vec2(0.0, CONTROL_HEIGHT),
                gap: 8.0,
                frame: frame.apply_stroke_and_expansion_without_layout_shift(stroke, 0.0),
                text_style: TextVisuals::new(args.style, TextStyle::Body, colors.on_surface),
                ..AtomLayoutStyle::default()
            },
            hint_text_color: colors.on_surface_variant.gamma_multiply(0.7),
            prefix_suffix_color: colors.on_surface_variant,
        }
    }
}

impl StyleProvider<CheckboxStyle> for Material {
    fn style(&mut self, args: &StyleArgs<'_>) -> CheckboxStyle {
        let colors = Colors::of(args.style);
        let (fill, stroke) = if args.classes.has_class(CHECKED) {
            (colors.primary, Stroke::NONE)
        } else {
            let fill = state_layer(Color32::TRANSPARENT, colors.on_surface, args.state);
            (fill, Stroke::new(2.0, colors.on_surface_variant))
        };
        CheckboxStyle {
            atom_layout: AtomLayoutStyle {
                min_size: vec2(0.0, 32.0),
                gap: 12.0,
                text_style: TextVisuals::new(args.style, TextStyle::Body, colors.on_surface),
                ..AtomLayoutStyle::default()
            },
            checkbox_size: 18.0,
            check_size: 9.0,
            checkbox_frame: Frame {
                fill,
                stroke,
                corner_radius: CornerRadius::same(2),
                ..Frame::default()
            },
            check_stroke: Stroke::new(2.0, colors.on_primary),
        }
    }
}
