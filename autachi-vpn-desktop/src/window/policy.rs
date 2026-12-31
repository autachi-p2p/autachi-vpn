//! Editing the parts of a network that need the root key: who may join and the
//! relays. Also has the fields that several forms use.

use super::theme;
use crate::texts;
use anyhow::Result;
use autachi_vpn::networks::{NetworkConfig, NetworkHiddenRelay, NetworkRelay, NetworkRelaySet};
use eframe::egui::{Button, DragValue, TextEdit, TextStyle, Ui, Vec2, WidgetText};

/// Checks and normalizes an edited network like the YAML import does.
pub fn validate(config: &NetworkConfig) -> Result<NetworkConfig> {
    NetworkConfig::from_yaml(&config.to_yaml()?)
}

pub fn edit_open(ui: &mut Ui, config: &mut NetworkConfig) {
    let hint = texts::open_network_hint();
    theme::switch_with_hint(ui, &mut config.open, texts::open_network(), hint);
}

/// How long a signing key is valid.
pub struct Expiry {
    pub expires: bool,
    days: i64,
}

impl Expiry {
    pub fn new(expires: bool) -> Self {
        Self { expires, days: 365 }
    }

    /// 0 means that the key never expires.
    pub fn valid_days(&self) -> i64 {
        if self.expires { self.days } else { 0 }
    }

    pub fn edit(&mut self, ui: &mut Ui) {
        theme::radio(ui, &mut self.expires, false, texts::never_expires());
        ui.horizontal_wrapped(|ui| {
            theme::radio(ui, &mut self.expires, true, texts::valid_days());
            let days = DragValue::new(&mut self.days).range(1..=36500);
            ui.add_enabled(self.expires, days);
        });
    }
}

pub fn edit_relays(ui: &mut Ui, config: &mut NetworkConfig) {
    theme::with_help(ui, &[texts::n0_hint()], |ui| {
        theme::switch(ui, &mut config.n0, texts::use_n0());
    });
    let mut removed = None;
    for (index, set) in config.relay_sets.iter_mut().enumerate() {
        ui.push_id(index, |ui| {
            theme::group(ui, |ui| {
                if edit_relay_set(ui, index, set) {
                    removed = Some(index);
                }
            });
        });
    }
    if let Some(index) = removed {
        config.relay_sets.remove(index);
    }
    ui.horizontal_wrapped(|ui| {
        if ui.button(texts::add_relays()).clicked() {
            config.relay_sets.push(NetworkRelaySet {
                relays: vec![new_relay()],
                hidden_relays: Vec::new(),
                data_over_relay: false,
            });
        }
        if ui.button(texts::add_hidden_relays()).clicked() {
            config.relay_sets.push(NetworkRelaySet {
                relays: Vec::new(),
                hidden_relays: vec![new_hidden_relay()],
                data_over_relay: false,
            });
        }
    });
}

/// Returns true if the set should be removed. A set has either normal or
/// hidden relays.
fn edit_relay_set(ui: &mut Ui, index: usize, set: &mut NetworkRelaySet) -> bool {
    let is_hidden = !set.hidden_relays.is_empty();
    ui.label(if is_hidden {
        texts::hidden_relay_set(index + 1)
    } else {
        texts::relay_set(index + 1)
    });
    edit_rows(ui, &mut set.relays, |ui, relay| {
        let [url_width, token_width] = split_width(ui, 0.0, 0.6);
        text_field(ui, &mut relay.url, "https://relay.example.com", url_width);
        let mut token = relay.token.take().unwrap_or_default();
        text_field(ui, &mut token, texts::token_optional(), token_width);
        relay.token = (!token.is_empty()).then_some(token);
    });
    edit_rows(ui, &mut set.hidden_relays, |ui, relay| {
        let [host_width, key_width] = split_width(ui, 0.0, 0.5);
        let hint = "relay.example.com:7341";
        ui.vertical(|ui| edit_strings(ui, &mut relay.host.0, hint, host_width));
        text_field(ui, &mut relay.key, texts::relay_key(), key_width);
    });
    theme::switch(ui, &mut set.data_over_relay, texts::data_over_relay());
    let add = ui.button(texts::add_relay()).clicked();
    if add && is_hidden {
        set.hidden_relays.push(new_hidden_relay());
    } else if add {
        set.relays.push(new_relay());
    }
    set.relays.is_empty() && set.hidden_relays.is_empty()
}

fn new_relay() -> NetworkRelay {
    NetworkRelay {
        url: String::new(),
        token: None,
    }
}

fn new_hidden_relay() -> NetworkHiddenRelay {
    NetworkHiddenRelay {
        host: String::new().into(),
        key: String::new(),
    }
}

/// One line per item, each with a button to remove it.
pub fn edit_rows<T>(ui: &mut Ui, items: &mut Vec<T>, edit: impl Fn(&mut Ui, &mut T)) {
    let mut removed = None;
    for (index, item) in items.iter_mut().enumerate() {
        if index > 0 {
            // Keeps an item with several lines apart from the next one.
            ui.add_space(12.0);
        }
        ui.push_id(index, |ui| {
            ui.horizontal_top(|ui| {
                edit(ui, item);
                if theme::text_button(ui, texts::remove()) {
                    removed = Some(index);
                }
            });
        });
    }
    if let Some(index) = removed {
        items.remove(index);
    }
}

/// The widths of two fields that share a row of [`edit_rows`]: the first one gets
/// `share` of the space that `others`, the width of further controls, and the
/// remove button leave.
pub fn split_width(ui: &Ui, others: f32, share: f32) -> [f32; 2] {
    let remove_width = text_width(ui, texts::remove(), TextStyle::Button) + 56.0;
    let width = (ui.available_width() - others - remove_width).max(200.0);
    [width * share, width * (1.0 - share)]
}

fn text_width(ui: &Ui, text: &str, style: TextStyle) -> f32 {
    let text = WidgetText::from(text).into_galley(ui, None, f32::INFINITY, style);
    text.size().x
}

/// One or more values below each other.
pub fn edit_strings(ui: &mut Ui, values: &mut Vec<String>, hint: &str, width: f32) {
    edit_strings_with(ui, values, hint, "", width);
}

/// Shows `suffix` after each value. `width` includes it and the buttons, whose
/// places are the same in every row.
pub fn edit_strings_with(
    ui: &mut Ui,
    values: &mut Vec<String>,
    hint: &str,
    suffix: &str,
    width: f32,
) {
    if values.is_empty() {
        values.push(String::new());
    }
    const BUTTON: Vec2 = Vec2::splat(28.0);
    let gap = ui.spacing().item_spacing.x;
    let mut field_width = width - 2.0 * (BUTTON.x + gap);
    if !suffix.is_empty() {
        field_width -= text_width(ui, suffix, TextStyle::Body) + gap;
    }
    let mut added = false;
    let mut removed = None;
    let count = values.len();
    let button = |text| Button::new(text).small().min_size(BUTTON);
    for (index, value) in values.iter_mut().enumerate() {
        ui.horizontal(|ui| {
            text_field(ui, value, hint, field_width.max(100.0));
            if !suffix.is_empty() {
                ui.label(suffix);
            }
            let remove = ui.add_enabled(count > 1, button("−"));
            if remove.on_hover_text(texts::remove()).clicked() {
                removed = Some(index);
            }
            if index + 1 == count {
                let add = ui.add(button("+")).on_hover_text(texts::add_another());
                added = add.clicked();
            }
        });
    }
    if added {
        values.push(String::new());
    }
    if let Some(index) = removed {
        values.remove(index);
    }
}

pub fn text_field(ui: &mut Ui, text: &mut String, hint: &str, width: f32) {
    ui.add(
        TextEdit::singleline(text)
            .hint_text(hint)
            .desired_width(width),
    );
}
