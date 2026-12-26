//! Editing the parts of a network that need the root key: who may join, seeds
//! and relays.

use super::theme;
use anyhow::Result;
use eframe::egui::{TextEdit, Ui};
use peerlan::networks::{
    EndpointEntry, NetworkConfig, NetworkHiddenRelay, NetworkRelay, NetworkRelaySet,
};

/// Checks and normalizes an edited network like the YAML import does.
pub fn validate(config: &NetworkConfig) -> Result<NetworkConfig> {
    NetworkConfig::from_yaml(&config.to_yaml()?)
}

pub fn edit_open(ui: &mut Ui, config: &mut NetworkConfig) {
    ui.checkbox(
        &mut config.open,
        "Open network: everyone with an invite is a member",
    );
}

pub fn edit_relays(ui: &mut Ui, config: &mut NetworkConfig) {
    ui.checkbox(&mut config.n0, "Use the public n0 relays and DNS");
    theme::hint(
        ui,
        "Relays help members find each other. n0 then sees their EndpointIDs and IP addresses, \
         but never the traffic. Without n0, the network needs its own relays.",
    );
    let mut removed = None;
    for (index, set) in config.relay_sets.iter_mut().enumerate() {
        ui.push_id(index, |ui| {
            ui.group(|ui| {
                if edit_relay_set(ui, index, set) {
                    removed = Some(index);
                }
            });
        });
    }
    if let Some(index) = removed {
        config.relay_sets.remove(index);
    }
    ui.horizontal(|ui| {
        if ui.button("Add relays").clicked() {
            config.relay_sets.push(NetworkRelaySet {
                relays: vec![new_relay()],
                hidden_relays: Vec::new(),
                data_over_relay: false,
            });
        }
        if ui.button("Add hidden relays").clicked() {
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
    let kind = if is_hidden { "Hidden relays" } else { "Relays" };
    ui.label(format!("{kind}, set {}", index + 1));
    edit_rows(ui, &mut set.relays, |ui, relay| {
        text_field(ui, &mut relay.url, "https://relay.example.com", 260.0);
        let mut token = relay.token.take().unwrap_or_default();
        text_field(ui, &mut token, "Token (optional)", 150.0);
        relay.token = (!token.is_empty()).then_some(token);
    });
    edit_rows(ui, &mut set.hidden_relays, |ui, relay| {
        ui.vertical(|ui| edit_strings(ui, &mut relay.host.0, "relay.example.com:7341", 210.0));
        text_field(ui, &mut relay.key, "Key (peerlan relay-key)", 200.0);
    });
    ui.checkbox(
        &mut set.data_over_relay,
        "Send traffic through these relays when there is no direct connection",
    );
    let add = ui.button("Add relay to this set").clicked();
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

/// Seeds or clients.
pub fn edit_endpoints(ui: &mut Ui, entries: &mut Vec<EndpointEntry>, description: &str, add: &str) {
    edit_rows(ui, entries, |ui, entry| {
        text_field(ui, &mut entry.description, description, 160.0);
        text_field(ui, &mut entry.endpoint, "EndpointID", 330.0);
    });
    if ui.button(add).clicked() {
        entries.push(EndpointEntry {
            endpoint: String::new(),
            description: String::new(),
        });
    }
}

/// One line per item, each with a button to remove it.
pub fn edit_rows<T>(ui: &mut Ui, items: &mut Vec<T>, edit: impl Fn(&mut Ui, &mut T)) {
    let mut removed = None;
    for (index, item) in items.iter_mut().enumerate() {
        ui.push_id(index, |ui| {
            ui.horizontal_top(|ui| {
                edit(ui, item);
                if ui.button("Remove").clicked() {
                    removed = Some(index);
                }
            });
        });
    }
    if let Some(index) = removed {
        items.remove(index);
    }
}

/// One or more values below each other.
pub fn edit_strings(ui: &mut Ui, values: &mut Vec<String>, hint: &str, width: f32) {
    if values.is_empty() {
        values.push(String::new());
    }
    let mut added = false;
    let mut removed = None;
    for (index, value) in values.iter_mut().enumerate() {
        ui.horizontal(|ui| {
            text_field(ui, value, hint, width - 34.0);
            if index == 0 {
                added = ui.small_button("+").on_hover_text("Add another").clicked();
            } else if ui.small_button("−").on_hover_text("Remove").clicked() {
                removed = Some(index);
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
