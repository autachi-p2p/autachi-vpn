//! The form for the firewall rules.

use super::{Document, Section, SettingsPage, edit_networks};
use crate::window::policy::text_field;
use crate::window::{App, theme};
use eframe::egui::{ComboBox, Ui};
use peerlan::access::NetworkSelection;
use peerlan::config::{FirewallConfig, FirewallEntry, NetworkSelectionSpec, OneOrMany};
use peerlan::control::ControlRequest;

/// The suffixes of a port in the YAML and what they mean.
const PROTOCOLS: [Choice; 3] = [("", "TCP and UDP"), ("/tcp", "TCP"), ("/udp", "UDP")];
const TARGETS: [Choice; 3] = [
    ("", "Normal service"),
    ("/localhost_v4", "Service on 127.0.0.1"),
    ("/localhost_v6", "Service on ::1"),
];

/// A suffix and its label.
type Choice = (&'static str, &'static str);

impl Document for FirewallConfig {
    const DUMP: ControlRequest = ControlRequest::FirewallDump;

    fn title() -> &'static str {
        "Firewall"
    }

    fn help() -> &'static str {
        "Which ports of this device the members of your networks can reach. Without a rule, they can't reach any."
    }

    fn load_request(yaml: String) -> ControlRequest {
        ControlRequest::FirewallLoad { yaml }
    }

    fn section(page: &mut SettingsPage) -> &mut Section<Self> {
        &mut page.firewall
    }

    fn edit(&mut self, ui: &mut Ui, app: &mut App) {
        let mut removed = None;
        for (index, rule) in self.firewall.iter_mut().enumerate() {
            ui.push_id(index, |ui| {
                theme::group(ui, |ui| {
                    ui.label("Ports");
                    edit_ports(ui, &mut rule.ports);
                    ui.label("Who can reach them");
                    edit_networks(ui, &mut rule.networks, &app.networks);
                    if theme::text_button(ui, "Remove rule") {
                        removed = Some(index);
                    }
                });
            });
        }
        if let Some(index) = removed {
            self.firewall.remove(index);
        }
        if ui.button("Add rule").clicked() {
            self.firewall.push(FirewallEntry {
                ports: OneOrMany::from(""),
                networks: NetworkSelectionSpec(NetworkSelection::All),
            });
        }
    }
}

fn edit_ports(ui: &mut Ui, OneOrMany(ports): &mut OneOrMany) {
    let mut all = matches!(ports.as_slice(), [port] if port.trim().eq_ignore_ascii_case("all"));
    let was_all = all;
    ui.horizontal_wrapped(|ui| {
        ui.spacing_mut().item_spacing.x = 24.0;
        theme::radio(ui, &mut all, true, "All ports");
        theme::radio(ui, &mut all, false, "Only these");
    });
    if all != was_all {
        *ports = vec![if all { "all".into() } else { String::new() }];
    }
    if all {
        return;
    }
    ui.indent("ports", |ui| {
        let mut removed = None;
        for (index, spec) in ports.iter_mut().enumerate() {
            ui.push_id(index, |ui| {
                ui.horizontal_wrapped(|ui| {
                    edit_port(ui, spec);
                    if theme::text_button(ui, "Remove") {
                        removed = Some(index);
                    }
                });
            });
        }
        if let Some(index) = removed {
            ports.remove(index);
        }
        if ui.button("Add port").clicked() {
            ports.push(String::new());
        }
    });
}

/// Edits e.g. `8000-9000/tcp/localhost_v4`.
fn edit_port(ui: &mut Ui, spec: &mut String) {
    let (rest, mut target) = split_suffix(spec, &TARGETS);
    let (port, mut protocol) = split_suffix(rest, &PROTOCOLS);
    let mut port = port.to_string();
    text_field(ui, &mut port, "8000-9000", 130.0);
    choose(ui, "protocol", &mut protocol, &PROTOCOLS);
    choose(ui, "target", &mut target, &TARGETS);
    *spec = format!("{}{protocol}{target}", port.trim());
}

/// Splits off the suffix that `choices` has, if any.
fn split_suffix<'a>(spec: &'a str, choices: &[Choice]) -> (&'a str, &'static str) {
    let mut suffixes = choices.iter().map(|(suffix, _)| *suffix);
    suffixes
        .find_map(|suffix| {
            let rest = spec.strip_suffix(suffix)?;
            (!suffix.is_empty()).then_some((rest, suffix))
        })
        .unwrap_or((spec, ""))
}

fn choose(ui: &mut Ui, id: &str, value: &mut &'static str, choices: &[Choice]) {
    let label = choices.iter().find(|(suffix, _)| suffix == value);
    ComboBox::from_id_salt(id)
        .selected_text(label.map_or("", |(_, label)| label))
        .show_ui(ui, |ui| {
            for (suffix, label) in choices {
                ui.selectable_value(value, suffix, *label);
            }
        });
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn port_specs_are_split_into_their_parts() {
        let cases = [
            ("", ("", "", "")),
            ("80", ("80", "", "")),
            ("8000-9000/udp", ("8000-9000", "/udp", "")),
            ("80/localhost_v6", ("80", "", "/localhost_v6")),
            ("80/tcp/localhost_v4", ("80", "/tcp", "/localhost_v4")),
        ];
        for (spec, expected) in cases {
            let (rest, target) = split_suffix(spec, &TARGETS);
            let (port, protocol) = split_suffix(rest, &PROTOCOLS);
            assert_eq!((port, protocol, target), expected, "{spec:?}");
        }
    }
}
