//! The form for the firewall rules.

use super::{Document, Section, SettingsPage, edit_networks};
use crate::texts;
use crate::window::policy::text_field;
use crate::window::{App, theme};
use autachi_vpn::access::NetworkSelection;
use autachi_vpn::config::{FirewallConfig, FirewallEntry, NetworkSelectionSpec, OneOrMany};
use autachi_vpn::control::ControlRequest;
use eframe::egui::{ComboBox, Ui};

/// The suffixes of a port in the YAML and what they mean.
const PROTOCOLS: [Choice; 3] = [
    ("", || texts::tcp_and_udp().into()),
    ("/tcp", || "TCP".into()),
    ("/udp", || "UDP".into()),
];
const TARGETS: [Choice; 3] = [
    ("", || texts::normal_service().into()),
    ("/localhost_v4", || texts::service_on("127.0.0.1")),
    ("/localhost_v6", || texts::service_on("::1")),
];

/// A suffix and the function that returns its label.
type Choice = (&'static str, fn() -> String);

impl Document for FirewallConfig {
    const DUMP: ControlRequest = ControlRequest::FirewallDump;

    fn title() -> &'static str {
        texts::firewall()
    }

    fn help() -> &'static str {
        texts::firewall_hint()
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
                    ui.label(texts::ports());
                    edit_ports(ui, &mut rule.ports);
                    ui.label(texts::who_can_reach());
                    edit_networks(ui, &mut rule.networks, &app.networks);
                    if theme::text_button(ui, texts::remove_rule()) {
                        removed = Some(index);
                    }
                });
            });
        }
        if let Some(index) = removed {
            self.firewall.remove(index);
        }
        if ui.button(texts::add_rule()).clicked() {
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
        theme::radio(ui, &mut all, true, texts::all_ports());
        theme::radio(ui, &mut all, false, texts::only_these_ports());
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
                    if theme::text_button(ui, texts::remove()) {
                        removed = Some(index);
                    }
                });
            });
        }
        if let Some(index) = removed {
            ports.remove(index);
        }
        if ui.button(texts::add_port()).clicked() {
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
        .selected_text(label.map_or_else(String::new, |(_, label)| label()))
        .show_ui(ui, |ui| {
            for (suffix, label) in choices {
                ui.selectable_value(value, suffix, label());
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
