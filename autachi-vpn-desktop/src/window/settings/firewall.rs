//! The form for the firewall rules.

use super::{Document, edit_networks};
use crate::texts;
use crate::window::theme;
use anyhow::{Result, ensure};
use autachi_vpn::access::NetworkSelection;
use autachi_vpn::config::{FirewallConfig, FirewallEntry, NetworkSelectionSpec, OneOrMany};
use autachi_vpn::control::ControlRequest;
use autachi_vpn::networks::ZoneInfo;
use eframe::egui::{Grid, TextEdit, Ui};

impl Document for FirewallConfig {
    const DUMP: ControlRequest = ControlRequest::FirewallDump;

    fn load_request(yaml: String) -> ControlRequest {
        ControlRequest::FirewallLoad { yaml }
    }

    /// The form has all ports of a rule in one text.
    fn normalize(mut self) -> Self {
        for rule in &mut self.firewall {
            rule.ports = split_ports(&rule.ports).into();
        }
        self
    }
}

fn split_ports(OneOrMany(ports): &OneOrMany) -> Vec<String> {
    let ports = ports.iter().flat_map(|port| port.split(','));
    let ports = ports.map(str::trim).filter(|port| !port.is_empty());
    ports.map(str::to_string).collect()
}

fn is_all(OneOrMany(ports): &OneOrMany) -> bool {
    matches!(ports.as_slice(), [port] if port.trim().eq_ignore_ascii_case("all"))
}

/// The ports and the networks of a rule for the overview.
pub fn describe(rule: &FirewallEntry) -> (String, String) {
    let ports = if is_all(&rule.ports) {
        texts::all_ports().into()
    } else {
        format!("{}: {}", texts::ports(), rule.ports.0.join(", "))
    };
    let networks = match &rule.networks.0 {
        NetworkSelection::All => texts::all_networks().into(),
        NetworkSelection::Selectors(names) => {
            let names: Vec<_> = names.iter().map(ToString::to_string).collect();
            names.join(", ")
        }
    };
    (ports, format!("{}: {networks}", texts::open_for()))
}

pub fn check(config: &FirewallConfig) -> Result<()> {
    for (index, rule) in config.firewall.iter().enumerate() {
        let number = texts::rule_number(index + 1);
        let has_ports = !split_ports(&rule.ports).is_empty();
        ensure!(has_ports, "{number}: {}", texts::enter_port());
        let NetworkSelectionSpec(networks) = &rule.networks;
        let has_networks = *networks != NetworkSelection::default();
        ensure!(has_networks, "{number}: {}", texts::choose_network());
    }
    Ok(())
}

pub fn edit(ui: &mut Ui, config: &mut FirewallConfig, joined: &[ZoneInfo]) {
    let mut removed = None;
    for (index, rule) in config.firewall.iter_mut().enumerate() {
        ui.add_space(8.0);
        ui.push_id(index, |ui| {
            theme::card(ui, |ui| {
                let sides = eframe::egui::Sides::new();
                let (_, remove) = sides.show(
                    ui,
                    |ui| theme::subtitle(ui, &texts::rule_number(index + 1)),
                    |ui| theme::danger_button(ui, texts::remove_rule()),
                );
                if remove {
                    removed = Some(index);
                }
                edit_ports(ui, &mut rule.ports);
                edit_networks(ui, texts::open_for(), &mut rule.networks, joined);
            });
        });
    }
    if let Some(index) = removed {
        config.firewall.remove(index);
    }
    ui.add_space(8.0);
    if ui.button(texts::add_rule()).clicked() {
        config.firewall.push(FirewallEntry {
            ports: OneOrMany::from(""),
            networks: NetworkSelectionSpec(NetworkSelection::All),
        });
    }
}

fn edit_ports(ui: &mut Ui, ports: &mut OneOrMany) {
    let was_all = is_all(ports);
    let mut all = was_all;
    ui.horizontal_wrapped(|ui| {
        ui.label(texts::ports());
        theme::choice(ui, &mut all, true, texts::all_ports());
        theme::choice(ui, &mut all, false, texts::only_these_ports());
    });
    if all != was_all {
        *ports = if all { "all" } else { "" }.into();
    }
    if all {
        return;
    }
    let mut text = ports.0.join(", ");
    let field = TextEdit::singleline(&mut text).hint_text("443, 8000-9000");
    if ui.add(field.desired_width(f32::INFINITY)).changed() {
        *ports = text.into();
    }
    theme::help_with(
        ui,
        "formats",
        |ui| theme::hint(ui, texts::ports_hint()),
        port_formats,
    );
}

fn port_formats(ui: &mut Ui) {
    let formats = [
        ("443", texts::tcp_and_udp().into()),
        ("443/tcp", "TCP".into()),
        ("53/udp", "UDP".into()),
        ("8000-9000", texts::port_range().into()),
        ("8080/localhost_v4", texts::localhost_service("127.0.0.1")),
        ("8080/localhost_v6", texts::localhost_service("::1")),
    ];
    Grid::new("formats")
        .spacing([24.0, 4.0])
        .min_row_height(0.0)
        .show(ui, |ui| {
            for (example, meaning) in formats {
                ui.monospace(example);
                ui.label(meaning);
                ui.end_row();
            }
        });
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ports_are_split_at_commas() {
        let cases: [(&[&str], &[&str]); 5] = [
            (&[""], &[]),
            (&["80"], &["80"]),
            (&["80, 8000-9000/udp,"], &["80", "8000-9000/udp"]),
            (
                &["80", "443/tcp/localhost_v4"],
                &["80", "443/tcp/localhost_v4"],
            ),
            (&["all"], &["all"]),
        ];
        for (ports, expected) in cases {
            let ports = ports.iter().map(ToString::to_string).collect::<Vec<_>>();
            assert_eq!(split_ports(&ports.clone().into()), expected, "{ports:?}");
        }
    }
}
