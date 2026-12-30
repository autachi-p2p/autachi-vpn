//! The forms for `config.yaml`: DNS, connections and the hidden relay.

use super::{Document, edit_networks};
use crate::texts;
use crate::window::policy::{edit_rows, text_field};
use crate::window::{App, theme};
use autachi_vpn::access::NetworkSelection;
use autachi_vpn::config::{NetworkSelectionSpec, RelayProxyYaml, RelayServerYaml, VpnConfig};
use autachi_vpn::control::{ControlRequest, request_data};
use eframe::egui::{DragValue, Ui};

/// Well-known DNS servers without a contract or an account.
const DNS_SERVERS: [(&str, &str); 3] = [
    ("Quad9", "https://dns.quad9.net/dns-query"),
    ("Cloudflare", "https://cloudflare-dns.com/dns-query"),
    ("Google", "https://dns.google/dns-query"),
];

impl Document for VpnConfig {
    const DUMP: ControlRequest = ControlRequest::ConfigDump;

    fn load_request(yaml: String) -> ControlRequest {
        ControlRequest::ConfigLoad { yaml }
    }
}

/// The DNS servers in a few words.
pub fn describe_dns(config: &VpnConfig) -> String {
    let servers = &config.dns_upstreams;
    if servers.is_empty() {
        return texts::normal_dns().into();
    }
    let known = DNS_SERVERS.iter().find(|(_, url)| *servers == [*url]);
    known.map_or_else(
        || servers.join(", "),
        |(name, _)| texts::encrypted_dns(name),
    )
}

/// The hidden relay for the overview.
pub fn describe_relay(config: &VpnConfig) -> String {
    let relay = config.relay.as_ref();
    relay.map_or_else(
        || texts::off().into(),
        |relay| format!("UDP {}", relay.port),
    )
}

pub fn edit_dns(ui: &mut Ui, config: &mut VpnConfig) {
    let servers = &mut config.dns_upstreams;
    theme::card(ui, |ui| {
        theme::hint(ui, texts::dns_hint());
        theme::radio(ui, servers, Vec::new(), texts::normal_dns());
        for (name, url) in DNS_SERVERS {
            theme::radio(ui, servers, vec![url.into()], &texts::encrypted_dns(name));
        }
    });
    let is_known = |servers: &[String]| match servers {
        [] => true,
        [server] => DNS_SERVERS.iter().any(|(_, url)| server == url),
        _ => false,
    };
    let is_custom = !is_known(servers) || !config.base_resolver.is_empty();
    theme::advanced(ui, is_custom, |ui| {
        theme::card(ui, |ui| {
            ui.label(texts::other_dns_servers());
            edit_servers(ui, "servers", &mut config.dns_upstreams);
            ui.separator();
            ui.label(texts::base_resolvers());
            theme::hint(ui, texts::base_resolvers_hint());
            edit_servers(ui, "resolvers", &mut config.base_resolver);
        });
    });
}

pub fn edit_connection(ui: &mut Ui, config: &mut VpnConfig) {
    theme::switch(ui, &mut config.mdns, texts::mdns());
    ui.separator();
    ui.horizontal_wrapped(|ui| {
        // IPv6 needs at least 1280.
        number_field(ui, texts::mtu(), &mut config.mtu, 1280);
    });
    ui.separator();
    let proxy = optional(ui, &mut config.relay_proxy, texts::relay_proxy(), || {
        RelayProxyYaml {
            port: random_port(),
        }
    });
    if let Some(proxy) = proxy {
        ui.horizontal_wrapped(|ui| {
            number_field(ui, texts::relay_proxy_port(), &mut proxy.port, 1);
        });
    }
}

pub fn edit_relay(ui: &mut Ui, app: &mut App, config: &mut VpnConfig) {
    let mut enabled = config.relay.is_some();
    theme::with_help(ui, &[texts::hidden_relay_hint()], |ui| {
        if theme::switch(ui, &mut enabled, texts::serve_relay()) {
            config.relay = enabled.then(|| RelayServerYaml {
                port: random_port(),
                networks: NetworkSelectionSpec(NetworkSelection::All),
            });
        }
    });
    let Some(relay) = &mut config.relay else {
        return;
    };
    ui.horizontal_wrapped(|ui| {
        number_field(ui, texts::relay_port(), &mut relay.port, 1);
        if ui.button(texts::copy_relay_key()).clicked() {
            copy_relay_key(app);
        }
    });
    edit_networks(ui, texts::who_can_use(), &mut relay.networks, &app.networks);
}

fn edit_servers(ui: &mut Ui, id: &str, servers: &mut Vec<String>) {
    ui.push_id(id, |ui| {
        edit_rows(ui, servers, |ui, server| {
            text_field(
                ui,
                server,
                "https://…/dns-query, tls://1.1.1.1, 1.1.1.1",
                380.0,
            );
        });
        if ui.button(texts::add()).clicked() {
            servers.push(String::new());
        }
    });
}

/// A switch that turns a setting on, starting with `default`, or off.
fn optional<'a, T>(
    ui: &mut Ui,
    value: &'a mut Option<T>,
    label: &str,
    default: impl FnOnce() -> T,
) -> Option<&'a mut T> {
    let mut enabled = value.is_some();
    if theme::switch(ui, &mut enabled, label) {
        *value = enabled.then(default);
    }
    value.as_mut()
}

fn number_field(ui: &mut Ui, label: &str, number: &mut u16, min: u16) {
    let label = ui.label(label);
    let field = DragValue::new(number).range(min..=u16::MAX);
    ui.add(field).labelled_by(label.id);
}

/// A port outside of the ranges for well-known and outgoing connections. Ports
/// that everyone uses would be an obvious target.
fn random_port() -> u16 {
    let bytes = iroh::SecretKey::generate().public();
    let [a, b, ..] = *bytes.as_bytes();
    10_000 + u16::from_be_bytes([a, b]) % 20_000
}

fn copy_relay_key(app: &mut App) {
    let dir = app.config_dir.clone();
    let task = async move { request_data::<String>(&dir, ControlRequest::RelayKey).await };
    app.run(texts::loading_relay_key(), task, |app, key| {
        app.ctx.copy_text(key);
        app.show_message(texts::copied_relay_key());
    });
}
