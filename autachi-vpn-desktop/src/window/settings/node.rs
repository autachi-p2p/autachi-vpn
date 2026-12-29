//! The form for `config.yaml`: DNS, connections and the hidden relay.

use super::{Document, Section, SettingsPage, edit_networks};
use crate::texts;
use crate::window::policy::{edit_rows, text_field};
use crate::window::{App, theme};
use autachi_vpn::access::NetworkSelection;
use autachi_vpn::config::{
    ForwardedPort, NetworkSelectionSpec, RelayProxyYaml, RelayServerYaml, VpnConfig,
};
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

    fn title() -> &'static str {
        texts::dns_and_connections()
    }

    fn help() -> &'static str {
        texts::restart_hint()
    }

    fn load_request(yaml: String) -> ControlRequest {
        ControlRequest::ConfigLoad { yaml }
    }

    fn section(page: &mut SettingsPage) -> &mut Section<Self> {
        &mut page.node
    }

    fn edit(&mut self, ui: &mut Ui, app: &mut App) {
        edit_dns(self, ui);
        ui.separator();
        edit_connections(self, ui);
        ui.separator();
        edit_relay(self, ui, app);
    }
}

fn edit_dns(config: &mut VpnConfig, ui: &mut Ui) {
    theme::subtitle(ui, texts::dns_servers());
    theme::hint(ui, texts::dns_servers_hint());
    edit_servers(ui, "servers", &mut config.dns_upstreams);
    ui.horizontal_wrapped(|ui| {
        for (name, url) in DNS_SERVERS {
            let is_new = !config.dns_upstreams.iter().any(|server| server == url);
            if is_new && ui.button(texts::add_dns_server(name)).clicked() {
                config.dns_upstreams.push(url.into());
            }
        }
        if ui.button(texts::add_other()).clicked() {
            config.dns_upstreams.push(String::new());
        }
    });
    if config.dns_upstreams.is_empty() && config.base_resolver.is_empty() {
        return;
    }
    ui.collapsing(texts::base_resolvers(), |ui| {
        theme::hint(ui, texts::base_resolvers_hint());
        edit_servers(ui, "resolvers", &mut config.base_resolver);
        if ui.button(texts::add()).clicked() {
            config.base_resolver.push(String::new());
        }
    });
}

fn edit_connections(config: &mut VpnConfig, ui: &mut Ui) {
    theme::subtitle(ui, texts::connections());
    theme::switch(ui, &mut config.mdns, texts::mdns());
    ui.horizontal_wrapped(|ui| {
        ui.label(texts::mtu());
        // IPv6 needs at least 1280.
        ui.add(DragValue::new(&mut config.mtu).range(1280..=u16::MAX));
    });
    let enabled = optional(
        ui,
        &mut config.forwarded_port,
        texts::forwarded_port(),
        || ForwardedPort {
            internal: 4242,
            external: 4242,
        },
    );
    if let Some(port) = enabled {
        ui.horizontal_wrapped(|ui| {
            ui.label(texts::router_port());
            port_field(ui, &mut port.external);
            ui.label(texts::device_port());
            port_field(ui, &mut port.internal);
        });
    }
}

fn edit_relay(config: &mut VpnConfig, ui: &mut Ui, app: &mut App) {
    theme::subtitle(ui, texts::hidden_relay());
    theme::hint(ui, texts::hidden_relay_hint());
    let relay = optional(ui, &mut config.relay, texts::serve_relay(), || {
        RelayServerYaml {
            port: random_port(),
            networks: NetworkSelectionSpec(NetworkSelection::All),
        }
    });
    if let Some(relay) = relay {
        ui.horizontal_wrapped(|ui| {
            ui.label(texts::relay_port());
            port_field(ui, &mut relay.port);
            if ui.button(texts::copy_relay_key()).clicked() {
                copy_relay_key(app);
            }
        });
        ui.label(texts::who_can_use());
        edit_networks(ui, &mut relay.networks, &app.networks);
    }
    let proxy = optional(ui, &mut config.relay_proxy, texts::relay_proxy(), || {
        RelayProxyYaml {
            port: random_port(),
        }
    });
    if let Some(proxy) = proxy {
        ui.horizontal_wrapped(|ui| {
            ui.label(texts::relay_proxy_port());
            port_field(ui, &mut proxy.port);
        });
    }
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

fn port_field(ui: &mut Ui, port: &mut u16) {
    ui.add(DragValue::new(port).range(1..=u16::MAX));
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
