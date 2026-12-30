//! The form for routing other IPv6 ranges through members.

use super::{Document, edit_networks};
use crate::texts;
use crate::window::policy::{edit_rows, edit_strings, text_field};
use crate::window::theme;
use autachi_vpn::config::{OneOrMany, RouteEntry, RoutesConfig};
use autachi_vpn::control::ControlRequest;
use autachi_vpn::networks::ZoneInfo;
use eframe::egui::Ui;

impl Document for RoutesConfig {
    const DUMP: ControlRequest = ControlRequest::RouteDump;

    fn load_request(yaml: String) -> ControlRequest {
        ControlRequest::RouteLoad { yaml }
    }
}

/// The ranges for the overview.
pub fn describe(config: &RoutesConfig) -> String {
    let ranges = config.routes.iter().flat_map(|route| route.ranges.iter());
    let ranges: Vec<_> = ranges.map(String::as_str).collect();
    if ranges.is_empty() {
        texts::none().into()
    } else {
        ranges.join(", ")
    }
}

pub fn edit(ui: &mut Ui, config: &mut RoutesConfig, joined: &[ZoneInfo]) {
    theme::card(ui, |ui| {
        theme::hint(ui, texts::routes_hint());
        edit_rows(ui, &mut config.routes, |ui, route| {
            text_field(ui, &mut route.router, texts::router(), 260.0);
            ui.vertical(|ui| edit_strings(ui, &mut route.ranges.0, "2001:db8::/32", 200.0));
        });
        if ui.button(texts::add_router()).clicked() {
            config.routes.push(RouteEntry {
                router: String::new(),
                ranges: OneOrMany::from(""),
            });
        }
        ui.separator();
        let networks = &mut config.routed_networks;
        edit_networks(ui, texts::router_for(), networks, joined);
        theme::hint(ui, texts::router_for_hint());
    });
}
