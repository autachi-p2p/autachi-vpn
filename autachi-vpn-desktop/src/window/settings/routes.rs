//! The form for routing other IPv6 ranges through members.

use super::{Document, Section, SettingsPage, edit_networks};
use crate::texts;
use crate::window::policy::{edit_rows, edit_strings, text_field};
use crate::window::{App, theme};
use autachi_vpn::config::{OneOrMany, RouteEntry, RoutesConfig};
use autachi_vpn::control::ControlRequest;
use eframe::egui::Ui;

impl Document for RoutesConfig {
    const DUMP: ControlRequest = ControlRequest::RouteDump;

    fn title() -> &'static str {
        texts::routes()
    }

    fn help() -> &'static str {
        texts::routes_hint()
    }

    fn load_request(yaml: String) -> ControlRequest {
        ControlRequest::RouteLoad { yaml }
    }

    fn section(page: &mut SettingsPage) -> &mut Section<Self> {
        &mut page.routes
    }

    fn edit(&mut self, ui: &mut Ui, app: &mut App) {
        theme::subtitle(ui, texts::use_routers());
        edit_rows(ui, &mut self.routes, |ui, route| {
            text_field(ui, &mut route.router, texts::router(), 260.0);
            ui.vertical(|ui| edit_strings(ui, &mut route.ranges.0, "2001:db8::/32", 200.0));
        });
        if ui.button(texts::add_router()).clicked() {
            self.routes.push(RouteEntry {
                router: String::new(),
                ranges: OneOrMany::from(""),
            });
        }
        ui.separator();
        theme::subtitle(ui, texts::router_for());
        theme::hint(ui, texts::router_for_hint());
        edit_networks(ui, &mut self.routed_networks, &app.networks);
    }
}
