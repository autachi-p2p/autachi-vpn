//! The form for routing other IPv6 ranges through members.

use super::{Document, Section, SettingsPage, edit_networks};
use crate::window::policy::{edit_rows, edit_strings, text_field};
use crate::window::{App, theme};
use eframe::egui::Ui;
use peerlan::config::{OneOrMany, RouteEntry, RoutesConfig};
use peerlan::control::ControlRequest;

impl Document for RoutesConfig {
    const TITLE: &'static str = "Routes";
    const HELP: &'static str = "Other IPv6 ranges that members reach through a router in the \
                                network. Most people don't need this.";
    const DUMP: ControlRequest = ControlRequest::RouteDump;

    fn load_request(yaml: String) -> ControlRequest {
        ControlRequest::RouteLoad { yaml }
    }

    fn section(page: &mut SettingsPage) -> &mut Section<Self> {
        &mut page.routes
    }

    fn edit(&mut self, ui: &mut Ui, app: &mut App) {
        ui.label("Use these routers");
        edit_rows(ui, &mut self.routes, |ui, route| {
            text_field(
                ui,
                &mut route.router,
                "router.home.peerlan or EndpointID",
                260.0,
            );
            ui.vertical(|ui| edit_strings(ui, &mut route.ranges.0, "2001:db8::/32", 200.0));
        });
        if ui.button("Add router").clicked() {
            self.routes.push(RouteEntry {
                router: String::new(),
                ranges: OneOrMany::from(""),
            });
        }
        ui.separator();
        ui.label("Be a router for");
        theme::hint(
            ui,
            "This device forwards the traffic of these networks' members to the ranges it can \
             reach.",
        );
        edit_networks(ui, &mut self.routed_networks, &app.networks);
    }
}
