//! The overview: whether the VPN runs, who this device is and its settings.

use super::settings::{self, Documents, Part};
use super::{App, theme};
use crate::service::ServiceState;
use crate::texts;
use autachi_vpn::control::{ControlRequest, DaemonStatus, NodeStatus, request_ok};
use eframe::egui::Ui;

pub fn show(ui: &mut Ui, app: &mut App) {
    theme::title(ui, texts::overview());
    theme::card(ui, |ui| {
        theme::subtitle(ui, &app.service.summary());
        match app.service.clone() {
            ServiceState::Unknown => {}
            ServiceState::Unavailable(reason) => unavailable(ui, &reason),
            ServiceState::Available(DaemonStatus { node: None }) => {
                theme::hint(ui, texts::paused_hint());
                if theme::primary_button(ui, texts::resume()) {
                    set_paused(app, false);
                }
            }
            ServiceState::Available(DaemonStatus { node: Some(node) }) => {
                if node.connecting > 0 {
                    theme::hint(ui, &texts::connecting_peers(node.connecting));
                }
                if ui.button(texts::pause()).clicked() {
                    set_paused(app, true);
                }
            }
        }
    });
    if let ServiceState::Available(DaemonStatus { node: Some(node) }) = app.service.clone() {
        theme::section(ui, texts::this_device(), |ui| device(ui, &node));
    }
    // Missing if the service doesn't run or the user may not manage it.
    if let Some(documents) = app.documents.clone() {
        ui.add_space(8.0);
        theme::card(ui, |ui| firewall(ui, app, &documents));
        ui.add_space(8.0);
        theme::card(ui, |ui| connection(ui, app, &documents));
    }
}

/// Pauses or resumes the VPN. The new state arrives on its own.
fn set_paused(app: &mut App, paused: bool) {
    let dir = app.config_dir.clone();
    let label = if paused {
        texts::pausing()
    } else {
        texts::resuming()
    };
    let request = async move { request_ok(&dir, ControlRequest::SetPaused { paused }).await };
    app.run(label, request, |_, _| {});
}

fn unavailable(ui: &mut Ui, reason: &str) {
    ui.label(reason);
    if cfg!(windows) {
        ui.label(texts::start_windows_service());
        return;
    }
    let command = "sudo autachi-vpn install";
    ui.label(texts::install_command());
    ui.horizontal(|ui| {
        theme::code(ui, command);
        if ui.button(texts::copy()).clicked() {
            ui.ctx().copy_text(command.into());
        }
    });
}

fn device(ui: &mut Ui, node: &NodeStatus) {
    theme::hint(ui, texts::send_endpoint_id());
    let id = node.endpoint_id.to_z32();
    ui.horizontal(|ui| {
        if ui.button(texts::copy()).clicked() {
            ui.ctx().copy_text(id.clone());
        }
        theme::code(ui, &id);
    });
}

fn firewall(ui: &mut Ui, app: &mut App, documents: &Documents) {
    theme::with_help(ui, &[texts::firewall_help()], |ui| {
        theme::subtitle(ui, texts::firewall_title());
    });
    let rules = &documents.firewall.saved.firewall;
    if rules.is_empty() {
        ui.label(texts::firewall_closed());
    }
    for rule in rules {
        let (ports, networks) = settings::describe_rule(rule);
        ui.scope(|ui| {
            ui.spacing_mut().interact_size.y = 20.0;
            ui.horizontal_wrapped(|ui| {
                ui.label(ports);
                theme::hint(ui, &networks);
            });
        });
    }
    if ui.button(texts::edit_firewall()).clicked() {
        settings::open(app, Part::Firewall);
    }
}

fn connection(ui: &mut Ui, app: &mut App, documents: &Documents) {
    theme::subtitle(ui, texts::connection());
    let node = &documents.node.saved;
    let rows = [
        (
            texts::dns_servers(),
            settings::describe_dns(node),
            Part::Dns,
        ),
        (
            texts::relay_on_device(),
            settings::describe_relay(node),
            Part::Relay,
        ),
        (
            texts::other_routes(),
            settings::describe_routes(&documents.routes.saved),
            Part::Routes,
        ),
    ];
    for (index, (name, value, part)) in rows.into_iter().enumerate() {
        if index > 0 {
            ui.separator();
        }
        if theme::setting(ui, name, &value, texts::edit()) {
            settings::open(app, part);
        }
    }
}
