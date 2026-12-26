//! The overview: whether the VPN runs and who this device is.

use super::{App, theme};
use crate::autostart;
use crate::service::ServiceState;
use eframe::egui::Ui;
use peerlan::control::{ControlRequest, DaemonStatus, NodeStatus, request_ok};

pub fn show(ui: &mut Ui, app: &mut App) {
    ui.heading("Overview");
    theme::card(ui, |ui| {
        ui.strong(app.service.summary());
        match app.service.clone() {
            ServiceState::Unknown => {}
            ServiceState::Unavailable(reason) => unavailable(ui, &reason),
            ServiceState::Available(DaemonStatus { node: None }) => {
                theme::hint(ui, "This device can't reach its networks.");
                if theme::primary_button(ui, "Resume") {
                    set_paused(app, false);
                }
            }
            ServiceState::Available(DaemonStatus { node: Some(node) }) => {
                if node.connecting > 0 {
                    theme::hint(ui, &format!("Connecting to {} more…", node.connecting));
                }
                if ui.button("Pause").clicked() {
                    set_paused(app, true);
                }
            }
        }
    });
    if let ServiceState::Available(DaemonStatus { node: Some(node) }) = app.service.clone() {
        theme::section(ui, "This device", |ui| device(ui, &node));
    }
    theme::section(ui, "App", |ui| start_at_login(ui, app));
}

/// Pauses or resumes the VPN. The new state arrives on its own.
fn set_paused(app: &mut App, paused: bool) {
    let dir = app.config_dir.clone();
    let label = if paused { "Pausing…" } else { "Resuming…" };
    let request = async move { request_ok(&dir, ControlRequest::SetPaused { paused }).await };
    app.run(label, request, |_, _| {});
}

fn unavailable(ui: &mut Ui, reason: &str) {
    ui.label(reason);
    if cfg!(windows) {
        ui.label(
            "Start the service \"PeerLAN\" in the Windows services, or install PeerLAN again.",
        );
        return;
    }
    let command = "sudo peerlan install";
    ui.label("If it isn't installed yet, run this in a terminal:");
    ui.horizontal(|ui| {
        theme::code(ui, command);
        if ui.button("Copy").clicked() {
            ui.ctx().copy_text(command.into());
        }
    });
}

fn device(ui: &mut Ui, node: &NodeStatus) {
    theme::hint(
        ui,
        "To join a network, send your EndpointID to the person who manages it.",
    );
    for (label, value) in [
        ("EndpointID", node.endpoint_id.to_z32()),
        ("IPv6 address", node.ipv6.to_string()),
    ] {
        ui.label(label);
        ui.horizontal(|ui| {
            if ui.button("Copy").clicked() {
                ui.ctx().copy_text(value.clone());
            }
            theme::code(ui, &value);
        });
    }
}

fn start_at_login(ui: &mut Ui, app: &mut App) {
    let label = "Show the PeerLAN icon when I log in";
    if ui.checkbox(&mut app.autostart, label).changed()
        && let Err(e) = autostart::set_enabled(app.autostart)
    {
        app.show_error(format!("Can't change this setting: {e:#}"));
        app.autostart = !app.autostart;
    }
    theme::hint(ui, "The VPN itself always runs, also without the icon.");
}
