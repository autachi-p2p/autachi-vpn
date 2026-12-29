//! The overview: whether the VPN runs and who this device is.

use super::{App, theme};
use crate::autostart;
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
    theme::section(ui, texts::app(), |ui| start_at_login(ui, app));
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
    for (label, value) in [
        ("EndpointID", node.endpoint_id.to_z32()),
        (texts::ipv6_address(), node.ipv6.to_string()),
    ] {
        ui.label(label);
        ui.horizontal(|ui| {
            if ui.button(texts::copy()).clicked() {
                ui.ctx().copy_text(value.clone());
            }
            theme::code(ui, &value);
        });
    }
}

fn start_at_login(ui: &mut Ui, app: &mut App) {
    let label = texts::show_icon();
    if theme::switch(ui, &mut app.autostart, label)
        && let Err(e) = autostart::set_enabled(app.autostart)
    {
        app.show_error(texts::show_icon_failed(format!("{e:#}")));
        app.autostart = !app.autostart;
    }
    theme::hint(ui, texts::show_icon_hint());
}
