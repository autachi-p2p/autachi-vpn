//! The list of joined networks.

use super::{App, Question, Screen, create, network, theme};
use crate::texts;
use autachi_vpn::control::{ControlRequest, request_ok};
use autachi_vpn::manage;
use autachi_vpn::networks::ZoneInfo;
use eframe::egui::Ui;

pub fn show(ui: &mut Ui, app: &mut App) {
    theme::title(ui, texts::networks());
    if !app.service.is_running() {
        ui.label(app.service.summary());
        return;
    }
    ui.horizontal_wrapped(|ui| {
        if theme::primary_button(ui, texts::join_network()) {
            app.is_joining = true;
        }
        if ui.button(texts::create_network()).clicked() {
            app.open(Screen::Create(Box::new(create::CreateForm::new())));
        }
    });
    if app.networks.is_empty() {
        ui.add_space(12.0);
        theme::hint(ui, texts::no_networks());
    }
    for zone in app.networks.clone() {
        ui.add_space(8.0);
        network_entry(ui, app, &zone);
    }
}

fn network_entry(ui: &mut Ui, app: &mut App, zone: &ZoneInfo) {
    let has_no_ports = app.service.servers_without_ports().contains(&zone.domain);
    let clicked = theme::list_entry(ui, &zone.domain, |ui| {
        theme::hint(ui, &summary(zone));
        if !zone.valid_now {
            theme::error(ui, texts::root_key_expired());
        }
        if has_no_ports {
            theme::error(ui, texts::server_without_ports());
        }
    });
    if clicked {
        network::load(app, zone.domain.clone());
    }
}

fn summary(zone: &ZoneInfo) -> String {
    // Without the list of clients, only the servers are known.
    let label = if zone.full_state {
        texts::devices()
    } else {
        texts::servers()
    };
    let mut summary = format!("{label}: {}", zone.member_count);
    if zone.open {
        summary += " · ";
        summary += texts::open_to_everyone();
    }
    summary
}

/// Warns about the keys that get deleted.
pub fn ask_to_leave(app: &mut App, zone: &ZoneInfo) {
    let dir = app.config_dir.clone();
    let zone = zone.clone();
    let task = async move {
        let keys = manage::key_info(&dir, &zone.domain).await?;
        Ok((zone, keys))
    };
    app.run(texts::checking_keys(), task, |app, (zone, keys)| {
        let mut text = texts::leave_text().to_string();
        if keys.root.is_some() || keys.signing_grant.is_some() {
            text += "\n\n";
            text += texts::leave_keys();
        }
        confirm_leaving(app, zone, text);
    });
}

fn confirm_leaving(app: &mut App, zone: ZoneInfo, text: String) {
    let ZoneInfo {
        root: network,
        domain,
        ..
    } = zone;
    let title = texts::leave_title(&domain);
    let action = move |app: &mut App| {
        let dir = app.config_dir.clone();
        let request = async move { request_ok(&dir, ControlRequest::Remove { network }).await };
        app.run(texts::leaving(), request, move |app, _| {
            app.show_message(texts::left_network(domain));
            app.reload();
            app.open(Screen::Networks);
        });
    };
    app.question = Some(Question {
        title,
        text,
        button: texts::leave_and_delete(),
        action: Box::new(action),
    });
}
