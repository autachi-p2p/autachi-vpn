//! The list of joined networks.

use super::{App, Question, Screen, create, join, network, theme};
use eframe::egui::Ui;
use peerlan::control::{ControlRequest, request_data, request_ok};
use peerlan::manage;
use peerlan::networks::{SyncOutcome, ZoneInfo};

pub fn show(ui: &mut Ui, app: &mut App) {
    theme::title(ui, "Networks");
    if !app.service.is_running() {
        ui.label(app.service.summary());
        return;
    }
    ui.horizontal_wrapped(|ui| {
        if theme::primary_button(ui, "Join network") {
            app.join = Some(join::JoinDialog::default());
        }
        if ui.button("Create network").clicked() {
            app.open(Screen::Create(Box::new(create::CreateForm::new())));
        }
    });
    if app.networks.is_empty() {
        ui.add_space(12.0);
        theme::hint(
            ui,
            "This device isn't in a network yet. Open an invite (a .peerlan file) to join one.",
        );
    }
    for zone in app.networks.clone() {
        theme::card(ui, |ui| network_card(ui, app, &zone));
    }
}

fn network_card(ui: &mut Ui, app: &mut App, zone: &ZoneInfo) {
    theme::subtitle(ui, &zone.domain);
    ui.label(summary(zone));
    if !zone.valid_now {
        ui.colored_label(ui.visuals().error_fg_color, "The root key has expired");
    }
    ui.horizontal_wrapped(|ui| {
        if ui.button("Manage").clicked() {
            network::load(app, zone.domain.clone());
        }
        if ui.button("Refresh").clicked() {
            refresh(app, zone.root.clone());
        }
        if theme::text_button(ui, "Leave") {
            ask_to_leave(app, zone);
        }
    });
}

fn summary(zone: &ZoneInfo) -> String {
    let mut parts = vec![format!("DNS records: {}", zone.record_count)];
    if zone.full_state {
        parts.push(format!("Members: {}", zone.member_count));
    }
    if zone.open {
        parts.push("open to everyone".into());
    }
    parts.join(" · ")
}

fn refresh(app: &mut App, network: String) {
    let dir = app.config_dir.clone();
    let request =
        async move { request_data::<SyncOutcome>(&dir, ControlRequest::Refresh { network }).await };
    app.run("Refreshing…", request, |app, outcome| {
        app.reload_networks();
        let reached = format!(
            "Seeds and servers reached: {} of {}",
            outcome.succeeded, outcome.attempted
        );
        if outcome.succeeded == 0 && !outcome.errors.is_empty() {
            app.show_error(format!("{reached}: {}", outcome.errors.join("; ")));
        } else {
            app.show_message(reached);
        }
    });
}

/// Warns about the keys that get deleted.
pub fn ask_to_leave(app: &mut App, zone: &ZoneInfo) {
    let dir = app.config_dir.clone();
    let zone = zone.clone();
    let task = async move {
        let keys = manage::key_info(&dir, &zone.domain).await?;
        Ok((zone, keys))
    };
    app.run("Checking the keys…", task, |app, (zone, keys)| {
        let mut text = "This device can't reach the network's members anymore, and it needs a new invite to join again. Everything stored about the network is deleted from this device.".to_string();
        if keys.root.is_some() {
            text += "\n\n";
            text += "This includes the root key. Without a backup, nobody can ever change the network's seeds, relays or open setting again, or renew its signing key. You can back it up on the network's page under Keys.";
        } else if keys.signing_grant.is_some() {
            text += "\n\n";
            text += "This includes the signing key, which is needed to change the network's servers and clients.";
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
    let title = format!("Leave {domain}?");
    let action = move |app: &mut App| {
        let dir = app.config_dir.clone();
        let request = async move { request_ok(&dir, ControlRequest::Remove { network }).await };
        app.run("Leaving…", request, move |app, _| {
            app.show_message(format!("You left {domain}"));
            app.reload_networks();
            app.open(Screen::Networks);
        });
    };
    app.question = Some(Question {
        title,
        text,
        button: "Leave and delete",
        action: Box::new(action),
    });
}
