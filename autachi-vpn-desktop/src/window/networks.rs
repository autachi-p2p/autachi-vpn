//! The list of joined networks.

use super::{App, Question, Screen, create, join, network, theme};
use crate::texts;
use autachi_vpn::control::{ControlRequest, request_data, request_ok};
use autachi_vpn::manage;
use autachi_vpn::networks::{SyncOutcome, ZoneInfo};
use eframe::egui::Ui;

pub fn show(ui: &mut Ui, app: &mut App) {
    theme::title(ui, texts::networks());
    if !app.service.is_running() {
        ui.label(app.service.summary());
        return;
    }
    ui.horizontal_wrapped(|ui| {
        if theme::primary_button(ui, texts::join_network()) {
            app.join = Some(join::JoinDialog::default());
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
        theme::card(ui, |ui| network_card(ui, app, &zone));
    }
}

fn network_card(ui: &mut Ui, app: &mut App, zone: &ZoneInfo) {
    theme::subtitle(ui, &zone.domain);
    ui.label(summary(zone));
    if !zone.valid_now {
        ui.colored_label(ui.visuals().error_fg_color, texts::root_key_expired());
    }
    ui.horizontal_wrapped(|ui| {
        if ui.button(texts::manage()).clicked() {
            network::load(app, zone.domain.clone());
        }
        if ui.button(texts::refresh()).clicked() {
            refresh(app, zone.root.clone());
        }
        if theme::text_button(ui, texts::leave()) {
            ask_to_leave(app, zone);
        }
    });
}

fn summary(zone: &ZoneInfo) -> String {
    let mut parts = vec![texts::dns_records(zone.record_count)];
    if zone.full_state {
        parts.push(texts::member_count(zone.member_count));
    }
    if zone.open {
        parts.push(texts::open_to_everyone().into());
    }
    parts.join(" · ")
}

fn refresh(app: &mut App, network: String) {
    let dir = app.config_dir.clone();
    let request =
        async move { request_data::<SyncOutcome>(&dir, ControlRequest::Refresh { network }).await };
    app.run(texts::refreshing(), request, |app, outcome| {
        app.reload_networks();
        let reached = texts::refreshed(outcome.succeeded, outcome.attempted);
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
    app.run(texts::checking_keys(), task, |app, (zone, keys)| {
        let mut text = texts::leave_text().to_string();
        if keys.root.is_some() {
            text += "\n\n";
            text += texts::leave_root_key();
        } else if keys.signing_grant.is_some() {
            text += "\n\n";
            text += texts::leave_signing_key();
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
            app.reload_networks();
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
