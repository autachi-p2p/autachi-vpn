//! Joining a network with an invite: a file, pasted text or a dropped file.

use super::{App, Question, Screen, theme};
use anyhow::{Context, Result, ensure};
use eframe::egui;
use peerlan::control::{ControlRequest, request_ok};
use peerlan::networks::Invite;
use std::path::Path;

/// Larger files can't be invites.
const MAX_FILE_BYTES: u64 = 1024 * 1024;

#[derive(Default)]
pub struct JoinDialog {
    text: String,
}

impl App {
    /// Opens an invite file from outside of the window.
    pub(super) fn open_file(&mut self, path: &Path) {
        match read_invite(path) {
            Ok(text) => self.review_invite(&text),
            Err(e) => self.show_error(format!("{e:#}")),
        }
    }

    pub(super) fn join_dialog(&mut self, ctx: &egui::Context) {
        let Some(mut dialog) = self.join.take() else {
            return;
        };
        let mut join = false;
        let mut choose_file = false;
        let mut cancelled = false;
        let modal = theme::dialog(ctx, "Join network", |ui| {
            ui.label("Choose an invite (a .peerlan file) or paste its text:");
            let text = egui::TextEdit::multiline(&mut dialog.text).hint_text("eyJ…");
            egui::ScrollArea::vertical()
                .max_height(120.0)
                .show(ui, |ui| ui.add(text.desired_width(f32::INFINITY)));
            ui.horizontal(|ui| {
                ui.add_enabled_ui(!dialog.text.trim().is_empty(), |ui| {
                    join = theme::primary_button(ui, "Join");
                });
                choose_file = ui.button("Choose file…").clicked();
                cancelled = ui.button("Cancel").clicked();
            });
        });
        if join {
            self.review_invite(&dialog.text);
        } else if choose_file {
            let files = rfd::FileDialog::new().add_filter("PeerLAN invite", &["peerlan"]);
            if let Some(path) = files.pick_file() {
                self.open_file(&path);
            }
        } else if !cancelled && !modal.should_close() {
            self.join = Some(dialog);
        }
    }

    /// Imports an invite, after asking if its network is new: a network takes
    /// over a DNS domain.
    fn review_invite(&mut self, text: &str) {
        let invite = match parse_invite(text) {
            Ok(invite) => invite,
            Err(e) => return self.show_error(format!("{e:#}")),
        };
        let root = invite.root();
        let id = root.kid.to_hex();
        if self.networks.iter().any(|zone| zone.root == id) {
            return self.import(invite);
        }
        self.question = Some(Question {
            title: format!("Join {}?", root.scope.name),
            text: format!(
                "This network takes over the DNS domain {} and all its subdomains. Names under \
                 it will only be resolved by this network's owner, not by the Internet's DNS. \
                 Only join if you trust whoever sent you this invite with that domain.\n\n\
                 Root ID: {id}",
                root.scope.domain
            ),
            button: "Join",
            action: Box::new(|app| app.import(invite)),
        });
    }

    fn import(&mut self, invite: Invite) {
        let name = invite.root().scope.name.clone();
        let dir = self.config_dir.clone();
        let request = ControlRequest::ImportBundle {
            servers: invite.servers.jws,
            clients: invite.clients.map(|clients| clients.jws),
            replace: None,
        };
        let task = async move { request_ok(&dir, request).await };
        self.run("Joining…", task, move |app, _| {
            app.show_message(format!("Joined {name}"));
            app.reload_networks();
            app.open(Screen::Networks);
        });
    }
}

fn read_invite(path: &Path) -> Result<String> {
    let failed = || format!("can't read {}", path.display());
    let size = std::fs::metadata(path).with_context(failed)?.len();
    ensure!(size <= MAX_FILE_BYTES, "this isn't a PeerLAN invite");
    let bytes = std::fs::read(path).with_context(failed)?;
    String::from_utf8(bytes).context("this isn't a PeerLAN invite")
}

fn parse_invite(text: &str) -> Result<Invite> {
    ensure!(Invite::split(text).is_some(), "this isn't a PeerLAN invite");
    Invite::parse(text)
}
