//! Joining a network with an invite: a file, pasted text or a dropped file.

use super::{App, Question, Screen, theme};
use crate::texts;
use anyhow::{Context, Result, ensure};
use autachi_vpn::control::{ControlRequest, request_ok};
use autachi_vpn::networks::Invite;
use eframe::egui;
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
        let modal = theme::dialog(ctx, texts::join_network(), |ui| {
            ui.label(texts::choose_invite());
            let text = egui::TextEdit::multiline(&mut dialog.text).hint_text("eyJ…");
            egui::ScrollArea::vertical()
                .max_height(120.0)
                .show(ui, |ui| ui.add(text.desired_width(f32::INFINITY)));
            theme::dialog_buttons(ui, |ui| {
                ui.add_enabled_ui(!dialog.text.trim().is_empty(), |ui| {
                    join = theme::primary_button(ui, texts::join());
                });
                choose_file = ui.button(texts::choose_file()).clicked();
                cancelled = theme::text_button(ui, texts::cancel());
            });
        });
        if join {
            self.review_invite(&dialog.text);
        } else if choose_file {
            let files =
                rfd::FileDialog::new().add_filter(texts::invite_file_type(), &["autachi-vpn"]);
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
            title: texts::join_title(&root.scope.name),
            text: format!(
                "{}\n\n{}",
                texts::join_text(&root.scope.domain),
                texts::root_id(id)
            ),
            button: texts::join(),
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
        self.run(texts::joining(), task, move |app, _| {
            app.show_message(texts::joined(name));
            app.reload_networks();
            app.open(Screen::Networks);
        });
    }
}

fn read_invite(path: &Path) -> Result<String> {
    let failed = || texts::cant_read(path.display());
    let size = std::fs::metadata(path).with_context(failed)?.len();
    ensure!(size <= MAX_FILE_BYTES, "{}", texts::not_an_invite());
    let bytes = std::fs::read(path).with_context(failed)?;
    String::from_utf8(bytes).context(texts::not_an_invite())
}

fn parse_invite(text: &str) -> Result<Invite> {
    ensure!(Invite::split(text).is_some(), "{}", texts::not_an_invite());
    Invite::parse(text)
}
