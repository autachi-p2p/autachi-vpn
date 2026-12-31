//! Joining a network with an invite: a file, pasted text or a dropped file.

use super::{App, Question, Screen, theme};
use crate::texts;
use anyhow::{Context, Result, ensure};
use autachi_vpn::control::{ControlRequest, request_ok};
use autachi_vpn::networks::Invite;
use eframe::egui::{self, Event, ViewportCommand};
use std::path::Path;

/// Larger files can't be invites.
const MAX_FILE_BYTES: u64 = 1024 * 1024;

impl App {
    /// Opens an invite file from outside of the window.
    pub(super) fn open_file(&mut self, path: &Path) {
        match read_invite(path) {
            Ok(text) => self.review_invite(&text),
            Err(e) => self.show_error(format!("{e:#}")),
        }
    }

    pub(super) fn join_dialog(&mut self, ctx: &egui::Context) {
        if !self.is_joining {
            return;
        }
        let mut choose_file = false;
        let mut cancelled = false;
        let modal = theme::dialog(ctx, texts::join_network(), |ui| {
            ui.label(texts::choose_invite());
            ui.horizontal_wrapped(|ui| {
                choose_file = theme::primary_button(ui, texts::choose_file());
                if ui.button(texts::paste()).clicked() {
                    // The text arrives as an event, like with the keyboard.
                    ctx.send_viewport_cmd(ViewportCommand::RequestPaste);
                }
            });
            ui.add_space(8.0);
            theme::hint(ui, texts::join_hint());
            if let Some(id) = self.service.endpoint_id()
                && ui.button(texts::copy_my_endpoint_id()).clicked()
            {
                ctx.copy_text(id);
            }
            theme::dialog_buttons(ui, |ui| {
                cancelled = theme::text_button(ui, texts::cancel());
            });
        });
        let pasted = ctx.input(|input| {
            input.events.iter().find_map(|event| match event {
                Event::Paste(text) => Some(text.clone()),
                _ => None,
            })
        });
        self.is_joining = false;
        if let Some(text) = pasted {
            self.review_invite(&text);
        } else if choose_file {
            let files =
                rfd::AsyncFileDialog::new().add_filter(texts::invite_file_type(), &["autachi-vpn"]);
            self.choose_file(files.pick_file(), |app, path| app.open_file(&path));
        } else if !cancelled && !modal.should_close() {
            self.is_joining = true;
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
            devices: invite.devices.map(|devices| devices.jws),
            replace: None,
        };
        let task = async move { request_ok(&dir, request).await };
        self.run(texts::joining(), task, move |app, _| {
            app.show_message(texts::joined(name));
            app.reload();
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
