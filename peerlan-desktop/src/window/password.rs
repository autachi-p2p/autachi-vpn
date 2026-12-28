//! Entering the password of a root key.

use super::{App, theme};
use anyhow::{Result, ensure};
use eframe::egui::{Context, Key, TextEdit, Ui};

/// A password that the user chooses.
#[derive(Clone, Default)]
pub struct NewPassword {
    password: String,
    repeated: String,
}

/// Asks for the current password of a root key, a new one, or both.
pub struct PasswordDialog {
    pub title: String,
    pub text: &'static str,
    pub button: &'static str,
    pub current: Option<String>,
    pub new: Option<NewPassword>,
    pub action: PasswordAction,
    /// What is wrong with the input.
    pub error: Option<String>,
}

/// What happens with the entered passwords.
pub type PasswordAction = Box<dyn FnOnce(&mut App, Passwords)>;

/// What the user entered in a [`PasswordDialog`].
pub struct Passwords {
    pub current: Option<String>,
    pub new: Option<String>,
}

impl NewPassword {
    pub fn edit(&mut self, ui: &mut Ui) {
        edit_password(ui, "New password:", &mut self.password);
        edit_password(ui, "Repeat it:", &mut self.repeated);
        theme::hint(
            ui,
            "If you forget it, the root key is lost, unless you have a backup without a password.",
        );
    }

    pub fn check(&self) -> Result<String> {
        ensure!(!self.password.is_empty(), "{}", "Enter a password");
        ensure!(self.password == self.repeated, "{}", "The passwords differ");
        Ok(self.password.clone())
    }
}

impl PasswordDialog {
    fn check(&self) -> Result<Passwords> {
        let is_missing = self.current.as_ref().is_some_and(String::is_empty);
        ensure!(!is_missing, "{}", "Enter the current password");
        Ok(Passwords {
            current: self.current.clone(),
            new: self.new.as_ref().map(NewPassword::check).transpose()?,
        })
    }
}

impl App {
    pub fn password_dialog(&mut self, ctx: &Context) {
        let Some(mut dialog) = self.password.take() else {
            return;
        };
        let mut confirmed = false;
        let mut cancelled = false;
        let modal = theme::dialog(ctx, &dialog.title, |ui| {
            ui.label(dialog.text);
            ui.add_space(8.0);
            if let Some(current) = &mut dialog.current {
                edit_password(ui, "Current password:", current);
            }
            if let Some(new) = &mut dialog.new {
                new.edit(ui);
            }
            if let Some(error) = &dialog.error {
                ui.colored_label(ui.visuals().error_fg_color, error);
            }
            theme::dialog_buttons(ui, |ui| {
                confirmed = theme::primary_button(ui, dialog.button);
                cancelled = theme::text_button(ui, "Cancel");
            });
            confirmed |= ui.input(|input| input.key_pressed(Key::Enter));
        });
        if cancelled || modal.should_close() {
            return;
        }
        if confirmed {
            match dialog.check() {
                Ok(passwords) => return (dialog.action)(self, passwords),
                Err(e) => dialog.error = Some(e.to_string()),
            }
        }
        self.password = Some(dialog);
    }
}

pub fn edit_password(ui: &mut Ui, label: &str, password: &mut String) {
    let label = ui.label(label);
    let field = ui.add(TextEdit::singleline(password).password(true));
    field.labelled_by(label.id);
}
