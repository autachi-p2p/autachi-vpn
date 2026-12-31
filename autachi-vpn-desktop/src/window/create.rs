//! Creating a network.

use super::password::NewPassword;
use super::policy::Expiry;
use super::{App, Screen, network, policy, theme};
use crate::texts;
use anyhow::{Context, Result, ensure};
use autachi_vpn::control::{ControlRequest, InfoResponse, request_data};
use autachi_vpn::manage::{self, RootKeyStorage};
use autachi_vpn::networks::{Device, NetworkConfig, OneOrMany, Seed};
use eframe::egui::Ui;
use std::path::Path;

pub struct CreateForm {
    /// Names this device in the list of devices.
    label: String,
    /// Keep the root key in a file instead of on this device.
    offline_root: bool,
    has_password: bool,
    /// Encrypts the root key if `has_password`.
    password: NewPassword,
    signing_expiry: Expiry,
    config: NetworkConfig,
    /// What is wrong with the input.
    error: Option<String>,
}

impl CreateForm {
    pub fn new() -> Self {
        Self {
            label: computer_name(),
            offline_root: false,
            has_password: true,
            password: NewPassword::default(),
            signing_expiry: Expiry::new(false),
            config: NetworkConfig {
                domain: String::new(),
                open: false,
                n0: true,
                relay_sets: Vec::new(),
                devices: Vec::new(),
                dns_records: Vec::new(),
            },
            error: None,
        }
    }

    pub fn show(&mut self, ui: &mut Ui, app: &mut App) {
        if theme::back(ui, texts::networks()) {
            app.open(Screen::Networks);
        }
        theme::title(ui, texts::create_network());
        theme::card(ui, |ui| {
            let name = &mut self.config.domain;
            let hint = texts::network_name_hint();
            theme::field(ui, texts::network_name(), name, "home.vpn", hint);
            ui.add_space(4.0);
            let example = texts::client_example();
            let hint = texts::label_hint();
            let label = texts::this_device_label();
            theme::field(ui, label, &mut self.label, example, hint);
        });
        if self.has_password {
            ui.add_space(8.0);
            theme::card(ui, |ui| {
                theme::with_help(ui, &[texts::root_key_help()], |ui| {
                    theme::subtitle(ui, texts::protect_root_key());
                });
                theme::hint(ui, texts::protect_root_key_hint());
                self.password.edit(ui);
            });
        }
        theme::advanced(ui, false, |ui| {
            theme::card(ui, |ui| {
                policy::edit_relays(ui, &mut self.config);
                ui.separator();
                policy::edit_open(ui, &mut self.config);
                ui.separator();
                let label = texts::root_key_in_file();
                let hint = texts::root_key_in_file_hint();
                theme::switch_with_hint(ui, &mut self.offline_root, label, hint);
                let mut no_password = !self.has_password;
                theme::switch(ui, &mut no_password, texts::no_root_password());
                self.has_password = !no_password;
                ui.separator();
                let help = [texts::signing_key_use(), texts::expiry_hint()];
                theme::with_help(ui, &help, |ui| {
                    ui.label(texts::signing_key());
                });
                self.signing_expiry.edit(ui);
            });
        });
        ui.add_space(8.0);
        if let Some(error) = &self.error {
            theme::error(ui, error);
        }
        ui.horizontal_wrapped(|ui| {
            if theme::primary_button(ui, texts::create_network()) {
                self.error = self.submit(app).err().map(|e| format!("{e:#}"));
            }
            if theme::text_button(ui, texts::cancel()) {
                app.open(Screen::Networks);
            }
        });
    }

    fn submit(&self, app: &mut App) -> Result<()> {
        let has_name = !self.config.domain.trim().is_empty();
        ensure!(has_name, "{}", texts::needs_network_name());
        ensure!(!self.label.trim().is_empty(), "{}", texts::needs_label());
        let password = if self.has_password {
            Some(self.password.check()?)
        } else {
            None
        };
        let config = self.config.clone();
        let label = self.label.clone();
        let valid_days = self.signing_expiry.valid_days();
        let start = move |app: &mut App, file| {
            let dir = app.config_dir.clone();
            let storage = RootKeyStorage { file, password };
            let task = async move { create(&dir, config, &label, storage, valid_days).await };
            app.run(texts::creating_network(), task, |app, name| {
                app.reload();
                network::load(app, name);
            });
        };
        if self.offline_root {
            let name = format!("{}.root.json", self.config.domain.trim());
            let dialog = rfd::AsyncFileDialog::new().set_file_name(name).save_file();
            app.choose_file(dialog, |app, path| start(app, Some(path)));
        } else {
            start(app, None);
        }
        Ok(())
    }
}

/// Without the domain that some systems append, e.g. `.local`.
fn computer_name() -> String {
    let name = gethostname::gethostname().to_string_lossy().into_owned();
    name.split('.').next().unwrap_or_default().into()
}

/// Creates the network with this device as its first seed and client. A new
/// network needs a device that passes its changes on to the others.
async fn create(
    dir: &Path,
    mut config: NetworkConfig,
    label: &str,
    root_storage: RootKeyStorage,
    signing_valid_days: i64,
) -> Result<String> {
    if let Some(path) = &root_storage.file {
        // Replacing the file could destroy another network's root key.
        ensure!(!path.exists(), "{}", texts::file_exists(path.display()));
    }
    let info: InfoResponse = request_data(dir, ControlRequest::Info).await?;
    config.devices.push(Device {
        description: label.into(),
        endpoint: info.endpoint_id,
        seed: Seed::Client,
        dns: OneOrMany::default(),
    });
    let config = policy::validate(&config).context(texts::cant_create_network())?;
    manage::create_network(dir, &config, root_storage, signing_valid_days).await?;
    Ok(config.domain)
}
