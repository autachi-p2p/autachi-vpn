//! Creating a network.

use super::{App, Screen, network, policy, theme};
use anyhow::{Context, Result, ensure};
use eframe::egui::{TextEdit, Ui};
use iroh::EndpointId;
use peerlan::control::{ControlRequest, InfoResponse, request_data};
use peerlan::manage;
use peerlan::networks::{DnsRecord, EndpointEntry, NetworkConfig, RecordType};
use std::path::{Path, PathBuf};

pub struct CreateForm {
    device: ThisDevice,
    /// Keep the root key in a file instead of on this device.
    offline_root: bool,
    config: NetworkConfig,
}

/// What this device is in the new network.
#[derive(Clone)]
struct ThisDevice {
    /// Names it in the lists of seeds and clients.
    description: String,
    is_seed: bool,
    role: Role,
    /// The first part of a server's DNS name.
    name: String,
}

#[derive(Clone, Copy, PartialEq)]
enum Role {
    Client,
    Server,
    /// Only a seed.
    NoMember,
}

impl CreateForm {
    pub fn new() -> Self {
        Self {
            device: ThisDevice {
                description: computer_name(),
                is_seed: true,
                role: Role::Client,
                name: String::new(),
            },
            offline_root: false,
            config: NetworkConfig {
                domain: String::new(),
                open: false,
                seeds: Vec::new(),
                n0: true,
                relay_sets: Vec::new(),
                servers: Vec::new(),
                clients: Vec::new(),
            },
        }
    }

    pub fn show(&mut self, ui: &mut Ui, app: &mut App) {
        ui.heading("Create network");
        theme::section(ui, "Name", |ui| {
            ui.label("Network name, which is also its DNS domain:");
            ui.add(TextEdit::singleline(&mut self.config.domain).hint_text("home.peerlan"));
        });
        theme::section(ui, "This device", |ui| {
            self.device.edit(ui, &self.config.domain);
        });
        theme::section(ui, "Access and relays", |ui| {
            policy::edit_open(ui, &mut self.config);
            policy::edit_relays(ui, &mut self.config);
        });
        theme::section(ui, "Root key", |ui| {
            ui.label("Whoever has the root key controls the network. It can't be replaced.");
            ui.radio_value(
                &mut self.offline_root,
                false,
                "Keep it on this device (you can still back it up later)",
            );
            ui.radio_value(
                &mut self.offline_root,
                true,
                "Save it to a file that I keep somewhere safe",
            );
            theme::hint(
                ui,
                "Servers and clients can be changed without it. Seeds, relays and the open \
                 setting need it.",
            );
        });
        ui.add_space(8.0);
        ui.horizontal(|ui| {
            if theme::primary_button(ui, "Create") {
                self.submit(app);
            }
            if ui.button("Cancel").clicked() {
                app.open(Screen::Networks);
            }
        });
    }

    fn submit(&self, app: &mut App) {
        if let Err(e) = self.device.check() {
            return app.show_error(format!("{e:#}"));
        }
        let mut root_key_file = None;
        if self.offline_root {
            let name = format!("{}.root.json", self.config.domain.trim());
            root_key_file = rfd::FileDialog::new().set_file_name(name).save_file();
            if root_key_file.is_none() {
                return;
            }
        }
        let dir = app.config_dir.clone();
        let config = self.config.clone();
        let device = self.device.clone();
        let task = async move { create(&dir, config, device, root_key_file).await };
        app.run("Creating the network…", task, |app, name| {
            app.reload_networks();
            network::load(app, name);
        });
    }
}

/// The DNS name of a device: identifiers after `@` aren't part of it.
fn device_name(device: &str, network: &str) -> String {
    let domain = network.trim().split('@').next().unwrap_or_default();
    format!("{}.{domain}", device.trim())
}

impl ThisDevice {
    fn edit(&mut self, ui: &mut Ui, network: &str) {
        ui.checkbox(
            &mut self.is_seed,
            "Seed: tells the other devices about changes",
        );
        theme::hint(
            ui,
            "Good for a device that is always on. Being a seed alone doesn't let it connect to \
             the others, so also choose:",
        );
        ui.radio_value(
            &mut self.role,
            Role::Client,
            "Client: connects to servers, but nobody can connect to it",
        );
        ui.radio_value(
            &mut self.role,
            Role::Server,
            "Server: the others can reach it by its name",
        );
        ui.radio_value(
            &mut self.role,
            Role::NoMember,
            "Neither: it can't connect to the others and only manages the network",
        );
        if self.role == Role::Server {
            ui.label("Name of this device in the network:");
            ui.add(TextEdit::singleline(&mut self.name).hint_text("laptop"));
            if !network.is_empty() && !self.name.is_empty() {
                let name = format!("It is {}.", device_name(&self.name, network));
                theme::hint(ui, &name);
            }
        }
        if self.is_seed || self.role == Role::Client {
            ui.label("Description, only shown when managing the network:");
            ui.add(TextEdit::singleline(&mut self.description));
        }
    }

    fn check(&self) -> Result<()> {
        ensure!(
            self.is_seed || self.role == Role::Server,
            "This device has to be a seed or a server: the others get the network's changes from it"
        );
        ensure!(
            self.role != Role::Server || !self.name.trim().is_empty(),
            "Give this server a name"
        );
        Ok(())
    }

    fn add_to(self, config: &mut NetworkConfig, id: EndpointId) {
        let entry = EndpointEntry::new(id, &self.description);
        if self.is_seed {
            config.seeds.push(entry.clone());
        }
        match self.role {
            Role::Client => config.clients.push(entry),
            Role::Server => {
                let name = device_name(&self.name, &config.domain);
                config.servers.push(address_record(name, id));
            }
            Role::NoMember => {}
        }
    }
}

/// Without the domain that some systems append, e.g. `.local`.
fn computer_name() -> String {
    let name = gethostname::gethostname().to_string_lossy().into_owned();
    name.split('.').next().unwrap_or_default().into()
}

/// Creates the network with this device as its first member or seed.
async fn create(
    dir: &Path,
    mut config: NetworkConfig,
    device: ThisDevice,
    root_key_file: Option<PathBuf>,
) -> Result<String> {
    if let Some(path) = &root_key_file {
        // Replacing the file could destroy another network's root key.
        ensure!(
            !path.exists(),
            "{} already exists; choose a new file for the root key",
            path.display()
        );
    }
    let info: InfoResponse = request_data(dir, ControlRequest::Info).await?;
    device.add_to(&mut config, info.endpoint_id);
    let config = policy::validate(&config).context("the network can't be created")?;
    manage::create_network(dir, &config, root_key_file).await?;
    Ok(config.domain)
}

fn address_record(name: String, endpoint: EndpointId) -> DnsRecord {
    DnsRecord {
        value: endpoint.to_z32().into(),
        ..empty_record(name)
    }
}

/// A server entry without a value yet.
pub fn empty_record(name: String) -> DnsRecord {
    DnsRecord {
        name: name.into(),
        rtype: RecordType::Aaaa,
        ttl: 60,
        value: String::new().into(),
        preference: None,
        priority: None,
        weight: None,
        port: None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn device_names_are_below_the_dns_domain() {
        let cases = [
            ("laptop", "home.peerlan", "laptop.home.peerlan"),
            (" laptop ", "home.peerlan@10-dev", "laptop.home.peerlan"),
        ];
        for (device, network, expected) in cases {
            assert_eq!(
                device_name(device, network),
                expected,
                "{device:?} in {network:?}"
            );
        }
    }
}
