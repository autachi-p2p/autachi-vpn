//! The devices of a network, which the YAML stores as seeds, clients and
//! servers' DNS records, and the dialog for adding and changing them.

use super::network::KeyState;
use super::{App, policy, theme};
use crate::texts;
use anyhow::{Result, ensure};
use autachi_vpn::networks::{DnsRecord, EndpointEntry, NetworkConfig, RecordType};
use eframe::egui::{Align, Context, Layout, ScrollArea, TextEdit, Ui};

#[derive(Clone, Debug, Default, PartialEq)]
pub struct Device {
    /// The EndpointID.
    pub id: String,
    /// The description. Servers from the YAML may not have one yet.
    pub label: String,
    /// The part of a server's DNS name before the network's domain.
    pub dns_name: String,
    pub is_server: bool,
    pub is_client: bool,
    pub is_seed: bool,
}

/// The DNS domain of a network: identifiers after `@` aren't part of it.
pub fn dns_domain(network: &str) -> &str {
    network.trim().split('@').next().unwrap_or_default()
}

/// The EndpointID of the only device that a record belongs to, and the index of
/// the name that the dialog edits. Other records, e.g. with several devices,
/// are edited separately.
fn device_record<'a>(record: &'a DnsRecord, domain: &str) -> Option<(&'a str, usize)> {
    let [value] = record.value.as_slice() else {
        return None;
    };
    // Other AAAA values are normal IPv6 addresses.
    if record.rtype != RecordType::Aaaa || value.contains(':') {
        return None;
    }
    let mut names = record.name.iter();
    let index = names.position(|name| short_name(name, domain).is_some())?;
    Some((value, index))
}

fn short_name<'a>(name: &'a str, domain: &str) -> Option<&'a str> {
    let name = name.strip_suffix(domain)?.strip_suffix('.')?;
    (!name.is_empty()).then_some(name)
}

/// The record that names the device `id`.
fn record_of(config: &NetworkConfig, id: &str) -> Option<usize> {
    let domain = dns_domain(&config.domain);
    let mut records = config.servers.iter();
    records.position(|record| device_record(record, domain).is_some_and(|(other, _)| other == id))
}

/// The description that the records have for the device `id`.
fn record_label<'a>(config: &'a NetworkConfig, id: &str) -> Option<&'a String> {
    let mut records = config.servers.iter();
    records.find_map(|record| {
        let is_own = record.value.0 == [id];
        record.description.as_ref().filter(|_| is_own)
    })
}

/// The records that don't just name a device.
pub fn other_records(config: &NetworkConfig) -> Vec<DnsRecord> {
    split_records(config).1
}

/// Replaces the records that [`other_records`] returns.
pub fn set_other_records(config: &mut NetworkConfig, others: Vec<DnsRecord>) {
    config.servers = split_records(config).0;
    config.servers.extend(others.into_iter().map(|mut record| {
        if record.only_endpoint().is_none() {
            record.description = None;
        }
        record
    }));
}

fn split_records(config: &NetworkConfig) -> (Vec<DnsRecord>, Vec<DnsRecord>) {
    let domain = dns_domain(&config.domain);
    let records = config.servers.iter().cloned().enumerate();
    let (own, others): (Vec<_>, Vec<_>) = records.partition(|(index, record)| {
        device_record(record, domain).is_some_and(|(id, _)| record_of(config, id) == Some(*index))
    });
    let records = |records: Vec<(usize, _)>| records.into_iter().map(|(_, record)| record);
    (records(own).collect(), records(others).collect())
}

/// All devices, sorted by name.
pub fn devices(config: &NetworkConfig) -> Vec<Device> {
    let domain = dns_domain(&config.domain);
    let servers = config.servers.iter();
    let servers = servers.filter_map(|record| match device_record(record, domain) {
        Some((id, _)) => Some(id),
        // E.g. a device whose only name is the domain itself.
        None => record
            .description
            .as_ref()
            .map(|_| record.value.0[0].as_str()),
    });
    let entries = config.clients.iter().chain(&config.seeds);
    let mut ids: Vec<_> = servers
        .chain(entries.map(|entry| entry.endpoint.as_str()))
        .collect();
    ids.sort_unstable();
    ids.dedup();
    let mut devices: Vec<_> = ids.into_iter().map(|id| Device::find(config, id)).collect();
    devices.sort_by_cached_key(|device| device.name().to_lowercase());
    devices
}

impl Device {
    fn find(config: &NetworkConfig, id: &str) -> Self {
        let domain = dns_domain(&config.domain);
        let find = |entries: &[EndpointEntry]| {
            let entry = entries.iter().find(|entry| entry.endpoint == id);
            entry.map(|entry| entry.description.clone())
        };
        let [client, seed] = [find(&config.clients), find(&config.seeds)];
        let record = record_of(config, id).map(|index| &config.servers[index]);
        let dns_name = record.and_then(|record| {
            let (_, index) = device_record(record, domain)?;
            short_name(&record.name.0[index], domain)
        });
        let server = record_label(config, id).cloned();
        Self {
            id: id.into(),
            is_server: dns_name.is_some(),
            is_client: client.is_some() || dns_name.is_none() && server.is_some(),
            is_seed: seed.is_some(),
            dns_name: dns_name.unwrap_or_default().into(),
            label: client.or(server).or(seed).unwrap_or_default(),
        }
    }

    /// What the user recognizes it by.
    pub fn name(&self) -> &str {
        if self.label.is_empty() {
            &self.dns_name
        } else {
            &self.label
        }
    }

    pub fn role(&self, network: &str) -> String {
        if self.is_server {
            let name = format!("{}.{}", self.dns_name, dns_domain(network));
            format!("{}: {name}", texts::server())
        } else if self.is_client {
            texts::client_role().into()
        } else {
            texts::only_seed().into()
        }
    }

    /// Adds the device to `config` or changes it there.
    pub fn store(&self, config: &mut NetworkConfig) {
        let domain = dns_domain(&config.domain);
        let name = format!("{}.{domain}", self.dns_name.trim());
        let label = Some(self.label.trim().to_string());
        for record in &mut config.servers {
            if record.value.0 == [self.id.as_str()] {
                record.description = None;
            }
        }
        let record = record_of(config, &self.id);
        match record {
            Some(index) if self.is_server => {
                let record = &mut config.servers[index];
                if let Some((_, index)) = device_record(record, domain) {
                    record.name.0[index] = name;
                }
                record.description = label;
            }
            Some(index) => {
                config.servers.remove(index);
            }
            None if self.is_server => config.servers.push(DnsRecord {
                description: label,
                value: self.id.clone().into(),
                ..empty_record(name)
            }),
            None => {}
        }
        // A server can connect to the others, too.
        let is_client = self.is_client && !self.is_server;
        self.store_entry(&mut config.clients, is_client, true);
        // Changing seeds needs the root key, so another label isn't worth it if
        // the servers or clients have it, too.
        let is_only_seed = !self.is_server && !self.is_client;
        self.store_entry(&mut config.seeds, self.is_seed, is_only_seed);
    }

    /// The label if only the list of seeds has it, which can't change without
    /// the root key.
    fn fixed_label(&self, config: &NetworkConfig, root_key: &KeyState) -> Option<String> {
        if root_key.is_usable() || self.is_server || self.is_client {
            return None;
        }
        let seed = config.seeds.iter().find(|seed| seed.endpoint == self.id)?;
        Some(seed.description.clone())
    }

    fn store_entry(&self, entries: &mut Vec<EndpointEntry>, wanted: bool, rename: bool) {
        let index = entries.iter().position(|entry| entry.endpoint == self.id);
        match index {
            Some(index) if !wanted => {
                entries.remove(index);
            }
            Some(index) if rename => entries[index].description = self.label.trim().into(),
            None if wanted => entries.push(EndpointEntry {
                endpoint: self.id.clone(),
                description: self.label.trim().into(),
            }),
            _ => {}
        }
    }

    fn remove(&self, config: &mut NetworkConfig) {
        let nothing = Self {
            id: self.id.clone(),
            ..Self::default()
        };
        nothing.store(config);
    }

    fn check(&self) -> Result<()> {
        ensure!(!self.id.is_empty(), "{}", texts::needs_endpoint_id());
        let has_name = !self.is_server || !self.dns_name.trim().is_empty();
        ensure!(has_name, "{}", texts::needs_name());
        let has_label = !self.label.trim().is_empty();
        ensure!(has_label, "{}", texts::needs_label());
        Ok(())
    }
}

fn edit_seed(ui: &mut Ui, device: &mut Device) {
    // Whether it's a seed, and whether it's a client or server.
    let has_access = device.is_client || device.is_server;
    let mut choice = (device.is_seed, has_access);
    theme::radio(ui, &mut choice, (false, true), texts::no());
    theme::radio(ui, &mut choice, (true, true), texts::yes());
    if !device.is_server {
        theme::radio(ui, &mut choice, (true, false), texts::only_seed());
        device.is_client = choice.1;
    }
    device.is_seed = choice.0;
}

/// An entry without a name or value yet.
pub fn empty_record(name: String) -> DnsRecord {
    DnsRecord {
        description: None,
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

/// The dialog for adding or changing a device.
pub struct DeviceDialog {
    device: Device,
    is_new: bool,
    is_this_device: bool,
    /// What is wrong with the input.
    error: Option<String>,
}

pub enum DialogResult {
    Open,
    Closed,
    /// The user wants to publish this change.
    Save(NetworkConfig),
}

impl DeviceDialog {
    pub fn add() -> Self {
        let device = Device {
            is_client: true,
            ..Device::default()
        };
        Self {
            device,
            is_new: true,
            is_this_device: false,
            error: None,
        }
    }

    pub fn edit(device: Device, is_this_device: bool) -> Self {
        Self {
            device,
            is_new: false,
            is_this_device,
            error: None,
        }
    }

    pub fn show(
        &mut self,
        ctx: &Context,
        app: &App,
        config: &NetworkConfig,
        root_key: &KeyState,
    ) -> DialogResult {
        let [mut save, mut remove, mut cancelled] = [false; 3];
        let title = if self.is_new {
            texts::add_device()
        } else {
            texts::edit_device()
        };
        let modal = theme::dialog(ctx, title, |ui| {
            // One task at a time, so nothing is started twice.
            if app.task.is_some() {
                ui.disable();
            }
            let height = ctx.content_rect().height() - 220.0;
            let scroll = ScrollArea::vertical().max_height(height.max(120.0));
            scroll.show(ui, |ui| self.fields(ui, config, root_key));
            if let Some(error) = &self.error {
                theme::error(ui, error);
            }
            theme::dialog_buttons(ui, |ui| {
                let label = if self.is_new {
                    texts::add()
                } else {
                    texts::save()
                };
                save = theme::primary_button(ui, label);
                cancelled = theme::text_button(ui, texts::cancel());
                let can_remove = !self.device.is_seed || root_key.is_usable();
                if !self.is_new && !self.is_this_device {
                    ui.with_layout(Layout::left_to_right(Align::Center), |ui| {
                        ui.add_enabled_ui(can_remove, |ui| {
                            remove = theme::danger_button(ui, texts::remove_device());
                        });
                    });
                }
            });
        });
        if save || remove {
            let result = if save {
                self.save(config, root_key)
            } else {
                let mut config = config.clone();
                self.device.remove(&mut config);
                Ok(config)
            };
            match result {
                Ok(config) => return DialogResult::Save(config),
                Err(e) => self.error = Some(format!("{e:#}")),
            }
        } else if cancelled || modal.should_close() {
            return DialogResult::Closed;
        }
        DialogResult::Open
    }

    fn fields(&mut self, ui: &mut Ui, config: &NetworkConfig, root_key: &KeyState) {
        let device = &mut self.device;
        if self.is_new {
            theme::field(
                ui,
                texts::new_endpoint_id(),
                &mut device.id,
                "",
                texts::new_endpoint_id_hint(),
            );
        }
        let mut fixed = device.fixed_label(config, root_key);
        ui.add_enabled_ui(fixed.is_none(), |ui| {
            let label = fixed.as_mut().unwrap_or(&mut device.label);
            let example = texts::client_example();
            theme::field(ui, texts::label(), label, example, texts::label_hint());
        });
        ui.add_space(8.0);
        let label = texts::server_switch();
        let hint = texts::server_switch_hint();
        let changed = theme::switch_with_hint(ui, &mut device.is_server, label, hint);
        if changed && !device.is_server {
            device.is_client = true;
        }
        ui.add_space(8.0);
        if device.is_server {
            let label = ui.label(texts::dns_name());
            ui.horizontal(|ui| {
                let name = TextEdit::singleline(&mut device.dns_name).hint_text("nas");
                ui.add(name.desired_width(200.0)).labelled_by(label.id);
                ui.label(format!(".{}", dns_domain(&config.domain)));
            });
            theme::hint(ui, texts::dns_name_hint());
        }
        theme::advanced(ui, device.is_seed, |ui| {
            let help = [texts::seed_help(), texts::seed_help_safety()];
            theme::with_help(ui, &help, |ui| {
                theme::subtitle(ui, texts::seed());
            });
            ui.add_enabled_ui(root_key.is_usable(), |ui| edit_seed(ui, device));
            if !root_key.is_usable() {
                theme::hint(ui, texts::needs_root_key());
            }
        });
    }

    fn save(&mut self, config: &NetworkConfig, root_key: &KeyState) -> Result<NetworkConfig> {
        self.device.id = self.device.id.trim().into();
        if let Some(label) = self.device.fixed_label(config, root_key) {
            self.device.label = label;
        }
        self.device.check()?;
        if self.is_new {
            let mut devices = devices(config).into_iter();
            let exists = devices.any(|device| device.id == self.device.id);
            ensure!(!exists, "{}", texts::device_exists());
        }
        let mut config = config.clone();
        self.device.store(&mut config);
        policy::validate(&config)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const YAML: &str = "
domain: home.vpn@10-dev
n0: true
seeds:
  - {endpoint: nas, description: The NAS}
  - {endpoint: laptop, description: Old label}
clients:
  - {endpoint: laptop, description: My laptop}
servers:
  - {name: [files.home.vpn, nas.home.vpn], value: nas, description: My NAS}
  - {name: cloud.home.vpn, value: nas}
  - {name: both.home.vpn, value: [nas, laptop]}
  - {name: home.vpn, value: nas}
  - {name: web.home.vpn, value: '2001:db8::1'}
  - {name: www.home.vpn, type: CNAME, value: web.home.vpn}
";

    fn config() -> NetworkConfig {
        // Skips the checks of real EndpointIDs.
        serde_json::from_value(autachi_vpn::config::read_document(YAML).expect("the YAML is valid"))
            .expect("it's a network")
    }

    fn names(records: &[DnsRecord]) -> Vec<&str> {
        records
            .iter()
            .map(|record| record.name.0[0].as_str())
            .collect()
    }

    #[test]
    fn devices_combine_all_lists() {
        let config = config();
        let laptop = Device {
            id: "laptop".into(),
            label: "My laptop".into(),
            is_client: true,
            is_seed: true,
            ..Device::default()
        };
        let nas = Device {
            id: "nas".into(),
            label: "My NAS".into(),
            dns_name: "files".into(),
            is_server: true,
            is_seed: true,
            ..Device::default()
        };
        assert_eq!(devices(&config), [laptop, nas]);
        let others = [
            "cloud.home.vpn",
            "both.home.vpn",
            "home.vpn",
            "web.home.vpn",
            "www.home.vpn",
        ];
        assert_eq!(names(&other_records(&config)), others);
    }

    #[test]
    fn storing_a_device_without_changes_keeps_the_network() {
        let original = config();
        let mut config = original.clone();
        for device in devices(&original) {
            device.store(&mut config);
        }
        set_other_records(&mut config, other_records(&original));
        assert_eq!(config, original);
    }

    #[test]
    fn the_domain_itself_can_be_a_labeled_device() {
        let mut config = config();
        config.clients.clear();
        config.seeds.clear();
        config
            .servers
            .retain(|record| record.name == "home.vpn".into());
        config.servers[0].description = Some("The NAS".into());
        let mut nas = devices(&config).remove(0);
        assert!(nas.is_client && !nas.is_server);
        nas.label = "New label".into();
        nas.store(&mut config);
        assert_eq!(config.servers[0].description, None);
        assert_eq!(config.clients[0].description, "New label");
        assert_eq!(devices(&config), [nas]);
    }

    #[test]
    fn devices_change_their_role() {
        let mut config = config();
        let [mut laptop, mut nas]: [Device; 2] = devices(&config).try_into().expect("two devices");

        laptop.label = "New label".into();
        laptop.store(&mut config);
        assert_eq!(config.clients[0].description, "New label");
        assert_eq!(config.seeds[1].description, "Old label");

        laptop.is_server = true;
        laptop.dns_name = "laptop".into();
        laptop.store(&mut config);
        assert!(config.clients.is_empty());
        let record = config.servers.last().expect("the laptop's record");
        assert_eq!(record.name, "laptop.home.vpn".into());
        assert_eq!(record.description.as_deref(), Some("New label"));
        // The root key isn't needed for a label that the record has, too.
        assert_eq!(config.seeds[1].description, "Old label");

        laptop.is_server = false;
        laptop.dns_name.clear();
        laptop.is_client = false;
        laptop.store(&mut config);
        assert!(devices(&config).contains(&laptop));
        assert_eq!(laptop.role(&config.domain), texts::only_seed());

        nas.dns_name = "storage".into();
        nas.store(&mut config);
        assert_eq!(
            config.servers[0].name.0,
            ["storage.home.vpn", "nas.home.vpn"]
        );
        nas.remove(&mut config);
        assert_eq!(config.seeds.len(), 1);
        assert_eq!(names(&config.servers)[0], "cloud.home.vpn");
    }
}
