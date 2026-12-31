//! The dialog for adding and changing the devices of a network.

use super::network::KeyState;
use super::{App, policy, theme};
use crate::texts;
use anyhow::{Result, anyhow, ensure};
use autachi_vpn::networks::{Device, DnsRecord, NetworkConfig, RecordType, Seed};
use eframe::egui::{Align, Context, Layout, ScrollArea, Ui};
use iroh::EndpointId;

/// The DNS domain of a network: identifiers after `@` aren't part of it.
pub fn dns_domain(network: &str) -> &str {
    network.trim().split('@').next().unwrap_or_default()
}

/// Stands for the network's domain itself, like in zone files.
const DOMAIN_ITSELF: &str = "@";

/// The part of a DNS name before the network's domain.
fn short_name(name: &str, domain: &str) -> String {
    if name == domain {
        return DOMAIN_ITSELF.into();
    }
    let short = name.strip_suffix(domain);
    let short = short.and_then(|name| name.strip_suffix('.'));
    short.unwrap_or(name).into()
}

fn full_name(short: &str, domain: &str) -> String {
    if short == DOMAIN_ITSELF {
        domain.into()
    } else {
        format!("{short}.{domain}")
    }
}

pub fn role(device: &Device) -> String {
    if device.is_server() {
        format!("{}: {}", texts::server(), device.dns.0.join(", "))
    } else if device.is_client() {
        texts::client_role().into()
    } else {
        texts::only_seed().into()
    }
}

/// The fields for the names of a DNS record, without the network's domain.
pub fn edit_names(ui: &mut Ui, names: &mut Vec<String>, domain: &str, width: f32) {
    let short = names.iter().map(|name| short_name(name, domain));
    let mut short: Vec<_> = short.collect();
    policy::edit_strings(ui, &mut short, texts::name(), width);
    let full = short.iter().map(|name| match name.trim() {
        "" => String::new(),
        name => full_name(name, domain),
    });
    *names = full.collect();
}

/// An entry without a name or value yet.
pub fn empty_record() -> DnsRecord {
    DnsRecord {
        name: String::new().into(),
        rtype: RecordType::Aaaa,
        ttl: 60,
        value: String::new().into(),
        preference: None,
        priority: None,
        weight: None,
        port: None,
    }
}

/// What the user entered about a device.
#[derive(Clone, Debug, PartialEq)]
struct Input {
    id: String,
    label: String,
    is_server: bool,
    /// The [short names](short_name) of a server.
    names: Vec<String>,
    seed: Seed,
}

impl Input {
    fn new(device: &Device, network: &str) -> Self {
        let domain = dns_domain(network);
        let names = device.dns.iter().map(|name| short_name(name, domain));
        Self {
            id: device.endpoint.to_z32(),
            label: device.description.clone(),
            is_server: device.is_server(),
            names: names.collect(),
            seed: device.seed,
        }
    }

    fn device(&self, network: &str) -> Result<Device> {
        let id = self.id.trim();
        ensure!(!id.is_empty(), "{}", texts::needs_endpoint_id());
        let endpoint = EndpointId::from_z32(id).map_err(|e| anyhow!("{id}: {e}"))?;
        let mut names = Vec::new();
        if self.is_server {
            let short = self.names.iter().map(|name| name.trim());
            let short = short.filter(|name| !name.is_empty());
            names.extend(short.map(|name| full_name(name, dns_domain(network))));
            ensure!(!names.is_empty(), "{}", texts::needs_name());
        }
        let description = self.label.trim().to_string();
        ensure!(!description.is_empty(), "{}", texts::needs_label());
        Ok(Device {
            description,
            endpoint,
            seed: self.seed,
            dns: names.into(),
        })
    }

    /// The value for a seed that has access. Servers always have it.
    fn seed_with_access(&self) -> Seed {
        if self.is_server {
            Seed::Yes
        } else {
            Seed::Client
        }
    }

    fn server_changed(&mut self) {
        if self.seed != Seed::No {
            self.seed = self.seed_with_access();
        }
    }

    fn edit_seed(&mut self, ui: &mut Ui) {
        let with_access = self.seed_with_access();
        theme::radio(ui, &mut self.seed, Seed::No, texts::no());
        theme::radio(ui, &mut self.seed, with_access, texts::yes());
        if !self.is_server {
            theme::radio(ui, &mut self.seed, Seed::Yes, texts::only_seed());
        }
    }
}

/// Adds the device to `config` or replaces it there.
fn store(config: &mut NetworkConfig, device: Device) {
    let mut devices = config.devices.iter_mut();
    match devices.find(|other| other.endpoint == device.endpoint) {
        Some(other) => *other = device,
        None => config.devices.push(device),
    }
}

/// The dialog for adding or changing a device.
pub struct DeviceDialog {
    input: Input,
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
        let input = Input {
            id: String::new(),
            label: String::new(),
            is_server: false,
            names: Vec::new(),
            seed: Seed::No,
        };
        Self {
            input,
            is_new: true,
            is_this_device: false,
            error: None,
        }
    }

    pub fn edit(device: &Device, network: &str, is_this_device: bool) -> Self {
        Self {
            input: Input::new(device, network),
            is_new: false,
            is_this_device,
            error: None,
        }
    }

    pub fn is_new(&self) -> bool {
        self.is_new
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
                let can_remove = self.input.seed == Seed::No || root_key.is_usable();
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
                self.save(config)
            } else {
                let mut config = config.clone();
                let id = &self.input.id;
                config
                    .devices
                    .retain(|device| device.endpoint.to_z32() != *id);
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
        let input = &mut self.input;
        if self.is_new {
            theme::field(
                ui,
                texts::new_endpoint_id(),
                &mut input.id,
                "",
                texts::new_endpoint_id_hint(),
            );
            ui.add_space(8.0);
        }
        let example = texts::client_example();
        let hint = texts::label_hint();
        theme::field(ui, texts::label(), &mut input.label, example, hint);
        ui.add_space(8.0);
        let label = texts::server_switch();
        let hint = texts::server_switch_hint();
        if theme::switch_with_hint(ui, &mut input.is_server, label, hint) {
            input.server_changed();
        }
        ui.add_space(8.0);
        if input.is_server {
            ui.label(texts::dns_name());
            let domain = format!(".{}", dns_domain(&config.domain));
            let width = ui.available_width();
            policy::edit_strings_with(ui, &mut input.names, "nas", &domain, width);
            theme::hint(ui, texts::dns_name_hint());
        }
        theme::advanced(ui, input.seed != Seed::No, |ui| {
            if !self.is_new {
                ui.label(texts::endpoint_id());
                theme::code(ui, &input.id);
                ui.add_space(8.0);
            }
            let help = [texts::seed_help(), texts::seed_help_safety()];
            theme::with_help(ui, &help, |ui| {
                theme::subtitle(ui, texts::seed());
            });
            ui.add_enabled_ui(root_key.is_usable(), |ui| input.edit_seed(ui));
            if !root_key.is_usable() {
                theme::hint(ui, texts::needs_root_key());
            }
        });
    }

    fn save(&self, config: &NetworkConfig) -> Result<NetworkConfig> {
        let device = self.input.device(&config.domain)?;
        if self.is_new {
            let mut devices = config.devices.iter();
            let exists = devices.any(|other| other.endpoint == device.endpoint);
            ensure!(!exists, "{}", texts::device_exists());
        }
        let mut config = config.clone();
        store(&mut config, device);
        policy::validate(&config)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const NETWORK: &str = "home.vpn@10-dev";

    fn device(names: &[&str], seed: Seed) -> Device {
        let names: Vec<_> = names.iter().map(|name| name.to_string()).collect();
        Device {
            description: "NAS".into(),
            endpoint: iroh::SecretKey::from_bytes(&[1; 32]).public(),
            seed,
            dns: names.into(),
        }
    }

    #[test]
    fn unchanged_input_keeps_the_device() {
        let devices = [
            device(&[], Seed::No),
            device(&[], Seed::Yes),
            device(&[], Seed::Client),
            device(&["nas.home.vpn"], Seed::No),
            device(&["home.vpn", "a.nas.home.vpn", "*.home.vpn"], Seed::Yes),
        ];
        for device in devices {
            let input = Input::new(&device, NETWORK);
            assert_eq!(input.device(NETWORK).unwrap(), device);
        }
    }

    #[test]
    fn seeds_keep_a_valid_role_when_the_server_switch_changes() {
        // (names, seed, expected seed)
        let cases = [
            (&[][..], Seed::No, Seed::No),
            (&[], Seed::Yes, Seed::Yes),
            (&[], Seed::Client, Seed::Yes),
            (&["nas.home.vpn"], Seed::No, Seed::No),
            (&["nas.home.vpn"], Seed::Yes, Seed::Client),
        ];
        for (names, seed, expected) in cases {
            let mut input = Input::new(&device(names, seed), NETWORK);
            input.is_server = !input.is_server;
            input.server_changed();
            assert_eq!(input.seed, expected, "{names:?} {seed:?}");
        }
    }

    #[test]
    fn names_are_entered_without_the_domain() {
        // (entered, full name, shown again)
        let cases = [
            ("a", "a.home.vpn", "a"),
            ("a.b", "a.b.home.vpn", "a.b"),
            ("*", "*.home.vpn", "*"),
            ("@", "home.vpn", "@"),
        ];
        for (entered, full, shown) in cases {
            assert_eq!(full_name(entered, "home.vpn"), full);
            assert_eq!(short_name(full, "home.vpn"), shown);
        }
    }

    #[test]
    fn input_is_checked() {
        let input = |change: fn(&mut Input)| {
            let mut input = Input::new(&device(&["nas.home.vpn"], Seed::No), NETWORK);
            change(&mut input);
            input.device(NETWORK)
        };
        assert!(input(|input| input.id = " ".into()).is_err());
        assert!(input(|input| input.id = "nas".into()).is_err());
        assert!(input(|input| input.label = " ".into()).is_err());
        assert!(input(|input| input.names = vec![" ".into()]).is_err());
        let names = input(|input| input.names = vec![String::new(), " b ".into()]);
        assert_eq!(names.unwrap().dns, "b.home.vpn".into());
        // Names of a former server don't count.
        assert!(!input(|input| input.is_server = false).unwrap().is_server());
    }

    #[test]
    fn storing_adds_or_replaces_a_device() {
        let yaml = format!("domain: {NETWORK}\nn0: true\n");
        let mut config = NetworkConfig::from_yaml(&yaml).unwrap();
        store(&mut config, device(&[], Seed::Yes));
        store(&mut config, device(&[], Seed::No));
        assert_eq!(config.devices, [device(&[], Seed::No)]);
    }
}
