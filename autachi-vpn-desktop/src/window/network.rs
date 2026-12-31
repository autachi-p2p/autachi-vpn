//! Managing one network: devices, network profiles, policy, DNS records and keys.

use super::device::{self, DeviceDialog, DialogResult};
use super::password::{NewPassword, PasswordAction, PasswordDialog, Passwords, edit_password};
use super::policy::Expiry;
use super::{App, Question, Screen, networks, policy, theme};
use crate::texts;
use anyhow::{Context, Result, bail, ensure};
use autachi_vpn::control::{ControlRequest, NetworkKeyExportResponse, request_data, request_ok};
use autachi_vpn::fsutil::write_private;
use autachi_vpn::manage::{self, NetworkUpdate};
use autachi_vpn::networks::{
    Device, DnsRecord, NetworkConfig, RecordType, SigningGrant, SigningKeyFile, StoredRootKey,
    ZoneInfo,
};
use eframe::egui::{self, ComboBox, Context as EguiContext, DragValue, Ui};
use std::path::{Path, PathBuf};

const RECORD_TYPES: [RecordType; 8] = [
    RecordType::Aaaa,
    RecordType::A,
    RecordType::Cname,
    RecordType::Mx,
    RecordType::Txt,
    RecordType::Ns,
    RecordType::Srv,
    RecordType::Ptr,
];

pub struct NetworkPage {
    zone: ZoneInfo,
    root_key: KeyState,
    /// Whether using the root key needs a password.
    root_is_encrypted: bool,
    signing_key: KeyState,
    /// The open dialog for renewing the signing key.
    renewal: Option<Renewal>,
    /// As the network is published, or `None` if this device only knows its
    /// servers.
    config: Option<NetworkConfig>,
    /// The open dialog for a device.
    device: Option<DeviceDialog>,
    view: View,
}

/// The page itself or one of the pages below it, with the user's changes.
enum View {
    Main,
    /// Who may join.
    Access(NetworkConfig),
    Relays(NetworkConfig),
    Records(Vec<DnsRecord>),
    Keys,
    Yaml(String),
}

/// A key file in the daemon state.
pub enum KeyState {
    Missing,
    Usable,
    /// It belongs to another network with the same name, with this root ID.
    Foreign(String),
}

/// The input for a new signing key.
struct Renewal {
    expiry: Expiry,
    /// The password of the root key, if it has one.
    password: Option<String>,
}

/// Loads the network and opens its page.
pub fn load(app: &mut App, name: String) {
    load_view(app, name, View::Main);
}

fn load_view(app: &mut App, name: String, view: View) {
    let dir = app.config_dir.clone();
    let task = async move { NetworkPage::load(&dir, name).await };
    app.run(texts::loading_network(), task, |app, page| {
        app.open(Screen::Network(Box::new(NetworkPage { view, ..page })));
    });
}

impl NetworkPage {
    pub fn has_changes(&self) -> bool {
        let Some(saved) = &self.config else {
            return false;
        };
        match &self.view {
            View::Main | View::Keys => false,
            View::Access(config) | View::Relays(config) => config != saved,
            View::Records(records) => *records != saved.dns_records,
            View::Yaml(yaml) => saved.to_yaml().is_ok_and(|saved| *yaml != saved),
        }
    }

    async fn load(dir: &Path, network: String) -> Result<Self> {
        let keys = manage::key_info(dir, &network).await?;
        let show = ControlRequest::Show {
            network: network.clone(),
        };
        let zone: ZoneInfo = request_data(dir, show).await?;
        let mut config = None;
        if zone.full_state {
            let export = ControlRequest::ExportNetwork { network };
            let yaml: String = request_data(dir, export).await?;
            config = Some(NetworkConfig::from_yaml(&yaml)?);
        }
        let signing = keys.signing_grant.as_deref();
        let signing = signing.map(SigningGrant::parse_embedded).transpose()?;
        let signing_root = signing.map(|grant| grant.root.kid.to_hex());
        Ok(Self {
            root_is_encrypted: keys.root.as_ref().is_some_and(|root| root.is_encrypted),
            root_key: KeyState::new(keys.root.map(|root| root.id), &zone),
            signing_key: KeyState::new(signing_root, &zone),
            renewal: None,
            zone,
            config,
            device: None,
            view: View::Main,
        })
    }

    pub fn show(&mut self, ui: &mut Ui, app: &mut App) {
        if let View::Main = self.view {
            if theme::back(ui, texts::networks()) {
                app.open(Screen::Networks);
            }
            self.title(ui);
            self.main(ui, app);
            return;
        }
        if theme::back(ui, &self.zone.domain) {
            let name = self.zone.domain.clone();
            app.leave(self.has_changes(), |app| load(app, name));
        }
        if let View::Keys = self.view {
            theme::title(ui, texts::keys());
            self.keys(ui, app);
            self.renewal_dialog(ui.ctx(), app);
            return;
        }
        self.edit(ui);
        ui.add_space(8.0);
        ui.horizontal_wrapped(|ui| {
            ui.add_enabled_ui(self.has_changes(), |ui| {
                if theme::primary_button(ui, texts::save()) {
                    match self.edited() {
                        Ok(config) => save_config(app, config, texts::network_saved(), None),
                        Err(e) => app.show_error(format!("{e:#}")),
                    }
                }
            });
            if theme::text_button(ui, texts::cancel()) {
                self.view = View::Main;
            }
        });
    }

    fn title(&self, ui: &mut Ui) {
        let title = &self.zone.domain;
        if self.zone.open || !self.signing_key.is_usable() {
            return theme::title(ui, title);
        }
        let help = [
            texts::add_device_help(),
            texts::add_device_help_1(),
            texts::add_device_help_2(),
            texts::add_device_help_3(),
        ];
        theme::with_help(ui, &help, |ui| {
            ui.heading(title);
        });
        ui.add_space(4.0);
    }

    fn main(&mut self, ui: &mut Ui, app: &mut App) {
        let is_editable = self.signing_key.is_usable();
        if let Some(config) = &self.config {
            let action =
                ui.scope(|ui| theme::card(ui, |ui| show_devices(ui, app, config, is_editable)));
            if let Some(dialog) = action.inner {
                self.device = Some(dialog);
            }
        } else {
            theme::section(ui, texts::servers(), |ui| {
                theme::hint(ui, texts::servers_guest_hint());
                for name in &self.zone.servers {
                    ui.separator();
                    ui.label(name);
                }
            });
        }
        theme::section(ui, texts::network_profile(), |ui| self.profile(ui, app));
        theme::section(ui, texts::network_settings(), |ui| self.settings(ui));
        ui.add_space(8.0);
        if theme::danger_button(ui, texts::leave_network()) {
            networks::ask_to_leave(app, &self.zone);
        }
        if let Some(dialog) = &mut self.device
            && let Some(config) = &self.config
        {
            match dialog.show(ui.ctx(), app, config, &self.root_key) {
                DialogResult::Open => {}
                DialogResult::Closed => self.device = None,
                // The dialog stays open until the change is published.
                DialogResult::Save(config) => {
                    let message = if dialog.is_new() {
                        texts::device_added()
                    } else {
                        texts::network_saved()
                    };
                    save_config(app, config, message, None);
                }
            }
        }
    }

    fn profile(&self, ui: &mut Ui, app: &mut App) {
        theme::hint(
            ui,
            if self.zone.open {
                texts::open_network()
            } else if self.signing_key.is_usable() {
                texts::profile_hint()
            } else {
                texts::profile_guest_hint()
            },
        );
        let mut deliver: Option<fn(&mut App, String, &str)> = None;
        ui.horizontal_wrapped(|ui| {
            if ui.button(texts::save_profile()).clicked() {
                deliver = Some(save_profile);
            }
            if ui.button(texts::copy_as_text()).clicked() {
                deliver = Some(copy_profile);
            }
        });
        if let Some(deliver) = deliver {
            let request = ControlRequest::ExportNetworkProfile {
                network: self.zone.root.clone(),
                target: None,
            };
            let dir = app.config_dir.clone();
            let name = self.zone.domain.clone();
            let task = async move { request_data(&dir, request).await };
            app.run(texts::creating_profile(), task, move |app, profile| {
                deliver(app, profile, &name);
            });
        }
    }

    /// The links to the pages below this one.
    fn settings(&mut self, ui: &mut Ui) {
        if let Some(config) = &self.config
            && self.signing_key.is_usable()
        {
            let access = if config.open {
                texts::everyone()
            } else {
                texts::only_added_devices()
            };
            if theme::setting(ui, texts::access(), access, texts::edit()) {
                self.view = View::Access(config.clone());
            }
            ui.separator();
            let relays = describe_relays(config);
            if theme::setting(ui, texts::relays(), &relays, texts::edit()) {
                self.view = View::Relays(config.clone());
            }
            ui.separator();
        }
        if theme::setting(ui, texts::keys(), &self.describe_keys(), texts::edit()) {
            self.view = View::Keys;
        }
        let Some(config) = &self.config else { return };
        if !self.signing_key.is_usable() {
            return;
        }
        ui.separator();
        let records = &config.dns_records;
        let value = if records.is_empty() {
            texts::none().into()
        } else {
            texts::dns_records(records.len())
        };
        if theme::setting(ui, texts::other_records(), &value, texts::edit()) {
            self.view = View::Records(records.clone());
        }
        ui.separator();
        let title = texts::network_yaml();
        if theme::setting(ui, title, texts::yaml_format(), texts::edit())
            && let Ok(yaml) = config.to_yaml()
        {
            self.view = View::Yaml(yaml);
        }
    }

    fn describe_keys(&self) -> String {
        let root = if self.root_key.is_usable() {
            texts::key_stored(texts::root_key())
        } else {
            texts::key_missing(texts::root_key())
        };
        let signing = match &self.zone.signing_valid_until {
            Some(until) => texts::signing_key_valid_until(date(until)),
            None if self.signing_key.is_usable() => texts::key_stored(texts::signing_key()),
            None => texts::key_missing(texts::signing_key()),
        };
        format!("{root} · {signing}")
    }

    fn edit(&mut self, ui: &mut Ui) {
        match &mut self.view {
            View::Main | View::Keys => {}
            View::Access(config) => {
                theme::title(ui, texts::access());
                edit_policy(ui, &self.root_key, |ui| policy::edit_open(ui, config));
            }
            View::Relays(config) => {
                theme::title(ui, texts::relays());
                edit_policy(ui, &self.root_key, |ui| policy::edit_relays(ui, config));
            }
            View::Records(records) => {
                theme::title(ui, texts::other_records());
                theme::card(ui, |ui| {
                    let domain = device::dns_domain(&self.zone.domain);
                    theme::hint(ui, texts::other_records_hint());
                    theme::hint(ui, &texts::record_names_hint(domain));
                    policy::edit_rows(ui, records, |ui, record| edit_record(ui, record, domain));
                    if ui.button(texts::add_record()).clicked() {
                        records.push(device::empty_record());
                    }
                });
            }
            View::Yaml(yaml) => {
                theme::title(ui, texts::network_yaml());
                theme::card(ui, |ui| theme::code_editor(ui, yaml, 24));
            }
        }
    }

    /// The checked network with the changes of the current view.
    fn edited(&self) -> Result<NetworkConfig> {
        let saved = self.config.as_ref().context(texts::members_missing())?;
        let config = match &self.view {
            View::Main | View::Keys => saved.clone(),
            View::Access(config) | View::Relays(config) => policy::validate(config)?,
            View::Records(records) => {
                let mut config = saved.clone();
                config.dns_records = records.clone();
                let names = config.dns_records.iter_mut();
                for name in names.flat_map(|record| &mut record.name.0) {
                    if name.is_empty() {
                        *name = device::dns_domain(&saved.domain).into();
                    }
                }
                policy::validate(&config)?
            }
            View::Yaml(yaml) => NetworkConfig::from_yaml(yaml)?,
        };
        ensure!(config.domain == saved.domain, "{}", texts::cant_rename());
        Ok(config)
    }

    fn keys(&mut self, ui: &mut Ui, app: &mut App) {
        let name = self.zone.domain.clone();
        theme::card(ui, |ui| {
            theme::with_help(ui, &[texts::root_key_use()], |ui| {
                theme::subtitle(ui, texts::root_key());
            });
            self.root_key.show(ui, texts::root_key());
            if self.root_key.is_usable() {
                ui.label(if self.root_is_encrypted {
                    texts::root_key_protected()
                } else {
                    texts::root_key_unprotected()
                });
            }
            if let Some(until) = &self.zone.valid_until {
                ui.label(texts::root_key_valid_until(date(until)));
            }
            ui.horizontal_wrapped(|ui| {
                if self.root_key.exists() && ui.button(texts::back_up()).clicked() {
                    export_key(app, name.clone(), "root");
                }
                if self.root_key.is_usable() {
                    self.password_button(ui, app);
                }
            });
        });
        ui.add_space(8.0);
        theme::card(ui, |ui| {
            theme::with_help(ui, &[texts::signing_key_use()], |ui| {
                theme::subtitle(ui, texts::signing_key());
            });
            self.signing_key.show(ui, texts::signing_key());
            if let Some(until) = &self.zone.signing_valid_until {
                ui.label(texts::signing_key_valid_until(date(until)));
            }
            ui.horizontal_wrapped(|ui| {
                if self.root_key.is_usable() && ui.button(texts::renew()).clicked() {
                    self.renewal = Some(Renewal {
                        expiry: Expiry::new(self.zone.signing_valid_until.is_some()),
                        password: self.root_is_encrypted.then(String::new),
                    });
                }
                if self.signing_key.exists() && ui.button(texts::export()).clicked() {
                    export_key(app, name.clone(), "signing");
                }
            });
        });
        ui.add_space(8.0);
        let is_missing = !self.root_key.is_usable() || !self.signing_key.is_usable();
        if is_missing && ui.button(texts::add_key_file()).clicked() {
            let zone = self.zone.clone();
            let dialog = rfd::AsyncFileDialog::new().pick_file();
            app.choose_file(dialog, move |app, path| import_key(app, &zone, path));
        }
        if !self.root_key.exists() && !self.signing_key.exists() {
            return;
        }
        theme::advanced(ui, false, |ui| {
            theme::card(ui, |ui| {
                ui.label(texts::root_id(""));
                theme::code(ui, &self.zone.root);
                ui.horizontal_wrapped(|ui| self.rare_buttons(ui, app));
            });
        });
    }

    fn rare_buttons(&self, ui: &mut Ui, app: &mut App) {
        let name = &self.zone.domain;
        let has_password = self.root_key.is_usable() && self.root_is_encrypted;
        if has_password && ui.button(texts::remove_password()).clicked() {
            app.password = Some(PasswordDialog {
                title: texts::remove_password().into(),
                text: texts::remove_password_text(),
                button: texts::remove_password(),
                current: Some(String::new()),
                new: None,
                action: change_password(name.clone()),
                error: None,
            });
        }
        for (key, kind, label) in [
            (&self.root_key, "root", texts::root_key()),
            (&self.signing_key, "signing", texts::signing_key()),
        ] {
            let label = format!("{}: {label}", texts::delete());
            if key.exists() && ui.button(label).clicked() {
                ask_to_delete_key(app, name.clone(), kind);
            }
        }
    }

    fn password_button(&self, ui: &mut Ui, app: &mut App) {
        let name = &self.zone.domain;
        if !self.root_is_encrypted {
            if ui.button(texts::set_password()).clicked() {
                app.password = Some(PasswordDialog {
                    title: texts::set_password().into(),
                    text: texts::set_password_text(),
                    button: texts::set_password(),
                    current: None,
                    new: Some(NewPassword::default()),
                    action: change_password(name.clone()),
                    error: None,
                });
            }
            return;
        }
        if ui.button(texts::change_password()).clicked() {
            app.password = Some(PasswordDialog {
                title: texts::change_password().into(),
                text: texts::change_password_text(),
                button: texts::change_password(),
                current: Some(String::new()),
                new: Some(NewPassword::default()),
                action: change_password(name.clone()),
                error: None,
            });
        }
    }

    fn renewal_dialog(&mut self, ctx: &EguiContext, app: &mut App) {
        let Some(mut renewal) = self.renewal.take() else {
            return;
        };
        let mut renew = false;
        let mut cancelled = false;
        let modal = theme::dialog(ctx, texts::renew_signing_key(), |ui| {
            ui.label(texts::renew_text());
            renewal.expiry.edit(ui);
            theme::hint(ui, texts::expiry_hint());
            if let Some(password) = &mut renewal.password {
                edit_password(ui, texts::root_key_password(), password);
            }
            theme::dialog_buttons(ui, |ui| {
                renew = theme::primary_button(ui, texts::renew());
                cancelled = theme::text_button(ui, texts::cancel());
            });
        });
        if renew {
            self.renew_signing_key(app, renewal);
        } else if !cancelled && !modal.should_close() {
            self.renewal = Some(renewal);
        }
    }

    fn renew_signing_key(&self, app: &mut App, renewal: Renewal) {
        let Some(config) = self.config.clone() else {
            return app.show_error(texts::members_missing());
        };
        let dir = app.config_dir.clone();
        let name = config.domain.clone();
        let days = renewal.expiry.valid_days();
        let password = renewal.password;
        let task = async move {
            manage::renew_signing_key(&dir, &config, days, password.as_deref()).await
        };
        app.run(texts::renewing(), task, |app, ()| load_keys(app, name));
    }
}

impl KeyState {
    /// `root` is the root ID that the stored key belongs to.
    fn new(root: Option<String>, zone: &ZoneInfo) -> Self {
        match root {
            None => Self::Missing,
            Some(root) if root == zone.root => Self::Usable,
            Some(root) => Self::Foreign(root),
        }
    }

    fn exists(&self) -> bool {
        !matches!(self, Self::Missing)
    }

    pub fn is_usable(&self) -> bool {
        matches!(self, Self::Usable)
    }

    fn show(&self, ui: &mut Ui, name: &str) {
        match self {
            Self::Missing => ui.label(texts::key_missing(name)),
            Self::Usable => ui.label(texts::key_stored(name)),
            Self::Foreign(root) => {
                ui.colored_label(ui.visuals().error_fg_color, texts::key_foreign(name, root))
            }
        };
    }
}

/// Shows the page again after a key was changed.
fn load_keys(app: &mut App, name: String) {
    load_view(app, name, View::Keys);
}

/// The day of an RFC 3339 time.
fn date(time: &str) -> &str {
    time.split('T').next().unwrap_or(time)
}

/// A form for settings that only the root key can change.
fn edit_policy(ui: &mut Ui, root_key: &KeyState, edit: impl FnOnce(&mut Ui)) {
    let has_root = root_key.is_usable();
    theme::hint(
        ui,
        if has_root {
            texts::enter_root_password_text()
        } else {
            texts::needs_root_key()
        },
    );
    ui.add_enabled_ui(has_root, |ui| theme::card(ui, edit));
}

fn describe_relays(config: &NetworkConfig) -> String {
    let mut parts = Vec::new();
    if config.n0 {
        parts.push(texts::public_relays());
    }
    if !config.relay_sets.is_empty() {
        parts.push(texts::own_relays());
    }
    if parts.is_empty() {
        parts.push(texts::none());
    }
    parts.join(" · ")
}

/// Returns the dialog that the user wants to open.
fn show_devices(
    ui: &mut Ui,
    app: &App,
    config: &NetworkConfig,
    is_editable: bool,
) -> Option<DeviceDialog> {
    let mut dialog = None;
    egui::Sides::new().show(
        ui,
        |ui| theme::subtitle(ui, texts::devices()),
        |ui| {
            if is_editable && theme::primary_button(ui, texts::add_device()) {
                dialog = Some(DeviceDialog::add());
            }
        },
    );
    if !is_editable {
        theme::hint(ui, texts::read_only_hint());
    }
    let this_device = app.service.endpoint_id();
    let mut devices: Vec<_> = config.devices.iter().collect();
    devices.sort_by_cached_key(|device| device.description.to_lowercase());
    for device in devices {
        ui.separator();
        let is_this_device = this_device.as_ref() == Some(&device.endpoint.to_z32());
        let sides = egui::Sides::new().shrink_left().wrap();
        let (_, edit) = sides.show(
            ui,
            |ui| show_device(ui, device, is_this_device),
            |ui| is_editable && ui.button(texts::edit()).clicked(),
        );
        if edit {
            dialog = Some(DeviceDialog::edit(device, &config.domain, is_this_device));
        }
    }
    dialog
}

fn show_device(ui: &mut Ui, device: &Device, is_this_device: bool) {
    ui.vertical(|ui| {
        ui.spacing_mut().interact_size.y = 20.0;
        ui.horizontal_wrapped(|ui| {
            ui.label(&device.description);
            if is_this_device {
                theme::badge(ui, texts::this_device());
            }
            if device.is_seed() {
                theme::badge(ui, texts::seed());
            }
        });
        theme::hint(ui, &device::role(device));
    });
}

fn save_profile(app: &mut App, profile: String, network: &str) {
    let files = rfd::AsyncFileDialog::new()
        .add_filter(texts::profile_file_type(), &["autachi-vpn"])
        .set_file_name(format!("{}.autachi-vpn", network.replace(['@', '.'], "-")));
    app.choose_file(files.save_file(), |app, path| {
        match std::fs::write(&path, profile) {
            Ok(()) => app.show_message(texts::saved_file(path.display())),
            Err(e) => app.show_error(format!("{}: {e}", texts::cant_write(path.display()))),
        }
    });
}

fn copy_profile(app: &mut App, profile: String, _network: &str) {
    app.ctx.copy_text(profile);
    app.show_message(texts::copied_profile());
}

fn import_key(app: &mut App, zone: &ZoneInfo, path: PathBuf) {
    let dir = app.config_dir.clone();
    let name = zone.domain.clone();
    let root = zone.root.clone();
    let task = async move {
        let json =
            std::fs::read_to_string(&path).with_context(|| texts::cant_read(path.display()))?;
        request_ok(&dir, key_store_request(&root, json)?).await
    };
    app.run(texts::adding_key(), task, |app, _| load_keys(app, name));
}

/// Finds out which kind of key a file has and whether it's for the network with
/// the root ID `root`.
fn key_store_request(root: &str, json: String) -> Result<ControlRequest> {
    let (owner, request) = if let Ok(file) = SigningKeyFile::from_json(&json)
        && let Ok(grant) = file.parse_and_verify()
    {
        let store = ControlRequest::NetworkKeyStore {
            root: None,
            signing: Some(json),
        };
        (grant.root, store)
    } else if let Ok(file) = StoredRootKey::from_json(&json)
        && let Ok(grant) = file.parse_and_verify()
    {
        let store = ControlRequest::NetworkKeyStore {
            root: Some(json),
            signing: None,
        };
        (grant, store)
    } else {
        bail!("{}", texts::not_a_key());
    };
    ensure!(
        owner.kid.to_hex() == root,
        "{}",
        texts::key_of_other_network(owner.scope.name, owner.kid)
    );
    Ok(request)
}

fn export_key(app: &mut App, network: String, kind: &'static str) {
    let name = format!("{network}.{kind}.json");
    let files = rfd::AsyncFileDialog::new().set_file_name(name);
    app.choose_file(files.save_file(), move |app, path| {
        write_key(app, network, kind, path);
    });
}

fn write_key(app: &mut App, network: String, kind: &'static str, path: PathBuf) {
    let dir = app.config_dir.clone();
    let task = async move {
        let request = ControlRequest::NetworkKeyExport { selector: network };
        let keys: NetworkKeyExportResponse = request_data(&dir, request).await?;
        let key = if kind == "root" {
            keys.root
        } else {
            keys.signing
        };
        write_private(&path, key.context(texts::key_gone())?)?;
        Ok(path)
    };
    app.run(texts::exporting_key(), task, |app, path| {
        app.show_message(texts::key_exported(path.display()));
    });
}

/// Changes the password of the stored root key to what the user entered.
fn change_password(network: String) -> PasswordAction {
    Box::new(move |app, passwords| {
        let dir = app.config_dir.clone();
        let name = network.clone();
        let task = async move {
            let Passwords { current, new } = passwords;
            manage::change_root_password(&dir, &network, current.as_deref(), new.as_deref()).await
        };
        app.run(texts::changing_password(), task, |app, ()| {
            load_keys(app, name)
        });
    })
}

fn ask_to_delete_key(app: &mut App, network: String, kind: &'static str) {
    let (title, text) = if kind == "root" {
        let title = texts::delete_root_key_title(&network);
        (title, texts::delete_root_key_text())
    } else {
        let title = texts::delete_signing_key_title(&network);
        (title, texts::delete_signing_key_text())
    };
    let action = move |app: &mut App| {
        let dir = app.config_dir.clone();
        let name = network.clone();
        let request = ControlRequest::NetworkKeyDelete {
            selector: network,
            root: kind == "root",
            signing: kind == "signing",
        };
        let task = async move { request_ok(&dir, request).await };
        app.run(texts::deleting_key(), task, |app, _| load_keys(app, name));
    };
    app.question = Some(Question {
        title,
        text: text.into(),
        button: texts::delete(),
        action: Box::new(action),
    });
}

/// Publishes a changed network and then shows `message`. Asks for the password of
/// the root key if that is needed and still missing.
fn save_config(
    app: &mut App,
    config: NetworkConfig,
    message: &'static str,
    password: Option<String>,
) {
    let dir = app.config_dir.clone();
    let task = async move {
        let update = manage::update_network(&dir, &config, password.as_deref()).await?;
        if matches!(update, NetworkUpdate::NeedsPassword) {
            return Ok((config, None));
        }
        let page = NetworkPage::load(&dir, config.domain.clone()).await?;
        Ok((config, Some(page)))
    };
    app.run(texts::saving(), task, move |app, (config, page)| {
        let Some(page) = page else {
            app.password = Some(PasswordDialog {
                title: texts::enter_root_password().into(),
                text: texts::enter_root_password_text(),
                button: texts::save(),
                current: Some(String::new()),
                new: None,
                action: Box::new(move |app, passwords| {
                    save_config(app, config, message, passwords.current);
                }),
                error: None,
            });
            return;
        };
        app.open(Screen::Network(Box::new(page)));
        app.show_message(message);
        app.reload();
    });
}

fn edit_record(ui: &mut Ui, record: &mut DnsRecord, domain: &str) {
    // The same for every type, so that all rows line up.
    const TYPE_WIDTH: f32 = 96.0;
    let gaps = 2.0 * ui.spacing().item_spacing.x;
    let [name_width, value_width] = policy::split_width(ui, TYPE_WIDTH + gaps, 0.45);
    ui.vertical(|ui| {
        ui.set_width(name_width);
        device::edit_names(ui, &mut record.name.0, domain, name_width);
    });
    ComboBox::from_id_salt("type")
        .width(TYPE_WIDTH)
        .selected_text(record.rtype.as_str())
        .show_ui(ui, |ui| {
            for rtype in RECORD_TYPES {
                ui.selectable_value(&mut record.rtype, rtype, rtype.as_str());
            }
        });
    ui.vertical(|ui| {
        ui.set_width(value_width);
        policy::edit_strings(ui, &mut record.value.0, texts::value(), value_width);
        let is_mx = record.rtype == RecordType::Mx;
        let is_srv = record.rtype == RecordType::Srv;
        if !is_mx && !is_srv {
            // Left over from another type.
            [record.preference, record.priority] = [None; 2];
            [record.weight, record.port] = [None; 2];
            return;
        }
        ui.horizontal_wrapped(|ui| {
            optional_number(ui, texts::preference(), &mut record.preference, is_mx);
            optional_number(ui, texts::priority(), &mut record.priority, is_srv);
            optional_number(ui, texts::weight(), &mut record.weight, is_srv);
            optional_number(ui, texts::port(), &mut record.port, is_srv);
        });
    });
}

/// A number that only some record types have.
fn optional_number(ui: &mut Ui, label: &str, value: &mut Option<u16>, used: bool) {
    if !used {
        *value = None;
        return;
    }
    ui.label(label);
    ui.add(DragValue::new(value.get_or_insert(0)));
}
