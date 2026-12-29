//! Managing one network: invites, members, policy and keys.

use super::password::{NewPassword, PasswordAction, PasswordDialog, Passwords, edit_password};
use super::{App, Question, Screen, create, networks, policy, theme};
use crate::texts;
use anyhow::{Context, Result, bail, ensure};
use autachi_vpn::control::{ControlRequest, NetworkKeyExportResponse, request_data, request_ok};
use autachi_vpn::fsutil::write_private;
use autachi_vpn::manage::{self, NetworkUpdate};
use autachi_vpn::networks::{
    DnsRecord, NetworkConfig, RecordType, SigningGrant, SigningKeyFile, StoredRootKey, ZoneInfo,
};
use eframe::egui::{ComboBox, Context as EguiContext, DragValue, Ui};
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
    /// `None` if this device only knows the network's servers.
    editor: Option<Editor>,
    /// The seed or server for whom the invite is, as endpoint ID and name.
    invite_for: Option<(String, String)>,
}

/// A key file in the daemon state.
enum KeyState {
    Missing,
    Usable,
    /// It belongs to another network with the same name, with this root ID.
    Foreign(String),
}

/// The input for a new signing key.
struct Renewal {
    expires: bool,
    /// How long it's valid if it expires.
    days: i64,
    /// The password of the root key, if it has one.
    password: Option<String>,
}

struct Editor {
    /// As the network is published.
    saved: NetworkConfig,
    draft: NetworkConfig,
    /// The draft as YAML while the user edits it that way.
    yaml: Option<String>,
}

/// Loads the network and opens its page.
pub fn load(app: &mut App, name: String) {
    let dir = app.config_dir.clone();
    let task = async move { NetworkPage::load(&dir, name).await };
    app.run(texts::loading_network(), task, |app, page| {
        app.open(Screen::Network(Box::new(page)));
    });
}

impl NetworkPage {
    pub fn has_changes(&self) -> bool {
        self.editor.as_ref().is_some_and(Editor::has_changes)
    }

    async fn load(dir: &Path, network: String) -> Result<Self> {
        let keys = manage::key_info(dir, &network).await?;
        let show = ControlRequest::Show {
            network: network.clone(),
        };
        let zone: ZoneInfo = request_data(dir, show).await?;
        let mut editor = None;
        if zone.full_state {
            let export = ControlRequest::ExportNetwork { network };
            let yaml: String = request_data(dir, export).await?;
            let config = NetworkConfig::from_yaml(&yaml)?;
            editor = Some(Editor {
                saved: config.clone(),
                draft: config,
                yaml: None,
            });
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
            editor,
            invite_for: None,
        })
    }

    pub fn show(&mut self, ui: &mut Ui, app: &mut App) {
        theme::title(ui, &self.zone.domain);
        theme::card(ui, |ui| self.details(ui, app));
        theme::section(ui, texts::invite(), |ui| self.invite(ui, app));
        match &mut self.editor {
            Some(editor) => editor.show(ui, app, [&self.root_key, &self.signing_key]),
            None => {
                theme::section(ui, texts::members(), |ui| {
                    ui.label(texts::members_unknown());
                });
            }
        }
        theme::section(ui, texts::keys(), |ui| self.keys(ui, app));
        self.renewal_dialog(ui.ctx(), app);
    }

    fn details(&self, ui: &mut Ui, app: &mut App) {
        ui.label(texts::root_id(""));
        theme::code(ui, &self.zone.root);
        if let Some(until) = &self.zone.valid_until {
            ui.label(texts::root_key_valid_until(until));
        }
        if let Some(until) = &self.zone.signing_valid_until {
            ui.label(texts::signing_key_valid_until(until));
        }
        if theme::text_button(ui, texts::leave()) {
            networks::ask_to_leave(app, &self.zone);
        }
    }

    fn invite(&mut self, ui: &mut Ui, app: &mut App) {
        ui.label(texts::invite_text());
        if let Some(editor) = &self.editor {
            ui.horizontal(|ui| {
                ui.label(texts::invite_for());
                let everyone = texts::any_member();
                let selected = self.invite_for.as_ref().map_or(everyone, |(_, name)| name);
                ComboBox::from_id_salt("invite")
                    .width(240.0)
                    .selected_text(selected)
                    .show_ui(ui, |ui| {
                        ui.selectable_value(&mut self.invite_for, None, everyone);
                        for (endpoint, name) in full_state_nodes(&editor.saved) {
                            let value = Some((endpoint, name.clone()));
                            ui.selectable_value(&mut self.invite_for, value, name);
                        }
                    });
            });
            theme::hint(ui, texts::invite_for_hint());
        }
        let mut deliver: Option<fn(&mut App, String, &str)> = None;
        ui.horizontal_wrapped(|ui| {
            if theme::primary_button(ui, texts::save_invite()) {
                deliver = Some(save_invite);
            }
            if ui.button(texts::copy_as_text()).clicked() {
                deliver = Some(copy_invite);
            }
        });
        if let Some(deliver) = deliver {
            let request = ControlRequest::ExportInvite {
                network: self.zone.root.clone(),
                target: self.invite_for.as_ref().map(|(id, _)| id.clone()),
            };
            let dir = app.config_dir.clone();
            let name = self.zone.domain.clone();
            let task = async move { request_data(&dir, request).await };
            app.run(texts::creating_invite(), task, move |app, invite| {
                deliver(app, invite, &name);
            });
        }
    }

    fn keys(&mut self, ui: &mut Ui, app: &mut App) {
        self.root_key.show(ui, texts::root_key());
        if self.root_key.is_usable() {
            ui.label(if self.root_is_encrypted {
                texts::root_key_protected()
            } else {
                texts::root_key_unprotected()
            });
        }
        theme::hint(ui, texts::root_key_use());
        let name = self.zone.domain.clone();
        ui.push_id("root", |ui| {
            ui.horizontal_wrapped(|ui| {
                if self.root_key.exists() && ui.button(texts::back_up()).clicked() {
                    export_key(app, name.clone(), "root");
                }
                if self.root_key.is_usable() {
                    self.password_buttons(ui, app);
                }
                if self.root_key.exists() && ui.button(texts::delete()).clicked() {
                    ask_to_delete_key(app, name.clone(), "root");
                }
            });
        });
        ui.separator();
        self.signing_key.show(ui, texts::signing_key());
        theme::hint(ui, texts::signing_key_use());
        ui.horizontal_wrapped(|ui| {
            if self.signing_key.exists() && ui.button(texts::export()).clicked() {
                export_key(app, name.clone(), "signing");
            }
            if self.root_key.is_usable() && ui.button(texts::renew_signing_key()).clicked() {
                self.renewal = Some(Renewal {
                    expires: true,
                    days: manage::SIGNING_VALID_DAYS,
                    password: self.root_is_encrypted.then(String::new),
                });
            }
            if self.signing_key.exists() && ui.button(texts::delete()).clicked() {
                ask_to_delete_key(app, name.clone(), "signing");
            }
        });
        ui.separator();
        if ui.button(texts::add_key_file()).clicked() {
            let zone = self.zone.clone();
            let dialog = rfd::AsyncFileDialog::new().pick_file();
            app.choose_file(dialog, move |app, path| import_key(app, &zone, path));
        }
    }

    fn password_buttons(&self, ui: &mut Ui, app: &mut App) {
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
        if ui.button(texts::remove_password()).clicked() {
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
    }

    fn renewal_dialog(&mut self, ctx: &EguiContext, app: &mut App) {
        let Some(mut renewal) = self.renewal.take() else {
            return;
        };
        let mut renew = false;
        let mut cancelled = false;
        let modal = theme::dialog(ctx, texts::renew_signing_key(), |ui| {
            ui.label(texts::renew_text());
            ui.horizontal_wrapped(|ui| {
                theme::radio(ui, &mut renewal.expires, true, texts::valid_days());
                let days = DragValue::new(&mut renewal.days).range(1..=36500);
                ui.add_enabled(renewal.expires, days);
            });
            theme::radio(ui, &mut renewal.expires, false, texts::never_expires());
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
        let Some(editor) = &self.editor else {
            return app.show_error(texts::members_missing());
        };
        let config = editor.saved.clone();
        let dir = app.config_dir.clone();
        let name = config.domain.clone();
        let days = if renewal.expires { renewal.days } else { 0 };
        let password = renewal.password;
        let task = async move {
            manage::renew_signing_key(&dir, &config, days, password.as_deref()).await
        };
        app.run(texts::renewing(), task, |app, ()| {
            load(app, name);
        });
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

    fn is_usable(&self) -> bool {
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

/// Seeds and servers, which know the whole network, as endpoint ID and name.
fn full_state_nodes(config: &NetworkConfig) -> Vec<(String, String)> {
    let seeds = config
        .seeds
        .iter()
        .map(|seed| (seed.endpoint.clone(), seed.description.clone()));
    let servers = config
        .servers
        .iter()
        .filter(|record| record.rtype == RecordType::Aaaa)
        .flat_map(|record| {
            let name = record.name.0.join(", ");
            // Other AAAA values are normal IPv6 addresses.
            let endpoints = record.value.iter().filter(|value| !value.contains(':'));
            endpoints.map(move |endpoint| (endpoint.clone(), name.clone()))
        });
    seeds.chain(servers).collect()
}

fn save_invite(app: &mut App, invite: String, network: &str) {
    let files = rfd::AsyncFileDialog::new()
        .add_filter(texts::invite_file_type(), &["autachi-vpn"])
        .set_file_name(format!("{}.autachi-vpn", network.replace(['@', '.'], "-")));
    app.choose_file(files.save_file(), |app, path| {
        match std::fs::write(&path, invite) {
            Ok(()) => app.show_message(texts::saved_file(path.display())),
            Err(e) => app.show_error(format!("{}: {e}", texts::cant_write(path.display()))),
        }
    });
}

fn copy_invite(app: &mut App, invite: String, _network: &str) {
    app.ctx.copy_text(invite);
    app.show_message(texts::copied_invite());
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
    app.run(texts::adding_key(), task, |app, _| load(app, name));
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
        app.run(texts::changing_password(), task, |app, ()| load(app, name));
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
        app.run(texts::deleting_key(), task, |app, _| load(app, name));
    };
    app.question = Some(Question {
        title,
        text: text.into(),
        button: texts::delete(),
        action: Box::new(action),
    });
}

impl Editor {
    fn has_changes(&self) -> bool {
        self.yaml.is_some() || self.draft != self.saved
    }

    fn show(&mut self, ui: &mut Ui, app: &mut App, [root, signing]: [&KeyState; 2]) {
        if !signing.is_usable() {
            theme::hint(ui, texts::read_only_hint());
        }
        ui.add_enabled_ui(signing.is_usable(), |ui| {
            match &mut self.yaml {
                Some(yaml) => {
                    theme::section(ui, "YAML", |ui| theme::code_editor(ui, yaml, 24));
                }
                None => edit_config(ui, &mut self.draft, root.is_usable()),
            }
            ui.add_space(4.0);
            self.buttons(ui, app);
        });
    }

    fn buttons(&mut self, ui: &mut Ui, app: &mut App) {
        ui.horizontal_wrapped(|ui| {
            ui.add_enabled_ui(self.has_changes(), |ui| {
                if theme::primary_button(ui, texts::save()) {
                    self.save(app);
                }
                if ui.button(texts::revert()).clicked() {
                    self.draft = self.saved.clone();
                    self.yaml = None;
                }
            });
            if self.yaml.is_none() {
                if ui.button(texts::edit_as_yaml()).clicked() {
                    match self.draft.to_yaml() {
                        Ok(yaml) => self.yaml = Some(yaml),
                        Err(e) => app.show_error(format!("{e:#}")),
                    }
                }
            } else if ui.button(texts::back_to_form()).clicked() {
                match self.edited() {
                    Ok(config) => {
                        self.draft = config;
                        self.yaml = None;
                    }
                    Err(e) => app.show_error(format!("{e:#}")),
                }
            }
        });
    }

    /// The checked result of the form or YAML.
    fn edited(&self) -> Result<NetworkConfig> {
        let config = match &self.yaml {
            Some(yaml) => NetworkConfig::from_yaml(yaml)?,
            None => policy::validate(&self.draft)?,
        };
        ensure!(
            config.domain == self.saved.domain,
            "{}",
            texts::cant_rename()
        );
        Ok(config)
    }

    fn save(&self, app: &mut App) {
        match self.edited() {
            Ok(config) => save_config(app, config, None),
            Err(e) => app.show_error(format!("{e:#}")),
        }
    }
}

/// Publishes a changed network. Asks for the password of the root key if that is
/// needed and still missing.
fn save_config(app: &mut App, config: NetworkConfig, password: Option<String>) {
    let dir = app.config_dir.clone();
    let task = async move {
        let update = manage::update_network(&dir, &config, password.as_deref()).await?;
        if matches!(update, NetworkUpdate::NeedsPassword) {
            return Ok((config, None));
        }
        let page = NetworkPage::load(&dir, config.domain.clone()).await?;
        Ok((config, Some(page)))
    };
    app.run(texts::saving(), task, |app, (config, page)| {
        let Some(page) = page else {
            app.password = Some(PasswordDialog {
                title: texts::enter_root_password().into(),
                text: texts::enter_root_password_text(),
                button: texts::save(),
                current: Some(String::new()),
                new: None,
                action: Box::new(|app, passwords| save_config(app, config, passwords.current)),
                error: None,
            });
            return;
        };
        app.open(Screen::Network(Box::new(page)));
        app.show_message(texts::network_saved());
        app.reload_networks();
    });
}

fn edit_config(ui: &mut Ui, config: &mut NetworkConfig, has_root: bool) {
    theme::section(ui, texts::servers(), |ui| {
        theme::hint(ui, texts::servers_hint());
        policy::edit_rows(ui, &mut config.servers, edit_record);
        if ui.button(texts::add_server()).clicked() {
            let domain = config.domain.split('@').next().unwrap_or_default();
            let record = create::empty_record(format!(".{domain}"));
            config.servers.push(record);
        }
    });
    theme::section(ui, texts::clients(), |ui| {
        theme::hint(ui, texts::clients_hint());
        policy::edit_endpoints(
            ui,
            &mut config.clients,
            texts::client_example(),
            texts::add_client(),
        );
    });
    theme::section(ui, texts::seeds_access_relays(), |ui| {
        if !has_root {
            theme::hint(ui, texts::needs_root_key());
        }
        ui.add_enabled_ui(has_root, |ui| {
            policy::edit_open(ui, config);
            policy::edit_relays(ui, config);
            ui.separator();
            theme::subtitle(ui, texts::seeds());
            theme::hint(ui, texts::seeds_hint());
            ui.push_id("seeds", |ui| {
                policy::edit_endpoints(
                    ui,
                    &mut config.seeds,
                    texts::seed_example(),
                    texts::add_seed(),
                );
            });
        });
    });
}

fn edit_record(ui: &mut Ui, record: &mut DnsRecord) {
    let [name_width, value_width] = policy::split_width(ui, 104.0, 0.45);
    ui.vertical(|ui| policy::edit_strings(ui, &mut record.name.0, texts::name(), name_width));
    ComboBox::from_id_salt("type")
        .width(64.0)
        .selected_text(record.rtype.as_str())
        .show_ui(ui, |ui| {
            for rtype in RECORD_TYPES {
                ui.selectable_value(&mut record.rtype, rtype, rtype.as_str());
            }
        });
    ui.vertical(|ui| {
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
