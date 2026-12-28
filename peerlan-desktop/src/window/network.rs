//! Managing one network: invites, members, policy and keys.

use super::password::{NewPassword, PasswordAction, PasswordDialog, Passwords, edit_password};
use super::{App, Question, Screen, create, networks, policy, theme};
use anyhow::{Context, Result, bail, ensure};
use eframe::egui::{ComboBox, Context as EguiContext, DragValue, Ui};
use peerlan::control::{ControlRequest, NetworkKeyExportResponse, request_data, request_ok};
use peerlan::fsutil::write_private;
use peerlan::manage::{self, NetworkUpdate};
use peerlan::networks::{
    DnsRecord, NetworkConfig, RecordType, SigningGrant, SigningKeyFile, StoredRootKey, ZoneInfo,
};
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
    app.run("Loading the network…", task, |app, page| {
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
        ui.heading(&self.zone.domain);
        theme::card(ui, |ui| self.details(ui, app));
        theme::section(ui, "Invite", |ui| self.invite(ui, app));
        match &mut self.editor {
            Some(editor) => editor.show(ui, app, [&self.root_key, &self.signing_key]),
            None => {
                theme::section(ui, "Members", |ui| {
                    ui.label(
                        "This device is a client, so it doesn't know the other clients. The \
                         network can be managed on its seeds and servers.",
                    );
                });
            }
        }
        theme::section(ui, "Keys", |ui| self.keys(ui, app));
        self.renewal_dialog(ui.ctx(), app);
    }

    fn details(&self, ui: &mut Ui, app: &mut App) {
        ui.label("Root ID:");
        theme::code(ui, &self.zone.root);
        if let Some(until) = &self.zone.valid_until {
            ui.label(format!("Root key valid until {until}"));
        }
        if let Some(until) = &self.zone.signing_valid_until {
            ui.label(format!("Signing key valid until {until}"));
        }
        if ui.button("Leave network…").clicked() {
            networks::ask_to_leave(app, &self.zone);
        }
    }

    fn invite(&mut self, ui: &mut Ui, app: &mut App) {
        ui.label(
            "Add the new device's EndpointID to the servers or clients, save, and then send it \
             the invite.",
        );
        if let Some(editor) = &self.editor {
            ui.horizontal(|ui| {
                ui.label("For:");
                let everyone = "Any member";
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
            theme::hint(
                ui,
                "Choose a seed or server only if it can't reach the others yet: its invite also \
                 contains the list of clients, which clients must not see.",
            );
        }
        let mut deliver: Option<fn(&mut App, String, &str)> = None;
        ui.horizontal(|ui| {
            if theme::primary_button(ui, "Save invite…") {
                deliver = Some(save_invite);
            }
            if ui.button("Copy as text").clicked() {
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
            app.run("Creating the invite…", task, move |app, invite| {
                deliver(app, invite, &name);
            });
        }
    }

    fn keys(&mut self, ui: &mut Ui, app: &mut App) {
        self.root_key.show(ui, "Root key");
        if self.root_key.is_usable() {
            ui.label(if self.root_is_encrypted {
                "It is protected with a password."
            } else {
                "It has no password: whoever copies its file controls the network."
            });
        }
        theme::hint(
            ui,
            "Changes seeds, relays and the open setting. Back it up.",
        );
        let name = self.zone.domain.clone();
        ui.push_id("root", |ui| {
            ui.horizontal_wrapped(|ui| {
                if self.root_key.exists() && ui.button("Back up…").clicked() {
                    export_key(app, name.clone(), "root");
                }
                if self.root_key.is_usable() {
                    self.password_buttons(ui, app);
                }
                if self.root_key.exists() && ui.button("Delete…").clicked() {
                    ask_to_delete_key(app, name.clone(), "root");
                }
            });
        });
        ui.separator();
        self.signing_key.show(ui, "Signing key");
        theme::hint(ui, "Changes the servers and clients.");
        ui.horizontal_wrapped(|ui| {
            if self.signing_key.exists() && ui.button("Export…").clicked() {
                export_key(app, name.clone(), "signing");
            }
            if self.root_key.is_usable() && ui.button("Renew signing key…").clicked() {
                self.renewal = Some(Renewal {
                    expires: true,
                    days: manage::SIGNING_VALID_DAYS,
                    password: self.root_is_encrypted.then(String::new),
                });
            }
            if self.signing_key.exists() && ui.button("Delete…").clicked() {
                ask_to_delete_key(app, name.clone(), "signing");
            }
        });
        ui.separator();
        if ui.button("Add key file…").clicked()
            && let Some(path) = rfd::FileDialog::new().pick_file()
        {
            import_key(app, &self.zone, path);
        }
    }

    fn password_buttons(&self, ui: &mut Ui, app: &mut App) {
        let name = &self.zone.domain;
        if !self.root_is_encrypted {
            if ui.button("Set password…").clicked() {
                app.password = Some(PasswordDialog {
                    title: "Set a password for the root key".into(),
                    text: "You need it to change seeds, relays and the open setting, and to renew \
                           the signing key. Backups that you made before stay without a password.",
                    button: "Set password",
                    current: None,
                    new: Some(NewPassword::default()),
                    action: change_password(name.clone()),
                    error: None,
                });
            }
            return;
        }
        if ui.button("Change password…").clicked() {
            app.password = Some(PasswordDialog {
                title: "Change the password of the root key".into(),
                text: "Backups that you made before keep the old password.",
                button: "Change password",
                current: Some(String::new()),
                new: Some(NewPassword::default()),
                action: change_password(name.clone()),
                error: None,
            });
        }
        if ui.button("Remove password…").clicked() {
            app.password = Some(PasswordDialog {
                title: "Remove the password of the root key?".into(),
                text: "Whoever copies the root key's file from this device can then take over the \
                       network.",
                button: "Remove password",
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
        let modal = theme::dialog(ctx, "Renew signing key", |ui| {
            ui.label(
                "This creates a new signing key. Other devices that manage this network need it \
                 too: export it here and add it there.",
            );
            ui.horizontal(|ui| {
                ui.radio_value(&mut renewal.expires, true, "Valid for");
                let days = DragValue::new(&mut renewal.days).range(1..=36500);
                ui.add_enabled(renewal.expires, days.suffix(" days"));
            });
            ui.radio_value(&mut renewal.expires, false, "Never expires");
            theme::hint(
                ui,
                "An expiry date limits the damage if someone steals the key. But when it \
                 expires, nobody can change the network until you renew it.",
            );
            if let Some(password) = &mut renewal.password {
                edit_password(ui, "Password of the root key:", password);
            }
            ui.horizontal(|ui| {
                renew = theme::primary_button(ui, "Renew");
                cancelled = ui.button("Cancel").clicked();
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
            return app.show_error("This device doesn't know all members of the network");
        };
        let config = editor.saved.clone();
        let dir = app.config_dir.clone();
        let name = config.domain.clone();
        let days = if renewal.expires { renewal.days } else { 0 };
        let password = renewal.password;
        let task = async move {
            manage::renew_signing_key(&dir, &config, days, password.as_deref()).await
        };
        app.run("Renewing the signing key…", task, |app, ()| {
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
            Self::Missing => ui.label(format!("{name}: not on this device")),
            Self::Usable => ui.label(format!("{name}: stored on this device")),
            Self::Foreign(root) => ui.colored_label(
                ui.visuals().error_fg_color,
                format!(
                    "{name}: the stored key can't be used. It belongs to another network with the \
                     same name, whose root ID is {root}. Delete it, then add the key file of this network."
                ),
            ),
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
    let files = rfd::FileDialog::new()
        .add_filter("PeerLAN invite", &["peerlan"])
        .set_file_name(format!("{}.peerlan", network.replace(['@', '.'], "-")));
    let Some(path) = files.save_file() else {
        return;
    };
    match std::fs::write(&path, invite) {
        Ok(()) => app.show_message(format!("Saved {}", path.display())),
        Err(e) => app.show_error(format!("Can't write {}: {e}", path.display())),
    }
}

fn copy_invite(app: &mut App, invite: String, _network: &str) {
    app.ctx.copy_text(invite);
    app.show_message("Copied the invite");
}

fn import_key(app: &mut App, zone: &ZoneInfo, path: PathBuf) {
    let dir = app.config_dir.clone();
    let name = zone.domain.clone();
    let root = zone.root.clone();
    let task = async move {
        let json = std::fs::read_to_string(&path)
            .with_context(|| format!("can't read {}", path.display()))?;
        request_ok(&dir, key_store_request(&root, json)?).await
    };
    app.run("Adding the key…", task, |app, _| load(app, name));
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
        bail!("this file is neither a root key nor a signing key");
    };
    ensure!(
        owner.kid.to_hex() == root,
        "this key belongs to another network: {}, root ID {}",
        owner.scope.name,
        owner.kid
    );
    Ok(request)
}

fn export_key(app: &mut App, network: String, kind: &'static str) {
    let name = format!("{network}.{kind}.json");
    let Some(path) = rfd::FileDialog::new().set_file_name(name).save_file() else {
        return;
    };
    let dir = app.config_dir.clone();
    let task = async move {
        let request = ControlRequest::NetworkKeyExport { selector: network };
        let keys: NetworkKeyExportResponse = request_data(&dir, request).await?;
        let key = if kind == "root" {
            keys.root
        } else {
            keys.signing
        };
        write_private(&path, key.context("the key isn't stored anymore")?)?;
        Ok(path)
    };
    app.run("Exporting the key…", task, |app, path| {
        app.show_message(format!("Saved {}. Keep this file secret.", path.display()));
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
        app.run("Changing the password…", task, |app, ()| load(app, name));
    })
}

fn ask_to_delete_key(app: &mut App, network: String, kind: &'static str) {
    let text = if kind == "root" {
        "Without a backup, nobody can ever change the network's seeds, relays or open setting \
         again, or renew the signing key."
    } else {
        "This device can't change the network's servers and clients anymore, unless you add the \
         signing key again or renew it with the root key."
    };
    let title = format!("Delete the {kind} key of {network}?");
    let action = move |app: &mut App| {
        let dir = app.config_dir.clone();
        let name = network.clone();
        let request = ControlRequest::NetworkKeyDelete {
            selector: network,
            root: kind == "root",
            signing: kind == "signing",
        };
        let task = async move { request_ok(&dir, request).await };
        app.run("Deleting the key…", task, |app, _| load(app, name));
    };
    app.question = Some(Question {
        title,
        text: text.into(),
        button: "Delete",
        action: Box::new(action),
    });
}

impl Editor {
    fn has_changes(&self) -> bool {
        self.yaml.is_some() || self.draft != self.saved
    }

    fn show(&mut self, ui: &mut Ui, app: &mut App, [root, signing]: [&KeyState; 2]) {
        if !signing.is_usable() {
            theme::hint(
                ui,
                "To change this network, add its signing key below. Until then you can only \
                 look at it.",
            );
        }
        ui.add_enabled_ui(signing.is_usable(), |ui| {
            match &mut self.yaml {
                Some(yaml) => {
                    theme::section(ui, "Network YAML", |ui| theme::code_editor(ui, yaml, 24));
                }
                None => edit_config(ui, &mut self.draft, root.is_usable()),
            }
            ui.add_space(4.0);
            self.buttons(ui, app);
        });
    }

    fn buttons(&mut self, ui: &mut Ui, app: &mut App) {
        ui.horizontal(|ui| {
            ui.add_enabled_ui(self.has_changes(), |ui| {
                if theme::primary_button(ui, "Save changes") {
                    self.save(app);
                }
                if ui.button("Revert").clicked() {
                    self.draft = self.saved.clone();
                    self.yaml = None;
                }
            });
            if self.yaml.is_none() {
                if ui.button("Edit as YAML").clicked() {
                    match self.draft.to_yaml() {
                        Ok(yaml) => self.yaml = Some(yaml),
                        Err(e) => app.show_error(format!("{e:#}")),
                    }
                }
            } else if ui.button("Back to the form").clicked() {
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
            "a network can't be renamed"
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
    app.run("Saving…", task, |app, (config, page)| {
        let Some(page) = page else {
            app.password = Some(PasswordDialog {
                title: "Enter the password of the root key".into(),
                text: "Changing seeds, relays or the open setting needs the root key.",
                button: "Save changes",
                current: Some(String::new()),
                new: None,
                action: Box::new(|app, passwords| save_config(app, config, passwords.current)),
                error: None,
            });
            return;
        };
        app.open(Screen::Network(Box::new(page)));
        app.show_message("Saved. The other members get the change on their own.");
        app.reload_networks();
    });
}

fn edit_config(ui: &mut Ui, config: &mut NetworkConfig, has_root: bool) {
    theme::section(ui, "Servers", |ui| {
        theme::hint(
            ui,
            "Devices that others reach by name. The value is the device's EndpointID.",
        );
        policy::edit_rows(ui, &mut config.servers, edit_record);
        if ui.button("Add server").clicked() {
            let domain = config.domain.split('@').next().unwrap_or_default();
            let record = create::empty_record(format!(".{domain}"));
            config.servers.push(record);
        }
    });
    theme::section(ui, "Clients", |ui| {
        theme::hint(ui, "Devices that only connect to servers.");
        policy::edit_endpoints(ui, &mut config.clients, "Alice's laptop", "Add client");
    });
    theme::section(ui, "Seeds, access and relays", |ui| {
        if !has_root {
            theme::hint(ui, "To change these settings, add the root key below.");
        }
        ui.add_enabled_ui(has_root, |ui| {
            policy::edit_open(ui, config);
            policy::edit_relays(ui, config);
            ui.separator();
            ui.label("Seeds");
            theme::hint(
                ui,
                "Always-on devices that hand out the network's state, even if someone steals \
                 the signing key.",
            );
            ui.push_id("seeds", |ui| {
                policy::edit_endpoints(ui, &mut config.seeds, "Home server", "Add seed");
            });
        });
    });
}

fn edit_record(ui: &mut Ui, record: &mut DnsRecord) {
    ui.vertical(|ui| policy::edit_strings(ui, &mut record.name.0, "name", 190.0));
    ComboBox::from_id_salt("type")
        .width(64.0)
        .selected_text(record.rtype.as_str())
        .show_ui(ui, |ui| {
            for rtype in RECORD_TYPES {
                ui.selectable_value(&mut record.rtype, rtype, rtype.as_str());
            }
        });
    ui.vertical(|ui| {
        policy::edit_strings(ui, &mut record.value.0, "value", 240.0);
        let is_mx = record.rtype == RecordType::Mx;
        let is_srv = record.rtype == RecordType::Srv;
        if !is_mx && !is_srv {
            // Left over from another type.
            [record.preference, record.priority] = [None; 2];
            [record.weight, record.port] = [None; 2];
            return;
        }
        ui.horizontal(|ui| {
            optional_number(ui, "Preference", &mut record.preference, is_mx);
            optional_number(ui, "Priority", &mut record.priority, is_srv);
            optional_number(ui, "Weight", &mut record.weight, is_srv);
            optional_number(ui, "Port", &mut record.port, is_srv);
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
