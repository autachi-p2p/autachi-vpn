//! The settings of the daemon. It has three YAML documents: firewall, routes and
//! the node itself. The pages here edit parts of them as forms, or all of them
//! as YAML.

mod firewall;
mod node;
mod routes;

pub use firewall::describe as describe_rule;
pub use node::{describe_dns, describe_relay};
pub use routes::describe as describe_routes;

use super::{App, Screen, theme};
use crate::autostart;
use crate::texts;
use anyhow::Result;
use autachi_vpn::access::NetworkSelection;
use autachi_vpn::config::{
    FirewallConfig, NetworkSelectionSpec, RoutesConfig, VpnConfig, read_document, write_document,
};
use autachi_vpn::control::{ControlRequest, request_data, request_ok};
use autachi_vpn::networks::{NetworkSelector, ZoneInfo};
use eframe::egui::Ui;
use serde::Serialize;
use serde::de::DeserializeOwned;
use std::path::Path;

/// What a page edits.
#[derive(Clone, Copy, PartialEq)]
pub enum Part {
    /// The page in the navigation.
    General,
    Firewall,
    Dns,
    Relay,
    Routes,
    Yaml,
}

impl Part {
    /// The part that is shown after this one is saved or cancelled, or `None`
    /// for the overview.
    fn parent(self) -> Option<Self> {
        matches!(self, Self::General | Self::Yaml).then_some(Self::General)
    }
}

pub struct SettingsPage {
    pub part: Part,
    documents: Documents,
    /// What is wrong with the input.
    error: Option<String>,
}

#[derive(Clone)]
pub struct Documents {
    pub firewall: Section<FirewallConfig>,
    pub routes: Section<RoutesConfig>,
    pub node: Section<VpnConfig>,
}

#[derive(Clone)]
pub struct Section<T> {
    /// As the daemon has it.
    saved_yaml: String,
    pub saved: T,
    draft: T,
    /// The draft as YAML while the user edits it that way.
    yaml: Option<String>,
}

pub trait Document: Clone + PartialEq + Serialize + DeserializeOwned {
    const DUMP: ControlRequest;

    fn load_request(yaml: String) -> ControlRequest;

    /// The value to save for a draft from a form.
    fn normalize(self) -> Self {
        self
    }
}

/// Loads the documents and opens the page.
pub fn open(app: &mut App, part: Part) {
    let dir = app.config_dir.clone();
    let task = async move { Documents::load(&dir).await };
    app.run(texts::loading_settings(), task, move |app, documents| {
        show_page(app, part, documents);
    });
}

fn show_page(app: &mut App, part: Part, mut documents: Documents) {
    app.documents = Some(documents.clone());
    if part == Part::Yaml {
        documents.firewall.open_yaml();
        documents.node.open_yaml();
        documents.routes.open_yaml();
    }
    app.open(Screen::Settings(Box::new(SettingsPage {
        part,
        documents,
        error: None,
    })));
}

fn go_to(app: &mut App, part: Option<Part>) {
    match part {
        Some(part) => open(app, part),
        None => app.open(Screen::Home),
    }
}

impl Documents {
    pub async fn load(dir: &Path) -> Result<Self> {
        Ok(Self {
            firewall: Section::load(dir).await?,
            routes: Section::load(dir).await?,
            node: Section::load(dir).await?,
        })
    }

    /// The requests that save what the user changed.
    fn changes(&self) -> Result<Vec<ControlRequest>> {
        let changes = [
            self.firewall.change()?,
            self.routes.change()?,
            self.node.change()?,
        ];
        Ok(changes.into_iter().flatten().collect())
    }
}

impl<T: Document> Section<T> {
    async fn load(dir: &Path) -> Result<Self> {
        let yaml: String = request_data(dir, T::DUMP).await?;
        let saved: T = read_document(&yaml)?;
        Ok(Self {
            saved_yaml: yaml,
            draft: saved.clone(),
            saved,
            yaml: None,
        })
    }

    fn has_changes(&self) -> bool {
        match &self.yaml {
            Some(yaml) => *yaml != self.saved_yaml,
            None => self.draft.clone().normalize() != self.saved,
        }
    }

    fn change(&self) -> Result<Option<ControlRequest>> {
        if !self.has_changes() {
            return Ok(None);
        }
        let yaml = match &self.yaml {
            Some(yaml) => {
                read_document::<T>(yaml)?;
                yaml.clone()
            }
            None => write_document(&self.draft.clone().normalize())?,
        };
        Ok(Some(T::load_request(yaml)))
    }

    /// The original text still has the user's comments.
    fn open_yaml(&mut self) {
        self.yaml = Some(self.saved_yaml.clone());
    }

    fn edit_yaml(&mut self, ui: &mut Ui, title: &str) {
        if let Some(yaml) = &mut self.yaml {
            theme::section(ui, title, |ui| theme::code_editor(ui, yaml, 10));
        }
    }
}

impl SettingsPage {
    pub fn has_changes(&self) -> bool {
        let Documents {
            firewall,
            routes,
            node,
        } = &self.documents;
        firewall.has_changes() || routes.has_changes() || node.has_changes()
    }

    pub fn show(&mut self, ui: &mut Ui, app: &mut App) {
        if self.part != Part::General {
            let parent = self.part.parent();
            let label = parent.map_or(texts::overview(), |_| texts::settings());
            if theme::back(ui, label) {
                app.leave(self.has_changes(), move |app| go_to(app, parent));
            }
        }
        let Documents {
            firewall,
            routes,
            node,
        } = &mut self.documents;
        match self.part {
            Part::General => {
                theme::title(ui, texts::settings());
                theme::section(ui, texts::app(), |ui| start_at_login(ui, app));
                theme::section(ui, texts::connection(), |ui| {
                    node::edit_connection(ui, &mut node.draft);
                });
            }
            Part::Firewall => {
                theme::title(ui, texts::firewall());
                theme::hint(ui, texts::firewall_hint());
                firewall::edit(ui, &mut firewall.draft, &app.networks);
            }
            Part::Dns => {
                theme::title(ui, texts::dns_servers());
                node::edit_dns(ui, &mut node.draft);
            }
            Part::Relay => {
                theme::title(ui, texts::relay_on_device());
                theme::card(ui, |ui| node::edit_relay(ui, app, &mut node.draft));
            }
            Part::Routes => {
                theme::title(ui, texts::other_routes());
                routes::edit(ui, &mut routes.draft, &app.networks);
            }
            Part::Yaml => {
                theme::title(ui, texts::all_settings_yaml());
                firewall.edit_yaml(ui, texts::firewall());
                node.edit_yaml(ui, texts::dns_and_connections());
                routes.edit_yaml(ui, texts::routes());
            }
        }
        ui.add_space(8.0);
        if let Some(error) = &self.error {
            theme::error(ui, error);
        }
        self.buttons(ui, app);
        if self.part == Part::General {
            theme::section(ui, texts::for_experts(), |ui| {
                let title = texts::all_settings_yaml();
                if theme::setting(ui, title, texts::yaml_format(), texts::edit()) {
                    app.leave(self.has_changes(), |app| open(app, Part::Yaml));
                }
            });
        }
    }

    fn buttons(&mut self, ui: &mut Ui, app: &mut App) {
        let has_changes = self.has_changes();
        if has_changes && self.documents.node.has_changes() {
            theme::hint(ui, texts::restart_hint());
        }
        ui.horizontal_wrapped(|ui| {
            ui.add_enabled_ui(has_changes, |ui| {
                if theme::primary_button(ui, texts::save()) {
                    self.error = self.save(app).err().map(|e| format!("{e:#}"));
                }
            });
            if self.part == Part::General {
                ui.add_enabled_ui(has_changes, |ui| {
                    if theme::text_button(ui, texts::revert()) {
                        self.documents.node.draft = self.documents.node.saved.clone();
                    }
                });
            } else if theme::text_button(ui, texts::cancel()) {
                go_to(app, self.part.parent());
            }
        });
    }

    fn save(&self, app: &mut App) -> Result<()> {
        if self.part == Part::Firewall {
            firewall::check(&self.documents.firewall.draft)?;
        }
        let changes = self.documents.changes()?;
        let dir = app.config_dir.clone();
        let task = async move {
            let mut warnings = Vec::new();
            for change in changes {
                warnings.extend(request_ok(&dir, change).await?.warnings);
            }
            Ok((Documents::load(&dir).await?, warnings))
        };
        let parent = self.part.parent();
        app.run(texts::saving(), task, move |app, (documents, warnings)| {
            match parent {
                Some(part) => show_page(app, part, documents),
                None => {
                    app.documents = Some(documents);
                    app.open(Screen::Home);
                }
            }
            let mut lines = vec![texts::settings_saved().to_string()];
            lines.extend(warnings);
            app.show_message(lines.join("\n"));
        });
        Ok(())
    }
}

fn start_at_login(ui: &mut Ui, app: &mut App) {
    let hint = texts::show_icon_hint();
    if theme::switch_with_hint(ui, &mut app.autostart, texts::show_icon(), hint)
        && let Err(e) = autostart::set_enabled(app.autostart)
    {
        app.show_error(texts::show_icon_failed(format!("{e:#}")));
        app.autostart = !app.autostart;
    }
}

/// Lets the user choose all or some of the joined networks, or none.
fn edit_networks(
    ui: &mut Ui,
    label: &str,
    selection: &mut NetworkSelectionSpec,
    joined: &[ZoneInfo],
) {
    let NetworkSelectionSpec(selection) = selection;
    let was_all = *selection == NetworkSelection::All;
    let mut all = was_all;
    ui.horizontal_wrapped(|ui| {
        ui.label(label);
        theme::choice(ui, &mut all, true, texts::all_networks());
        theme::choice(ui, &mut all, false, texts::only_these_ports());
    });
    if all != was_all {
        *selection = if all {
            NetworkSelection::All
        } else {
            NetworkSelection::default()
        };
    }
    let NetworkSelection::Selectors(selected) = selection else {
        return;
    };
    ui.horizontal_wrapped(|ui| {
        ui.spacing_mut().item_spacing.x = 24.0;
        for zone in joined {
            let is_zone = |selector: &NetworkSelector| match selector {
                NetworkSelector::Root(root) => root.to_hex() == zone.root,
                NetworkSelector::Name(name) => *name == zone.domain,
            };
            let mut enabled = selected.iter().any(is_zone);
            if theme::checkbox(ui, &mut enabled, &zone.domain) {
                selected.retain(|selector| !is_zone(selector));
                if enabled {
                    selected.push(NetworkSelector::Name(zone.domain.clone()));
                }
            }
        }
        // Networks that this device left or hasn't joined yet.
        selected.retain(|selector| {
            let name = selector.to_string();
            if joined
                .iter()
                .any(|zone| zone.domain == name || zone.root == name)
            {
                return true;
            }
            let mut enabled = true;
            theme::checkbox(ui, &mut enabled, &texts::not_joined(name));
            enabled
        });
    });
}
