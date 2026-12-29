//! The settings of the daemon: firewall, routes and the node itself. Each is a
//! YAML document that is edited as a form or directly.

mod firewall;
mod node;
mod routes;

use super::{App, Screen, theme};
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

pub struct SettingsPage {
    firewall: Section<FirewallConfig>,
    routes: Section<RoutesConfig>,
    node: Section<VpnConfig>,
}

struct Section<T> {
    /// As the daemon has it.
    saved_yaml: String,
    saved: T,
    draft: T,
    /// The draft as YAML while the user edits it that way.
    yaml: Option<String>,
}

trait Document: Clone + PartialEq + Serialize + DeserializeOwned + Send + 'static {
    const DUMP: ControlRequest;

    fn title() -> &'static str;
    fn help() -> &'static str;
    fn load_request(yaml: String) -> ControlRequest;
    fn section(page: &mut SettingsPage) -> &mut Section<Self>;
    fn edit(&mut self, ui: &mut Ui, app: &mut App);
}

/// Loads the documents and opens the page.
pub fn load(app: &mut App) {
    let dir = app.config_dir.clone();
    let task = async move {
        Ok(SettingsPage {
            firewall: Section::load(&dir).await?,
            routes: Section::load(&dir).await?,
            node: Section::load(&dir).await?,
        })
    };
    app.run(texts::loading_settings(), task, |app, page| {
        app.open(Screen::Settings(Box::new(page)));
    });
}

impl SettingsPage {
    pub fn has_changes(&self) -> bool {
        self.firewall.has_changes() || self.routes.has_changes() || self.node.has_changes()
    }

    pub fn show(&mut self, ui: &mut Ui, app: &mut App) {
        theme::title(ui, texts::settings());
        self.firewall.show(ui, app);
        self.node.show(ui, app);
        self.routes.show(ui, app);
    }
}

impl<T: Document> Section<T> {
    async fn load(dir: &Path) -> Result<Self> {
        Self::new(request_data(dir, T::DUMP).await?)
    }

    fn new(yaml: String) -> Result<Self> {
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
            None => self.draft != self.saved,
        }
    }

    fn show(&mut self, ui: &mut Ui, app: &mut App) {
        ui.push_id(T::title(), |ui| {
            theme::section(ui, T::title(), |ui| {
                theme::hint(ui, T::help());
                match &mut self.yaml {
                    Some(yaml) => theme::code_editor(ui, yaml, 10),
                    None => self.draft.edit(ui, app),
                }
                ui.add_space(4.0);
                self.buttons(ui, app);
            });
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
            let result = match &self.yaml {
                None if ui.button(texts::edit_as_yaml()).clicked() => self.open_yaml(),
                Some(yaml) if ui.button(texts::back_to_form()).clicked() => read_document(yaml)
                    .map(|draft| {
                        self.draft = draft;
                        self.yaml = None;
                    }),
                _ => Ok(()),
            };
            if let Err(e) = result {
                app.show_error(format!("{e:#}"));
            }
        });
    }

    fn open_yaml(&mut self) -> Result<()> {
        // The original text still has the user's comments.
        self.yaml = Some(if self.draft == self.saved {
            self.saved_yaml.clone()
        } else {
            write_document(&self.draft)?
        });
        Ok(())
    }

    fn save(&self, app: &mut App) {
        let yaml = match &self.yaml {
            Some(yaml) => Ok(yaml.clone()),
            None => write_document(&self.draft),
        };
        let yaml = match yaml {
            Ok(yaml) => yaml,
            Err(e) => return app.show_error(format!("{e:#}")),
        };
        let dir = app.config_dir.clone();
        let task = async move {
            let response = request_ok(&dir, T::load_request(yaml.clone())).await?;
            Ok((Self::new(yaml)?, response.warnings))
        };
        app.run(texts::saving(), task, |app, (section, warnings)| {
            if let Screen::Settings(page) = &mut app.screen {
                *T::section(page) = section;
            }
            let mut lines = vec![texts::settings_saved().to_string()];
            lines.extend(warnings);
            app.show_message(lines.join("\n"));
        });
    }
}

/// Lets the user choose all or some of the joined networks, or none.
fn edit_networks(ui: &mut Ui, selection: &mut NetworkSelectionSpec, joined: &[ZoneInfo]) {
    let NetworkSelectionSpec(selection) = selection;
    let mut all = *selection == NetworkSelection::All;
    if theme::checkbox(ui, &mut all, texts::all_networks()) {
        *selection = if all {
            NetworkSelection::All
        } else {
            NetworkSelection::default()
        };
    }
    let NetworkSelection::Selectors(selected) = selection else {
        return;
    };
    ui.indent("networks", |ui| {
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
