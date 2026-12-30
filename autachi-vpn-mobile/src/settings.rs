//! The settings as the forms of the mobile apps edit them. They're saved as the
//! same YAML documents that the desktop daemon uses, but only the core reads
//! and writes them, so the apps don't need to know YAML.

use anyhow::{Context, Result, ensure};
use autachi_vpn::access::NetworkSelection;
use autachi_vpn::config::{
    FirewallConfig, FirewallEntry, ForwardedPort, NetworkSelectionSpec, Parsed, RelayProxyYaml,
    RelayServerYaml, RouteEntry, RoutesConfig, VpnConfig, parse_endpoint_config,
    parse_firewall_config, parse_routes_config, read_document, write_document,
};
use autachi_vpn::fsutil::{read_optional, write_private};
use autachi_vpn::networks::NetworkSelector;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::path::{Path, PathBuf};
use yaml_serde::Mapping;

/// Everything the user can type is a string, so that the form can keep an
/// unfinished value. [`Settings::write`] checks it.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
struct Settings {
    firewall: Vec<FirewallRule>,
    dns_servers: Vec<String>,
    base_resolvers: Vec<String>,
    mdns: bool,
    mtu: String,
    forwarded_port: Option<PortForward>,
    relay: Option<Relay>,
    relay_proxy_port: Option<String>,
    router_for: Networks,
    routes: Vec<Route>,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
struct FirewallRule {
    /// As in the YAML, e.g. `443/tcp`, or only `all`.
    ports: Vec<String>,
    networks: Networks,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
struct Networks {
    all: bool,
    /// The chosen networks if it isn't `all`.
    names: Vec<String>,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
struct PortForward {
    external: String,
    internal: String,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
struct Relay {
    port: String,
    networks: Networks,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
struct Route {
    router: String,
    ranges: Vec<String>,
}

/// The three YAML documents that are saved.
#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize, uniffi::Record)]
pub struct Documents {
    pub endpoint: String,
    pub firewall: String,
    pub routes: String,
}

fn documents_file(config_dir: &Path) -> PathBuf {
    autachi_vpn::config::state_dir(config_dir).join("settings.json")
}

/// The saved documents. The defaults apply if the app never saved any.
pub fn load_documents(config_dir: &Path) -> Result<Documents> {
    match read_optional(&documents_file(config_dir))? {
        Some(json) => serde_json::from_str(&json).context("failed to parse the saved settings"),
        None => Ok(Documents::default()),
    }
}

fn save_documents(config_dir: &Path, documents: &Documents) -> Result<()> {
    write_private(&documents_file(config_dir), serde_json::to_vec(documents)?)
}

/// Takes over the settings that an older version of the app saved elsewhere,
/// unless there are newer ones.
pub fn import_documents(config_dir: &Path, documents: &Documents) -> Result<()> {
    if documents_file(config_dir).try_exists()? {
        return Ok(());
    }
    save_documents(config_dir, documents)
}

#[derive(Deserialize)]
#[serde(tag = "op", rename_all = "camelCase")]
enum Request {
    /// The saved settings. If they're invalid, it's the defaults and the `problem`.
    Load,
    /// Checks the settings, too.
    Save { settings: Settings },
    /// See [`import_documents`].
    Import { documents: Documents },
    /// The checked settings as one YAML document.
    ToYaml { settings: Settings },
    /// Takes over the parts of the settings that `yaml` contains.
    Replace { settings: Settings, yaml: String },
    /// The public key of this device's hidden relay.
    RelayKey,
}

/// Answers a JSON [`Request`] with the requested value or an `error`.
pub fn respond(config_dir: &Path, request: &str) -> String {
    let response =
        answer(config_dir, request).unwrap_or_else(|e| json!({ "error": format!("{e:#}") }));
    response.to_string()
}

fn answer(config_dir: &Path, request: &str) -> Result<Value> {
    Ok(match serde_json::from_str(request)? {
        Request::Load => match Settings::read(&load_documents(config_dir)?) {
            Ok(settings) => json!({ "settings": settings }),
            Err(problem) => json!({
                "settings": Settings::read(&Documents::default())?,
                "problem": format!("{problem:#}"),
            }),
        },
        Request::Save { settings } => {
            save_documents(config_dir, &settings.write()?)?;
            json!({})
        }
        Request::Import { documents } => {
            import_documents(config_dir, &documents)?;
            json!({})
        }
        Request::ToYaml { settings } => json!({ "yaml": settings.write()?.yaml() }),
        Request::Replace { settings, yaml } => {
            json!({ "settings": settings.replaced_by(&yaml)? })
        }
        Request::RelayKey => {
            let state_dir = autachi_vpn::config::state_dir(config_dir);
            let key = autachi_vpn::hidden_relay::load_or_create_key(&state_dir)?;
            json!({ "relayKey": key.public().to_base64() })
        }
    })
}

impl Documents {
    /// One document with all settings. They have no keys in common.
    fn yaml(&self) -> String {
        format!("{}{}{}", self.endpoint, self.firewall, self.routes)
    }
}

impl Settings {
    fn read(documents: &Documents) -> Result<Self> {
        let config: VpnConfig = read_document(&documents.endpoint).context("Connections")?;
        let firewall: FirewallConfig = read_document(&documents.firewall).context("Firewall")?;
        let routes: RoutesConfig = read_document(&documents.routes).context("Routes")?;
        let rules = firewall.firewall.into_iter().map(|rule| FirewallRule {
            ports: rule.ports.0,
            networks: rule.networks.into(),
        });
        let entries = routes.routes.into_iter().map(|route| Route {
            router: route.router,
            ranges: route.ranges.0,
        });
        Ok(Self {
            firewall: rules.collect(),
            dns_servers: config.dns_upstreams,
            base_resolvers: config.base_resolver,
            mdns: config.mdns,
            mtu: config.mtu.to_string(),
            forwarded_port: config.forwarded_port.map(|port| PortForward {
                external: port.external.to_string(),
                internal: port.internal.to_string(),
            }),
            relay: config.relay.map(|relay| Relay {
                port: relay.port.to_string(),
                networks: relay.networks.into(),
            }),
            relay_proxy_port: config.relay_proxy.map(|proxy| proxy.port.to_string()),
            router_for: routes.routed_networks.into(),
            routes: entries.collect(),
        })
    }

    fn write(self) -> Result<Documents> {
        let endpoint = VpnConfig {
            mdns: self.mdns,
            mtu: number(&self.mtu, "largest packet size")?,
            forwarded_port: self.forwarded_port.map(PortForward::parse).transpose()?,
            dns_upstreams: without_blank(self.dns_servers),
            base_resolver: without_blank(self.base_resolvers),
            relay: self.relay.map(Relay::parse).transpose()?,
            relay_proxy: match self.relay_proxy_port {
                Some(port) => Some(RelayProxyYaml {
                    port: number(&port, "port for other apps")?,
                }),
                None => None,
            },
        };
        let rules = self.firewall.into_iter().map(FirewallRule::parse);
        let firewall = FirewallConfig {
            firewall: rules.collect::<Result<_>>().context("Firewall")?,
        };
        let entries = self.routes.into_iter().map(|route| RouteEntry {
            router: route.router.trim().into(),
            ranges: without_blank(route.ranges).into(),
        });
        let routes = RoutesConfig {
            routed_networks: self.router_for.parse()?,
            routes: entries.collect(),
        };
        let documents = Documents {
            endpoint: write_document(&endpoint)?,
            firewall: write_document(&firewall)?,
            routes: write_document(&routes)?,
        };
        documents.check()?;
        Ok(documents)
    }

    /// The settings with each document that `yaml` has a part of replaced.
    fn replaced_by(self, yaml: &str) -> Result<Self> {
        let mut endpoint: Mapping = yaml_serde::from_str(yaml)
            .ok()
            .context("The clipboard doesn't contain Autachi VPN settings")?;
        ensure!(!endpoint.is_empty(), "The clipboard contains no settings");
        let mut take = |keys: &[&str]| -> Mapping {
            let entries = keys.iter().filter_map(|key| endpoint.remove_entry(key));
            entries.collect()
        };
        let firewall = take(&["firewall"]);
        let routes = take(&["routed_networks", "routes"]);
        // Unfinished input in the other parts would only get in the way.
        let replaced = Documents {
            endpoint: write_document(&endpoint)?,
            firewall: write_document(&firewall)?,
            routes: write_document(&routes)?,
        };
        let warnings = replaced.check()?;
        ensure!(warnings.is_empty(), "{}", warnings.join("\n"));
        let mut new = Self::read(&replaced)?;
        if firewall.is_empty() {
            new.firewall = self.firewall;
        }
        if routes.is_empty() {
            new.router_for = self.router_for;
            new.routes = self.routes;
        }
        if endpoint.is_empty() {
            return Ok(Self {
                firewall: new.firewall,
                router_for: new.router_for,
                routes: new.routes,
                ..self
            });
        }
        Ok(new)
    }
}

impl Documents {
    /// Whether the VPN could start with them. Returns the ignored parts.
    fn check(&self) -> Result<Vec<String>> {
        let Parsed { mut warnings, .. } = parse_endpoint_config(&self.endpoint)?;
        warnings.extend(parse_firewall_config(&self.firewall)?.warnings);
        warnings.extend(parse_routes_config(&self.routes)?.warnings);
        Ok(warnings)
    }
}

impl FirewallRule {
    fn parse(self) -> Result<FirewallEntry> {
        let networks = self.networks.parse()?;
        ensure!(
            !networks.0.is_empty(),
            "choose at least one network for each rule"
        );
        Ok(FirewallEntry {
            ports: without_blank(self.ports).into(),
            networks,
        })
    }
}

impl From<NetworkSelectionSpec> for Networks {
    fn from(NetworkSelectionSpec(selection): NetworkSelectionSpec) -> Self {
        match selection {
            NetworkSelection::All => Self {
                all: true,
                names: Vec::new(),
            },
            NetworkSelection::Selectors(names) => Self {
                all: false,
                names: names.iter().map(ToString::to_string).collect(),
            },
        }
    }
}

impl Networks {
    fn parse(&self) -> Result<NetworkSelectionSpec> {
        if self.all {
            return Ok(NetworkSelectionSpec(NetworkSelection::All));
        }
        let names = self.names.iter().map(|name| NetworkSelector::parse(name));
        let names = names.collect::<Result<_, _>>()?;
        Ok(NetworkSelectionSpec(NetworkSelection::Selectors(names)))
    }
}

impl PortForward {
    fn parse(self) -> Result<ForwardedPort> {
        let spec = format!("{}:{}", self.internal, self.external);
        ForwardedPort::parse(&spec).map_err(anyhow::Error::msg)
    }
}

impl Relay {
    fn parse(self) -> Result<RelayServerYaml> {
        let networks = self.networks.parse()?;
        ensure!(
            !networks.0.is_empty(),
            "choose at least one network for the hidden relay"
        );
        Ok(RelayServerYaml {
            port: number(&self.port, "port of the hidden relay")?,
            networks,
        })
    }
}

fn number(text: &str, name: &str) -> Result<u16> {
    text.trim()
        .parse()
        .with_context(|| format!("the {name} must be a number up to 65535"))
}

fn without_blank(values: Vec<String>) -> Vec<String> {
    let values = values.iter().map(|value| value.trim());
    values
        .filter(|value| !value.is_empty())
        .map(String::from)
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn documents(endpoint: &str, firewall: &str, routes: &str) -> Documents {
        Documents {
            endpoint: endpoint.into(),
            firewall: firewall.into(),
            routes: routes.into(),
        }
    }

    fn full() -> Settings {
        let endpoint = "mdns: false\nmtu: 1300\nforwarded_port: 4242:4243\n\
                        dns_upstreams: [tls://1.1.1.1]\nrelay:\n  port: 7341\n  networks: [a.b]\n\
                        relay_proxy:\n  port: 7342\n";
        let firewall = "firewall:\n- ports: all\n  networks: [a.b]\n\
                        - ports: [80, 443/tcp]\n  networks: all\n";
        let routes = "routed_networks: [a.b]\n\
                      routes:\n- router: gateway.a.b\n  ranges: 2001:db8::/32\n";
        Settings::read(&documents(endpoint, firewall, routes)).unwrap()
    }

    #[test]
    fn settings_survive_saving() {
        let default = Settings::read(&Documents::default()).unwrap();
        for (name, settings) in [("default", default), ("full", full())] {
            let documents = settings.clone().write().unwrap();
            assert_eq!(Settings::read(&documents).unwrap(), settings, "{name}");
            // What the apps copy to the clipboard.
            let pasted = full().replaced_by(&documents.yaml()).unwrap();
            assert_eq!(pasted, settings, "{name} copied");
        }
    }

    #[test]
    fn pasting_replaces_only_what_the_yaml_contains() {
        let default = Settings::read(&Documents::default()).unwrap();
        let cases = [
            (
                "mdns: true",
                Some(Settings {
                    firewall: full().firewall,
                    router_for: full().router_for,
                    routes: full().routes,
                    ..default.clone()
                }),
            ),
            (
                "firewall: []",
                Some(Settings {
                    firewall: Vec::new(),
                    ..full()
                }),
            ),
            (
                "routes: []",
                Some(Settings {
                    router_for: default.router_for,
                    routes: Vec::new(),
                    ..full()
                }),
            ),
            ("", None),
            ("eyJhbGciOiJFZERTQSJ9", None),
            ("domain: a.b", None),
            ("mtu: big", None),
            ("firewall:\n- ports: 80\n  networks: all\n  port: 90", None),
        ];
        for (yaml, expected) in cases {
            assert_eq!(full().replaced_by(yaml).ok(), expected, "{yaml:?}");
        }
    }

    #[test]
    fn incomplete_settings_are_refused() {
        type Change = fn(&mut Settings);
        let cases: [(&str, Change); 5] = [
            ("packet size", |settings| settings.mtu.clear()),
            ("network", |settings| {
                settings.firewall[0].networks.names.clear();
            }),
            ("Invalid port", |settings| {
                settings.firewall[1].ports.push("90000".into());
            }),
            ("dns_upstreams", |settings| {
                settings.dns_servers.push("ftp://a".into());
            }),
            ("no ranges", |settings| {
                settings.routes[0].ranges = vec![" ".into()];
            }),
        ];
        for (expected, change) in cases {
            let mut settings = full();
            change(&mut settings);
            let error = format!("{:#}", settings.write().unwrap_err());
            assert!(error.contains(expected), "{expected}: {error}");
        }
    }
}
