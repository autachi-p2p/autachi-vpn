//! Unified editable network YAML: network name, policy, seeds, relays, servers
//! and clients.

use super::GrantSecretKey;
use super::clients::ClientsJws;
use super::grant::{
    EndpointEntry, GrantPolicy, SigningGrant, normalize_entries, normalize_network_name,
};
use super::relays::{NetworkRelaySet, NetworkRelays};
use super::servers::{DnsRecord, ServersJws};
use super::store::ZoneState;
use anyhow::{Context, Result, bail};
use std::collections::BTreeSet;
use time::OffsetDateTime;

/// The editable source for one root-signed network.
///
/// Field order is the exported YAML key order: domain, open, seeds, n0,
/// relay_sets, servers, clients.  `n0` is required (see [`NetworkRelays`]).
///
/// The descriptions of servers are signed as entries of the clients list: only
/// seeds and servers get that list, and a server in it has the same access.
#[derive(Clone, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct NetworkConfig {
    pub domain: String,
    #[serde(default)]
    pub open: bool,
    #[serde(default)]
    pub seeds: Vec<EndpointEntry>,
    pub n0: bool,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub relay_sets: Vec<NetworkRelaySet>,
    #[serde(default)]
    pub servers: Vec<DnsRecord>,
    #[serde(default)]
    pub clients: Vec<EndpointEntry>,
}

impl NetworkConfig {
    pub fn from_yaml(yaml: &str) -> Result<Self> {
        let config: Self = yaml_serde::from_str(yaml).context("failed to parse network YAML")?;
        let domain = normalize_network_name(&config.domain)?;
        let clients = with_described_servers(&config.servers, config.clients)?;
        let (servers, clients) = describe_servers(config.servers, clients);
        let policy = GrantPolicy {
            seeds: config.seeds,
            open: config.open,
            relays: NetworkRelays {
                n0: config.n0,
                relay_sets: config.relay_sets,
            },
        }
        .normalize()?;
        Ok(Self {
            domain,
            open: policy.open,
            seeds: policy.seeds,
            n0: policy.relays.n0,
            relay_sets: policy.relays.relay_sets,
            servers,
            clients,
        })
    }

    /// The part that goes into the root-signed signing grant.
    pub fn policy(&self) -> GrantPolicy {
        GrantPolicy {
            seeds: self.seeds.clone(),
            open: self.open,
            relays: NetworkRelays {
                n0: self.n0,
                relay_sets: self.relay_sets.clone(),
            },
        }
    }

    pub fn to_yaml(&self) -> Result<String> {
        yaml_serde::to_string(self).context("failed to serialize network YAML")
    }

    /// The editable config for a full-state zone.
    pub fn from_zone_state(state: &ZoneState) -> Result<Self> {
        let mut clients = state
            .clients
            .as_ref()
            .context("network export requires the clients list")?
            .payload
            .clients
            .clone();
        let servers;
        (servers, clients) = describe_servers(state.servers.payload.records.clone(), clients);
        clients.sort_by(|a, b| {
            a.description
                .cmp(&b.description)
                .then_with(|| a.endpoint.cmp(&b.endpoint))
        });
        let GrantPolicy {
            mut seeds,
            open,
            relays,
        } = state.servers.signing.policy.clone();
        seeds.sort_by(|a, b| {
            a.description
                .cmp(&b.description)
                .then_with(|| a.endpoint.cmp(&b.endpoint))
        });
        Ok(Self {
            domain: state.root.scope.name.clone(),
            open,
            seeds,
            n0: relays.n0,
            relay_sets: relays.relay_sets,
            servers,
            clients,
        })
    }

    /// Verifies the editable config against the signing grant.
    pub fn verify(&self, signing: &SigningGrant) -> Result<()> {
        if signing.root.scope.name != self.domain {
            bail!(
                "network YAML name {} does not match signing grant name {}",
                self.domain,
                signing.root.scope.name
            );
        }
        let policy = self.policy().normalize()?;
        let seeds = |policy: &GrantPolicy| -> BTreeSet<_> {
            policy
                .seeds
                .iter()
                .map(|seed| (seed.endpoint.clone(), seed.description.clone()))
                .collect()
        };
        let differs = if policy.open != signing.policy.open {
            "open flag"
        } else if policy.relays != signing.policy.relays {
            "relays (n0 and relay_sets)"
        } else if seeds(&policy) != seeds(&signing.policy) {
            "seeds (endpoint and description)"
        } else {
            return Ok(());
        };
        bail!(
            "network YAML and signing grant have different {differs}; to change them, create a \
             new signing grant with the root key: `autachi-vpn network key generate signing \
             <network.yaml>`"
        )
    }

    /// Verifies the editable config against the signing grant and signs the
    /// servers and clients snapshots.
    pub fn sign(
        &self,
        signing: &SigningGrant,
        signing_key: &GrantSecretKey,
        version: OffsetDateTime,
    ) -> Result<(ServersJws, ClientsJws)> {
        self.verify(signing)?;
        let root = &signing.root;
        let clients = with_described_servers(&self.servers, self.clients.clone())?;
        let mut servers = self.servers.clone();
        for record in &mut servers {
            record.description = None;
        }
        let servers = ServersJws::sign_records(servers, version, root, signing, signing_key)?;
        let clients = ClientsJws::sign_entries(clients, version, signing, signing_key)?;
        Ok((servers, clients))
    }
}

/// Adds the servers that have a description to `clients`.
fn with_described_servers(
    servers: &[DnsRecord],
    clients: Vec<EndpointEntry>,
) -> Result<Vec<EndpointEntry>> {
    let mut entries = normalize_entries(clients, "client")?;
    for record in servers {
        let Some(description) = &record.description else {
            continue;
        };
        let endpoint = record.only_endpoint().with_context(|| {
            format!(
                "only a record with exactly one EndpointID can have a description: {}",
                record.name.0.join(", ")
            )
        })?;
        let entry = normalize_entries(vec![EndpointEntry::new(endpoint, description)], "server")?;
        for entry in entry {
            match entries
                .iter()
                .find(|other| other.endpoint == entry.endpoint)
            {
                Some(other) if other.description != entry.description => bail!(
                    "{} has two descriptions: {} and {}",
                    entry.endpoint,
                    other.description,
                    entry.description
                ),
                Some(_) => {}
                None => entries.push(entry),
            }
        }
    }
    Ok(entries)
}

/// The opposite of [`with_described_servers`]: moves the description of each
/// server from `clients` to its first own record.
fn describe_servers(
    mut servers: Vec<DnsRecord>,
    mut clients: Vec<EndpointEntry>,
) -> (Vec<DnsRecord>, Vec<EndpointEntry>) {
    for record in &mut servers {
        record.description = None;
        let Some(endpoint) = record.only_endpoint().map(|endpoint| endpoint.to_z32()) else {
            continue;
        };
        if let Some(index) = clients
            .iter()
            .position(|client| client.endpoint == endpoint)
        {
            record.description = Some(clients.remove(index).description);
        }
    }
    (servers, clients)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::networks::{RecordType, RootGrant};
    use iroh::SecretKey;

    fn seed(byte: u8) -> EndpointEntry {
        EndpointEntry::new(SecretKey::from_bytes(&[byte; 32]).public(), "seed")
    }

    #[test]
    fn yaml_exports_keys_in_order() {
        let config = NetworkConfig {
            domain: "example.vpn".into(),
            open: false,
            seeds: vec![seed(1)],
            n0: true,
            relay_sets: vec![],
            servers: vec![],
            clients: vec![],
        };
        let yaml = config.to_yaml().unwrap();
        let position = |key: &str| yaml.find(key).unwrap();
        assert!(position("domain:") < position("open:"));
        assert!(position("open:") < position("seeds:"));
        assert!(position("seeds:") < position("n0:"));
        assert!(position("n0:") < position("servers:"));
        assert!(position("servers:") < position("clients:"));
        assert!(yaml.contains("servers: []"));
        assert!(yaml.contains("clients: []"));
    }

    #[test]
    fn missing_domain_is_rejected() {
        assert!(NetworkConfig::from_yaml("open: false\nseeds: []\nn0: true\n").is_err());
    }

    #[test]
    fn unreachable_networks_are_rejected() {
        let id = seed(1).endpoint;
        let yaml = |relays: &str| {
            format!("domain: example.vpn\nseeds:\n  - endpoint: {id}\n    description: s\n{relays}")
        };
        let cases = [
            // (relay keys, expected error substring or None)
            ("", Some("missing field `n0`")),
            ("n0: false\n", Some("unreachable")),
            ("n0: true\n", None),
            (
                "n0: false\nrelay_sets:\n  - relays:\n      - url: https://r.example.com\n",
                None,
            ),
        ];
        for (relays, expected) in cases {
            let result = NetworkConfig::from_yaml(&yaml(relays));
            match expected {
                None => assert!(result.is_ok(), "{relays}: {result:?}"),
                Some(error) => {
                    let message = format!("{:#}", result.expect_err(relays));
                    assert!(message.contains(error), "{relays}: {message}");
                }
            }
        }
    }

    #[test]
    fn seed_order_does_not_matter_and_signs_snapshots() {
        let root_key = GrantSecretKey::generate();
        let signing_key = GrantSecretKey::generate();
        let root = RootGrant::generate("example.vpn", None, None, &root_key).unwrap();
        let a = seed(7);
        let b = seed(8);
        let signing = SigningGrant::sign(
            &root,
            &root_key,
            &signing_key,
            &GrantPolicy::new(&[a.clone(), b.clone()], false, NetworkRelays::N0),
            OffsetDateTime::now_utc(),
            None,
            None,
        )
        .unwrap();
        let config = NetworkConfig {
            domain: "example.vpn".into(),
            open: false,
            seeds: vec![b, a],
            n0: true,
            relay_sets: vec![],
            servers: vec![DnsRecord {
                description: None,
                name: "server.example.vpn".into(),
                rtype: RecordType::Aaaa,
                ttl: 3600,
                value: seed(9).endpoint.into(),
                preference: None,
                priority: None,
                weight: None,
                port: None,
            }],
            clients: vec![seed(10)],
        };
        let (servers, clients) = config
            .sign(&signing, &signing_key, OffsetDateTime::now_utc())
            .unwrap();
        assert_eq!(servers.payload.records.len(), 1);
        assert_eq!(clients.payload.clients.len(), 1);
    }

    #[test]
    fn descriptions_of_servers_are_signed_with_the_clients() {
        let ids = [1, 2, 3].map(|byte| seed(byte).endpoint);
        let [nas, web, phone] = &ids;
        let yaml = |servers: &str| {
            format!(
                "domain: example.vpn\nn0: true\nseeds:\n- {{endpoint: {phone}, description: s}}\n\
                 clients:\n- {{endpoint: {phone}, description: Phone}}\nservers:\n{servers}"
            )
        };
        let servers = format!(
            "- {{name: nas.example.vpn, value: {nas}}}\n\
             - {{name: files.example.vpn, value: {nas}, description: The NAS}}\n\
             - {{name: web.example.vpn, value: {web}}}\n"
        );
        let config = NetworkConfig::from_yaml(&yaml(&servers)).unwrap();
        // The first record of a server has it.
        let descriptions = config.servers.iter().map(|r| r.description.as_deref());
        let expected = [Some("The NAS"), None, None];
        assert_eq!(descriptions.collect::<Vec<_>>(), expected);
        assert_eq!(config.clients.len(), 1);
        let again = NetworkConfig::from_yaml(&config.to_yaml().unwrap()).unwrap();
        assert_eq!(again, config);

        let (root_key, key) = (GrantSecretKey::generate(), GrantSecretKey::generate());
        let root = RootGrant::generate("example.vpn", None, None, &root_key).unwrap();
        let now = OffsetDateTime::now_utc();
        let policy = config.policy();
        let signing = SigningGrant::sign(&root, &root_key, &key, &policy, now, None, None).unwrap();
        let (servers, clients) = config.sign(&signing, &key, now).unwrap();
        // Clients get the servers, but not the descriptions.
        assert!(!servers.to_yaml().unwrap().contains("The NAS"));
        let mut signed: Vec<_> = clients
            .payload
            .clients
            .iter()
            .map(|c| &c.description)
            .collect();
        signed.sort();
        assert_eq!(signed, ["Phone", "The NAS"]);
        let (records, clients) = describe_servers(servers.payload.records, clients.payload.clients);
        assert_eq!(clients, config.clients);
        assert_eq!(records[0].description.as_deref(), Some("The NAS"));

        // (servers, expected error)
        let cases = [
            (
                format!("- {{name: a.example.vpn, value: [{nas}, {web}], description: A}}\n"),
                "exactly one EndpointID",
            ),
            (
                "- {name: a.example.vpn, value: '2001:db8::1', description: A}\n".into(),
                "exactly one EndpointID",
            ),
            (
                format!("- {{name: a.example.vpn, value: {nas}, description: ' '}}\n"),
                "must not be empty",
            ),
            (
                format!("- {{name: a.example.vpn, value: {phone}, description: A}}\n"),
                "two descriptions",
            ),
        ];
        for (servers, expected) in cases {
            let error = NetworkConfig::from_yaml(&yaml(&servers)).unwrap_err();
            assert!(
                format!("{error:#}").contains(expected),
                "{expected}: {error:#}"
            );
        }
    }

    #[test]
    fn identifiers_are_not_part_of_dns_names() {
        let root_key = GrantSecretKey::generate();
        let signing_key = GrantSecretKey::generate();
        let root = RootGrant::generate("example.vpn@10-dev", None, None, &root_key).unwrap();
        let signing = SigningGrant::sign(
            &root,
            &root_key,
            &signing_key,
            &GrantPolicy::new(&[seed(33)], false, NetworkRelays::N0),
            OffsetDateTime::now_utc(),
            None,
            None,
        )
        .unwrap();
        let record = |name: &str| DnsRecord {
            description: None,
            name: name.into(),
            rtype: RecordType::Aaaa,
            ttl: 3600,
            value: seed(34).endpoint.into(),
            preference: None,
            priority: None,
            weight: None,
            port: None,
        };
        let config = NetworkConfig {
            domain: "example.vpn@10-dev".into(),
            open: false,
            seeds: vec![seed(33)],
            n0: true,
            relay_sets: vec![],
            servers: vec![record("server.example.vpn")],
            clients: vec![],
        };
        assert!(
            config
                .sign(&signing, &signing_key, OffsetDateTime::now_utc())
                .is_ok()
        );

        let config = NetworkConfig {
            servers: vec![record("server.example.vpn@10-dev")],
            ..config
        };
        assert!(
            config
                .sign(&signing, &signing_key, OffsetDateTime::now_utc())
                .is_err(),
            "network identifiers must not appear in DNS owner names"
        );
    }

    #[test]
    fn the_signing_key_cannot_change_the_policy() {
        let root_key = GrantSecretKey::generate();
        let signing_key = GrantSecretKey::generate();
        let root = RootGrant::generate("example.vpn", None, None, &root_key).unwrap();
        let config = NetworkConfig {
            domain: "example.vpn".into(),
            open: false,
            seeds: vec![seed(3)],
            n0: true,
            relay_sets: vec![],
            servers: vec![],
            clients: vec![],
        };
        let now = OffsetDateTime::now_utc();
        let signing = SigningGrant::sign(
            &root,
            &root_key,
            &signing_key,
            &config.policy(),
            now,
            None,
            None,
        )
        .unwrap();
        let sign = |config: &NetworkConfig| config.sign(&signing, &signing_key, now);
        let (servers, _) = sign(&config).unwrap();
        assert_eq!(servers.signing.policy, config.policy());

        let relay_sets = "- relays:\n    - url: https://r.example.com\n";
        let described = EndpointEntry {
            description: "other".into(),
            ..seed(3)
        };
        // (changed config, expected error)
        let cases = [
            (
                NetworkConfig {
                    open: true,
                    ..config.clone()
                },
                "different open flag",
            ),
            (
                NetworkConfig {
                    relay_sets: yaml_serde::from_str(relay_sets).unwrap(),
                    ..config.clone()
                },
                "different relays",
            ),
            (
                NetworkConfig {
                    seeds: vec![seed(4)],
                    ..config.clone()
                },
                "different seeds",
            ),
            (
                NetworkConfig {
                    seeds: vec![described],
                    ..config.clone()
                },
                "different seeds",
            ),
        ];
        for (config, expected) in cases {
            let error = sign(&config).unwrap_err().to_string();
            assert!(error.contains(expected), "{expected}: {error}");
        }
    }
}
