//! Unified editable network YAML: network name, policy, seeds, relays, servers
//! and clients.

use super::GrantSecretKey;
use super::clients::ClientsJws;
use super::grant::{EndpointEntry, GrantPolicy, SigningGrant, normalize_network_name};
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
        let clients = super::grant::normalize_entries(config.clients, "client")?;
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
            servers: config.servers,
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
            servers: state.servers.payload.records.clone(),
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
             new signing grant with the root key: `peerlan network key generate signing \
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
        let servers =
            ServersJws::sign_records(self.servers.clone(), version, root, signing, signing_key)?;
        let clients =
            ClientsJws::sign_entries(self.clients.clone(), version, signing, signing_key)?;
        Ok((servers, clients))
    }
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
            domain: "example.peerlan".into(),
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
            format!(
                "domain: example.peerlan\nseeds:\n  - endpoint: {id}\n    description: s\n{relays}"
            )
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
        let root = RootGrant::generate("example.peerlan", None, None, &root_key).unwrap();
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
            domain: "example.peerlan".into(),
            open: false,
            seeds: vec![b, a],
            n0: true,
            relay_sets: vec![],
            servers: vec![DnsRecord {
                name: "server.example.peerlan".into(),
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
    fn identifiers_are_not_part_of_dns_names() {
        let root_key = GrantSecretKey::generate();
        let signing_key = GrantSecretKey::generate();
        let root = RootGrant::generate("example.peerlan@10-dev", None, None, &root_key).unwrap();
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
            domain: "example.peerlan@10-dev".into(),
            open: false,
            seeds: vec![seed(33)],
            n0: true,
            relay_sets: vec![],
            servers: vec![record("server.example.peerlan")],
            clients: vec![],
        };
        assert!(
            config
                .sign(&signing, &signing_key, OffsetDateTime::now_utc())
                .is_ok()
        );

        let config = NetworkConfig {
            servers: vec![record("server.example.peerlan@10-dev")],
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
        let root = RootGrant::generate("example.peerlan", None, None, &root_key).unwrap();
        let config = NetworkConfig {
            domain: "example.peerlan".into(),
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
