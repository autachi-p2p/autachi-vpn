//! Unified editable network YAML: network name, policy, seeds, relays, DNS
//! and members.

use super::GrantSecretKey;
use super::entries::{DnsRecord, EntriesJws};
use super::grant::{EndpointEntry, SigningGrant, normalize_network_name};
use super::members::MembersJws;
use super::relays::{NetworkRelaySet, NetworkRelays};
use super::store::ZoneState;
use anyhow::{Context, Result, bail};
use std::collections::BTreeSet;
use time::OffsetDateTime;

/// The editable source for one root-signed network.
///
/// Field order is the exported YAML key order: domain, open, seeds, n0,
/// relay_sets, dns, members.  `n0` is required (see [`NetworkRelays`]).
#[derive(Clone, Debug, serde::Serialize, serde::Deserialize)]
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
    pub dns: Vec<DnsRecord>,
    #[serde(default)]
    pub members: Vec<EndpointEntry>,
}

impl NetworkConfig {
    pub fn from_yaml(yaml: &str) -> Result<Self> {
        let config: Self = yaml_serde::from_str(yaml).context("failed to parse network YAML")?;
        let domain = normalize_network_name(&config.domain)?;
        let seeds = super::grant::normalize_entries(config.seeds, "seed")?;
        if seeds.is_empty() {
            bail!("network YAML must list at least one seed");
        }
        let members = super::grant::normalize_entries(config.members, "member")?;
        let relays = NetworkRelays {
            n0: config.n0,
            relay_sets: config.relay_sets,
        }
        .normalize()?;
        Ok(Self {
            domain,
            seeds,
            n0: relays.n0,
            relay_sets: relays.relay_sets,
            members,
            ..config
        })
    }

    /// The network's relays.
    pub fn relays(&self) -> NetworkRelays {
        NetworkRelays {
            n0: self.n0,
            relay_sets: self.relay_sets.clone(),
        }
    }

    pub fn to_yaml(&self) -> Result<String> {
        yaml_serde::to_string(self).context("failed to serialize network YAML")
    }

    /// The editable config for a full-state zone.
    pub fn from_zone_state(state: &ZoneState) -> Result<Self> {
        let mut members = state
            .members
            .as_ref()
            .context("network export requires full members state")?
            .payload
            .members
            .clone();
        members.sort_by(|a, b| {
            a.description
                .cmp(&b.description)
                .then_with(|| a.endpoint.cmp(&b.endpoint))
        });
        let mut seeds = state.entries.signing.payload.seeds.clone();
        seeds.sort_by(|a, b| {
            a.description
                .cmp(&b.description)
                .then_with(|| a.endpoint.cmp(&b.endpoint))
        });
        let relays = state.entries.payload.relays.clone();
        Ok(Self {
            domain: state.root.scope.name.clone(),
            open: state.is_open(),
            seeds,
            n0: relays.n0,
            relay_sets: relays.relay_sets,
            dns: state.entries.payload.records.clone(),
            members,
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
        if signing.open != self.open {
            bail!("network YAML open flag does not match the signing grant");
        }
        let config_seeds: BTreeSet<_> =
            super::grant::normalize_entries(self.seeds.clone(), "seed")?
                .into_iter()
                .map(|seed| (seed.endpoint, seed.description))
                .collect();
        let grant_seeds: BTreeSet<_> = signing
            .payload
            .seeds
            .iter()
            .map(|seed| (seed.endpoint.clone(), seed.description.clone()))
            .collect();
        if config_seeds != grant_seeds {
            bail!("network YAML seeds (endpoint and description) do not match the signing grant");
        }
        Ok(())
    }

    /// Verifies the editable config against the signing grant and signs the
    /// DNS and members snapshots.
    pub fn sign(
        &self,
        signing: &SigningGrant,
        signing_key: &GrantSecretKey,
        version: OffsetDateTime,
    ) -> Result<(EntriesJws, MembersJws)> {
        self.verify(signing)?;
        let root = &signing.root;
        let entries = EntriesJws::sign_records(
            self.dns.clone(),
            self.relays(),
            version,
            root,
            signing,
            signing_key,
        )?;
        let members =
            MembersJws::sign_entries(self.members.clone(), version, signing, signing_key)?;
        Ok((entries, members))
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
            dns: vec![],
            members: vec![],
        };
        let yaml = config.to_yaml().unwrap();
        let position = |key: &str| yaml.find(key).unwrap();
        assert!(position("domain:") < position("open:"));
        assert!(position("open:") < position("seeds:"));
        assert!(position("seeds:") < position("n0:"));
        assert!(position("n0:") < position("dns:"));
        assert!(position("dns:") < position("members:"));
        assert!(yaml.contains("dns: []"));
        assert!(yaml.contains("members: []"));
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
            &[a.clone(), b.clone()],
            false,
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
            dns: vec![DnsRecord {
                name: "server.example.peerlan".into(),
                rtype: RecordType::Aaaa,
                ttl: 3600,
                value: seed(9).endpoint.into(),
                preference: None,
                priority: None,
                weight: None,
                port: None,
            }],
            members: vec![seed(10)],
        };
        let (entries, members) = config
            .sign(&signing, &signing_key, OffsetDateTime::now_utc())
            .unwrap();
        assert_eq!(entries.payload.records.len(), 1);
        assert_eq!(members.payload.members.len(), 1);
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
            &[seed(33)],
            false,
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
            dns: vec![record("server.example.peerlan")],
            members: vec![],
        };
        assert!(
            config
                .sign(&signing, &signing_key, OffsetDateTime::now_utc())
                .is_ok()
        );

        let config = NetworkConfig {
            dns: vec![record("server.example.peerlan@10-dev")],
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
    fn seed_descriptions_must_match_the_signing_grant() {
        let root_key = GrantSecretKey::generate();
        let signing_key = GrantSecretKey::generate();
        let root = RootGrant::generate("example.peerlan", None, None, &root_key).unwrap();
        let granted_seed = EndpointEntry {
            endpoint: seed(23).endpoint,
            description: "Original description".into(),
        };
        let signing = SigningGrant::sign(
            &root,
            &root_key,
            &signing_key,
            std::slice::from_ref(&granted_seed),
            false,
            OffsetDateTime::now_utc(),
            None,
            None,
        )
        .unwrap();
        let config = NetworkConfig {
            domain: "example.peerlan".into(),
            open: false,
            seeds: vec![EndpointEntry {
                endpoint: granted_seed.endpoint,
                description: "Changed description".into(),
            }],
            n0: true,
            relay_sets: vec![],
            dns: vec![],
            members: vec![],
        };
        let error = config.verify(&signing).unwrap_err();
        assert!(error.to_string().contains("description"));
    }

    #[test]
    fn seeds_must_match_the_signing_grant() {
        let root_key = GrantSecretKey::generate();
        let signing_key = GrantSecretKey::generate();
        let root = RootGrant::generate("example.peerlan", None, None, &root_key).unwrap();
        let granted_seed = seed(3);
        let config_seed = seed(4);
        let signing = SigningGrant::sign(
            &root,
            &root_key,
            &signing_key,
            &[granted_seed],
            false,
            OffsetDateTime::now_utc(),
            None,
            None,
        )
        .unwrap();
        let config = NetworkConfig {
            domain: "example.peerlan".into(),
            open: false,
            seeds: vec![config_seed],
            n0: true,
            relay_sets: vec![],
            dns: vec![],
            members: vec![],
        };
        let error = config
            .sign(&signing, &signing_key, OffsetDateTime::now_utc())
            .unwrap_err();
        assert!(
            error
                .to_string()
                .contains("seeds (endpoint and description) do not match")
        );
    }
}
