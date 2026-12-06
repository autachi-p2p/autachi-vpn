//! Unified editable network YAML: network name, policy, seeds, DNS and members.

use super::entries::{DnsRecord, EntriesJws};
use super::grant::{EndpointEntry, MAX_SEEDS, SigningGrant, normalize_network_name};
use super::members::{MAX_MEMBERS, MembersJws};
use super::store::ZoneState;
use anyhow::{Context, Result, bail};
use iroh::SecretKey;
use std::collections::BTreeSet;
use time::OffsetDateTime;

/// The editable source for one root-signed network.
///
/// Field order is the exported YAML key order: domain, open, seeds, dns,
/// members.
#[derive(Clone, Debug, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct NetworkConfig {
    pub domain: String,
    #[serde(default)]
    pub open: bool,
    #[serde(default)]
    pub seeds: Vec<EndpointEntry>,
    #[serde(default)]
    pub dns: Vec<DnsRecord>,
    #[serde(default)]
    pub members: Vec<EndpointEntry>,
}

impl NetworkConfig {
    pub fn from_yaml(yaml: &str) -> Result<Self> {
        let config: Self = yaml_serde::from_str(yaml).context("failed to parse network YAML")?;
        let domain = normalize_network_name(&config.domain)?;
        let seeds = super::grant::normalize_entries(config.seeds, "seed", MAX_SEEDS)?;
        if seeds.is_empty() {
            bail!("network YAML must list at least one seed");
        }
        let members = super::grant::normalize_entries(config.members, "member", MAX_MEMBERS)?;
        Ok(Self {
            domain,
            seeds,
            members,
            ..config
        })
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
        Ok(Self {
            domain: state.root.scope.name.clone(),
            open: state.is_open(),
            seeds,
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
            super::grant::normalize_entries(self.seeds.clone(), "seed", MAX_SEEDS)?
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
        signing_key: &SecretKey,
        version: OffsetDateTime,
    ) -> Result<(EntriesJws, MembersJws)> {
        self.verify(signing)?;
        let root = &signing.root;
        let entries =
            EntriesJws::sign_records(self.dns.clone(), version, root, signing, signing_key)?;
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
            dns: vec![],
            members: vec![],
        };
        let yaml = config.to_yaml().unwrap();
        let position = |key: &str| yaml.find(key).unwrap();
        assert!(position("domain:") < position("open:"));
        assert!(position("open:") < position("seeds:"));
        assert!(position("seeds:") < position("dns:"));
        assert!(position("dns:") < position("members:"));
        assert!(yaml.contains("dns: []"));
        assert!(yaml.contains("members: []"));
    }

    #[test]
    fn missing_domain_is_rejected() {
        assert!(NetworkConfig::from_yaml("open: false\nseeds: []\n").is_err());
    }

    #[test]
    fn seed_order_does_not_matter_and_signs_snapshots() {
        let root_key = SecretKey::from_bytes(&[5u8; 32]);
        let signing_key = SecretKey::from_bytes(&[6u8; 32]);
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
            dns: vec![DnsRecord {
                name: "server.example.peerlan".into(),
                rtype: RecordType::Aaaa,
                ttl: 3600,
                value: seed(9).endpoint,
                preference: None,
                priority: None,
                weight: None,
                port: None,
                values: vec![],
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
        let root_key = SecretKey::from_bytes(&[31u8; 32]);
        let signing_key = SecretKey::from_bytes(&[32u8; 32]);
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
            value: seed(34).endpoint,
            preference: None,
            priority: None,
            weight: None,
            port: None,
            values: vec![],
        };
        let config = NetworkConfig {
            domain: "example.peerlan@10-dev".into(),
            open: false,
            seeds: vec![seed(33)],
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
        let root_key = SecretKey::from_bytes(&[21u8; 32]);
        let signing_key = SecretKey::from_bytes(&[22u8; 32]);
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
            dns: vec![],
            members: vec![],
        };
        let error = config.verify(&signing).unwrap_err();
        assert!(error.to_string().contains("description"));
    }

    #[test]
    fn seeds_must_match_the_signing_grant() {
        let root_key = SecretKey::from_bytes(&[1u8; 32]);
        let signing_key = SecretKey::from_bytes(&[2u8; 32]);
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
