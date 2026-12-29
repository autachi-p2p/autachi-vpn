//! Signed clients snapshots for root-signed networks.

use super::GrantSecretKey;
use super::grant::{EndpointEntry, SigningGrant, format_time, normalize_entries};
use super::snapshot::{SignedSnapshot, SnapshotPayload};
use anyhow::{Context, Result, bail};
use iroh::EndpointId;
use serde::{Deserialize, Serialize};
use time::OffsetDateTime;

pub const CLIENTS_FORMAT: u32 = 1;

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ClientsPayload {
    pub format: u32,
    pub version: String,
    pub signing: String,
    /// Called `members` in the signed format.
    #[serde(rename = "members")]
    pub clients: Vec<EndpointEntry>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ClientsInput {
    #[serde(default)]
    pub format: Option<u32>,
    #[serde(default)]
    pub version: Option<String>,
    pub clients: Vec<EndpointEntry>,
}

/// A signed clients snapshot with its verified signing chain.
pub type ClientsJws = SignedSnapshot<ClientsPayload>;

impl SnapshotPayload for ClientsPayload {
    /// The signed format calls this snapshot `members`.
    const TYP: &'static str = "peerlan-network-members+jws";
    const FORMAT: u32 = CLIENTS_FORMAT;
    const NAME: &'static str = "clients";

    fn format(&self) -> u32 {
        self.format
    }

    fn version(&self) -> &str {
        &self.version
    }

    fn signing(&self) -> &str {
        &self.signing
    }

    fn normalize(self, _signing: &SigningGrant) -> Result<Self> {
        let clients = normalize_clients(self.clients)?;
        Ok(Self { clients, ..self })
    }
}

impl ClientsJws {
    pub fn sign(
        clients_yaml: &str,
        version: OffsetDateTime,
        signing: &SigningGrant,
        signing_key: &GrantSecretKey,
    ) -> Result<Self> {
        let input: ClientsInput =
            yaml_serde::from_str(clients_yaml).context("failed to parse clients YAML")?;
        if let Some(format) = input.format
            && format != CLIENTS_FORMAT
        {
            bail!("unsupported clients format {format}");
        }
        Self::sign_entries(input.clients, version, signing, signing_key)
    }

    pub fn sign_entries(
        clients: Vec<EndpointEntry>,
        version: OffsetDateTime,
        signing: &SigningGrant,
        signing_key: &GrantSecretKey,
    ) -> Result<Self> {
        let payload = ClientsPayload {
            format: CLIENTS_FORMAT,
            version: format_time(version)?,
            signing: signing.jws.clone(),
            clients: normalize_clients(clients)?,
        };
        Self::sign_payload(payload, signing, signing_key)
    }

    pub fn client_ids(&self) -> Result<Vec<EndpointId>> {
        self.payload
            .clients
            .iter()
            .map(|client| {
                EndpointId::from_z32(&client.endpoint).map_err(|e| {
                    anyhow::anyhow!("invalid client endpoint '{}': {e}", client.endpoint)
                })
            })
            .collect()
    }

    pub fn is_open(&self) -> bool {
        self.signing.policy.open
    }

    pub fn to_yaml(&self) -> Result<String> {
        #[derive(Serialize)]
        struct Output<'a> {
            format: u32,
            clients: Vec<&'a EndpointEntry>,
        }
        yaml_serde::to_string(&Output {
            format: CLIENTS_FORMAT,
            clients: clients_for_export(&self.payload.clients),
        })
        .context("failed to serialize clients YAML")
    }
}

/// Groups related entries by description and orders each group by endpoint.
fn clients_for_export(clients: &[EndpointEntry]) -> Vec<&EndpointEntry> {
    let mut clients: Vec<&EndpointEntry> = clients.iter().collect();
    clients.sort_by(|a, b| {
        a.description
            .cmp(&b.description)
            .then_with(|| a.endpoint.cmp(&b.endpoint))
    });
    clients
}

fn normalize_clients(clients: Vec<EndpointEntry>) -> Result<Vec<EndpointEntry>> {
    normalize_entries(clients, "client")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn empty_clients_is_valid() {
        let clients = normalize_clients(vec![]).unwrap();
        assert!(clients.is_empty());
    }

    #[test]
    fn duplicate_clients_are_rejected() {
        let endpoint = iroh::SecretKey::from_bytes(&[1u8; 32]).public().to_z32();
        let clients = vec![
            EndpointEntry {
                endpoint: endpoint.clone(),
                description: "one".into(),
            },
            EndpointEntry {
                endpoint,
                description: "duplicate".into(),
            },
        ];
        assert!(normalize_clients(clients).is_err());
    }

    #[test]
    fn clients_require_a_description() {
        let endpoint = iroh::SecretKey::from_bytes(&[1u8; 32]).public().to_z32();
        let clients = vec![EndpointEntry {
            endpoint,
            description: "   ".into(),
        }];
        assert!(normalize_clients(clients).is_err());
    }

    #[test]
    fn clients_are_sorted_by_endpoint() {
        let a = iroh::SecretKey::from_bytes(&[1u8; 32]).public().to_z32();
        let b = iroh::SecretKey::from_bytes(&[2u8; 32]).public().to_z32();
        let clients = normalize_clients(vec![
            EndpointEntry {
                endpoint: b.clone(),
                description: "B".into(),
            },
            EndpointEntry {
                endpoint: a.clone(),
                description: "A".into(),
            },
        ])
        .unwrap();
        let mut expected = [a, b];
        expected.sort();
        assert_eq!(clients[0].endpoint, expected[0]);
        assert_eq!(clients[1].endpoint, expected[1]);
    }

    #[test]
    fn export_sorts_by_description_then_endpoint() {
        let client = |endpoint: &str, description: &str| EndpointEntry {
            endpoint: endpoint.into(),
            description: description.into(),
        };
        let clients = [
            client("b", "zeta"),
            client("c", "alpha"),
            client("a", "alpha"),
            client("d", "beta"),
            client("a2", "gamma"),
        ];
        let exported: Vec<_> = clients_for_export(&clients)
            .into_iter()
            .map(|client| (client.description.as_str(), client.endpoint.as_str()))
            .collect();
        assert_eq!(
            exported,
            [
                ("alpha", "a"),
                ("alpha", "c"),
                ("beta", "d"),
                ("gamma", "a2"),
                ("zeta", "b"),
            ]
        );
    }
}
