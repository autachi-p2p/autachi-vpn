//! Signed clients snapshots for root-signed networks.

use super::GrantSecretKey;
use super::devices::{Device, Seed, normalize_devices};
use super::grant::{EndpointEntry, SigningGrant, format_time};
use super::snapshot::{SignedSnapshot, SnapshotPayload};
use crate::one_or_many::OneOrMany;
use anyhow::{Context, Result, bail};
use iroh::EndpointId;
use serde::{Deserialize, Serialize};
use std::collections::BTreeSet;
use time::OffsetDateTime;

/// The clients list. It describes all devices, but only seeds and servers get it.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ClientsPayload {
    pub format: u32,
    pub version: String,
    pub signing: String,
    /// Without the DNS names, which are in the servers snapshot.
    pub devices: Vec<Device>,
}

/// The payload before seeds and servers were in it.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct OldClientsPayload {
    #[serde(rename = "format")]
    _format: u32,
    version: String,
    signing: String,
    members: Vec<EndpointEntry>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct ClientsInput {
    devices: Vec<Device>,
}

/// A signed clients snapshot with its verified signing chain.
pub type ClientsJws = SignedSnapshot<ClientsPayload>;

impl SnapshotPayload for ClientsPayload {
    const FORMAT: u32 = 2;
    const OLD_FORMAT: u32 = 1;
    const NAME: &'static str = "clients";

    fn from_old(payload: &[u8], signing: &SigningGrant) -> Result<Self> {
        let old: OldClientsPayload = serde_json::from_slice(payload)?;
        let devices = old.members.into_iter().map(|member| Device {
            description: member.description,
            endpoint: member.endpoint,
            seed: if signing.seed_ids().contains(&member.endpoint) {
                Seed::Client
            } else {
                Seed::No
            },
            dns: OneOrMany::default(),
        });
        Ok(Self {
            format: Self::FORMAT,
            version: old.version,
            signing: old.signing,
            devices: devices.collect(),
        })
    }

    fn normalize(self, _signing: &SigningGrant) -> Result<Self> {
        if let Some(server) = self.devices.iter().find(|device| device.is_server()) {
            bail!(
                "the clients snapshot can't have DNS names (at {})",
                server.description
            );
        }
        let devices = normalize_devices(self.devices)?;
        Ok(Self { devices, ..self })
    }
}

impl ClientsJws {
    /// Signs YAML with the `devices`.
    pub fn sign(
        yaml: &str,
        version: OffsetDateTime,
        signing: &SigningGrant,
        signing_key: &GrantSecretKey,
    ) -> Result<Self> {
        let input: ClientsInput =
            yaml_serde::from_str(yaml).context("failed to parse clients YAML")?;
        Self::sign_devices(input.devices, version, signing, signing_key)
    }

    pub fn sign_devices(
        devices: Vec<Device>,
        version: OffsetDateTime,
        signing: &SigningGrant,
        signing_key: &GrantSecretKey,
    ) -> Result<Self> {
        let payload = ClientsPayload {
            format: ClientsPayload::FORMAT,
            version: format_time(version)?,
            signing: signing.jws.clone(),
            devices,
        };
        Self::sign_payload(payload.normalize(signing)?, signing, signing_key)
    }

    /// The devices that this list gives access. A device that is just a seed has
    /// none, and servers have it because of the servers snapshot.
    pub fn client_ids(&self) -> BTreeSet<EndpointId> {
        let devices = self.payload.devices.iter();
        let clients = devices.filter(|device| device.is_client());
        clients.map(|device| device.endpoint).collect()
    }

    pub fn is_open(&self) -> bool {
        self.signing.policy.open
    }
}
