//! The devices of a network, as the network YAML and the signed devices list
//! describe them.

use super::grant::normalize_description;
use crate::one_or_many::OneOrMany;
use anyhow::{Result, bail};
use iroh::EndpointId;
use serde::de::{self, Visitor};
use serde::{Deserialize, Deserializer, Serialize, Serializer};
use std::collections::BTreeSet;
use std::fmt;

/// One device. With a DNS name it's a server, otherwise a client, unless it's
/// just a seed.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Device {
    /// What the network's owner calls it.
    pub description: String,
    #[serde(with = "endpoint_id")]
    pub endpoint: EndpointId,
    #[serde(default, skip_serializing_if = "Seed::is_no")]
    pub seed: Seed,
    /// The DNS names. Only the network YAML has them here; they are signed in the
    /// servers snapshot.
    #[serde(default, skip_serializing_if = "OneOrMany::is_empty")]
    pub dns: OneOrMany,
}

impl Device {
    pub fn is_server(&self) -> bool {
        !self.dns.is_empty()
    }

    pub fn is_seed(&self) -> bool {
        self.seed != Seed::No
    }

    /// Whether it has access without being a server.
    pub fn is_client(&self) -> bool {
        !self.is_server() && self.seed != Seed::Yes
    }
}

/// Whether a device is a seed: `true` or `client` in the YAML.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum Seed {
    #[default]
    No,
    /// Without a DNS name it has no access.
    Yes,
    /// It's a client, too.
    Client,
}

impl Seed {
    fn is_no(&self) -> bool {
        *self == Self::No
    }
}

const CLIENT: &str = "client";

impl Serialize for Seed {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        match self {
            Self::No => serializer.serialize_bool(false),
            Self::Yes => serializer.serialize_bool(true),
            Self::Client => serializer.serialize_str(CLIENT),
        }
    }
}

impl<'de> Deserialize<'de> for Seed {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        struct SeedVisitor;

        impl Visitor<'_> for SeedVisitor {
            type Value = Seed;

            fn expecting(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
                formatter.write_str("`true` or `client`")
            }

            fn visit_bool<E: de::Error>(self, value: bool) -> Result<Seed, E> {
                Ok(if value { Seed::Yes } else { Seed::No })
            }

            fn visit_str<E: de::Error>(self, value: &str) -> Result<Seed, E> {
                if value == CLIENT {
                    Ok(Seed::Client)
                } else {
                    Err(E::invalid_value(de::Unexpected::Str(value), &self))
                }
            }
        }

        deserializer.deserialize_any(SeedVisitor)
    }
}

/// Trims the descriptions, sorts the devices by them and rejects duplicate
/// devices.
pub(super) fn normalize_devices(mut devices: Vec<Device>) -> Result<Vec<Device>> {
    let mut endpoints = BTreeSet::new();
    for device in &mut devices {
        let id = device.endpoint.to_z32();
        device.description = normalize_description(&device.description, "device", &id)?;
        if !endpoints.insert(device.endpoint) {
            bail!("duplicate device {id}");
        }
        if device.is_server() && device.seed == Seed::Client {
            bail!(
                "{} has `dns`, so it can connect to the others anyway; use `seed: true`",
                device.description
            );
        }
    }
    devices.sort_by(|a, b| {
        a.description
            .cmp(&b.description)
            .then_with(|| a.endpoint.cmp(&b.endpoint))
    });
    Ok(devices)
}

/// An EndpointID in its z32 form.
pub(super) mod endpoint_id {
    use super::*;

    pub fn serialize<S: Serializer>(id: &EndpointId, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_str(&id.to_z32())
    }

    pub fn deserialize<'de, D: Deserializer<'de>>(deserializer: D) -> Result<EndpointId, D::Error> {
        let id = String::deserialize(deserializer)?;
        EndpointId::from_z32(id.trim())
            .map_err(|e| de::Error::custom(format!("invalid EndpointID '{id}': {e}")))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn roles_follow_from_seed_and_dns() {
        let id = iroh::SecretKey::from_bytes(&[1; 32]).public().to_z32();
        // (YAML, (server, client, seed) or the expected error)
        let cases = [
            ("", Ok((false, true, false))),
            ("seed: false", Ok((false, true, false))),
            ("dns: a.example.vpn", Ok((true, false, false))),
            ("seed: true", Ok((false, false, true))),
            ("seed: client", Ok((false, true, true))),
            ("seed: true\ndns: [a.example.vpn]", Ok((true, false, true))),
            ("seed: client\ndns: a.example.vpn", Err("use `seed: true`")),
            ("seed: server", Err("`true` or `client`")),
        ];
        for (yaml, expected) in cases {
            let yaml = format!("description: ' A '\nendpoint: {id}\n{yaml}\n");
            let device = yaml_serde::from_str::<Device>(&yaml).map_err(anyhow::Error::from);
            let device = device.and_then(|device| Ok(normalize_devices(vec![device])?.remove(0)));
            match expected {
                Ok(roles) => {
                    let device = device.expect(&yaml);
                    let found = (device.is_server(), device.is_client(), device.is_seed());
                    assert_eq!(found, roles, "{yaml}");
                    let again = yaml_serde::to_string(&device).unwrap();
                    assert_eq!(yaml_serde::from_str::<Device>(&again).unwrap(), device);
                }
                Err(expected) => {
                    let error = format!("{:#}", device.expect_err(&yaml));
                    assert!(error.contains(expected), "{yaml}: {error}");
                }
            }
        }
    }

    #[test]
    fn devices_are_unique_and_have_a_description() {
        let device = |byte, description: &str| Device {
            description: description.into(),
            endpoint: iroh::SecretKey::from_bytes(&[byte; 32]).public(),
            seed: Seed::No,
            dns: OneOrMany::default(),
        };
        let sorted = normalize_devices(vec![device(1, "b"), device(2, "a")]).unwrap();
        assert_eq!(sorted, [device(2, "a"), device(1, "b")]);
        assert!(normalize_devices(vec![]).unwrap().is_empty());
        assert!(normalize_devices(vec![device(1, "a"), device(1, "b")]).is_err());
        assert!(normalize_devices(vec![device(1, "  ")]).is_err());
    }
}
