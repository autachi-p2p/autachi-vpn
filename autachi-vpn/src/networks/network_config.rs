//! Unified editable network YAML: network name, policy, relays, devices and
//! other DNS records.

use super::GrantSecretKey;
use super::devices::{Device, Seed, normalize_devices};
use super::devices_snapshot::DevicesJws;
use super::grant::{GrantPolicy, SigningGrant, normalize_network_name};
use super::relays::{NetworkRelaySet, NetworkRelays};
use super::servers::{DnsRecord, Server, ServersJws};
use super::store::ZoneState;
use crate::one_or_many::OneOrMany;
use anyhow::{Context, Result, bail};
use iroh::EndpointId;
use std::collections::BTreeMap;
use time::OffsetDateTime;

/// The editable source for one root-signed network.
///
/// Field order is the exported YAML key order. `n0` is required (see
/// [`NetworkRelays`]).
///
/// The devices are signed in three parts: the signing grant has the seeds, the
/// servers snapshot the DNS names, and the devices list, which only seeds and
/// servers get, the descriptions.
#[derive(Clone, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct NetworkConfig {
    pub domain: String,
    #[serde(default)]
    pub open: bool,
    pub n0: bool,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub relay_sets: Vec<NetworkRelaySet>,
    #[serde(default)]
    pub devices: Vec<Device>,
    /// The records that don't point to a device.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub dns_records: Vec<DnsRecord>,
}

impl NetworkConfig {
    pub fn from_yaml(yaml: &str) -> Result<Self> {
        let config: Self = yaml_serde::from_str(yaml).context("failed to parse network YAML")?;
        let relays = config.policy().normalize()?.relays;
        Ok(Self {
            domain: normalize_network_name(&config.domain)?,
            open: config.open,
            n0: relays.n0,
            relay_sets: relays.relay_sets,
            devices: normalize_devices(config.devices)?,
            dns_records: config.dns_records,
        })
    }

    /// The part that goes into the root-signed signing grant.
    pub fn policy(&self) -> GrantPolicy {
        let seeds = self.devices.iter().filter(|device| device.is_seed());
        GrantPolicy {
            seeds: seeds.map(|device| device.endpoint).collect(),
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
        let devices = state
            .devices
            .as_ref()
            .context("network export requires the devices list")?;
        let listed = devices.payload.devices.iter().cloned();
        let mut devices: BTreeMap<EndpointId, Device> =
            listed.map(|device| (device.endpoint, device)).collect();
        let servers = &state.servers.payload;
        // The old format doesn't list all servers and seeds.
        for server in &servers.servers {
            let unlisted = || Device {
                description: server.dns.0[0].clone(),
                endpoint: server.endpoint,
                seed: Seed::No,
                dns: OneOrMany::default(),
            };
            let device = devices.entry(server.endpoint).or_insert_with(unlisted);
            device.dns = server.dns.clone();
        }
        let signing = &state.servers.signing;
        for seed in signing.seed_ids() {
            let description = signing.seed_descriptions.get(seed).cloned();
            devices.entry(*seed).or_insert_with(|| Device {
                description: description.unwrap_or_else(|| seed.to_z32()),
                endpoint: *seed,
                seed: Seed::Yes,
                dns: OneOrMany::default(),
            });
        }
        for device in devices.values_mut() {
            device.seed = if !signing.seed_ids().contains(&device.endpoint) {
                Seed::No
            } else if device.is_client() {
                Seed::Client
            } else {
                Seed::Yes
            };
        }
        let GrantPolicy { open, relays, .. } = signing.policy.clone();
        Ok(Self {
            domain: state.root.scope.name.clone(),
            open,
            n0: relays.n0,
            relay_sets: relays.relay_sets,
            devices: normalize_devices(devices.into_values().collect())?,
            dns_records: servers.dns_records.clone(),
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
        let differs = if policy.open != signing.policy.open {
            "open flag"
        } else if policy.relays != signing.policy.relays {
            "relays (n0 and relay_sets)"
        } else if policy.seeds != signing.policy.seeds {
            "seeds"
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
    /// servers and devices snapshots.
    pub fn sign(
        &self,
        signing: &SigningGrant,
        signing_key: &GrantSecretKey,
        version: OffsetDateTime,
    ) -> Result<(ServersJws, DevicesJws)> {
        self.verify(signing)?;
        let (mut servers, mut devices) = (Vec::new(), Vec::new());
        for device in &self.devices {
            if device.is_server() {
                servers.push(Server {
                    endpoint: device.endpoint,
                    dns: device.dns.clone(),
                });
            }
            devices.push(Device {
                dns: OneOrMany::default(),
                ..device.clone()
            });
        }
        let records = self.dns_records.clone();
        let servers = ServersJws::sign_servers(servers, records, version, signing, signing_key)?;
        let devices = DevicesJws::sign_devices(devices, version, signing, signing_key)?;
        Ok((servers, devices))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::networks::grant::{JwsHeader, sign_jws};
    use crate::networks::{NetworkProfile, PublicJwk, RootGrant, Zone, grant_key};
    use iroh::SecretKey;
    use serde_json::json;
    use std::time::SystemTime;

    fn id(byte: u8) -> String {
        SecretKey::from_bytes(&[byte; 32]).public().to_z32()
    }

    /// A network with one device of each kind.
    fn yaml() -> String {
        format!(
            "domain: example.vpn@10-dev
open: false
n0: true
devices:
- description: Laptop
  endpoint: {}
  seed: client
- description: NAS
  endpoint: {}
  seed: true
  dns:
  - nas.example.vpn
  - example.vpn
- description: Phone
  endpoint: {}
- description: Seeder
  endpoint: {}
  seed: true
- description: Web
  endpoint: {}
  dns: web.example.vpn
dns_records:
- name: example.vpn
  type: TXT
  value: hello
",
            id(1),
            id(2),
            id(3),
            id(4),
            id(5)
        )
    }

    struct Keys {
        root_key: GrantSecretKey,
        root: RootGrant,
        signing_key: GrantSecretKey,
    }

    impl Keys {
        fn new(domain: &str) -> Self {
            let root_key = GrantSecretKey::generate();
            Self {
                root: RootGrant::generate(domain, None, None, &root_key).unwrap(),
                root_key,
                signing_key: GrantSecretKey::generate(),
            }
        }

        fn grant(&self, policy: &GrantPolicy) -> SigningGrant {
            let now = OffsetDateTime::now_utc();
            let (root, key) = (&self.root, &self.root_key);
            SigningGrant::sign(root, key, &self.signing_key, policy, now, None, None).unwrap()
        }

        /// All documents but root grants name the signing key.
        fn sign_json(&self, payload: serde_json::Value, key: &GrantSecretKey) -> String {
            let header = JwsHeader {
                alg: grant_key::ALG.into(),
                kid: PublicJwk::from_public(&self.signing_key.public())
                    .thumbprint()
                    .unwrap()
                    .to_hex(),
            };
            sign_jws(&header, payload.to_string().as_bytes(), key).unwrap()
        }
    }

    /// The state of a node after an import, which includes writing and reading
    /// its file.
    fn state(servers: ServersJws, devices: Option<DevicesJws>) -> ZoneState {
        let dir = tempfile::TempDir::new().unwrap();
        let path = dir.path().join("sync.json");
        Zone::new(servers, devices, SystemTime::now(), path.clone()).unwrap();
        Zone::load(path).unwrap().snapshot()
    }

    #[test]
    fn yaml_survives_signing_and_export() {
        let yaml = yaml();
        let config = NetworkConfig::from_yaml(&yaml).unwrap();
        assert_eq!(config.to_yaml().unwrap(), yaml);
        let keys = Keys::new(&config.domain);
        let signing = keys.grant(&config.policy());
        let now = OffsetDateTime::now_utc();
        let (servers, devices) = config.sign(&signing, &keys.signing_key, now).unwrap();
        // Clients get the servers snapshot, which describes no device.
        let public = serde_json::to_string(&servers.payload).unwrap();
        assert!(!public.contains("NAS") && signing.seed_descriptions.is_empty());

        let state = state(servers, Some(devices));
        assert_eq!(NetworkConfig::from_zone_state(&state).unwrap(), config);
        let members = [1, 2, 3, 4, 5].map(|byte| {
            let id = SecretKey::from_bytes(&[byte; 32]).public();
            (
                state.is_authorized_peer(id),
                state.member_ids().contains(&id),
                state.may_sync(id),
            )
        });
        let member = (true, true, true);
        // Being a seed grants no access.
        assert_eq!(
            members,
            [member, member, member, (false, false, true), member]
        );
    }

    #[test]
    fn signed_data_in_the_old_format_still_works() {
        let config = NetworkConfig::from_yaml(&yaml()).unwrap();
        let keys = Keys::new(&config.domain);
        let old_seed = |byte, name: &str| json!({"endpoint": id(byte), "description": name});
        let version = "2026-01-01T00:00:00Z";
        let grant = json!({
            "format": 1,
            "root_grant": keys.root.jws,
            "key": PublicJwk::from_public(&keys.signing_key.public()),
            "seeds": [old_seed(1, "Seed"), old_seed(2, "Seed"), old_seed(4, "Seeder")],
            "open": false,
            "relays": {"n0": true},
            "created_at": version,
        });
        let grant = keys.sign_json(grant, &keys.root_key);
        let servers = json!({
            "format": 2,
            "version": version,
            "signing": grant,
            "records": [
                {"name": "example.vpn", "type": "TXT", "value": "hello"},
                {"name": ["example.vpn", "nas.example.vpn"], "ttl": 3600, "value": id(2)},
                {"name": "web.example.vpn", "value": id(5)},
                {"name": "both.example.vpn", "value": [id(5), id(2), "2001:db8::1"]},
            ],
        });
        let devices = json!({
            "format": 1,
            "version": version,
            "signing": grant,
            "members": [old_seed(1, "Laptop"), old_seed(2, "NAS"), old_seed(3, "Phone")],
        });
        let servers = keys.sign_json(servers, &keys.signing_key);
        let devices = keys.sign_json(devices, &keys.signing_key);
        let profile = NetworkProfile::from_parts(&servers, Some(&devices)).unwrap();
        // Older peers and the state file get it unchanged.
        assert_eq!(
            (&profile.servers.jws, &profile.devices.as_ref().unwrap().jws),
            (&servers, &devices)
        );

        let state = state(profile.servers, profile.devices);
        let mut expected = config.clone();
        // It had no description.
        expected.devices[4].description = "web.example.vpn".into();
        expected.devices[1].dns.0 = ["example.vpn", "nas.example.vpn", "both.example.vpn"]
            .map(String::from)
            .into();
        expected.devices[4].dns.0.push("both.example.vpn".into());
        let exported = NetworkConfig::from_zone_state(&state).unwrap();
        let both: DnsRecord =
            yaml_serde::from_str("{name: both.example.vpn, value: '2001:db8::1'}").unwrap();
        assert!(exported.dns_records.contains(&both));
        expected.dns_records = exported.dns_records.clone();
        let roles = |config: &NetworkConfig| {
            let devices = config.devices.iter();
            devices
                .map(|device| {
                    let mut dns = device.dns.0.clone();
                    dns.sort();
                    (
                        device.description.clone(),
                        device.endpoint,
                        device.seed,
                        dns,
                    )
                })
                .collect::<Vec<_>>()
        };
        assert_eq!(roles(&exported), roles(&expected));

        // Saving it uses the new format, even with the old signing key.
        let signing = &state.servers.signing;
        let now = OffsetDateTime::now_utc();
        let (servers, devices) = exported.sign(signing, &keys.signing_key, now).unwrap();
        for (jws, key) in [(&servers.jws, "dns_records"), (&devices.jws, "devices")] {
            let payload = jws.split('.').nth(1).unwrap();
            let payload = data_encoding::BASE64URL_NOPAD
                .decode(payload.as_bytes())
                .unwrap();
            let payload: serde_json::Value = serde_json::from_slice(&payload).unwrap();
            assert!(payload[key].is_array(), "{payload}");
        }
        let state = self::state(servers, Some(devices));
        assert_eq!(NetworkConfig::from_zone_state(&state).unwrap(), exported);
    }

    #[test]
    fn invalid_networks_are_rejected() {
        let device = |extra: &str| {
            format!(
                "domain: example.vpn\nn0: true\ndevices:\n- {{endpoint: {}, description: s{extra}}}\n",
                id(1)
            )
        };
        let relays = |keys: &str| format!("domain: example.vpn\n{keys}");
        let own_relay = "n0: false\nrelay_sets:\n  - relays:\n      - url: https://r.example.com\n";
        // (YAML, expected error)
        let cases = [
            (device(""), None),
            ("n0: true\n".into(), Some("missing field `domain`")),
            (relays(""), Some("missing field `n0`")),
            (relays("n0: false\n"), Some("unreachable")),
            (relays(own_relay), None),
            (
                relays("n0: true\nseeds: []\n"),
                Some("unknown field `seeds`"),
            ),
            (
                device(", dns: a.example.vpn, seed: client"),
                Some("use `seed: true`"),
            ),
        ];
        for (yaml, expected) in cases {
            let result = NetworkConfig::from_yaml(&yaml);
            match expected {
                None => assert!(result.is_ok(), "{yaml}: {result:?}"),
                Some(expected) => {
                    let error = format!("{:#}", result.expect_err(&yaml));
                    assert!(error.contains(expected), "{yaml}: {error}");
                }
            }
        }
    }

    #[test]
    fn signing_checks_the_dns_names() {
        let config = NetworkConfig::from_yaml(&yaml()).unwrap();
        let keys = Keys::new(&config.domain);
        let signing = keys.grant(&config.policy());
        let now = OffsetDateTime::now_utc();
        let record = |yaml: &str| vec![yaml_serde::from_str::<DnsRecord>(yaml).unwrap()];
        // (DNS name of a device, other records, expected error)
        let cases = [
            // Identifiers aren't part of DNS names.
            ("a.example.vpn@10-dev", vec![], "outside"),
            ("a.other.vpn", vec![], "outside"),
            (
                "a.example.vpn",
                record("{name: a.example.vpn, type: CNAME, value: b.example.vpn}"),
                "cannot coexist",
            ),
            (
                "a.example.vpn",
                record(&format!("{{name: b.example.vpn, value: {}}}", id(9))),
                "use `dns` of the device",
            ),
        ];
        for (name, dns_records, expected) in cases {
            let mut config = config.clone();
            config.devices[2].dns = name.into();
            config.dns_records = dns_records;
            let error = config.sign(&signing, &keys.signing_key, now).unwrap_err();
            assert!(format!("{error:#}").contains(expected), "{name}: {error:#}");
        }
    }

    #[test]
    fn the_signing_key_cannot_change_the_policy() {
        let config = NetworkConfig::from_yaml(&yaml()).unwrap();
        let keys = Keys::new(&config.domain);
        let signing = keys.grant(&config.policy());
        let sign = |config: &NetworkConfig| {
            config.sign(&signing, &keys.signing_key, OffsetDateTime::now_utc())
        };
        let (servers, _) = sign(&config).unwrap();
        assert_eq!(servers.signing.policy, config.policy());

        let changed = |change: fn(&mut NetworkConfig)| {
            let mut config = config.clone();
            change(&mut config);
            config
        };
        // (changed config, expected error)
        let cases = [
            (changed(|c| c.open = true), Some("different open flag")),
            (
                changed(|c| {
                    let sets = "- relays:\n    - url: https://r.example.com\n";
                    c.relay_sets = yaml_serde::from_str(sets).unwrap();
                }),
                Some("different relays"),
            ),
            (
                changed(|c| c.devices[2].seed = Seed::Client),
                Some("different seeds"),
            ),
            (
                changed(|c| drop(c.devices.remove(3))),
                Some("different seeds"),
            ),
            // The rest of a seed doesn't need the root key.
            (changed(|c| c.devices[3].description = "New".into()), None),
            (changed(|c| c.devices[3].seed = Seed::Client), None),
        ];
        for (config, expected) in cases {
            let error = sign(&config).err().map(|e| e.to_string());
            match expected {
                None => assert_eq!(error, None),
                Some(expected) => {
                    assert!(
                        error.as_ref().is_some_and(|e| e.contains(expected)),
                        "{error:?}"
                    );
                }
            }
        }
    }
}
