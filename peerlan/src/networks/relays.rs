//! How a network's members reach each other: n0 and/or custom relay sets.
//!
//! Part of the root-signed signing grant, so every member uses the same relays
//! and a stolen signing key can't redirect the members to other ones.
//! Example network YAML:
//!
//! ```yaml
//! n0: false
//! relay_sets:
//!   - relays:
//!       - url: https://relay1.example.com
//!       - url: https://relay2.example.com
//!         token: secret
//!     data_over_relay: true
//!   - hidden_relays:
//!       - host: ["relay3.example.com:7341", "203.0.113.5:7341"]
//!         key: <output of `peerlan relay-key` on the relay>
//! ```

use super::entries::normalize_dns_name;
use super::{NetworkSelector, Networks, ZoneState};
use crate::one_or_many::OneOrMany;
use anyhow::{Context, Result, bail};
use iroh::{EndpointId, RelayConfig, RelayUrl};
use iroh_relay::RelayQuicConfig;
use iroh_utils::hidden_relay::keys::RelayPublicKey;
use iroh_utils::hidden_relay::proxy::HiddenRelayProxyTarget;
use iroh_utils::hidden_relay::{HiddenRelay, RelayId};
use iroh_utils::{RelayPool, RelaySetSpec, TargetSets};
use serde::{Deserialize, Serialize};
use std::net::{IpAddr, SocketAddr};
use std::sync::{Arc, Weak};

/// One relay of a [`NetworkRelaySet`].
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct NetworkRelay {
    pub url: String,
    /// Authorization token sent to the relay.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub token: Option<String>,
}

/// A hidden relay of a [`NetworkRelaySet`], served by a PeerLAN node (see
/// doc/hidden-relay.md).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct NetworkHiddenRelay {
    /// One or several public DNS names or IP addresses of the relay, each with
    /// its port.
    pub host: OneOrMany,
    /// The relay's public key.
    pub key: String,
}

impl NetworkHiddenRelay {
    fn public_key(&self) -> Result<RelayPublicKey> {
        RelayPublicKey::from_base64(&self.key).context("run `peerlan relay-key` on the relay")
    }
}

/// A custom relay set of a network.  Its relays only learn about members of
/// the networks listing the set.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct NetworkRelaySet {
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub relays: Vec<NetworkRelay>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub hidden_relays: Vec<NetworkHiddenRelay>,
    /// Whether tunneled traffic may flow through the relays when no direct
    /// path exists (otherwise they are only used for hole punching).
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub data_over_relay: bool,
}

/// The relays of a network.
///
/// `n0` has no default: enabling it reveals the members' endpoint ids and
/// addresses to n0's public relays and DNS, so every network states it
/// explicitly.  A network without n0 and without relay sets is unreachable
/// and rejected.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct NetworkRelays {
    /// Whether members are reachable via n0 (iroh.link DNS and relays).
    pub n0: bool,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub relay_sets: Vec<NetworkRelaySet>,
}

impl NetworkRelays {
    /// Only n0.
    pub const N0: Self = Self {
        n0: true,
        relay_sets: Vec::new(),
    };

    /// Validates and canonicalizes the relays (URLs as parsed by iroh).
    pub fn normalize(self) -> Result<Self> {
        if !self.n0 && self.relay_sets.is_empty() {
            bail!(
                "network is unreachable: enable n0 or define at least one relay set in relay_sets"
            );
        }
        let relay_sets = self
            .relay_sets
            .into_iter()
            .enumerate()
            .map(|(i, set)| {
                normalize_set(set).with_context(|| format!("invalid relay set {}", i + 1))
            })
            .collect::<Result<_>>()?;
        Ok(Self {
            n0: self.n0,
            relay_sets,
        })
    }

    /// The iroh relay sets of this network.  Assumes [`Self::normalize`]
    /// succeeded.
    pub fn specs(&self) -> Vec<Arc<RelaySetSpec>> {
        let n0 = self.n0.then(|| Arc::new(RelaySetSpec::n0()));
        let custom = self.relay_sets.iter().map(|set| {
            let relays = set
                .relays
                .iter()
                .filter_map(|relay| {
                    let url: RelayUrl = relay.url.parse().ok()?;
                    Some(match &relay.token {
                        Some(token) => relay_config(url).with_auth_token(token.clone()),
                        None => relay_config(url),
                    })
                })
                .collect();
            let hidden_relays = set
                .hidden_relays
                .iter()
                .filter_map(|relay| {
                    let key = Arc::new(relay.public_key().ok()?);
                    Some(HiddenRelay::new(key, relay.host.0.clone()))
                })
                .collect();
            Arc::new(RelaySetSpec {
                hidden_relays,
                ..RelaySetSpec::relay_only(relays, set.data_over_relay)
            })
        });
        n0.into_iter().chain(custom).collect()
    }
}

/// An iroh relay config with the relay's QUIC address-discovery endpoint
/// enabled, so the node can probe its public address.  The QUIC endpoint
/// shares the URL's port (UDP vs TCP on the same port number); the URL port
/// defaults to iroh's standard relay QUIC port.
fn relay_config(url: RelayUrl) -> RelayConfig {
    let port = url.port().unwrap_or(RelayQuicConfig::default().port);
    RelayConfig::new(url, Some(RelayQuicConfig::new(port)))
}

impl ZoneState {
    /// Whether the network's relays may be used to reach `peer`: a seed, a
    /// DNS-listed server or a listed member.
    fn lists_peer(&self, peer: EndpointId) -> bool {
        self.is_seed(peer) || self.is_server(peer) || self.effective_member_ids().contains(&peer)
    }

    /// The relay sets of a usable network.
    fn relay_specs(&self) -> Vec<Arc<RelaySetSpec>> {
        if self.is_usable() {
            self.entries.signing.policy.relays.specs()
        } else {
            Vec::new()
        }
    }
}

impl Networks {
    /// Lets the networks drive the relay pool: its sets are the relay sets
    /// of all usable networks, updated whenever a network changes.
    pub fn attach_relay_pool(&self, pool: RelayPool) {
        let _ = self.relay_pool.set(pool);
        self.refresh_relays();
    }

    /// Tells the networks that this node itself serves the hidden relay `id` on
    /// `port`.  The node then uses it through the loopback interface: its own
    /// public address often doesn't work from inside.
    pub fn set_own_relay(&self, id: RelayId, port: u16) {
        let _ = self.own_relay.set((id, port));
    }

    /// The relay sets of a network.
    fn relay_specs(&self, state: &ZoneState) -> Vec<Arc<RelaySetSpec>> {
        let mut specs = state.relay_specs();
        if let Some((id, port)) = self.own_relay.get() {
            let loopback = format!("127.0.0.1:{port}");
            for spec in &mut specs {
                if spec.hidden_relays.iter().any(|relay| relay.id() == *id) {
                    for relay in &mut Arc::make_mut(spec).hidden_relays {
                        if relay.id() == *id {
                            relay.set_hosts(vec![loopback.clone()]);
                        }
                    }
                }
            }
        }
        specs
    }

    /// The hidden relays of the network `name` for other apps on this device.
    /// Empty if this node doesn't belong to such a network.
    pub(crate) fn relays_for_apps(&self, name: &str) -> Vec<HiddenRelayProxyTarget> {
        let zone = NetworkSelector::parse(name)
            .ok()
            .and_then(|selector| self.zone_for_selector(&selector));
        let specs = zone.map(|zone| zone.snapshot().relay_specs());
        let mut relays: Vec<HiddenRelayProxyTarget> = Vec::new();
        for spec in specs.unwrap_or_default() {
            for relay in &spec.hidden_relays {
                match relays.iter_mut().find(|known| known.id == relay.id()) {
                    Some(known) => known.data_over_relay |= spec.data_over_relay,
                    None => relays.push(HiddenRelayProxyTarget {
                        id: relay.id(),
                        data_over_relay: spec.data_over_relay,
                    }),
                }
            }
        }
        relays
    }

    /// The per-peer relay sets for [`RelayPool`]: a peer is reached through
    /// the relays of the networks listing it, so e.g. n0 never learns about
    /// members of networks without n0.
    pub fn relay_targets(self: &Arc<Self>) -> Arc<dyn TargetSets> {
        Arc::new(NetworkTargets(Arc::downgrade(self)))
    }

    /// Updates the relay pool after a network was added, changed or removed.
    pub(crate) fn refresh_relays(&self) {
        let Some(pool) = self.relay_pool.get() else {
            return;
        };
        let specs = self
            .zones()
            .iter()
            .flat_map(|zone| self.relay_specs(&zone.snapshot()))
            .collect();
        pool.set_sets(specs);
        pool.targets_changed();
    }
}

/// [`TargetSets`] backed by the trusted networks.
struct NetworkTargets(Weak<Networks>);

impl std::fmt::Debug for NetworkTargets {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("NetworkTargets")
    }
}

impl TargetSets for NetworkTargets {
    fn sets_for(&self, target: EndpointId) -> Vec<Arc<RelaySetSpec>> {
        let Some(networks) = self.0.upgrade() else {
            return Vec::new();
        };
        networks
            .zones()
            .iter()
            .map(|zone| zone.snapshot())
            .filter(|state| state.lists_peer(target))
            .flat_map(|state| networks.relay_specs(&state))
            .collect()
    }
}

fn normalize_set(set: NetworkRelaySet) -> Result<NetworkRelaySet> {
    if set.relays.is_empty() && set.hidden_relays.is_empty() {
        bail!("relay set has no relays");
    }
    // A member whose home relay is a public one exposes the set's members to
    // its operator, so hidden relays in the same set would protect nothing.
    // Separate sets give the same fallback.
    if !set.relays.is_empty() && !set.hidden_relays.is_empty() {
        bail!("a relay set has either relays or hidden_relays, not both");
    }
    let mut relays: Vec<NetworkRelay> = Vec::with_capacity(set.relays.len());
    for relay in set.relays {
        let relay = normalize_relay(relay)?;
        if relays.iter().any(|known| known.url == relay.url) {
            bail!("relay {} is listed twice", relay.url);
        }
        relays.push(relay);
    }
    let mut hidden_relays: Vec<NetworkHiddenRelay> = Vec::with_capacity(set.hidden_relays.len());
    for relay in set.hidden_relays {
        let relay = normalize_hidden_relay(relay)?;
        if hidden_relays.iter().any(|known| known.key == relay.key) {
            bail!("hidden relay {} is listed twice", relay.host.0.join(", "));
        }
        hidden_relays.push(relay);
    }
    Ok(NetworkRelaySet {
        relays,
        hidden_relays,
        data_over_relay: set.data_over_relay,
    })
}

fn normalize_hidden_relay(relay: NetworkHiddenRelay) -> Result<NetworkHiddenRelay> {
    let hosts = relay
        .host
        .iter()
        .map(|host| normalize_relay_host(host).with_context(|| format!("invalid host {host:?}")))
        .collect::<Result<Vec<_>>>()?;
    if hosts.is_empty() {
        bail!("hidden relay has no host");
    }
    let key = relay.public_key()?.to_base64();
    Ok(NetworkHiddenRelay {
        host: hosts.into(),
        key,
    })
}

/// `host:port` or `[IPv6]:port`, with the DNS name in canonical form.
fn normalize_relay_host(host: &str) -> Result<String> {
    let host = host.trim();
    if let Ok(addr) = host.parse::<SocketAddr>() {
        if addr.port() == 0 {
            bail!("port must not be 0");
        }
        return Ok(addr.to_string());
    }
    if host.parse::<IpAddr>().is_ok() {
        bail!("port is missing");
    }
    let Some((name, port)) = host.rsplit_once(':') else {
        bail!("port is missing");
    };
    let port: u16 = port.parse().context("invalid port")?;
    if port == 0 {
        bail!("port must not be 0");
    }
    Ok(format!("{}:{port}", normalize_dns_name(name, false)?))
}

fn normalize_relay(relay: NetworkRelay) -> Result<NetworkRelay> {
    let url = relay.url.trim();
    if url.is_empty() {
        bail!("relay URL is empty");
    }
    if is_n0_relay(url) {
        bail!("n0 relay {url} is not allowed in relay_sets; set `n0: true` instead");
    }
    let url: RelayUrl = url
        .parse()
        .with_context(|| format!("invalid relay URL {url}"))?;
    let token = relay
        .token
        .map(|token| token.trim().to_string())
        .filter(|token| !token.is_empty());
    Ok(NetworkRelay {
        url: url.to_string(),
        token,
    })
}

/// Whether `url` is one of n0's public relays.  They only belong to the n0
/// set: listing them in a custom set would reveal that set's members to n0.
fn is_n0_relay(url: &str) -> bool {
    url.contains("relay.n0.iroh.link") || url.contains("relay.iroh.network")
}

#[cfg(test)]
mod tests {
    use super::*;
    use iroh_utils::hidden_relay::keys::RelaySecretKey;

    fn relays(yaml: &str) -> Result<NetworkRelays> {
        yaml_serde::from_str::<NetworkRelays>(yaml)?.normalize()
    }

    #[test]
    fn validation() {
        let cases = [
            // (YAML, expected error substring or None)
            ("n0: true\n", None),
            ("relay_sets: []\n", Some("missing field `n0`")),
            ("n0: false\n", Some("unreachable")),
            (
                "n0: false\nrelay_sets:\n  - relays:\n      - url: https://r.example.com\n",
                None,
            ),
            ("n0: true\nrelay_sets:\n  - relays: []\n", Some("no relays")),
            (
                "n0: false\nrelay_sets:\n  - relays:\n      - url: https://r.example.com\n    hidden_relays:\n      - host: r.example.com:7341\n        key: AAAA\n",
                Some("not both"),
            ),
            (
                "n0: true\nrelay_sets:\n  - relays:\n      - url: https://euc1-1.relay.n0.iroh.link\n",
                Some("n0 relay"),
            ),
            (
                "n0: true\nrelay_sets:\n  - relays:\n      - url: not a url\n",
                Some("invalid relay URL"),
            ),
            (
                "n0: true\nrelay_sets:\n  - relays:\n      - url: https://r.example.com\n      - url: https://r.example.com/\n",
                Some("listed twice"),
            ),
        ];
        for (yaml, expected) in cases {
            let result = relays(yaml);
            match expected {
                None => assert!(result.is_ok(), "{yaml}: {result:?}"),
                Some(error) => {
                    let message = format!("{:#}", result.expect_err(yaml));
                    assert!(message.contains(error), "{yaml}: {message}");
                }
            }
        }
    }

    #[test]
    fn hidden_relays() {
        let key = RelaySecretKey::generate().public().to_base64();
        let hosts = [
            // (host, normalized or None if invalid)
            ("Relay.example.com:7341", Some("relay.example.com:7341")),
            ("203.0.113.5:7341", Some("203.0.113.5:7341")),
            ("[2001:db8::1]:443", Some("[2001:db8::1]:443")),
            ("relay.example.com", None),
            ("203.0.113.5", None),
            ("2001:db8::1", None),
            ("203.0.113.5:0", None),
            ("relay.example.com:0", None),
            ("relay.example.com:x", None),
            ("", None),
        ];
        for (host, expected) in hosts {
            let yaml = format!(
                "n0: false\nrelay_sets:\n  - hidden_relays:\n      - host: \"{host}\"\n        key: {key}\n"
            );
            let result = relays(&yaml);
            let Some(expected) = expected else {
                assert!(result.is_err(), "{host}");
                continue;
            };
            let relays = result.unwrap();
            assert_eq!(relays.relay_sets[0].hidden_relays[0].host.0, [expected]);
            assert_eq!(relays.specs()[0].hidden_relays.len(), 1);
        }
        let bad_key = "n0: false\nrelay_sets:\n  - hidden_relays:\n      - host: a.example:7341\n        key: AAAA\n";
        assert!(relays(bad_key).is_err());
    }

    #[test]
    fn specs_include_n0_and_custom_sets() {
        let relays = relays(
            "n0: true\nrelay_sets:\n  - relays:\n      - url: https://r.example.com\n        token: ' t '\n    data_over_relay: true\n",
        )
        .unwrap();
        assert_eq!(relays.relay_sets[0].relays[0].url, "https://r.example.com/");
        assert_eq!(relays.relay_sets[0].relays[0].token.as_deref(), Some("t"));
        let specs = relays.specs();
        assert_eq!(specs.len(), 2);
        assert_eq!(*specs[0], RelaySetSpec::n0());
        assert!(specs[1].data_over_relay);
        assert_eq!(specs[1].relays[0].auth_token.as_deref(), Some("t"));
    }
}
