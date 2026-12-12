//! How a network's members reach each other: n0 and/or custom relay sets.
//!
//! Part of the signed DNS snapshot, so every member uses the same relays.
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
//! ```

use super::{Networks, ZoneState};
use anyhow::{Context, Result, bail};
use iroh::{EndpointId, RelayConfig, RelayUrl};
use iroh_relay::RelayQuicConfig;
use iroh_utils::{RelayPool, RelaySetSpec, TargetSets};
use serde::{Deserialize, Serialize};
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

/// A custom relay set of a network.  Its relays only learn about members of
/// the networks listing the set.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct NetworkRelaySet {
    pub relays: Vec<NetworkRelay>,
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
            Arc::new(RelaySetSpec::relay_only(relays, set.data_over_relay))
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
            self.entries.payload.relays.specs()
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
            .flat_map(|zone| zone.snapshot().relay_specs())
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
            .flat_map(|state| state.relay_specs())
            .collect()
    }
}

fn normalize_set(set: NetworkRelaySet) -> Result<NetworkRelaySet> {
    if set.relays.is_empty() {
        bail!("relay set has no relays");
    }
    let mut relays: Vec<NetworkRelay> = Vec::with_capacity(set.relays.len());
    for relay in set.relays {
        let relay = normalize_relay(relay)?;
        if relays.iter().any(|known| known.url == relay.url) {
            bail!("relay {} is listed twice", relay.url);
        }
        relays.push(relay);
    }
    Ok(NetworkRelaySet { relays, ..set })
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
