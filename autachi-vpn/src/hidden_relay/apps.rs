//! Lets other apps on this device use the hidden relays of this node's
//! networks, with Autachi VPN as their proxy (see
//! [`iroh_utils::hidden_relay::proxy`]).

use crate::networks::Networks;
use iroh_utils::hidden_relay::proxy::{HiddenRelayProxyTarget, HiddenRelayProxyTargets};
use std::sync::Arc;

/// The hidden relays of the networks this node belongs to.
pub(crate) struct NetworkRelays(pub(crate) Arc<Networks>);

impl HiddenRelayProxyTargets for NetworkRelays {
    fn relays(&self, network: &str) -> Vec<HiddenRelayProxyTarget> {
        self.0.relays_for_apps(network)
    }
}
