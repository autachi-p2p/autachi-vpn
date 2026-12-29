//! The hidden relay: lets network members reach each other (and hidden peers)
//! through this node without anyone else noticing that a relay exists.  See
//! [`iroh_utils::hidden_relay`] for the packets and doc/hidden-relay.md
//! for the whole picture.
//!
//! - [`server`] is the relay: it answers only members and forwards their
//!   packets.
//! - `apps` tells other apps on this device, which use this node as their
//!   proxy, which relays the networks have.

pub(crate) mod apps;
mod bounded;
mod cookie;
mod rate;
mod reassembly;
pub mod server;
mod sessions;

use crate::access::NetworkSelection;
use anyhow::{Context, Result};
use iroh_utils::hidden_relay::keys::RelaySecretKey;
use std::path::Path;

const KEY_FILE: &str = "relay.key";

/// The `relay:` section of config.yaml: this node serves a hidden relay.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RelayServerConfig {
    /// The UDP port.
    pub port: u16,
    /// The networks whose members may use the relay.
    pub networks: NetworkSelection,
}

/// The relay's secret key, `<state_dir>/relay.key`, created on first use.
pub fn load_or_create_key(state_dir: &Path) -> Result<RelaySecretKey> {
    let path = state_dir.join(KEY_FILE);
    match std::fs::read(&path) {
        Ok(bytes) => RelaySecretKey::from_bytes(&bytes)
            .with_context(|| format!("invalid relay key {}", path.display())),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            let key = RelaySecretKey::generate();
            crate::fsutil::write_private(&path, key.to_bytes())
                .context("failed to write the relay key")?;
            tracing::info!("Created relay key {}", path.display());
            Ok(key)
        }
        Err(e) => Err(e).with_context(|| format!("failed to read {}", path.display())),
    }
}
