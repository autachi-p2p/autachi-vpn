pub mod access;
mod codel;
mod command;
pub mod config;
pub mod control;
pub mod dns;
pub mod dns_config;
pub mod firewall;
mod fragment;
pub mod fsutil;
pub mod hidden_relay;
mod icmpv6;
pub mod keys;
pub mod localhost_proxy;
mod log_rate;
#[cfg(not(any(target_os = "android", target_os = "ios")))]
pub mod manage;
pub mod mapping;
mod network_keys;
pub mod networks;
pub mod node;
mod one_or_many;
pub mod packet;
pub mod policy;
pub mod ports;
pub mod protocol;
pub mod service;
pub mod storage;
pub mod tun;
#[cfg(any(target_os = "macos", target_os = "ios"))]
mod tun_apple;

pub use access::{
    AccessControl, FirewallRule, NetworkSelection, PeerAccess, collect_localhost_ports,
};
pub use config::{PolicyConfig, PolicyDocuments, RuntimeConfig, VpnEndpointConfig};
pub use keys::FileKeyStore;
pub use mapping::Registry;
pub use node::VpnNode;
pub use packet::Packet;
pub use ports::{LocalhostPorts, LoopbackFamily, PortSet};
pub use tun::DEFAULT_TUN_MTU;

/// Reads a boolean environment switch; unset or `0` is false.
pub(crate) fn env_switch(name: &str) -> bool {
    std::env::var_os(name).is_some_and(|value| value.to_str() != Some("0"))
}
