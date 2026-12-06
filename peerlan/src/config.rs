//! Port specification parsing, YAML configuration loading, and config directory resolution.
//!
//! User config lives in `config/`; keys, snapshots and control files live in
//! `state/` under a single base directory.
//! The directory is resolved with this priority:
//! 1. `--config` CLI flag
//! 2. `PEERLAN_CONFIG_DIR` environment variable
//! 3. the platform system config directory (default)

use crate::access::{FirewallRule, NetworkSelection, collect_localhost_ports};
use crate::dns::{DnsUpstream, default_base_resolver, parse_base_resolver_entry};
use crate::networks::NetworkSelector;
use crate::ports::{Ipv6Range, LocalhostPorts, LoopbackFamily, PortProtocol, PortRange, PortSet};
use anyhow::{Context, Result};
use iroh::EndpointId;
use serde::de::{self, SeqAccess, Visitor};
use serde::{Deserialize, Deserializer, de::DeserializeOwned};
use std::collections::HashSet;
use std::fmt;
use std::path::{Path, PathBuf};

/// One parsed configuration document and the unknown keys ignored while
/// parsing it.
#[derive(Debug)]
pub struct Parsed<T> {
    pub value: T,
    pub warnings: Vec<String>,
}

/// Runtime packet policy loaded from the daemon state directory or, on
/// mobile, supplied directly by the app.
#[derive(Debug, Clone, Default)]
pub struct PolicyConfig {
    pub firewall: Vec<FirewallRule>,
    pub routing: RoutePolicy,
}

/// Parsed routing half of the packet policy.
#[derive(Debug, Clone, Default)]
pub struct RoutePolicy {
    pub routed_networks: NetworkSelection,
    pub routes: Vec<RouteConfig>,
}

/// Everything the node needs from configuration: endpoint construction plus
/// the live packet policy and its optional state directory.
#[derive(Debug, Clone)]
pub struct RuntimeConfig {
    pub endpoint: VpnEndpointConfig,
    pub policy: PolicyConfig,
    pub documents: PolicyDocuments,
    /// `Some` on desktop, where policy loads persist under `state/`. Mobile
    /// supplies policy directly and restarts the tunnel instead.
    pub policy_state_dir: Option<PathBuf>,
}

/// Source documents of the live packet policy, kept so `dump` can return
/// exactly what was loaded.
#[derive(Debug, Clone, Default)]
pub struct PolicyDocuments {
    pub firewall: String,
    pub routes: String,
}

/// The firewall document of a node that exposes nothing.
pub const EMPTY_FIREWALL: &str = "firewall: []\n";
/// The routing document of a node without routes or a router role.
pub const EMPTY_ROUTES: &str = "routes: []\n";

impl PolicyDocuments {
    pub fn empty() -> Self {
        Self {
            firewall: EMPTY_FIREWALL.into(),
            routes: EMPTY_ROUTES.into(),
        }
    }
}

// ── Relay set ────────────────────────────────────────────────────

/// A single relay entry within a relay set.
#[derive(Debug, Deserialize)]
pub struct RelayEntry {
    /// Relay server URL (e.g. `https://my-relay.example.com`).
    pub url: String,
    /// Optional authorization token sent to the relay.
    ///
    /// On native targets the token is sent as an `Authorization: Bearer`
    /// header on the WebSocket upgrade request.
    #[serde(default)]
    pub token: Option<String>,
}

/// A group of relay servers for NAT traversal.
///
/// Each relay set gets its own custom transport on the shared endpoint so
/// that its relays stay independent of other sets.  Relay URLs must not
/// overlap across sets and must not include n0's default relays.
#[derive(Debug, Deserialize)]
pub struct RelaySet {
    /// Optional human-readable name.
    #[serde(default)]
    pub name: Option<String>,
    /// Relay entries for this set.
    pub relays: Vec<RelayEntry>,
    /// Whether tunneled application data may use this set's relays.
    ///
    /// Defaults to `false`: the relays are used for discovery and hole
    /// punching, but normal traffic only flows over direct IP paths.
    #[serde(default)]
    pub data_over_relay: bool,
}

/// A single `firewall:` entry in the config file.
#[derive(Debug, Deserialize)]
pub struct FirewallEntry {
    /// Port specifications: a single spec, `all`, or a list of specs.
    #[serde(default)]
    pub ports: OneOrMany,
    /// `all` or a list of root key IDs or network names.
    pub networks: NetworkSelectionSpec,
}

/// A YAML scalar read as a string. Unquoted numbers like `80` are accepted
/// and kept in their decimal form.
#[derive(Debug, Clone)]
pub struct Scalar(pub String);

/// Accepts either a single value or a list of values, e.g. port specs
/// (`"80"`, `443/tcp`, `8000-9000/udp`, also unquoted `80`) or CIDR ranges.
#[derive(Debug)]
pub enum OneOrMany {
    One(String),
    Many(Vec<String>),
}

impl Default for OneOrMany {
    fn default() -> Self {
        Self::Many(Vec::new())
    }
}

impl OneOrMany {
    pub fn as_slice(&self) -> &[String] {
        match self {
            Self::One(value) => std::slice::from_ref(value),
            Self::Many(values) => values,
        }
    }
}

// Hand-written deserializers are needed because `#[serde(untagged)]` first
// buffers the value through serde's `Content` type, which turns bare YAML
// integers like `80` into `Content::U64` and then rejects them as `String`.
struct ScalarVisitor;

impl<'de> Visitor<'de> for ScalarVisitor {
    type Value = String;

    fn expecting(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("a string or a number")
    }

    fn visit_str<E: de::Error>(self, value: &str) -> Result<Self::Value, E> {
        Ok(value.to_owned())
    }

    fn visit_string<E: de::Error>(self, value: String) -> Result<Self::Value, E> {
        Ok(value)
    }

    fn visit_u64<E: de::Error>(self, value: u64) -> Result<Self::Value, E> {
        Ok(value.to_string())
    }

    fn visit_i64<E: de::Error>(self, value: i64) -> Result<Self::Value, E> {
        Ok(value.to_string())
    }
}

impl<'de> Deserialize<'de> for Scalar {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        deserializer.deserialize_any(ScalarVisitor).map(Scalar)
    }
}

impl<'de> Deserialize<'de> for OneOrMany {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        struct OneOrManyVisitor;

        impl<'de> Visitor<'de> for OneOrManyVisitor {
            type Value = OneOrMany;

            fn expecting(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
                formatter.write_str("a value or a list of values")
            }

            fn visit_str<E: de::Error>(self, value: &str) -> Result<Self::Value, E> {
                ScalarVisitor.visit_str(value).map(OneOrMany::One)
            }

            fn visit_string<E: de::Error>(self, value: String) -> Result<Self::Value, E> {
                ScalarVisitor.visit_string(value).map(OneOrMany::One)
            }

            fn visit_u64<E: de::Error>(self, value: u64) -> Result<Self::Value, E> {
                ScalarVisitor.visit_u64(value).map(OneOrMany::One)
            }

            fn visit_i64<E: de::Error>(self, value: i64) -> Result<Self::Value, E> {
                ScalarVisitor.visit_i64(value).map(OneOrMany::One)
            }

            fn visit_seq<A: SeqAccess<'de>>(
                self,
                mut sequence: A,
            ) -> Result<Self::Value, A::Error> {
                let mut values = Vec::new();
                while let Some(Scalar(value)) = sequence.next_element()? {
                    values.push(value);
                }
                Ok(OneOrMany::Many(values))
            }
        }

        deserializer.deserialize_any(OneOrManyVisitor)
    }
}

/// YAML form of [`NetworkSelection`]: `all`, one root key ID/network name, or a list.
#[derive(Debug, Default)]
pub struct NetworkSelectionSpec(pub NetworkSelection);

impl<'de> Deserialize<'de> for NetworkSelectionSpec {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        struct SelectionVisitor;

        fn parse_selector<E: de::Error>(value: &str) -> Result<NetworkSelector, E> {
            NetworkSelector::parse(value)
                .map_err(|e| E::custom(format!("invalid network selector '{value}': {e}")))
        }

        impl<'de> Visitor<'de> for SelectionVisitor {
            type Value = NetworkSelectionSpec;

            fn expecting(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
                formatter.write_str(
                    "'all', a root key ID or network name, or a list of root key IDs/network names",
                )
            }

            fn visit_str<E>(self, value: &str) -> Result<Self::Value, E>
            where
                E: de::Error,
            {
                if value.trim().eq_ignore_ascii_case("all") {
                    Ok(NetworkSelectionSpec(NetworkSelection::All))
                } else {
                    Ok(NetworkSelectionSpec(NetworkSelection::Selectors(vec![
                        parse_selector(value)?,
                    ])))
                }
            }

            fn visit_string<E>(self, value: String) -> Result<Self::Value, E>
            where
                E: de::Error,
            {
                self.visit_str(&value)
            }

            fn visit_seq<A>(self, mut sequence: A) -> Result<Self::Value, A::Error>
            where
                A: SeqAccess<'de>,
            {
                let mut selectors = Vec::new();
                while let Some(value) = sequence.next_element::<String>()? {
                    if value.trim().eq_ignore_ascii_case("all") {
                        return Err(de::Error::custom(
                            "'all' cannot be combined with network selectors",
                        ));
                    }
                    selectors.push(parse_selector(&value)?);
                }
                if selectors.is_empty() {
                    return Err(de::Error::custom(
                        "network list must not be empty; use 'all' or omit the setting",
                    ));
                }
                Ok(NetworkSelectionSpec(NetworkSelection::Selectors(selectors)))
            }
        }

        deserializer.deserialize_any(SelectionVisitor)
    }
}

// ── Router routes ────────────────────────────────────────────────

/// A single `routes:` entry in the config file.
#[derive(Debug, Deserialize)]
pub struct RouteEntry {
    /// Router as an EndpointID or a DNS name in a trusted network.
    pub router: String,
    /// IPv6 CIDR ranges: a single string or a list.
    #[serde(default)]
    pub ranges: OneOrMany,
}

/// The configured router target before DNS resolution at startup.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RouteTarget {
    Endpoint(EndpointId),
    /// A DNS name in a trusted network that carries an AAAA EndpointID entry.
    Dns {
        name: String,
    },
}

/// A parsed client-side route: IPv6 ranges to accept from a specific router.
#[derive(Debug, Clone)]
pub struct RouteConfig {
    pub router: RouteTarget,
    /// IPv6 ranges accepted from the router.
    pub ranges: Vec<Ipv6Range>,
}

fn parse_route_target(spec: &str, position: usize) -> Result<RouteTarget> {
    let spec = spec.trim();
    if spec.is_empty() {
        anyhow::bail!(
            "routes entry at position {} has an empty router",
            position + 1
        );
    }
    if let Ok(endpoint) = EndpointId::from_z32(spec) {
        return Ok(RouteTarget::Endpoint(endpoint));
    }
    let name = crate::networks::normalize_name(spec);
    if !name.contains('.')
        || name.contains('@')
        || name.contains('/')
        || name.contains('*')
        || !name.is_ascii()
    {
        anyhow::bail!(
            "routes entry at position {} must use an EndpointID or a DNS name with at least two labels",
            position + 1
        );
    }
    crate::networks::validate_dns_name(&name).map_err(|e| {
        anyhow::anyhow!(
            "routes entry at position {} has an invalid DNS name: {e}",
            position + 1
        )
    })?;
    Ok(RouteTarget::Dns { name })
}

// ── Forwarded port ─────────────────────────────────────────────

/// A port that the router/firewall/NAT forwards to this node, making it
/// directly reachable at its discovered public addresses without hole
/// punching or relay transport.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ForwardedPort {
    /// Local port the endpoint binds to (the port forward's destination).
    pub internal: u16,
    /// Publicly reachable port (the port forward's source).
    pub external: u16,
}

impl ForwardedPort {
    /// Parses a single port (internal == external) or an `internal:external`
    /// pair.
    pub fn parse(spec: &str) -> Result<Self, String> {
        if let Some((internal, external)) = spec.split_once(':') {
            let internal = internal.trim();
            let external = external.trim();
            let internal: u16 = internal
                .parse()
                .map_err(|e| format!("Invalid internal port: {internal} ({e})"))?;
            let external: u16 = external
                .parse()
                .map_err(|e| format!("Invalid external port: {external} ({e})"))?;
            if internal == 0 || external == 0 {
                return Err("forwarded ports must be non-zero".into());
            }
            Ok(Self { internal, external })
        } else {
            let port: u16 = spec
                .trim()
                .parse()
                .map_err(|e| format!("Invalid port: {spec} ({e})"))?;
            if port == 0 {
                return Err("forwarded port must be non-zero".into());
            }
            Ok(Self {
                internal: port,
                external: port,
            })
        }
    }
}

/// Accepts a single port number (`4242`, internal == external) or an
/// `internal:external` pair (`"4242:4243"`).
impl<'de> Deserialize<'de> for ForwardedPort {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let Scalar(spec) = Scalar::deserialize(deserializer)?;
        ForwardedPort::parse(&spec)
            .map_err(|e| de::Error::custom(format!("invalid forwarded_port: {e}")))
    }
}

// ── Flattened endpoint configuration ─────────────────────────────

/// Parsed relay configuration ready for endpoint construction.
#[derive(Debug, Clone)]
pub struct RelayConfigInfo {
    /// The relay server URL.
    pub url: iroh::RelayUrl,
    /// Optional authorization token.
    pub token: Option<String>,
}

/// One relay set and its data policy.
#[derive(Debug, Clone)]
pub struct RelaySetConfig {
    /// Parsed relay entries of the set.
    pub relays: Vec<RelayConfigInfo>,
    /// Whether tunneled application data may use the set's relays.
    pub data_over_relay: bool,
}

/// All discovery/relay configuration extracted from the config file.
///
/// Each relay set maps to a custom transport on the shared iroh endpoint.
/// DNS uses the n0 relay set, and mDNS works independently of relays.
#[derive(Debug, Clone)]
pub struct VpnEndpointConfig {
    /// Whether n0 DNS (iroh.link) discovery is enabled.
    pub dns: bool,
    /// Whether mDNS discovery is enabled.
    pub mdns: bool,
    /// TUN device MTU in bytes.
    pub mtu: u16,
    /// Port forwarded by the router/firewall/NAT to this node, if any.
    pub forwarded_port: Option<ForwardedPort>,
    /// Upstream DNS servers replacing the system resolver (DoH/DoT, with UDP
    /// as a fallback for plain servers).  The magic resolver forwards every
    /// query it cannot answer itself to these servers, in order, falling back
    /// when one is unreachable.
    pub dns_upstreams: Vec<DnsUpstream>,
    /// Our own base resolver (IP-only DoH/DoT/UDP servers) used to resolve
    /// the `dns_upstreams` hostnames, replacing the system resolver.  Defaults
    /// to Quad9/Google/Cloudflare (IPv4 + IPv6) via DoH with UDP fallback.
    pub base_resolver: Vec<DnsUpstream>,
    /// Parsed relay sets (one endpoint per entry).
    pub relay_configs: Vec<RelaySetConfig>,
}

// ── Helpers ──────────────────────────────────────────────────────

fn default_true() -> bool {
    true
}

/// The n0 default relay URL used by the N0 preset.  We prevent users
/// from listing it in their custom relay sets because those relays
/// belong to the DNS discovery channel.
fn is_n0_default_relay(url: &str) -> bool {
    let trimmed = url.trim();
    trimmed.contains("relay.n0.iroh.link") || trimmed.contains("relay.iroh.network")
}

// ── Config directory resolution ──────────────────────────────────

/// Resolves the config directory from CLI flag, env var, or the system
/// default.  PeerLAN is a system service: there is no user config directory.
pub fn config_dir(cli_path: Option<&str>) -> PathBuf {
    if let Some(p) = cli_path {
        return PathBuf::from(p);
    }
    if let Ok(dir) = std::env::var("PEERLAN_CONFIG_DIR") {
        return PathBuf::from(dir);
    }
    default_config_dir()
}

/// The system-wide config directory.  All commands use it by default and must
/// run with root privileges.
pub fn default_config_dir() -> PathBuf {
    system_config_dir()
}

/// System-wide config directory for a PeerLAN service install.
pub fn system_config_dir() -> PathBuf {
    #[cfg(target_os = "macos")]
    {
        PathBuf::from("/Library/Application Support/peerlan")
    }
    #[cfg(target_os = "linux")]
    {
        PathBuf::from("/etc/peerlan")
    }
    #[cfg(target_os = "windows")]
    {
        let pd = std::env::var("ProgramData").unwrap_or_else(|_| "C:\\ProgramData".into());
        PathBuf::from(pd).join("peerlan")
    }
    #[cfg(not(any(target_os = "macos", target_os = "linux", target_os = "windows")))]
    {
        PathBuf::from("/etc/peerlan")
    }
}

/// The user-managed config YAML path under a config directory.
pub fn config_file(config_dir: &Path) -> PathBuf {
    config_dir.join("config").join("config.yaml")
}

/// The PeerLAN-managed state directory under a config directory.
pub fn state_dir(config_dir: &Path) -> PathBuf {
    config_dir.join("state")
}

/// The directory holding per-network root, signing and sync state.
pub fn network_dir(config_dir: &Path) -> PathBuf {
    state_dir(config_dir).join("network")
}

/// The directory holding one trusted network's root, signing and sync files.
///
/// Network names only contain filesystem-safe characters, so the name is used
/// directly as one path component.
pub fn network_state_dir(config_dir: &Path, name: &str) -> PathBuf {
    network_dir(config_dir).join(name)
}

/// The daemon-owned offline root key for a network.
pub fn network_root_key_file(config_dir: &Path, name: &str) -> PathBuf {
    network_state_dir(config_dir, name).join("root.json")
}

/// The daemon-owned signing key for a network.
pub fn network_signing_key_file(config_dir: &Path, name: &str) -> PathBuf {
    network_state_dir(config_dir, name).join("signing.json")
}

/// Returns the default path to the PeerLAN config YAML file.
pub fn default_config_path() -> PathBuf {
    config_file(&default_config_dir())
}

// ── Port specification parsing ───────────────────────────────────

/// A parsed port specification: the range plus an optional loopback mark.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PortSpec {
    /// The port range and protocol.
    pub range: PortRange,
    /// Set when the entry used `/localhost_v4` or `/localhost_v6`.
    pub localhost: Option<LoopbackFamily>,
}

/// Parsed `ports:` value: the firewall set plus the loopback delivery marks.
#[derive(Debug)]
pub struct ParsedPorts {
    /// Every exposed port, including the localhost-marked ones.
    pub ports: PortSet,
    /// Marks for ports whose service listens only on loopback.
    pub localhost: LocalhostPorts,
}

/// Parse a list of port specification strings into a [`PortSet`].
///
/// - `80` — both TCP and UDP
/// - `443/tcp` — TCP only
/// - `53/udp` — UDP only
/// - `8000-9000` — port range, both protocols
/// - `9090-9091/tcp` — port range, TCP only
/// - `8080/tcp/localhost_v4` — loopback-only service on `127.0.0.1`
/// - `9090/udp/localhost_v6` — loopback-only service on `::1`
///
/// The special value `all` is **rejected** in list entries; it only makes
/// sense as the scalar form in YAML config.
///
/// Localhost marks are included in the returned set; use
/// [`parse_port_config`] when the delivery mark matters.
pub fn parse_port_specs(entries: &[String]) -> Result<PortSet, String> {
    Ok(parse_port_config(entries)?.ports)
}

/// Parse a list of port specifications into the firewall set and the
/// loopback delivery marks.
pub fn parse_port_config(entries: &[String]) -> Result<ParsedPorts, String> {
    for entry in entries {
        let trimmed = entry.trim();
        if trimmed.eq_ignore_ascii_case("all") {
            return Err(
                "'all' is not allowed in a port list; use 'ports: all' (scalar) instead".into(),
            );
        }
    }

    let mut normal = Vec::new();
    let mut localhost_v4 = Vec::new();
    let mut localhost_v6 = Vec::new();
    for entry in entries {
        let trimmed = entry.trim();
        if trimmed.is_empty() {
            continue;
        }
        let spec = parse_port_spec(trimmed)?;
        match spec.localhost {
            None => normal.push(spec.range),
            Some(LoopbackFamily::V4) => localhost_v4.push(spec.range),
            Some(LoopbackFamily::V6) => localhost_v6.push(spec.range),
        }
    }

    let ports = PortSet::merge_ranges(normal);
    let localhost_v4 = PortSet::merge_ranges(localhost_v4);
    let localhost_v6 = PortSet::merge_ranges(localhost_v6);

    let overlap = ports.intersection(&localhost_v4);
    if !overlap.is_empty() {
        return Err(format!(
            "ports {} are exposed normally and marked localhost_v4; choose one",
            overlap.to_specs().join(", ")
        ));
    }
    let overlap = ports.intersection(&localhost_v6);
    if !overlap.is_empty() {
        return Err(format!(
            "ports {} are exposed normally and marked localhost_v6; choose one",
            overlap.to_specs().join(", ")
        ));
    }
    let overlap = localhost_v4.intersection(&localhost_v6);
    if !overlap.is_empty() {
        return Err(format!(
            "ports {} are marked as both localhost_v4 and localhost_v6",
            overlap.to_specs().join(", ")
        ));
    }

    Ok(ParsedPorts {
        ports: PortSet::union(&[&ports, &localhost_v4, &localhost_v6]),
        localhost: LocalhostPorts {
            v4: localhost_v4,
            v6: localhost_v6,
        },
    })
}

/// Parse a single port specification into a [`PortSpec`].
pub fn parse_port_spec(spec: &str) -> Result<PortSpec, String> {
    let spec = spec.trim();
    let (spec, localhost) = if let Some(rest) = spec.strip_suffix("/localhost_v4") {
        (rest, Some(LoopbackFamily::V4))
    } else if let Some(rest) = spec.strip_suffix("/localhost_v6") {
        (rest, Some(LoopbackFamily::V6))
    } else {
        (spec, None)
    };

    if localhost.is_none() && spec.contains("/localhost") {
        return Err(format!(
            "'{spec}' has an invalid localhost suffix: use '/localhost_v4' (127.0.0.1) \
             or '/localhost_v6' (::1), after the optional '/tcp'/'/udp' suffix"
        ));
    }

    let (base, protocol) = if let Some(rest) = spec.strip_suffix("/tcp") {
        (rest, PortProtocol::Tcp)
    } else if let Some(rest) = spec.strip_suffix("/udp") {
        (rest, PortProtocol::Udp)
    } else {
        (spec, PortProtocol::Both)
    };

    let range = if let Some((start_str, end_str)) = base.split_once('-') {
        let start: u16 = start_str
            .parse()
            .map_err(|e| format!("Invalid port: {} ({})", start_str, e))?;
        let end: u16 = end_str
            .parse()
            .map_err(|e| format!("Invalid port: {} ({})", end_str, e))?;
        PortRange::new(start, end, protocol)?
    } else {
        let port: u16 = base
            .parse()
            .map_err(|e| format!("Invalid port: {} ({})", base, e))?;
        PortRange::new(port, port, protocol)?
    };

    if localhost.is_some() && range.start == 0 {
        return Err(format!("localhost ports must be non-zero: {spec}"));
    }

    Ok(PortSpec { range, localhost })
}

/// Parse a list of CIDR strings into [`Ipv6Range`]s.
///
/// Ranges that overlap the `0200::/8` overlay are rejected — the overlay owns
/// that space, and routing it through a router would conflict with direct
/// peer-to-peer traffic.
fn parse_route_ranges(
    entries: &[String],
    position: usize,
) -> Result<Vec<Ipv6Range>, anyhow::Error> {
    let mut ranges = Vec::new();
    for spec in entries {
        let spec = spec.trim();
        if spec.is_empty() {
            continue;
        }
        let range = Ipv6Range::parse(spec)
            .map_err(|e| anyhow::anyhow!("Invalid ranges at position {}: {}", position + 1, e))?;
        if range.prefix.octets()[0] == 0x02 {
            anyhow::bail!(
                "route range {spec} at position {} overlaps the PeerLAN overlay 0200::/8",
                position + 1
            );
        }
        ranges.push(range);
    }
    Ok(ranges)
}

// ── YAML config file types ────────────────────────────────────

/// Top-level endpoint configuration file.
#[derive(Debug, Deserialize)]
pub struct VpnConfig {
    /// Enable n0 DNS (iroh.link) for global address discovery.
    #[serde(default = "default_true")]
    pub dns: bool,
    /// Enable mDNS for local network discovery.
    #[serde(default = "default_true")]
    pub mdns: bool,
    /// TUN device MTU (default: 1280, IPv6 minimum link MTU).
    #[serde(default = "default_mtu")]
    pub mtu: u16,
    /// Port forwarded by the router/firewall/NAT to this node, making it
    /// directly reachable at its discovered public addresses (IPv4 and IPv6)
    /// without hole punching or relay transport.  A single number uses the
    /// same port internally and externally; `internal:external` maps the
    /// externally reachable port to a different local port.  The local port
    /// is also the port the QUIC endpoint binds to.
    #[serde(default)]
    pub forwarded_port: Option<ForwardedPort>,
    /// Upstream DNS servers replacing the system resolver: the magic DNS
    /// forwards every query it cannot answer itself to these servers (tried
    /// in order, falling back when one is unreachable).  Entries are DoH URLs
    /// (`https://.../dns-query`), DoT servers (`tls://host[:port]`), or plain
    /// IPs / `ip:port` (UDP).  When set, the mobile apps skip their platform
    /// DNS proxy and the desktop daemon switches the system DNS to catch-all
    /// — this is PeerLAN's own strict-mode DNS.
    #[serde(default)]
    pub dns_upstreams: Vec<String>,
    /// Our own base resolver used to resolve the `dns_upstreams` hostnames,
    /// replacing the system resolver.  Entries are IP-only DoH URLs
    /// (`https://<ip>/dns-query`), DoT servers (`tls://<ip>[:<port>]`) or
    /// plain IPs / `ip:port` (UDP); hostnames are not allowed.  Defaults to
    /// Quad9, Google and Cloudflare (IPv4 + IPv6) via DoH with UDP fallback.
    #[serde(default)]
    pub base_resolver: Vec<String>,
    /// Custom relay sets.  Each set gets its own iroh endpoint.
    #[serde(default)]
    pub relay_sets: Vec<RelaySet>,
}

/// Top-level firewall document.
#[derive(Debug, Default, Deserialize)]
pub struct FirewallConfig {
    #[serde(default)]
    pub firewall: Vec<FirewallEntry>,
}

/// Top-level routing document.
#[derive(Debug, Default, Deserialize)]
pub struct RoutesConfig {
    #[serde(default)]
    pub routed_networks: NetworkSelectionSpec,
    #[serde(default)]
    pub routes: Vec<RouteEntry>,
}

fn default_mtu() -> u16 {
    1280
}

/// Parse a relay entry into a [`RelayConfigInfo`].
fn parse_relay_entry(entry: &RelayEntry) -> Result<RelayConfigInfo> {
    let trimmed = entry.url.trim();
    if trimmed.is_empty() {
        anyhow::bail!("relay URL is empty");
    }
    if is_n0_default_relay(trimmed) {
        anyhow::bail!(
            "n0 default relay URL is not allowed in relay_sets: {trimmed}\n\
             n0 relays are reserved for DNS discovery.  Remove the \
             relay_sets entry and set 'dns: true' instead."
        );
    }
    let url: iroh::RelayUrl = trimmed
        .parse()
        .with_context(|| format!("Failed to parse relay URL: {trimmed}"))?;
    Ok(RelayConfigInfo {
        url,
        token: entry.token.clone(),
    })
}

/// Parses a YAML document, collecting unknown keys as warnings.
fn parse_yaml<T: DeserializeOwned>(contents: &str, what: &str) -> Result<Parsed<T>> {
    let contents = if contents.trim().is_empty() {
        "{}"
    } else {
        contents
    };
    let mut warnings = Vec::new();
    let value = serde_ignored::deserialize(yaml_serde::Deserializer::from_str(contents), |path| {
        let path = path.to_string();
        let message = match path.split('.').next().unwrap_or_default() {
            "firewall" | "routed_networks" | "routes" => format!(
                "ignoring `{path}` in {what}: packet policy is loaded from \
                 state/firewall.yaml and state/routes.yaml"
            ),
            _ => format!("ignoring unknown key `{path}` in {what}"),
        };
        warnings.push(message);
    })
    .with_context(|| format!("Failed to parse {what}"))?;
    Ok(Parsed { value, warnings })
}

/// Load and parse the endpoint config file at `path`. A missing file uses
/// the built-in defaults, so a fresh install can start before the operator
/// writes one.
pub fn load_config(path: &PathBuf) -> Result<Parsed<VpnEndpointConfig>> {
    match std::fs::read_to_string(path) {
        Ok(contents) => parse_endpoint_config(&contents),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => parse_endpoint_config(""),
        Err(error) => Err(error).context("Failed to read config file"),
    }
}

/// Parse the endpoint (transport/discovery) YAML from a string.
pub fn parse_endpoint_config(contents: &str) -> Result<Parsed<VpnEndpointConfig>> {
    let Parsed {
        value: config,
        warnings,
    } = parse_yaml::<VpnConfig>(contents, "config.yaml")?;

    // Parse each relay set independently.  Validate non-overlapping URLs
    // across sets (ignoring tokens — same URL with different tokens is
    // still a duplicate).
    let mut relay_configs: Vec<RelaySetConfig> = Vec::new();
    let mut seen_urls: HashSet<iroh::RelayUrl> = HashSet::new();

    for (i, rs) in config.relay_sets.iter().enumerate() {
        if rs.relays.is_empty() {
            anyhow::bail!("relay_set at position {} has no relay entries", i + 1);
        }
        let mut configs = Vec::new();
        for (j, entry) in rs.relays.iter().enumerate() {
            let info = parse_relay_entry(entry).map_err(|e| {
                anyhow::anyhow!(
                    "Invalid relay_set '{}' entry {}: {}",
                    rs.name.as_deref().unwrap_or(&format!("#{}", i + 1)),
                    j + 1,
                    e
                )
            })?;
            if !seen_urls.insert(info.url.clone()) {
                anyhow::bail!(
                    "Duplicate relay URL across relay sets: {}\n\
                     Each relay URL may only appear in one relay set.",
                    info.url
                );
            }
            configs.push(info);
        }
        relay_configs.push(RelaySetConfig {
            relays: configs,
            data_over_relay: rs.data_over_relay,
        });
    }

    let dns_upstreams = config
        .dns_upstreams
        .iter()
        .map(|spec| {
            DnsUpstream::parse(spec)
                .map_err(|e| anyhow::anyhow!("Invalid dns_upstreams entry: {e}"))
        })
        .collect::<Result<Vec<_>>>()?;

    // The base resolver defaults to the built-in Quad9/Google/Cloudflare
    // servers when not configured.
    let base_resolver = if config.base_resolver.is_empty() {
        default_base_resolver()
    } else {
        config
            .base_resolver
            .iter()
            .map(|spec| {
                parse_base_resolver_entry(spec)
                    .map_err(|e| anyhow::anyhow!("Invalid base_resolver entry: {e}"))
            })
            .collect::<Result<Vec<_>>>()?
    };

    Ok(Parsed {
        value: VpnEndpointConfig {
            dns: config.dns,
            mdns: config.mdns,
            mtu: config.mtu,
            forwarded_port: config.forwarded_port,
            dns_upstreams,
            base_resolver,
            relay_configs,
        },
        warnings,
    })
}

/// Parse the firewall document.
pub fn parse_firewall_config(contents: &str) -> Result<Parsed<Vec<FirewallRule>>> {
    let Parsed {
        value: config,
        warnings,
    } = parse_yaml::<FirewallConfig>(contents, "firewall.yaml")?;

    let mut firewall = Vec::new();
    for (fi, entry) in config.firewall.iter().enumerate() {
        let parsed = match &entry.ports {
            OneOrMany::One(spec) if spec.trim().eq_ignore_ascii_case("all") => ParsedPorts {
                ports: PortSet::all(),
                localhost: LocalhostPorts::none(),
            },
            ports => parse_port_config(ports.as_slice()).map_err(|e| {
                anyhow::anyhow!("Invalid ports at firewall entry {}: {}", fi + 1, e)
            })?,
        };
        firewall.push(FirewallRule {
            ports: parsed.ports,
            localhost_ports: parsed.localhost,
            networks: entry.networks.0.clone(),
        });
    }
    collect_localhost_ports(&firewall)
        .map_err(|e| anyhow::anyhow!("Invalid localhost ports: {}", e))?;

    Ok(Parsed {
        value: firewall,
        warnings,
    })
}

/// Parse the routing document.
pub fn parse_routes_config(contents: &str) -> Result<Parsed<RoutePolicy>> {
    let Parsed {
        value: config,
        warnings,
    } = parse_yaml::<RoutesConfig>(contents, "routes.yaml")?;

    let mut routes = Vec::new();
    for (ri, entry) in config.routes.iter().enumerate() {
        let router = parse_route_target(&entry.router, ri)?;
        let ranges = parse_route_ranges(entry.ranges.as_slice(), ri)?;
        if ranges.is_empty() {
            anyhow::bail!("routes entry at position {} has no ranges", ri + 1);
        }
        routes.push(RouteConfig { router, ranges });
    }

    Ok(Parsed {
        value: RoutePolicy {
            routed_networks: config.routed_networks.0,
            routes,
        },
        warnings,
    })
}
#[cfg(test)]
mod tests {
    use super::*;
    use crate::networks::Fingerprint;

    fn root_id(byte: u8) -> String {
        format!("{byte:02x}").repeat(32)
    }

    // ── Port parsing ──────────────────────────────────────────

    #[test]
    fn parses_port_spec_forms() {
        let cases = [
            ("80", 80, 80, PortProtocol::Both),
            ("443/tcp", 443, 443, PortProtocol::Tcp),
            ("8000-9000/udp", 8000, 9000, PortProtocol::Udp),
        ];
        for (spec, start, end, protocol) in cases {
            let parsed = parse_port_spec(spec).unwrap();
            assert_eq!(parsed.range.start, start, "spec {spec}");
            assert_eq!(parsed.range.end, end, "spec {spec}");
            assert_eq!(parsed.range.protocol, protocol, "spec {spec}");
        }
    }

    #[test]
    fn rejects_all_in_port_list() {
        let err = parse_port_config(&["80".into(), "all".into()]).unwrap_err();
        assert!(err.contains("not allowed"), "{err}");
    }

    #[test]
    fn rejects_none_as_a_firewall_port() {
        let yaml = "firewall:\n  - ports: none\n    networks: all\n";
        assert!(parse_firewall_config(yaml).is_err());
    }

    #[test]
    fn parses_localhost_marks() {
        let parsed = parse_port_config(&[
            "22".into(),
            "8000-8002/tcp/localhost_v4".into(),
            "9000/udp/localhost_v6".into(),
        ])
        .unwrap();
        assert!(parsed.ports.is_allowed(8002, PortProtocol::Tcp));
        assert!(parsed.localhost.v4.is_allowed(8000, PortProtocol::Tcp));
        assert!(parsed.localhost.v6.is_allowed(9000, PortProtocol::Udp));
    }

    #[test]
    fn rejects_ambiguous_localhost_protocol_suffix() {
        let err = parse_port_config(&["8080/localhost".into()]).unwrap_err();
        assert!(err.contains("invalid localhost suffix"), "{err}");
    }

    // ── Firewall and routing config ───────────────────────────

    #[test]
    fn parses_firewall_networks_and_all() {
        let id = root_id(1);
        let yaml = format!(
            r#"firewall:
  - ports:
      - 22
      - 443/tcp
    networks:
      - "{id}"
  - ports: all
    networks: all
"#
        );
        let config = parse_firewall_config(&yaml).unwrap().value;
        assert_eq!(config.len(), 2);
        assert_eq!(
            config[0].networks,
            NetworkSelection::Selectors(vec![NetworkSelector::Root(
                Fingerprint::from_hex(&id).unwrap()
            )])
        );
        assert!(config[0].ports.is_allowed(22, PortProtocol::Tcp));
        assert_eq!(config[1].networks, NetworkSelection::All);
        assert!(config[1].ports.is_allowed(12345, PortProtocol::Both));
    }

    #[test]
    fn parses_single_network_id_scalar() {
        let id = root_id(2);
        let yaml = format!("firewall:\n  - ports:\n      - 80\n    networks:\n      - \"{id}\"\n");
        let config = parse_firewall_config(&yaml).unwrap().value;
        assert_eq!(
            config[0].networks,
            NetworkSelection::Selectors(vec![NetworkSelector::Root(
                Fingerprint::from_hex(&id).unwrap()
            )])
        );
    }

    #[test]
    fn parses_network_name_selectors() {
        let yaml =
            "firewall:\n  - ports:\n      - 80\n    networks:\n      - \"mymesh.peerlan@10-dev\"\n";
        let config = parse_firewall_config(yaml).unwrap().value;
        assert_eq!(
            config[0].networks,
            NetworkSelection::Selectors(vec![NetworkSelector::Name(
                "mymesh.peerlan@10-dev".into()
            )])
        );

        let config = parse_routes_config("routed_networks: mymesh.peerlan\n")
            .unwrap()
            .value;
        assert_eq!(
            config.routed_networks,
            NetworkSelection::Selectors(vec![NetworkSelector::Name("mymesh.peerlan".into())])
        );
    }

    #[test]
    fn rejects_empty_firewall_network_list() {
        let yaml = "firewall:\n  - ports:\n      - 80\n    networks: []\n";
        let err = parse_firewall_config(yaml).unwrap_err();
        assert!(format!("{err:#}").contains("must not be empty"), "{err:#}");
    }

    #[test]
    fn rejects_invalid_network_id() {
        let yaml = "firewall:\n  - ports:\n      - 80\n    networks:\n      - nope\n";
        assert!(parse_firewall_config(yaml).is_err());
    }

    #[test]
    fn rejects_all_mixed_with_ids() {
        let id = root_id(3);
        let yaml = format!(
            "firewall:\n  - ports:\n      - 80\n    networks:\n      - all\n      - \"{id}\"\n"
        );
        assert!(parse_firewall_config(&yaml).is_err());
    }

    #[test]
    fn parses_routed_networks() {
        let id = root_id(4);
        let yaml = format!("routed_networks:\n  - \"{id}\"\n");
        let config = parse_routes_config(&yaml).unwrap().value;
        assert!(!config.routed_networks.is_empty());
        assert_eq!(
            config.routed_networks,
            NetworkSelection::Selectors(vec![NetworkSelector::Root(
                Fingerprint::from_hex(&id).unwrap()
            )])
        );

        let config = parse_routes_config("routed_networks: all\n").unwrap().value;
        assert_eq!(config.routed_networks, NetworkSelection::All);
    }

    #[test]
    fn parses_route_targets() {
        let endpoint = iroh::SecretKey::from_bytes(&[7u8; 32]).public();
        let yaml = format!(
            r#"routes:
  - router: {}
    ranges:
      - "2001:db8::/32"
  - router: "router.example.com"
    ranges: "2001:db9::/32"
"#,
            endpoint.to_z32()
        );
        let config = parse_routes_config(&yaml).unwrap().value;
        assert_eq!(config.routes[0].router, RouteTarget::Endpoint(endpoint));
        assert_eq!(
            config.routes[1].router,
            RouteTarget::Dns {
                name: "router.example.com".into()
            }
        );
    }

    #[test]
    fn rejects_invalid_route_target_and_overlay_range() {
        assert!(
            parse_routes_config(
                "routes:\n  - router: not-a-router\n    ranges:\n      - \"2001:db8::/32\"\n"
            )
            .is_err()
        );
        let id = root_id(5);
        assert!(
            parse_routes_config(&format!(
                "routes:\n  - router: \"{id}/router.example.com\"\n    ranges:\n      - \"2001:db8::/32\"\n"
            ))
            .is_err()
        );
        let endpoint = iroh::SecretKey::from_bytes(&[8u8; 32]).public();
        let yaml = format!(
            "routes:\n  - router: {}\n    ranges:\n      - \"0200::/8\"\n",
            endpoint.to_z32()
        );
        let err = parse_routes_config(&yaml).unwrap_err();
        assert!(format!("{err:#}").contains("overlay"), "{err:#}");
    }

    #[test]
    fn empty_endpoint_config_uses_defaults() {
        let parsed = parse_endpoint_config("").unwrap();
        assert!(parsed.value.dns);
        assert!(parsed.value.mdns);
        assert_eq!(parsed.value.mtu, 1280);
    }

    #[test]
    fn unknown_nested_fields_are_warnings() {
        let parsed = parse_firewall_config(
            "firewall:\n  - ports: [22]\n    networks: all\n    future_field: true\n",
        )
        .unwrap();
        assert!(
            parsed
                .warnings
                .iter()
                .any(|warning| warning.contains("future_field")),
            "{:?}",
            parsed.warnings
        );
    }

    #[test]
    fn unknown_top_level_fields_are_warnings() {
        let parsed = parse_endpoint_config("unknown_field: true\n").unwrap();
        assert!(
            parsed
                .warnings
                .iter()
                .any(|warning| warning.contains("unknown_field")),
            "{:?}",
            parsed.warnings
        );
    }

    #[test]
    fn parses_relay_sets_and_forwarded_port() {
        let yaml = r#"dns: false
forwarded_port: "4242:4243"
relay_sets:
  - relays:
      - url: https://relay.example.com
        token: secret
"#;
        let config = parse_endpoint_config(yaml).unwrap().value;
        assert!(!config.dns);
        assert_eq!(
            config.forwarded_port,
            Some(ForwardedPort {
                internal: 4242,
                external: 4243
            })
        );
        assert_eq!(config.relay_configs.len(), 1);
        assert_eq!(
            config.relay_configs[0].relays[0].token.as_deref(),
            Some("secret")
        );
    }

    #[test]
    fn forwarded_port_forms() {
        let tests = [
            ("4242", Some((4242, 4242))),
            ("\"4242\"", Some((4242, 4242))),
            ("\"4242:4243\"", Some((4242, 4243))),
            ("0", None),
            ("\"0:4243\"", None),
        ];
        fn run_test((spec, expected): (&str, Option<(u16, u16)>)) {
            let parsed = parse_endpoint_config(&format!("forwarded_port: {spec}\n"))
                .ok()
                .and_then(|config| config.value.forwarded_port)
                .map(|port| (port.internal, port.external));
            assert_eq!(parsed, expected, "forwarded_port: {spec}");
        }
        for test in tests {
            run_test(test);
        }
    }

    #[test]
    fn port_lists_accept_unquoted_numbers() {
        let rules =
            parse_firewall_config("firewall:\n  - ports: [80, 443/tcp]\n    networks: all\n")
                .unwrap()
                .value;
        assert_eq!(rules[0].ports.to_specs(), vec!["80", "443/tcp"]);
    }

    #[test]
    fn rejects_duplicate_relay_urls() {
        let yaml = r#"relay_sets:
  - relays:
      - url: https://same.example.com
  - relays:
      - url: https://same.example.com
"#;
        assert!(parse_endpoint_config(yaml).is_err());
    }

    #[test]
    fn parses_dns_upstreams() {
        let yaml = r#"dns_upstreams:
  - "https://cloudflare-dns.com/dns-query"
  - "tls://1.1.1.1"
"#;
        let config = parse_endpoint_config(yaml).unwrap().value;
        assert_eq!(config.dns_upstreams.len(), 2);
    }

    #[test]
    fn parses_localhost_ports_across_firewall_entries() {
        let yaml = r#"firewall:
  - ports:
      - 8080/tcp
    networks: all
  - ports:
      - 8080/tcp/localhost_v4
    networks: all
"#;
        let config = parse_firewall_config(yaml).unwrap().value;
        let collected = crate::access::collect_localhost_ports(&config).unwrap();
        assert!(collected.v4.is_allowed(8080, PortProtocol::Tcp));
    }
}
