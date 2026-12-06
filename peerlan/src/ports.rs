//! Port specifications and IPv6 ranges used by the firewall and router.

use std::net::Ipv6Addr;

// ── Port specification ───────────────────────────────────────────

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum PortProtocol {
    /// Both TCP and UDP.
    Both,
    /// TCP only.
    Tcp,
    /// UDP only.
    Udp,
}

impl PortProtocol {
    /// Lowercase protocol name for config diagnostics and logs.
    pub fn as_str(&self) -> &'static str {
        match self {
            PortProtocol::Both => "tcp+udp",
            PortProtocol::Tcp => "tcp",
            PortProtocol::Udp => "udp",
        }
    }
}

/// Loopback address family of a localhost-only port.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum LoopbackFamily {
    /// Forward to `127.0.0.1`.
    V4,
    /// Forward to `::1`.
    V6,
}

impl LoopbackFamily {
    /// Lowercase family name for config diagnostics and logs.
    pub fn as_str(&self) -> &'static str {
        match self {
            LoopbackFamily::V4 => "v4",
            LoopbackFamily::V6 => "v6",
        }
    }
}

/// A contiguous range of ports exposed on a network.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PortRange {
    pub(crate) start: u16,
    pub(crate) end: u16,
    pub(crate) protocol: PortProtocol,
}

impl PortRange {
    /// Returns true if the given port is in this range and matches the protocol.
    pub fn contains(&self, port: u16, proto: PortProtocol) -> bool {
        port >= self.start
            && port <= self.end
            && (self.protocol == PortProtocol::Both || self.protocol == proto)
    }

    pub(crate) fn new(start: u16, end: u16, protocol: PortProtocol) -> Result<Self, String> {
        if start > end {
            return Err(format!("Invalid port range: start {} > end {}", start, end));
        }
        Ok(Self {
            start,
            end,
            protocol,
        })
    }
}

/// A set of exposed ports.
///
/// An empty set means "no ports exposed" (inbound connections are only allowed
/// via connection tracking for outbound-initiated connections).
///
/// A set containing a single range 0-65535 with Both protocol means "all ports".
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PortSet {
    ranges: Vec<PortRange>,
}

impl Default for PortSet {
    fn default() -> Self {
        Self::none()
    }
}

impl PortSet {
    /// Create a PortSet that exposes all ports.
    pub fn all() -> Self {
        Self {
            ranges: vec![PortRange {
                start: 0,
                end: 65535,
                protocol: PortProtocol::Both,
            }],
        }
    }

    /// Create a PortSet that exposes no ports.
    pub fn none() -> Self {
        Self { ranges: vec![] }
    }

    /// Check if a given port+protocol is allowed.
    pub fn is_allowed(&self, port: u16, proto: PortProtocol) -> bool {
        self.ranges.iter().any(|r| r.contains(port, proto))
    }

    /// Iterate over all individual ports, expanding ranges and mapping
    /// [`PortProtocol::Both`] to separate TCP and UDP entries.
    pub fn iter(&self) -> impl Iterator<Item = (u16, PortProtocol)> + '_ {
        self.ranges.iter().flat_map(|range| {
            let protocols: [Option<PortProtocol>; 2] = match range.protocol {
                PortProtocol::Both => [Some(PortProtocol::Tcp), Some(PortProtocol::Udp)],
                proto => [Some(proto), None],
            };
            (range.start..=range.end).flat_map(move |port| {
                protocols
                    .into_iter()
                    .flatten()
                    .map(move |proto| (port, proto))
            })
        })
    }

    /// Returns every port/protocol contained in both sets, preserving ranges.
    pub fn intersection(&self, other: &PortSet) -> PortSet {
        let mut ranges = Vec::new();
        for a in &self.ranges {
            for b in &other.ranges {
                let start = a.start.max(b.start);
                let end = a.end.min(b.end);
                if start > end {
                    continue;
                }
                if let Some(protocol) = protocol_intersection(a.protocol, b.protocol) {
                    ranges.push(PortRange {
                        start,
                        end,
                        protocol,
                    });
                }
            }
        }
        PortSet::merge_ranges(ranges)
    }

    /// Returns true if this set exposes all ports.
    pub fn is_all_ports(&self) -> bool {
        self.ranges.len() == 1
            && self.ranges[0].start == 0
            && self.ranges[0].end == 65535
            && self.ranges[0].protocol == PortProtocol::Both
    }

    /// Returns the port specs of this set as strings (e.g. `"22/tcp"`,
    /// `"8000-9000/udp"`), the inverse of [`crate::config::parse_port_specs`].
    ///
    /// Used to persist the configured ports per network alongside the
    /// known hosts so config changes can be detected across restarts.
    pub fn to_specs(&self) -> Vec<String> {
        self.ranges
            .iter()
            .map(|r| {
                let suffix = match r.protocol {
                    PortProtocol::Both => "",
                    PortProtocol::Tcp => "/tcp",
                    PortProtocol::Udp => "/udp",
                };
                if r.start == r.end {
                    format!("{}{}", r.start, suffix)
                } else {
                    format!("{}-{}{}", r.start, r.end, suffix)
                }
            })
            .collect()
    }

    /// Returns true if no ports are exposed.
    pub fn is_empty(&self) -> bool {
        self.ranges.is_empty()
    }

    /// Compute the union of multiple port sets.
    pub fn union(sets: &[&PortSet]) -> PortSet {
        if sets.is_empty() {
            return PortSet::none();
        }
        if sets.iter().any(|s| s.is_all_ports()) {
            return PortSet::all();
        }
        let mut all_ranges: Vec<PortRange> = Vec::new();
        for set in sets {
            all_ranges.extend(set.ranges.iter().cloned());
        }
        PortSet::merge_ranges(all_ranges)
    }

    pub(crate) fn merge_ranges(mut ranges: Vec<PortRange>) -> PortSet {
        if ranges.is_empty() {
            return PortSet::none();
        }
        // Sort by protocol then by start port so adjacent ranges can be merged.
        ranges.sort_by(|a, b| {
            let pa = a.protocol as u8;
            let pb = b.protocol as u8;
            pa.cmp(&pb).then(a.start.cmp(&b.start))
        });
        let mut merged: Vec<PortRange> = Vec::new();
        for r in ranges {
            if let Some(last) = merged.last_mut() {
                // Merge into `last` if the protocol matches exactly.
                // A `Both` range never merges into a protocol-specific range
                // (handled below by the `if` guard).
                let can_merge = last.protocol == r.protocol && last.end + 1 >= r.start;
                if can_merge {
                    last.end = last.end.max(r.end);
                    continue;
                }
            }
            merged.push(r);
        }
        if merged
            .iter()
            .any(|r| r.protocol == PortProtocol::Both && r.start == 0 && r.end == 65535)
        {
            return PortSet::all();
        }
        PortSet { ranges: merged }
    }
}

/// The protocol shared by two ranges, if they overlap.
fn protocol_intersection(a: PortProtocol, b: PortProtocol) -> Option<PortProtocol> {
    use PortProtocol::*;
    match (a, b) {
        (Both, Both) => Some(Both),
        (Both, Tcp) | (Tcp, Both) => Some(Tcp),
        (Both, Udp) | (Udp, Both) => Some(Udp),
        (Tcp, Tcp) => Some(Tcp),
        (Udp, Udp) => Some(Udp),
        _ => None,
    }
}

/// Ports whose services listen only on loopback, split by address family.
///
/// These ports are also part of their firewall rule's [`PortSet`]. The marks
/// are used only to create overlay-address listeners that forward inbound
/// connections to the selected loopback address.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct LocalhostPorts {
    /// Ports forwarded to `127.0.0.1`.
    pub v4: PortSet,
    /// Ports forwarded to `::1`.
    pub v6: PortSet,
}

impl LocalhostPorts {
    /// Create marks for no ports.
    pub fn none() -> Self {
        Self::default()
    }

    /// Returns true if no port is marked.
    pub fn is_empty(&self) -> bool {
        self.v4.is_empty() && self.v6.is_empty()
    }

    /// Iterate over every marked port, expanding ranges and `Both`.
    pub fn iter(&self) -> impl Iterator<Item = (u16, PortProtocol, LoopbackFamily)> + '_ {
        self.v4
            .iter()
            .map(|(port, proto)| (port, proto, LoopbackFamily::V4))
            .chain(
                self.v6
                    .iter()
                    .map(|(port, proto)| (port, proto, LoopbackFamily::V6)),
            )
    }

    /// Returns every port/protocol marked for both address families.
    pub fn ambiguous(&self) -> PortSet {
        self.v4.intersection(&self.v6)
    }
}

// ── IPv6 range (router routes) ───────────────────────────────────

/// An IPv6 CIDR range (`prefix/prefix_len`), used for router routes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Ipv6Range {
    pub prefix: Ipv6Addr,
    pub prefix_len: u8,
}

impl Ipv6Range {
    /// Parses a `prefix/len` CIDR spec (e.g. `2001:db8::/32`).
    pub fn parse(spec: &str) -> Result<Self, String> {
        let (addr, len) = spec
            .split_once('/')
            .ok_or_else(|| format!("expected 'prefix/len', got: {spec}"))?;
        let prefix: Ipv6Addr = addr
            .trim()
            .parse()
            .map_err(|e| format!("invalid IPv6 prefix in {spec}: {e}"))?;
        let prefix_len: u8 = len
            .trim()
            .parse()
            .map_err(|e| format!("invalid prefix length in {spec}: {e}"))?;
        if prefix_len > 128 {
            return Err(format!("prefix length exceeds 128 in {spec}"));
        }
        Ok(Self { prefix, prefix_len })
    }

    /// Whether `ip` is inside this range.
    pub fn contains(&self, ip: Ipv6Addr) -> bool {
        let bytes = self.prefix_len as usize / 8;
        let rem = self.prefix_len as usize % 8;
        let p = self.prefix.octets();
        let i = ip.octets();
        if i[..bytes] != p[..bytes] {
            return false;
        }
        if rem > 0 {
            let mask = 0xFF << (8 - rem);
            if i[bytes] & mask != p[bytes] & mask {
                return false;
            }
        }
        true
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn port_set_union_merges_ranges() {
        let all = PortSet::all();
        let none = PortSet::none();
        let union = PortSet::union(&[&none, &all]);
        assert!(union.is_all_ports());

        let left = PortSet::merge_ranges(vec![PortRange::new(80, 90, PortProtocol::Tcp).unwrap()]);
        let right =
            PortSet::merge_ranges(vec![PortRange::new(85, 100, PortProtocol::Tcp).unwrap()]);
        let merged = PortSet::union(&[&left, &right]);
        assert!(merged.is_allowed(100, PortProtocol::Tcp));
        assert!(!merged.is_allowed(80, PortProtocol::Udp));
    }

    #[test]
    fn port_set_intersection_respects_protocols() {
        let tcp = PortSet::merge_ranges(vec![PortRange::new(443, 443, PortProtocol::Tcp).unwrap()]);
        let both =
            PortSet::merge_ranges(vec![PortRange::new(443, 443, PortProtocol::Both).unwrap()]);
        assert_eq!(tcp.intersection(&both), tcp);
    }

    #[test]
    fn ipv6_range_contains() {
        let range = Ipv6Range::parse("2001:db8::/32").unwrap();
        assert!(range.contains("2001:db8::1".parse().unwrap()));
        assert!(range.contains("2001:db8:ffff::1".parse().unwrap()));
        assert!(!range.contains("2001:db9::1".parse().unwrap()));
    }

    #[test]
    fn localhost_ports_iterate_both_families() {
        let mut ports = LocalhostPorts::none();
        ports.v4 = PortSet::merge_ranges(vec![PortRange::new(80, 80, PortProtocol::Tcp).unwrap()]);
        ports.v6 = PortSet::merge_ranges(vec![PortRange::new(53, 53, PortProtocol::Udp).unwrap()]);
        let collected: Vec<_> = ports.iter().collect();
        assert!(collected.contains(&(80, PortProtocol::Tcp, LoopbackFamily::V4)));
        assert!(collected.contains(&(53, PortProtocol::Udp, LoopbackFamily::V6)));
    }
}
