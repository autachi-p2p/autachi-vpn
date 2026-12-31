//! Signed servers payloads (the servers and other DNS records) for root-signed networks.

use super::GrantSecretKey;
use super::devices::endpoint_id;
use super::grant::{DomainScope, SigningGrant, format_time, normalize_name, validate_dns_name};
use super::snapshot::{SignedSnapshot, SnapshotPayload};
pub use crate::one_or_many::OneOrMany;
use anyhow::{Context, Result, bail};
use iroh::EndpointId;
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};
use std::net::{Ipv4Addr, Ipv6Addr};
use time::OffsetDateTime;

pub const MAX_TTL: u32 = 7 * 24 * 60 * 60;

/// Supported signed DNS record types.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "UPPERCASE")]
pub enum RecordType {
    A,
    Aaaa,
    Cname,
    Mx,
    Txt,
    Ns,
    Srv,
    Ptr,
}

impl RecordType {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::A => "A",
            Self::Aaaa => "AAAA",
            Self::Cname => "CNAME",
            Self::Mx => "MX",
            Self::Txt => "TXT",
            Self::Ns => "NS",
            Self::Srv => "SRV",
            Self::Ptr => "PTR",
        }
    }
}

/// Short, so changed records (e.g. sync peer lists) reach clients quickly. The
/// resolver is in-process, so re-asking costs nothing noticeable.
const DEFAULT_TTL: u32 = 60;

fn default_record_type() -> RecordType {
    RecordType::Aaaa
}

fn is_default_record_type(rtype: &RecordType) -> bool {
    *rtype == RecordType::Aaaa
}

fn default_ttl() -> u32 {
    DEFAULT_TTL
}

fn is_default_ttl(ttl: &u32) -> bool {
    *ttl == DEFAULT_TTL
}

/// A device that has DNS names.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Server {
    #[serde(with = "endpoint_id")]
    pub endpoint: EndpointId,
    pub dns: OneOrMany,
}

impl Server {
    fn record(&self) -> DnsRecord {
        DnsRecord {
            name: self.dns.clone(),
            rtype: RecordType::Aaaa,
            ttl: DEFAULT_TTL,
            value: self.endpoint.to_z32().into(),
            preference: None,
            priority: None,
            weight: None,
            port: None,
        }
    }
}

/// One `dns_records` entry. `name` and `value` each take one string or a list: every
/// name gets every value. For TXT the values are the character-strings of a
/// single record instead (see doc/custom-dns.md).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DnsRecord {
    pub name: OneOrMany,
    #[serde(
        rename = "type",
        default = "default_record_type",
        skip_serializing_if = "is_default_record_type"
    )]
    pub rtype: RecordType,
    #[serde(default = "default_ttl", skip_serializing_if = "is_default_ttl")]
    pub ttl: u32,
    #[serde(default, skip_serializing_if = "OneOrMany::is_empty")]
    pub value: OneOrMany,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub preference: Option<u16>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub priority: Option<u16>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub weight: Option<u16>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub port: Option<u16>,
}

impl DnsRecord {
    fn canonical_key(&self) -> String {
        format!(
            "{}\u{0}{}\u{0}{:05}\u{0}{}\u{0}{:?}\u{0}{:?}\u{0}{:?}\u{0}{:?}",
            self.name.0.join("\u{1}"),
            self.rtype.as_str(),
            self.ttl,
            self.value.0.join("\u{1}"),
            self.preference,
            self.priority,
            self.weight,
            self.port,
        )
    }
}

/// The signed servers payload: the network's servers and other DNS records. The
/// signing grant is embedded so one JWS is self-contained up to the root trust
/// anchor.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ServersPayload {
    pub format: u32,
    pub version: String,
    pub signing: String,
    pub servers: Vec<Server>,
    pub dns_records: Vec<DnsRecord>,
}

/// The payload when servers were AAAA records with EndpointIDs.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct OldServersPayload {
    #[serde(rename = "format")]
    _format: u32,
    version: String,
    signing: String,
    records: Vec<DnsRecord>,
}

/// Moves the EndpointIDs out of the AAAA records. Their TTL gets lost.
fn split_old_records(records: Vec<DnsRecord>) -> (Vec<Server>, Vec<DnsRecord>) {
    let mut servers: BTreeMap<EndpointId, Vec<String>> = BTreeMap::new();
    let mut others = Vec::new();
    for mut record in records {
        let mut is_server = false;
        if record.rtype == RecordType::Aaaa {
            record.value.0.retain(|value| {
                let Ok(id) = EndpointId::from_z32(value.trim()) else {
                    return true;
                };
                let names = record.name.iter().cloned();
                servers.entry(id).or_default().extend(names);
                is_server = true;
                false
            });
        }
        if !is_server || !record.value.is_empty() {
            others.push(record);
        }
    }
    let servers = servers.into_iter().map(|(endpoint, names)| Server {
        endpoint,
        dns: names.into(),
    });
    (servers.collect(), others)
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct ServersInput {
    #[serde(default)]
    servers: Vec<Server>,
    #[serde(default)]
    dns_records: Vec<DnsRecord>,
}

impl ServersPayload {
    pub fn endpoint_ids(&self) -> BTreeSet<EndpointId> {
        self.servers.iter().map(|server| server.endpoint).collect()
    }

    pub fn lookup(&self, name: &str, qtype: Option<RecordType>) -> Lookup {
        let name = normalize_name(name);
        let exact = self.records_at(&name);
        if !exact.is_empty() {
            return select(exact, qtype);
        }

        if let Some(label_start) = name.find('.') {
            let mut parent = &name[label_start + 1..];
            loop {
                let matches = self.records_at(&format!("*.{parent}"));
                if !matches.is_empty() {
                    return select(matches, qtype);
                }
                let Some(next) = parent.find('.') else {
                    break;
                };
                parent = &parent[next + 1..];
            }
        }

        let suffix = format!(".{name}");
        if names(&self.servers, &self.dns_records).any(|(owner, _)| owner.ends_with(&suffix)) {
            return Lookup::NoData;
        }
        Lookup::NxDomain
    }

    fn records_at(&self, name: &str) -> Vec<DnsRecord> {
        let servers = self.servers.iter();
        let servers = servers.filter(|server| server.dns.contains(name));
        let records = self.dns_records.iter();
        let records = records.filter(|record| record.name.contains(name));
        servers
            .map(Server::record)
            .chain(records.cloned())
            .collect()
    }
}

/// All DNS names with the types of their records.
fn names<'a>(
    servers: &'a [Server],
    records: &'a [DnsRecord],
) -> impl Iterator<Item = (&'a String, RecordType)> {
    let servers = servers.iter().map(|server| (&server.dns, RecordType::Aaaa));
    let records = records.iter().map(|record| (&record.name, record.rtype));
    servers
        .chain(records)
        .flat_map(|(names, rtype)| names.iter().map(move |name| (name, rtype)))
}

fn select(records: Vec<DnsRecord>, qtype: Option<RecordType>) -> Lookup {
    let cname = records
        .iter()
        .find(|record| record.rtype == RecordType::Cname)
        .cloned();
    if let Some(cname) = cname
        && qtype != Some(RecordType::Cname)
    {
        return Lookup::Records(vec![cname]);
    }
    match qtype {
        None => Lookup::Records(records),
        Some(qtype) => {
            let matching: Vec<DnsRecord> = records
                .into_iter()
                .filter(|record| record.rtype == qtype)
                .collect();
            if matching.is_empty() {
                Lookup::NoData
            } else {
                Lookup::Records(matching)
            }
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Lookup {
    Records(Vec<DnsRecord>),
    NoData,
    NxDomain,
}

fn normalize_records(records: Vec<DnsRecord>, scope: &DomainScope) -> Result<Vec<DnsRecord>> {
    let mut records = records;
    for record in &mut records {
        normalize_record(record, scope)?;
    }
    records.sort_by_key(DnsRecord::canonical_key);
    records.dedup();
    Ok(records)
}

fn normalize_servers(mut servers: Vec<Server>, scope: &DomainScope) -> Result<Vec<Server>> {
    for server in &mut servers {
        let id = server.endpoint.to_z32();
        if server.dns.is_empty() {
            bail!("server {id} needs at least one DNS name");
        }
        normalize_names(&mut server.dns, scope)?;
        // The first name is the main one, so their order stays.
        let mut unique = BTreeSet::new();
        server.dns.0.retain(|name| unique.insert(name.clone()));
    }
    servers.sort_by_key(|server| server.endpoint);
    if let Some(pair) = servers
        .windows(2)
        .find(|pair| pair[0].endpoint == pair[1].endpoint)
    {
        bail!("duplicate server {}", pair[0].endpoint.to_z32());
    }
    Ok(servers)
}

/// A name with a CNAME record can't have any other record.
fn check_cnames(servers: &[Server], records: &[DnsRecord]) -> Result<()> {
    let mut counts: BTreeMap<&str, (usize, usize)> = BTreeMap::new();
    for (name, rtype) in names(servers, records) {
        let (all, cnames) = counts.entry(name).or_default();
        *all += 1;
        *cnames += usize::from(rtype == RecordType::Cname);
    }
    for (name, (all, cnames)) in counts {
        if cnames > 1 {
            bail!("multiple CNAME records at {name}");
        }
        if cnames == 1 && all > 1 {
            bail!("CNAME at {name} cannot coexist with other records");
        }
    }
    Ok(())
}

fn normalize_record(record: &mut DnsRecord, scope: &DomainScope) -> Result<()> {
    if record.name.0.is_empty() {
        bail!("DNS record needs at least one name");
    }
    normalize_names(&mut record.name, scope)?;
    record.name.0.sort();
    record.name.0.dedup();
    let owner = record.name.0.join(", ");
    if record.ttl > MAX_TTL {
        bail!("TTL {} exceeds maximum {MAX_TTL} at {owner}", record.ttl);
    }

    if record.rtype == RecordType::Txt {
        // The values are one record's character-strings: order matters.
        if record.value.0.is_empty() {
            record.value.0.push(String::new());
        }
        if record.value.iter().any(|value| value.len() > 255) {
            bail!("TXT string at {owner} is longer than 255 bytes");
        }
        return Ok(());
    }

    if record.value.0.is_empty() {
        bail!("{} record at {owner} needs a value", record.rtype.as_str());
    }
    match record.rtype {
        RecordType::Mx if record.preference.is_none() => {
            bail!("MX record at {owner} needs a preference")
        }
        RecordType::Srv => {
            if record.port.is_none() {
                bail!("SRV record at {owner} needs a port");
            }
            record.priority.get_or_insert(0);
            record.weight.get_or_insert(0);
        }
        RecordType::Cname if record.value.0.len() > 1 => {
            bail!("CNAME at {owner} must have exactly one value")
        }
        _ => {}
    }
    for value in &mut record.value.0 {
        *value = normalize_value(record.rtype, value, &owner)?;
    }
    record.value.0.sort();
    record.value.0.dedup();
    Ok(())
}

/// Normalize one non-TXT value of a `rtype` record at `owner`.
fn normalize_value(rtype: RecordType, value: &str, owner: &str) -> Result<String> {
    let value = value.trim();
    match rtype {
        RecordType::A => {
            let ip = value.parse::<Ipv4Addr>().map_err(|_| {
                anyhow::anyhow!("A record at {owner} must contain an IPv4 address (got '{value}')")
            })?;
            Ok(ip.to_string())
        }
        RecordType::Aaaa => {
            if let Ok(ip) = value.parse::<Ipv6Addr>() {
                if ip.octets()[0] == 0x02 {
                    bail!("AAAA record at {owner} uses the Autachi VPN overlay range");
                }
                return Ok(ip.to_string());
            }
            if EndpointId::from_z32(value).is_ok() {
                bail!("AAAA record at {owner} has an EndpointID; use `dns` of the device instead");
            }
            bail!("AAAA record at {owner} must contain an IPv6 address (got '{value}')")
        }
        RecordType::Cname | RecordType::Ns | RecordType::Ptr | RecordType::Mx | RecordType::Srv => {
            normalize_dns_name(value, false)
        }
        RecordType::Txt => Ok(value.to_string()),
    }
}

fn normalize_names(names: &mut OneOrMany, scope: &DomainScope) -> Result<()> {
    for name in &mut names.0 {
        *name = normalize_dns_name(name, true)?;
        if !scope.covers(name) {
            bail!("record name {name} is outside the root grant's permitted domain");
        }
    }
    Ok(())
}

pub(super) fn normalize_dns_name(name: &str, allow_wildcard: bool) -> Result<String> {
    let name = normalize_name(name);
    validate_dns_name(&name)?;
    for (index, label) in name.split('.').enumerate() {
        if label.contains('*') && !(allow_wildcard && index == 0 && label == "*") {
            bail!("wildcards are only allowed as the leftmost label: {name}");
        }
    }
    Ok(name)
}

/// A signed servers snapshot with its verified signing chain.
pub type ServersJws = SignedSnapshot<ServersPayload>;

impl SnapshotPayload for ServersPayload {
    const FORMAT: u32 = 3;
    const OLD_FORMAT: u32 = 2;
    const NAME: &'static str = "servers";

    fn from_old(payload: &[u8], _signing: &SigningGrant) -> Result<Self> {
        let old: OldServersPayload = serde_json::from_slice(payload)?;
        let (servers, dns_records) = split_old_records(old.records);
        Ok(Self {
            format: Self::FORMAT,
            version: old.version,
            signing: old.signing,
            servers,
            dns_records,
        })
    }

    fn normalize(self, signing: &SigningGrant) -> Result<Self> {
        let scope = &signing.root.scope;
        let servers = normalize_servers(self.servers, scope)?;
        let dns_records = normalize_records(self.dns_records, scope)?;
        check_cnames(&servers, &dns_records)?;
        // Members sync from seeds and servers, so a network without either could
        // never spread an update.
        if signing.seed_ids().is_empty() && servers.is_empty() {
            bail!("a network needs at least one seed or server (a device with `seed` or `dns`)");
        }
        Ok(Self {
            servers,
            dns_records,
            ..self
        })
    }
}

impl ServersJws {
    /// Signs YAML with the `servers` and `dns_records`.
    pub fn sign(
        yaml: &str,
        version: OffsetDateTime,
        signing: &SigningGrant,
        signing_key: &GrantSecretKey,
    ) -> Result<Self> {
        let input: ServersInput =
            yaml_serde::from_str(yaml).context("failed to parse servers YAML")?;
        Self::sign_servers(
            input.servers,
            input.dns_records,
            version,
            signing,
            signing_key,
        )
    }

    pub fn sign_servers(
        servers: Vec<Server>,
        dns_records: Vec<DnsRecord>,
        version: OffsetDateTime,
        signing: &SigningGrant,
        signing_key: &GrantSecretKey,
    ) -> Result<Self> {
        let payload = ServersPayload {
            format: ServersPayload::FORMAT,
            version: format_time(version)?,
            signing: signing.jws.clone(),
            servers,
            dns_records,
        };
        Self::sign_payload(payload.normalize(signing)?, signing, signing_key)
    }

    pub fn seed_ids(&self) -> &BTreeSet<EndpointId> {
        self.signing.seed_ids()
    }

    pub fn endpoint_ids(&self) -> BTreeSet<EndpointId> {
        self.payload.endpoint_ids()
    }

    /// Whether `endpoint` is a seed or server in this snapshot.
    pub fn is_sync_capable(&self, endpoint: EndpointId) -> bool {
        self.seed_ids().contains(&endpoint) || self.endpoint_ids().contains(&endpoint)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn record_defaults_to_aaaa_with_default_ttl() {
        let input: ServersInput = yaml_serde::from_str(
            "dns_records:\n  - name: server.example.vpn\n    value: 192.0.2.1\n",
        )
        .unwrap();
        assert_eq!(input.dns_records[0].rtype, RecordType::Aaaa);
        assert_eq!(input.dns_records[0].ttl, DEFAULT_TTL);
    }

    #[test]
    fn default_record_fields_are_omitted_from_yaml() {
        let record = DnsRecord {
            name: "server.example.vpn".into(),
            rtype: RecordType::Aaaa,
            ttl: DEFAULT_TTL,
            value: "2001:db8::1".into(),
            preference: None,
            priority: None,
            weight: None,
            port: None,
        };
        let yaml = yaml_serde::to_string(&record).unwrap();
        assert!(!yaml.contains("type:"), "{yaml}");
        assert!(!yaml.contains("ttl:"), "{yaml}");
    }

    #[test]
    fn wildcard_matches_closest_encloser() {
        let payload = ServersPayload {
            format: ServersPayload::FORMAT,
            version: "2026-01-01T00:00:00Z".into(),
            signing: String::new(),
            servers: vec![],
            dns_records: vec![DnsRecord {
                name: "*.example.vpn".into(),
                rtype: RecordType::A,
                ttl: 60,
                value: "192.0.2.1".into(),
                preference: None,
                priority: None,
                weight: None,
                port: None,
            }],
        };
        assert!(matches!(
            payload.lookup("www.example.vpn", Some(RecordType::A)),
            Lookup::Records(_)
        ));
        assert!(matches!(
            payload.lookup("example.vpn", Some(RecordType::A)),
            Lookup::NoData
        ));
    }

    fn parse_records(yaml: &str) -> Result<Vec<DnsRecord>> {
        let input: ServersInput = yaml_serde::from_str(yaml)?;
        let scope = DomainScope::new("example.vpn")?;
        let servers = normalize_servers(input.servers, &scope)?;
        let records = normalize_records(input.dns_records, &scope)?;
        check_cnames(&servers, &records)?;
        Ok(records)
    }

    /// Expected `(names, values)` of each stored record.
    type Stored<'a> = &'a [(&'a [&'a str], &'a [&'a str])];

    #[test]
    fn names_and_values_take_one_or_many() {
        // (case, YAML records, expected stored records)
        let cases: [(&str, &str, Stored); 4] = [
            (
                "one name, many IPs",
                "- name: a.example.vpn\n  type: A\n  value: [192.0.2.2, 192.0.2.1, 192.0.2.2]\n",
                &[(&["a.example.vpn"], &["192.0.2.1", "192.0.2.2"])],
            ),
            (
                "many names, one IP",
                "- name: [B.example.vpn, a.example.vpn]\n  type: A\n  value: 192.0.2.1\n",
                &[(&["a.example.vpn", "b.example.vpn"], &["192.0.2.1"])],
            ),
            (
                "many names, many IPs",
                "- name: [a.example.vpn, b.example.vpn]\n  value: ['2001:db8::2', '2001:db8::1']\n",
                &[(
                    &["a.example.vpn", "b.example.vpn"],
                    &["2001:db8::1", "2001:db8::2"],
                )],
            ),
            (
                "TXT keeps string order",
                "- name: t.example.vpn\n  type: TXT\n  value: [z, a]\n",
                &[(&["t.example.vpn"], &["z", "a"])],
            ),
        ];
        for (case, yaml, expected) in cases {
            let records = parse_records(&format!("dns_records:\n{yaml}")).expect(case);
            let got: Vec<(Vec<&str>, Vec<&str>)> = records
                .iter()
                .map(|r| {
                    (
                        r.name.iter().map(String::as_str).collect(),
                        r.value.iter().map(String::as_str).collect(),
                    )
                })
                .collect();
            let expected: Vec<(Vec<&str>, Vec<&str>)> = expected
                .iter()
                .map(|(names, values)| (names.to_vec(), values.to_vec()))
                .collect();
            assert_eq!(got, expected, "{case}");
        }
    }

    #[test]
    fn invalid_multi_value_records_are_rejected() {
        let cases = [
            ("no name", "- name: []\n  value: '2001:db8::1'\n"),
            ("no value", "- name: a.example.vpn\n"),
            (
                "CNAME with two targets",
                "- name: a.example.vpn\n  type: CNAME\n  value: [b.example.vpn, c.example.vpn]\n",
            ),
            (
                "CNAME next to another record via a name list",
                "- name: a.example.vpn\n  type: CNAME\n  value: c.example.vpn\n- name: [a.example.vpn, b.example.vpn]\n  value: '2001:db8::1'\n",
            ),
            (
                "one bad value in a list",
                "- name: a.example.vpn\n  type: A\n  value: [192.0.2.1, nope]\n",
            ),
        ];
        for (case, yaml) in cases {
            assert!(
                parse_records(&format!("dns_records:\n{yaml}")).is_err(),
                "{case} should be rejected"
            );
        }
    }

    #[test]
    fn lookup_matches_any_listed_name() {
        let records = parse_records(
            "dns_records:\n- name: [a.example.vpn, b.sub.example.vpn]\n  value: '2001:db8::1'\n",
        )
        .unwrap();
        let payload = ServersPayload {
            format: ServersPayload::FORMAT,
            version: "2026-01-01T00:00:00Z".into(),
            signing: String::new(),
            servers: vec![],
            dns_records: records,
        };
        let cases = [
            ("a.example.vpn", true),
            ("b.sub.example.vpn", true),
            ("sub.example.vpn", false),
        ];
        for (name, found) in cases {
            assert_eq!(
                matches!(
                    payload.lookup(name, Some(RecordType::Aaaa)),
                    Lookup::Records(_)
                ),
                found,
                "lookup({name})"
            );
        }
        assert_eq!(
            payload.lookup("sub.example.vpn", Some(RecordType::Aaaa)),
            Lookup::NoData,
            "empty non-terminal"
        );
    }

    #[test]
    fn single_values_serialize_as_plain_strings() {
        let records = parse_records(
            "dns_records:\n- name: a.example.vpn\n  value: ['2001:db8::1', '2001:db8::2']\n",
        )
        .unwrap();
        let yaml = yaml_serde::to_string(&records).unwrap();
        assert!(yaml.contains("name: a.example.vpn\n"), "{yaml}");
        assert!(yaml.contains("- 2001:db8::2"), "{yaml}");
    }
}
