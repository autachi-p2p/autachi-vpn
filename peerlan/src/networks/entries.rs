//! Signed DNS entries payloads for root-signed networks.

use super::GrantSecretKey;
use super::grant::{
    DomainScope, RootGrant, SigningGrant, format_time, normalize_name, parse_time,
    validate_dns_name,
};
use super::relays::{NetworkRelaySet, NetworkRelays};
use super::snapshot::{SignedSnapshot, SnapshotPayload};
pub use crate::one_or_many::OneOrMany;
use anyhow::{Context, Result, bail};
use iroh::EndpointId;
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};
use std::net::{Ipv4Addr, Ipv6Addr};
use time::OffsetDateTime;

pub const ENTRIES_FORMAT: u32 = 2;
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

/// One `dns` entry. `name` and `value` each take one string or a list: every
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

/// The signed entries payload: the network's DNS records and relays.  The
/// signing grant is embedded so one JWS is self-contained up to the root
/// trust anchor.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct EntriesPayload {
    pub format: u32,
    pub version: String,
    pub signing: String,
    pub relays: NetworkRelays,
    pub records: Vec<DnsRecord>,
}

/// CLI input form.  Seeds are part of the root-signed signing grant, so a
/// `seeds` field in the YAML is rejected explicitly.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct EntriesInput {
    #[serde(default)]
    pub format: Option<u32>,
    #[serde(default)]
    pub version: Option<String>,
    #[serde(default)]
    pub seeds: Option<Vec<String>>,
    pub n0: bool,
    #[serde(default)]
    pub relay_sets: Vec<NetworkRelaySet>,
    pub records: Vec<DnsRecord>,
}

impl EntriesPayload {
    pub fn from_yaml(
        input: &str,
        version: OffsetDateTime,
        root: &RootGrant,
        signing: &SigningGrant,
    ) -> Result<Self> {
        let input: EntriesInput =
            yaml_serde::from_str(input).context("failed to parse DNS entries YAML")?;
        if input.seeds.is_some() {
            bail!(
                "seeds belong to the root-signed signing grant; use `peerlan network key generate signing --config ...`"
            );
        }
        if let Some(format) = input.format
            && format != ENTRIES_FORMAT
        {
            bail!("unsupported DNS entries format {format}");
        }
        let _ = &input.version;
        let relays = NetworkRelays {
            n0: input.n0,
            relay_sets: input.relay_sets,
        };
        Self::from_records(input.records, relays, version, root, signing)
    }

    pub fn from_records(
        records: Vec<DnsRecord>,
        relays: NetworkRelays,
        version: OffsetDateTime,
        root: &RootGrant,
        signing: &SigningGrant,
    ) -> Result<Self> {
        if !signing.root.is_same(root) {
            bail!("signing grant does not belong to the root grant");
        }
        let records = normalize_records(records, &root.scope)?;
        Ok(Self {
            format: ENTRIES_FORMAT,
            version: format_time(version)?,
            signing: signing.jws.clone(),
            relays: relays.normalize()?,
            records,
        })
    }

    pub fn version_time(&self) -> Result<OffsetDateTime> {
        parse_time(&self.version)
    }

    /// EndpointIDs referenced by AAAA values in this snapshot.
    pub fn endpoint_ids(&self) -> Result<Vec<EndpointId>> {
        let mut endpoints = BTreeSet::new();
        for record in &self.records {
            if record.rtype == RecordType::Aaaa {
                endpoints.extend(
                    record
                        .value
                        .iter()
                        .filter_map(|value| EndpointId::from_z32(value).ok()),
                );
            }
        }
        Ok(endpoints.into_iter().collect())
    }

    pub fn lookup(&self, name: &str, qtype: Option<RecordType>) -> Lookup {
        let name = normalize_name(name);
        let exact: Vec<DnsRecord> = self
            .records
            .iter()
            .filter(|record| record.name.contains(&name))
            .cloned()
            .collect();
        if !exact.is_empty() {
            return select(exact, qtype);
        }

        if let Some(label_start) = name.find('.') {
            let mut parent = &name[label_start + 1..];
            loop {
                let wildcard = format!("*.{parent}");
                let matches: Vec<DnsRecord> = self
                    .records
                    .iter()
                    .filter(|record| record.name.contains(&wildcard))
                    .cloned()
                    .collect();
                if !matches.is_empty() {
                    return select(matches, qtype);
                }
                let Some(next) = parent.find('.') else {
                    break;
                };
                parent = &parent[next + 1..];
            }
        }

        if self
            .records
            .iter()
            .flat_map(|record| record.name.iter())
            .any(|owner| owner.ends_with(&format!(".{name}")))
        {
            return Lookup::NoData;
        }
        Lookup::NxDomain
    }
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

    let mut names: BTreeMap<&str, (usize, usize)> = BTreeMap::new();
    for record in &records {
        for name in record.name.iter() {
            let (all, cnames) = names.entry(name).or_default();
            *all += 1;
            *cnames += usize::from(record.rtype == RecordType::Cname);
        }
    }
    for (name, (all, cnames)) in names {
        if cnames > 1 {
            bail!("multiple CNAME records at {name}");
        }
        if cnames == 1 && all > 1 {
            bail!("CNAME at {name} cannot coexist with other records");
        }
    }

    records.sort_by_key(DnsRecord::canonical_key);
    records.dedup();
    Ok(records)
}

fn normalize_record(record: &mut DnsRecord, scope: &DomainScope) -> Result<()> {
    if record.name.0.is_empty() {
        bail!("DNS record needs at least one name");
    }
    for name in &mut record.name.0 {
        *name = normalize_owner_name(name)?;
        if !scope.covers(name) {
            bail!("record name {name} is outside the root grant's permitted domain");
        }
    }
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
                    bail!("AAAA record at {owner} uses the PeerLAN overlay range");
                }
                return Ok(ip.to_string());
            }
            EndpointId::from_z32(value).map_err(|_| {
                anyhow::anyhow!(
                    "AAAA record at {owner} must contain an IPv6 address or an EndpointID"
                )
            })?;
            Ok(value.to_ascii_lowercase())
        }
        RecordType::Cname | RecordType::Ns | RecordType::Ptr | RecordType::Mx | RecordType::Srv => {
            normalize_dns_name(value, false)
        }
        RecordType::Txt => Ok(value.to_string()),
    }
}

fn normalize_owner_name(name: &str) -> Result<String> {
    normalize_dns_name(name, true)
}

fn normalize_dns_name(name: &str, allow_wildcard: bool) -> Result<String> {
    let name = normalize_name(name);
    validate_dns_name(&name)?;
    for (index, label) in name.split('.').enumerate() {
        if label.contains('*') && !(allow_wildcard && index == 0 && label == "*") {
            bail!("wildcards are only allowed as the leftmost label: {name}");
        }
    }
    Ok(name)
}

/// A signed DNS entries snapshot with its verified signing chain.
pub type EntriesJws = SignedSnapshot<EntriesPayload>;

impl SnapshotPayload for EntriesPayload {
    const TYP: &'static str = "peerlan-network-dns+jws";
    const FORMAT: u32 = ENTRIES_FORMAT;
    const NAME: &'static str = "DNS entries";

    fn format(&self) -> u32 {
        self.format
    }

    fn version(&self) -> &str {
        &self.version
    }

    fn signing(&self) -> &str {
        &self.signing
    }

    fn normalize(self, signing: &SigningGrant) -> Result<Self> {
        let records = normalize_records(self.records, &signing.root.scope)?;
        let relays = self.relays.normalize()?;
        Ok(Self {
            records,
            relays,
            ..self
        })
    }
}

impl EntriesJws {
    pub fn sign(
        entries_yaml: &str,
        version: OffsetDateTime,
        root: &RootGrant,
        signing: &SigningGrant,
        signing_key: &GrantSecretKey,
    ) -> Result<Self> {
        let payload = EntriesPayload::from_yaml(entries_yaml, version, root, signing)?;
        Self::sign_payload(payload, signing, signing_key)
    }

    pub fn sign_records(
        records: Vec<DnsRecord>,
        relays: NetworkRelays,
        version: OffsetDateTime,
        root: &RootGrant,
        signing: &SigningGrant,
        signing_key: &GrantSecretKey,
    ) -> Result<Self> {
        let payload = EntriesPayload::from_records(records, relays, version, root, signing)?;
        Self::sign_payload(payload, signing, signing_key)
    }

    pub fn seed_ids(&self) -> Result<Vec<EndpointId>> {
        self.signing.seed_ids()
    }

    pub fn endpoint_ids(&self) -> Result<Vec<EndpointId>> {
        self.payload.endpoint_ids()
    }

    /// Whether `endpoint` is a seed or DNS-listed server in this snapshot.
    pub fn is_sync_capable(&self, endpoint: EndpointId) -> bool {
        self.seed_ids().is_ok_and(|seeds| seeds.contains(&endpoint))
            || self
                .endpoint_ids()
                .is_ok_and(|servers| servers.contains(&endpoint))
    }

    pub fn to_yaml(&self) -> Result<String> {
        #[derive(Serialize)]
        struct Output<'a> {
            format: u32,
            n0: bool,
            #[serde(skip_serializing_if = "<[_]>::is_empty")]
            relay_sets: &'a [NetworkRelaySet],
            records: &'a [DnsRecord],
        }
        yaml_serde::to_string(&Output {
            format: ENTRIES_FORMAT,
            n0: self.payload.relays.n0,
            relay_sets: &self.payload.relays.relay_sets,
            records: &self.payload.records,
        })
        .context("failed to serialize DNS entries YAML")
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn record_defaults_to_aaaa_with_default_ttl() {
        let input: EntriesInput = yaml_serde::from_str(
            "n0: true\nrecords:\n  - name: server.example.peerlan\n    value: 192.0.2.1\n",
        )
        .unwrap();
        assert_eq!(input.records[0].rtype, RecordType::Aaaa);
        assert_eq!(input.records[0].ttl, DEFAULT_TTL);
    }

    #[test]
    fn default_record_fields_are_omitted_from_yaml() {
        let record = DnsRecord {
            name: "server.example.peerlan".into(),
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
        let payload = EntriesPayload {
            format: ENTRIES_FORMAT,
            version: "2026-01-01T00:00:00Z".into(),
            signing: String::new(),
            relays: NetworkRelays {
                n0: true,
                relay_sets: Vec::new(),
            },
            records: vec![DnsRecord {
                name: "*.example.peerlan".into(),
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
            payload.lookup("www.example.peerlan", Some(RecordType::A)),
            Lookup::Records(_)
        ));
        assert!(matches!(
            payload.lookup("example.peerlan", Some(RecordType::A)),
            Lookup::NoData
        ));
    }

    fn parse_records(yaml: &str) -> Result<Vec<DnsRecord>> {
        let input: EntriesInput = yaml_serde::from_str(&format!("n0: true\n{yaml}"))?;
        let scope = DomainScope::new("example.peerlan")?;
        normalize_records(input.records, &scope)
    }

    /// Expected `(names, values)` of each stored record.
    type Stored<'a> = &'a [(&'a [&'a str], &'a [&'a str])];

    #[test]
    fn names_and_values_take_one_or_many() {
        // (case, YAML records, expected stored records)
        let cases: [(&str, &str, Stored); 4] = [
            (
                "one name, many IPs",
                "- name: a.example.peerlan\n  type: A\n  value: [192.0.2.2, 192.0.2.1, 192.0.2.2]\n",
                &[(&["a.example.peerlan"], &["192.0.2.1", "192.0.2.2"])],
            ),
            (
                "many names, one IP",
                "- name: [B.example.peerlan, a.example.peerlan]\n  type: A\n  value: 192.0.2.1\n",
                &[(&["a.example.peerlan", "b.example.peerlan"], &["192.0.2.1"])],
            ),
            (
                "many names, many IPs",
                "- name: [a.example.peerlan, b.example.peerlan]\n  value: ['2001:db8::2', '2001:db8::1']\n",
                &[(
                    &["a.example.peerlan", "b.example.peerlan"],
                    &["2001:db8::1", "2001:db8::2"],
                )],
            ),
            (
                "TXT keeps string order",
                "- name: t.example.peerlan\n  type: TXT\n  value: [z, a]\n",
                &[(&["t.example.peerlan"], &["z", "a"])],
            ),
        ];
        for (case, yaml, expected) in cases {
            let records = parse_records(&format!("records:\n{yaml}")).expect(case);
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
            ("no value", "- name: a.example.peerlan\n"),
            (
                "CNAME with two targets",
                "- name: a.example.peerlan\n  type: CNAME\n  value: [b.example.peerlan, c.example.peerlan]\n",
            ),
            (
                "CNAME next to another record via a name list",
                "- name: a.example.peerlan\n  type: CNAME\n  value: c.example.peerlan\n- name: [a.example.peerlan, b.example.peerlan]\n  value: '2001:db8::1'\n",
            ),
            (
                "one bad value in a list",
                "- name: a.example.peerlan\n  type: A\n  value: [192.0.2.1, nope]\n",
            ),
        ];
        for (case, yaml) in cases {
            assert!(
                parse_records(&format!("records:\n{yaml}")).is_err(),
                "{case} should be rejected"
            );
        }
    }

    #[test]
    fn lookup_matches_any_listed_name() {
        let records = parse_records(
            "records:\n- name: [a.example.peerlan, b.sub.example.peerlan]\n  value: '2001:db8::1'\n",
        )
        .unwrap();
        let payload = EntriesPayload {
            format: ENTRIES_FORMAT,
            version: "2026-01-01T00:00:00Z".into(),
            signing: String::new(),
            relays: NetworkRelays {
                n0: true,
                relay_sets: Vec::new(),
            },
            records,
        };
        let cases = [
            ("a.example.peerlan", true),
            ("b.sub.example.peerlan", true),
            ("sub.example.peerlan", false),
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
            payload.lookup("sub.example.peerlan", Some(RecordType::Aaaa)),
            Lookup::NoData,
            "empty non-terminal"
        );
    }

    #[test]
    fn single_values_serialize_as_plain_strings() {
        let records = parse_records(
            "records:\n- name: a.example.peerlan\n  value: ['2001:db8::1', '2001:db8::2']\n",
        )
        .unwrap();
        let yaml = yaml_serde::to_string(&records).unwrap();
        assert!(yaml.contains("name: a.example.peerlan\n"), "{yaml}");
        assert!(yaml.contains("- 2001:db8::2"), "{yaml}");
    }
}
