//! Signed DNS entries payloads for root-signed networks.

use super::grant::{
    DomainScope, RootGrant, SigningGrant, format_time, normalize_name, parse_time,
    validate_dns_name,
};
use super::snapshot::{SignedSnapshot, SnapshotPayload};
use anyhow::{Context, Result, bail};
use iroh::{EndpointId, SecretKey};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};
use std::net::{Ipv4Addr, Ipv6Addr};
use time::OffsetDateTime;

pub const ENTRIES_FORMAT: u32 = 1;
pub const MAX_RECORDS: usize = 10_000;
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

const DEFAULT_TTL: u32 = 3600;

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

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DnsRecord {
    pub name: String,
    #[serde(
        rename = "type",
        default = "default_record_type",
        skip_serializing_if = "is_default_record_type"
    )]
    pub rtype: RecordType,
    #[serde(default = "default_ttl", skip_serializing_if = "is_default_ttl")]
    pub ttl: u32,
    #[serde(default)]
    pub value: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub preference: Option<u16>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub priority: Option<u16>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub weight: Option<u16>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub port: Option<u16>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub values: Vec<String>,
}

impl DnsRecord {
    fn canonical_key(&self) -> String {
        format!(
            "{}\u{0}{}\u{0}{:05}\u{0}{}\u{0}{:?}\u{0}{:?}\u{0}{:?}\u{0}{:?}\u{0}{}",
            self.name,
            self.rtype.as_str(),
            self.ttl,
            self.value,
            self.preference,
            self.priority,
            self.weight,
            self.port,
            self.values.join("\u{1}"),
        )
    }
}

/// The signed entries payload.  The signing grant is embedded so one JWS is
/// self-contained up to the root trust anchor.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct EntriesPayload {
    pub format: u32,
    pub version: String,
    pub signing: String,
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
        Self::from_records(input.records, version, root, signing)
    }

    pub fn from_records(
        records: Vec<DnsRecord>,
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
            if record.rtype == RecordType::Aaaa
                && let Ok(endpoint) = EndpointId::from_z32(&record.value)
            {
                endpoints.insert(endpoint);
            }
        }
        Ok(endpoints.into_iter().collect())
    }

    pub fn lookup(&self, name: &str, qtype: Option<RecordType>) -> Lookup {
        let name = normalize_name(name);
        let exact: Vec<DnsRecord> = self
            .records
            .iter()
            .filter(|record| record.name == name)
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
                    .filter(|record| record.name == wildcard)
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
            .any(|record| record.name.ends_with(&format!(".{name}")))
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
    if records.len() > MAX_RECORDS {
        bail!("too many DNS records ({} > {MAX_RECORDS})", records.len());
    }
    let mut records = records;
    for record in &mut records {
        normalize_record(record, scope)?;
    }

    let mut names: BTreeMap<String, Vec<&DnsRecord>> = BTreeMap::new();
    for record in &records {
        names.entry(record.name.clone()).or_default().push(record);
    }
    for (name, records) in &names {
        let cnames = records
            .iter()
            .filter(|record| record.rtype == RecordType::Cname)
            .count();
        if cnames > 1 {
            bail!("multiple CNAME records at {name}");
        }
        if cnames == 1 && records.len() > 1 {
            bail!("CNAME at {name} cannot coexist with other records");
        }
    }

    records.sort_by_key(DnsRecord::canonical_key);
    records.dedup();
    Ok(records)
}

fn normalize_record(record: &mut DnsRecord, scope: &DomainScope) -> Result<()> {
    if record.ttl > MAX_TTL {
        bail!(
            "TTL {} exceeds maximum {MAX_TTL} at {}",
            record.ttl,
            record.name
        );
    }
    record.name = normalize_owner_name(&record.name)?;
    if !scope.covers(&record.name) {
        bail!(
            "record name {} is outside the root grant's permitted domain",
            record.name
        );
    }

    match record.rtype {
        RecordType::A => normalize_address_value(record, false)?,
        RecordType::Aaaa => normalize_address_value(record, true)?,
        RecordType::Cname | RecordType::Ns | RecordType::Ptr => {
            record.value = normalize_dns_name(&record.value, false)?;
        }
        RecordType::Mx => {
            record.preference.ok_or_else(|| {
                anyhow::anyhow!("MX record at {} needs a preference", record.name)
            })?;
            record.value = normalize_dns_name(&record.value, false)?;
        }
        RecordType::Srv => {
            record
                .port
                .ok_or_else(|| anyhow::anyhow!("SRV record at {} needs a port", record.name))?;
            record.priority.get_or_insert(0);
            record.weight.get_or_insert(0);
            record.value = normalize_dns_name(&record.value, false)?;
        }
        RecordType::Txt => {
            if record.values.is_empty() {
                record.values.push(record.value.clone());
            }
            record.value.clear();
            for value in &record.values {
                if value.len() > 255 {
                    bail!("TXT string at {} is longer than 255 bytes", record.name);
                }
            }
        }
    }
    Ok(())
}

fn normalize_address_value(record: &mut DnsRecord, ipv6: bool) -> Result<()> {
    let value = record.value.trim();
    if !ipv6 {
        let ip = value.parse::<Ipv4Addr>().map_err(|_| {
            anyhow::anyhow!(
                "A record at {} must contain an IPv4 address (got '{value}')",
                record.name
            )
        })?;
        record.value = ip.to_string();
        return Ok(());
    }

    if let Ok(ip) = value.parse::<Ipv6Addr>() {
        if ip.octets()[0] == 0x02 {
            bail!(
                "AAAA record at {} uses the PeerLAN overlay range",
                record.name
            );
        }
        record.value = ip.to_string();
        return Ok(());
    }

    EndpointId::from_z32(value).map_err(|_| {
        anyhow::anyhow!(
            "AAAA record at {} must contain an IPv6 address or an EndpointID",
            record.name
        )
    })?;
    record.value = value.to_ascii_lowercase();
    Ok(())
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
        Ok(Self { records, ..self })
    }
}

impl EntriesJws {
    pub fn sign(
        entries_yaml: &str,
        version: OffsetDateTime,
        root: &RootGrant,
        signing: &SigningGrant,
        signing_key: &SecretKey,
    ) -> Result<Self> {
        let payload = EntriesPayload::from_yaml(entries_yaml, version, root, signing)?;
        Self::sign_payload(payload, signing, signing_key)
    }

    pub fn sign_records(
        records: Vec<DnsRecord>,
        version: OffsetDateTime,
        root: &RootGrant,
        signing: &SigningGrant,
        signing_key: &SecretKey,
    ) -> Result<Self> {
        let payload = EntriesPayload::from_records(records, version, root, signing)?;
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
            records: &'a [DnsRecord],
        }
        yaml_serde::to_string(&Output {
            format: ENTRIES_FORMAT,
            records: &self.payload.records,
        })
        .context("failed to serialize DNS entries YAML")
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn record_defaults_to_aaaa_with_one_hour_ttl() {
        let input: EntriesInput = yaml_serde::from_str(
            "records:\n  - name: server.example.peerlan\n    value: 192.0.2.1\n",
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
            values: vec![],
        };
        let yaml = yaml_serde::to_string(&record).unwrap();
        assert!(!yaml.contains("type:"), "{yaml}");
        assert!(!yaml.contains("ttl:"), "{yaml}");
    }

    #[test]
    fn wildcard_matches_closest_encloser() {
        let payload = EntriesPayload {
            format: 1,
            version: "2026-01-01T00:00:00Z".into(),
            signing: String::new(),
            records: vec![DnsRecord {
                name: "*.example.peerlan".into(),
                rtype: RecordType::A,
                ttl: 60,
                value: "192.0.2.1".into(),
                preference: None,
                priority: None,
                weight: None,
                port: None,
                values: vec![],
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
}
