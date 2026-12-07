//! DNS query handling for trusted root-signed zones.

use super::{
    DnsRecord, IS_MOBILE, Lookup, MOBILE_REFRESH_TIMEOUT, Networks, RecordType, Zone, ZoneState,
    normalize_name,
};
use crate::mapping::Registry;
use anyhow::Result;
use hickory_proto::op::{Message, ResponseCode};
use hickory_proto::rr::rdata::{A, AAAA, CNAME, MX, NS, PTR, SOA, SRV, TXT};
use hickory_proto::rr::{Name, RData, Record, RecordType as HickoryRecordType};
use iroh::EndpointId;
use std::net::{Ipv4Addr, Ipv6Addr};
use std::sync::Arc;
use std::time::SystemTime;
use tokio::time::timeout;
use tracing::debug;

/// Outcome of custom-zone handling in the magic resolver.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CustomAnswer {
    /// No trusted zone covers the name; use the forwarding path.
    NotMatched,
    /// The response was populated.
    Answered,
    /// A required sync failed; the caller answers SERVFAIL.
    ServFail,
}

enum QueryType {
    Any,
    Supported(RecordType),
    Unsupported,
}

impl Networks {
    pub async fn answer(
        self: &Arc<Self>,
        registry: &Arc<Registry>,
        response: &mut Message,
        query_name: &Name,
        qtype: HickoryRecordType,
    ) -> CustomAnswer {
        let qname = normalize_name(&query_name.to_string());
        let zones = self.matching_zones(&qname);
        if zones.is_empty() {
            return CustomAnswer::NotMatched;
        }

        let query_type = map_qtype(qtype);
        if matches!(query_type, QueryType::Unsupported) {
            let Some(zone) = self.first_usable_zone(&zones).await else {
                return CustomAnswer::ServFail;
            };
            add_negative_soa(response, &zone, &qname);
            response.metadata.response_code = ResponseCode::NoError;
            response.metadata.authoritative = true;
            return CustomAnswer::Answered;
        }
        let mapped_type = match query_type {
            QueryType::Supported(record_type) => Some(record_type),
            QueryType::Any | QueryType::Unsupported => None,
        };

        if IS_MOBILE {
            for zone in &zones {
                if !zone.snapshot().is_usable()
                    && let Err(e) = refresh_if_stale_with_timeout(self, zone).await
                {
                    debug!(
                        "Initial mobile DNS refresh for {} failed: {e:#}",
                        zone.fingerprint
                    );
                }
            }
        }

        let mut result = lookup_zones(&zones, &qname, mapped_type);
        if IS_MOBILE
            && result
                .as_ref()
                .is_none_or(|result| !matches!(&result.lookup, Lookup::Records(_)))
        {
            let mut refreshed = false;
            for zone in &zones {
                if self.mobile_refresh_needed(zone) {
                    if let Err(e) = refresh_if_stale_with_timeout(self, zone).await {
                        debug!("Mobile DNS refresh for missing entry {qname} failed: {e:#}");
                    }
                    refreshed = true;
                }
            }
            if refreshed {
                result = lookup_zones(&zones, &qname, mapped_type);
            }
        }

        let Some(result) = result else {
            return CustomAnswer::ServFail;
        };

        if IS_MOBILE && self.mobile_refresh_needed(&result.zone) {
            let custom = self.clone();
            let zone = result.zone.clone();
            tokio::spawn(async move {
                if let Err(e) =
                    timeout(MOBILE_REFRESH_TIMEOUT, custom.refresh_if_stale(&zone)).await
                {
                    debug!("Background mobile DNS refresh failed: {e:#}");
                }
            });
        }

        match result.lookup {
            Lookup::NxDomain => {
                add_negative_soa(response, &result.zone, &qname);
                response.metadata.response_code = ResponseCode::NXDomain;
                response.metadata.authoritative = true;
                CustomAnswer::Answered
            }
            Lookup::NoData => {
                add_negative_soa(response, &result.zone, &qname);
                response.metadata.response_code = ResponseCode::NoError;
                response.metadata.authoritative = true;
                CustomAnswer::Answered
            }
            Lookup::Records(mut records) => {
                // A/AAAA RRsets are unordered; rotating them gives clients a
                // simple round-robin view without changing the signed data.
                if records.len() > 1
                    && records
                        .iter()
                        .all(|record| matches!(record.rtype, RecordType::A | RecordType::Aaaa))
                {
                    use rand::seq::SliceRandom;
                    records.shuffle(&mut rand::rng());
                }
                let age = result
                    .state
                    .last_success
                    .and_then(|last| SystemTime::now().duration_since(last).ok())
                    .unwrap_or_default()
                    .as_secs() as u32;
                let mut answered = false;
                for record in records {
                    match build_records(registry, &record, query_name, age).await {
                        Ok(records) => {
                            answered |= !records.is_empty();
                            response.answers.extend(records);
                        }
                        Err(e) => {
                            debug!(
                                "Skipping DNS record {} {}: {e:#}",
                                record.name,
                                record.rtype.as_str()
                            );
                        }
                    }
                }
                if !answered {
                    add_negative_soa(response, &result.zone, &qname);
                }
                response.metadata.response_code = ResponseCode::NoError;
                response.metadata.authoritative = true;
                CustomAnswer::Answered
            }
        }
    }

    async fn first_usable_zone(self: &Arc<Self>, zones: &[Arc<Zone>]) -> Option<Arc<Zone>> {
        for zone in zones {
            let mut state = zone.snapshot();
            if IS_MOBILE && !state.is_usable() {
                let _ = refresh_if_stale_with_timeout(self, zone).await;
                state = zone.snapshot();
            }
            if state.is_usable() {
                return Some(zone.clone());
            }
        }
        None
    }
}

struct ZoneLookup {
    zone: Arc<Zone>,
    state: ZoneState,
    lookup: Lookup,
}

/// Looks up `name` across overlapping zones in network-name order. The first
/// zone that knows the name owns it, even when it has no record of the
/// requested type. Zones without the name fall through to the next zone.
fn lookup_zones(zones: &[Arc<Zone>], name: &str, qtype: Option<RecordType>) -> Option<ZoneLookup> {
    let mut first_missing = None;
    for zone in zones {
        let state = zone.snapshot();
        let Some(lookup) = state
            .usable_entries()
            .map(|entries| entries.payload.lookup(name, qtype))
        else {
            continue;
        };
        let entry = ZoneLookup {
            zone: zone.clone(),
            state,
            lookup,
        };
        match &entry.lookup {
            Lookup::NxDomain => first_missing.get_or_insert(entry),
            Lookup::NoData | Lookup::Records(_) => return Some(entry),
        };
    }
    first_missing
}

async fn refresh_if_stale_with_timeout(custom: &Arc<Networks>, zone: &Arc<Zone>) -> Result<()> {
    timeout(MOBILE_REFRESH_TIMEOUT, custom.refresh_if_stale(zone))
        .await
        .map_err(|_| anyhow::anyhow!("mobile DNS refresh timed out"))??;
    Ok(())
}

fn map_qtype(qtype: HickoryRecordType) -> QueryType {
    match qtype {
        HickoryRecordType::A => QueryType::Supported(RecordType::A),
        HickoryRecordType::AAAA => QueryType::Supported(RecordType::Aaaa),
        HickoryRecordType::CNAME => QueryType::Supported(RecordType::Cname),
        HickoryRecordType::MX => QueryType::Supported(RecordType::Mx),
        HickoryRecordType::TXT => QueryType::Supported(RecordType::Txt),
        HickoryRecordType::NS => QueryType::Supported(RecordType::Ns),
        HickoryRecordType::SRV => QueryType::Supported(RecordType::Srv),
        HickoryRecordType::PTR => QueryType::Supported(RecordType::Ptr),
        HickoryRecordType::ANY => QueryType::Any,
        _ => QueryType::Unsupported,
    }
}

fn ttl_for(record: &DnsRecord, age: u32) -> u32 {
    record.ttl.saturating_sub(age)
}

fn record_name(name: &str) -> Result<Name> {
    Name::from_ascii(format!("{}.", name.trim_end_matches('.')))
        .map_err(|e| anyhow::anyhow!("invalid DNS name '{name}': {e}"))
}

async fn build_records(
    registry: &Arc<Registry>,
    record: &DnsRecord,
    query_name: &Name,
    age: u32,
) -> Result<Vec<Record>> {
    let ttl = ttl_for(record, age);
    match record.rtype {
        RecordType::A => {
            let ip = record
                .value
                .parse::<Ipv4Addr>()
                .map_err(|_| anyhow::anyhow!("invalid IPv4 value '{}'", record.value))?;
            Ok(vec![Record::from_rdata(
                query_name.clone(),
                ttl,
                RData::A(A(ip)),
            )])
        }
        RecordType::Aaaa => {
            if let Ok(ip) = record.value.parse::<Ipv6Addr>() {
                return Ok(vec![Record::from_rdata(
                    query_name.clone(),
                    ttl,
                    RData::AAAA(AAAA(ip)),
                )]);
            }
            let endpoint = EndpointId::from_z32(&record.value)
                .map_err(|_| anyhow::anyhow!("invalid AAAA value '{}'", record.value))?;
            let ip = registry.register_endpoint(endpoint);
            Ok(vec![Record::from_rdata(
                query_name.clone(),
                ttl,
                RData::AAAA(AAAA(ip)),
            )])
        }
        RecordType::Cname => Ok(vec![Record::from_rdata(
            query_name.clone(),
            ttl,
            RData::CNAME(CNAME(record_name(&record.value)?)),
        )]),
        RecordType::Ns => Ok(vec![Record::from_rdata(
            query_name.clone(),
            ttl,
            RData::NS(NS(record_name(&record.value)?)),
        )]),
        RecordType::Ptr => Ok(vec![Record::from_rdata(
            query_name.clone(),
            ttl,
            RData::PTR(PTR(record_name(&record.value)?)),
        )]),
        RecordType::Mx => Ok(vec![Record::from_rdata(
            query_name.clone(),
            ttl,
            RData::MX(MX::new(
                record.preference.unwrap_or(10),
                record_name(&record.value)?,
            )),
        )]),
        RecordType::Srv => Ok(vec![Record::from_rdata(
            query_name.clone(),
            ttl,
            RData::SRV(SRV::new(
                record.priority.unwrap_or(0),
                record.weight.unwrap_or(0),
                record.port.unwrap_or(0),
                record_name(&record.value)?,
            )),
        )]),
        RecordType::Txt => {
            let values = if record.values.is_empty() {
                std::slice::from_ref(&record.value)
            } else {
                record.values.as_slice()
            };
            // Each character-string is limited to 255 bytes.
            let txt = TXT::try_new(values.iter().map(|v| v.as_bytes()))
                .map_err(|e| anyhow::anyhow!("invalid TXT value: {e}"))?;
            Ok(vec![Record::from_rdata(
                query_name.clone(),
                ttl,
                RData::TXT(txt),
            )])
        }
    }
}

fn add_negative_soa(response: &mut Message, zone: &Arc<Zone>, qname: &str) {
    let state = zone.snapshot();
    let apex = state
        .root
        .scope
        .match_name(qname)
        .map(ToOwned::to_owned)
        .unwrap_or_else(|| state.root.scope.domain.clone());
    let Ok(apex_name) = record_name(&apex) else {
        return;
    };
    let Ok(peerlan) = Name::from_ascii("peerlan.") else {
        return;
    };
    let serial = state.entries.version.unix_timestamp().max(0) as u32;
    let soa = SOA::new(peerlan.clone(), peerlan, serial, 3600, 600, 86400, 30);
    response
        .authorities
        .push(Record::from_rdata(apex_name, 30, RData::SOA(soa)));
}
