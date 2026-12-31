//! Snapshots signed by a network's signing key (the servers' DNS records and
//! the devices list).
//!
//! Each payload embeds the signing grant, which embeds the root grant, so one
//! JWS is self-contained up to the root trust anchor.

use super::grant::{
    JwsHeader, JwsParts, RootGrant, SigningGrant, check_key_id, format_time, parse_time, sign_jws,
};
use super::grant_key::{self, GrantSecretKey};
use anyhow::{Context, Result, bail};
use serde::de::DeserializeOwned;
use serde::{Deserialize, Deserializer, Serialize, Serializer};
use sha3::{Digest, Sha3_256};
use std::cmp::Ordering;
use time::OffsetDateTime;

/// The content of one kind of signed snapshot.
pub trait SnapshotPayload: Clone + Serialize + DeserializeOwned {
    const FORMAT: u32;
    /// The previous format. Nodes still have it in their state and get it from
    /// older peers, but nothing is signed in it anymore.
    const OLD_FORMAT: u32;
    /// Name used in error messages.
    const NAME: &'static str;

    /// Converts a payload in the old format.
    fn from_old(payload: &[u8], signing: &SigningGrant) -> Result<Self>;
    /// Validates and canonicalizes the content.
    fn normalize(self, signing: &SigningGrant) -> Result<Self>;
}

/// What the payloads of all kinds and formats have in common.
#[derive(Deserialize)]
struct PayloadHead {
    format: u32,
    version: String,
    /// The embedded signing grant JWS.
    signing: String,
}

/// A signed snapshot with its verified signing chain.
#[derive(Clone, Debug)]
pub struct SignedSnapshot<P> {
    pub jws: String,
    pub payload: P,
    pub signing: SigningGrant,
    pub version: OffsetDateTime,
    summary: SnapshotSummary,
}

impl<P: SnapshotPayload> SignedSnapshot<P> {
    /// Signs `payload`, which must embed `signing`.
    pub(crate) fn sign_payload(
        payload: P,
        signing: &SigningGrant,
        signing_key: &GrantSecretKey,
    ) -> Result<Self> {
        if signing_key.public() != signing.public_key {
            bail!("signing key does not match the signing grant");
        }
        let header = JwsHeader {
            alg: grant_key::ALG.into(),
            kid: signing.kid.to_hex(),
        };
        let jws = sign_jws(&header, &serde_json::to_vec(&payload)?, signing_key)?;
        Self::parse_embedded(&jws)
    }

    /// Parses a self-contained snapshot JWS. The caller must still compare
    /// the embedded root to its local trust store before accepting it.
    pub fn parse_embedded(jws: &str) -> Result<Self> {
        let parts = JwsParts::decode(jws)?;
        let invalid = || format!("invalid {} payload", P::NAME);
        let head: PayloadHead = serde_json::from_slice(&parts.payload).with_context(invalid)?;
        let signing = SigningGrant::parse_embedded(&head.signing)?;
        check_key_id(&parts, signing.kid)?;
        parts.verify_with(&signing.public_key)?;
        let version = parse_time(&head.version)?;
        let payload: P = if head.format == P::FORMAT {
            serde_json::from_slice(&parts.payload).with_context(invalid)?
        } else if head.format == P::OLD_FORMAT {
            P::from_old(&parts.payload, &signing).with_context(invalid)?
        } else {
            bail!("unsupported {} format {}", P::NAME, head.format);
        };
        let payload = payload.normalize(&signing)?;
        let jws = jws.trim().to_string();
        let summary = SnapshotSummary::new(signing.created_at, version, &jws);
        Ok(Self {
            jws,
            payload,
            signing,
            version,
            summary,
        })
    }

    /// Parses a snapshot and checks that it belongs to the locally trusted
    /// root. The embedded root may not define a different trust scope.
    pub fn parse_and_verify(jws: &str, root: &RootGrant) -> Result<Self> {
        let snapshot = Self::parse_embedded(jws)?;
        if !snapshot.signing.root.is_same(root) {
            bail!("{} snapshot does not belong to the trusted root", P::NAME);
        }
        Ok(snapshot)
    }

    pub fn is_usable_now(&self, root: &RootGrant) -> bool {
        root.is_valid_now() && self.signing.is_valid_now()
    }

    /// The identity advertised for this snapshot during sync.
    pub(crate) fn summary(&self) -> &SnapshotSummary {
        &self.summary
    }
}

/// Identifies one signed snapshot during sync without sending it.
///
/// The order mirrors the trust store: a later signing grant wins regardless
/// of the snapshot version; with the same grant, the later version wins.
/// `hash` (SHA3-256 over the compact JWS) distinguishes exact bytes.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct SnapshotSummary {
    pub(crate) signing_created_at: OffsetDateTime,
    pub(crate) version: OffsetDateTime,
    pub(crate) hash: [u8; 32],
}

impl SnapshotSummary {
    pub(crate) fn new(
        signing_created_at: OffsetDateTime,
        version: OffsetDateTime,
        jws: &str,
    ) -> Self {
        Self {
            signing_created_at,
            version,
            hash: Sha3_256::digest(jws.as_bytes()).into(),
        }
    }

    /// Whether the trust store would accept this snapshot over `other`.
    /// Equal grant and version with different bytes is not newer.
    pub(crate) fn is_newer_than(&self, other: &Self) -> bool {
        self.signing_created_at
            .cmp(&other.signing_created_at)
            .then(self.version.cmp(&other.version))
            == Ordering::Greater
    }
}

/// Summaries of a network's servers and (for full-state nodes) devices
/// snapshots. The sync protocol calls them `dns` and `members`.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) struct SnapshotVersions {
    #[serde(rename = "dns", default, skip_serializing_if = "Option::is_none")]
    pub(crate) servers: Option<SnapshotSummary>,
    #[serde(rename = "members", default, skip_serializing_if = "Option::is_none")]
    pub(crate) devices: Option<SnapshotSummary>,
}

/// Whether `offered` would replace `local` (absent local data is replaced by
/// anything).
pub(crate) fn is_newer(offered: Option<&SnapshotSummary>, local: Option<&SnapshotSummary>) -> bool {
    match (offered, local) {
        (Some(offered), Some(local)) => offered.is_newer_than(local),
        (Some(_), None) => true,
        (None, _) => false,
    }
}

#[derive(Serialize, Deserialize)]
struct SnapshotSummaryWire {
    signing_created_at: String,
    version: String,
    hash: String,
}

impl Serialize for SnapshotSummary {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        let time = |time| format_time(time).map_err(serde::ser::Error::custom);
        SnapshotSummaryWire {
            signing_created_at: time(self.signing_created_at)?,
            version: time(self.version)?,
            hash: data_encoding::HEXLOWER.encode(&self.hash),
        }
        .serialize(serializer)
    }
}

impl<'de> Deserialize<'de> for SnapshotSummary {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        use serde::de::Error;
        let wire = SnapshotSummaryWire::deserialize(deserializer)?;
        let time = |value: &str| parse_time(value).map_err(D::Error::custom);
        let hash = data_encoding::HEXLOWER
            .decode(wire.hash.as_bytes())
            .map_err(D::Error::custom)?
            .try_into()
            .map_err(|_| D::Error::custom("snapshot hash must be 32 bytes"))?;
        Ok(Self {
            signing_created_at: time(&wire.signing_created_at)?,
            version: time(&wire.version)?,
            hash,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn at(millis: i128) -> OffsetDateTime {
        OffsetDateTime::from_unix_timestamp_nanos(1_767_225_600_000_000_000 + millis * 1_000_000)
            .unwrap()
    }

    #[test]
    fn summary_order_follows_grant_then_version() {
        let old_grant = at(0);
        let new_grant = at(1_000);
        let old_version = at(2_000);
        // Sub-second versions sort wrongly as RFC 3339 strings.
        let new_version = at(2_500);
        let summary = |grant, version| SnapshotSummary::new(grant, version, "jws");
        let tests = [
            // (left, right, left is newer)
            (
                summary(old_grant, new_version),
                summary(old_grant, old_version),
                true,
            ),
            (
                summary(new_grant, old_version),
                summary(old_grant, new_version),
                true,
            ),
            (
                summary(old_grant, old_version),
                summary(old_grant, new_version),
                false,
            ),
            (
                summary(old_grant, old_version),
                summary(old_grant, old_version),
                false,
            ),
        ];
        for (left, right, newer) in tests {
            assert_eq!(left.is_newer_than(&right), newer, "{left:?} vs {right:?}");
        }
        let other_bytes = SnapshotSummary::new(old_grant, old_version, "other");
        assert_ne!(other_bytes, summary(old_grant, old_version));
        assert!(!other_bytes.is_newer_than(&summary(old_grant, old_version)));
    }

    #[test]
    fn summary_round_trips_through_json() {
        let summary = SnapshotSummary::new(at(0), at(1_250), "jws");
        let json = serde_json::to_string(&summary).unwrap();
        assert_eq!(
            serde_json::from_str::<SnapshotSummary>(&json).unwrap(),
            summary
        );
    }
}
