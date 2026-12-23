//! Signed members snapshots for root-signed networks.

use super::GrantSecretKey;
use super::grant::{EndpointEntry, SigningGrant, format_time, normalize_entries};
use super::snapshot::{SignedSnapshot, SnapshotPayload};
use anyhow::{Context, Result, bail};
use iroh::EndpointId;
use serde::{Deserialize, Serialize};
use std::collections::BTreeSet;
use time::OffsetDateTime;

pub const MEMBERS_FORMAT: u32 = 1;

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct MembersPayload {
    pub format: u32,
    pub version: String,
    pub signing: String,
    pub members: Vec<EndpointEntry>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct MembersInput {
    #[serde(default)]
    pub format: Option<u32>,
    #[serde(default)]
    pub version: Option<String>,
    pub members: Vec<EndpointEntry>,
}

/// A signed members snapshot with its verified signing chain.
pub type MembersJws = SignedSnapshot<MembersPayload>;

impl SnapshotPayload for MembersPayload {
    const TYP: &'static str = "peerlan-network-members+jws";
    const FORMAT: u32 = MEMBERS_FORMAT;
    const NAME: &'static str = "members";

    fn format(&self) -> u32 {
        self.format
    }

    fn version(&self) -> &str {
        &self.version
    }

    fn signing(&self) -> &str {
        &self.signing
    }

    fn normalize(self, _signing: &SigningGrant) -> Result<Self> {
        let members = normalize_members(self.members)?;
        Ok(Self { members, ..self })
    }
}

impl MembersJws {
    pub fn sign(
        members_yaml: &str,
        version: OffsetDateTime,
        signing: &SigningGrant,
        signing_key: &GrantSecretKey,
    ) -> Result<Self> {
        let input: MembersInput =
            yaml_serde::from_str(members_yaml).context("failed to parse members YAML")?;
        if let Some(format) = input.format
            && format != MEMBERS_FORMAT
        {
            bail!("unsupported members format {format}");
        }
        Self::sign_entries(input.members, version, signing, signing_key)
    }

    pub fn sign_entries(
        members: Vec<EndpointEntry>,
        version: OffsetDateTime,
        signing: &SigningGrant,
        signing_key: &GrantSecretKey,
    ) -> Result<Self> {
        let payload = MembersPayload {
            format: MEMBERS_FORMAT,
            version: format_time(version)?,
            signing: signing.jws.clone(),
            members: normalize_members(members)?,
        };
        Self::sign_payload(payload, signing, signing_key)
    }

    pub fn member_ids(&self) -> Result<Vec<EndpointId>> {
        self.payload
            .members
            .iter()
            .map(|member| {
                EndpointId::from_z32(&member.endpoint).map_err(|e| {
                    anyhow::anyhow!("invalid member endpoint '{}': {e}", member.endpoint)
                })
            })
            .collect()
    }

    pub fn effective_member_ids(&self) -> Result<BTreeSet<EndpointId>> {
        let mut members: BTreeSet<EndpointId> = self.member_ids()?.into_iter().collect();
        members.extend(self.signing.seed_ids()?);
        Ok(members)
    }

    pub fn is_effective_member(&self, endpoint: EndpointId) -> Result<bool> {
        Ok(self.effective_member_ids()?.contains(&endpoint))
    }

    pub fn is_open(&self) -> bool {
        self.signing.policy.open
    }

    pub fn to_yaml(&self) -> Result<String> {
        #[derive(Serialize)]
        struct Output<'a> {
            format: u32,
            members: Vec<&'a EndpointEntry>,
        }
        yaml_serde::to_string(&Output {
            format: MEMBERS_FORMAT,
            members: members_for_export(&self.payload.members),
        })
        .context("failed to serialize members YAML")
    }
}

/// Groups related entries by description and orders each group by endpoint.
fn members_for_export(members: &[EndpointEntry]) -> Vec<&EndpointEntry> {
    let mut members: Vec<&EndpointEntry> = members.iter().collect();
    members.sort_by(|a, b| {
        a.description
            .cmp(&b.description)
            .then_with(|| a.endpoint.cmp(&b.endpoint))
    });
    members
}

fn normalize_members(members: Vec<EndpointEntry>) -> Result<Vec<EndpointEntry>> {
    normalize_entries(members, "member")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn empty_members_is_valid() {
        let members = normalize_members(vec![]).unwrap();
        assert!(members.is_empty());
    }

    #[test]
    fn duplicate_members_are_rejected() {
        let endpoint = iroh::SecretKey::from_bytes(&[1u8; 32]).public().to_z32();
        let members = vec![
            EndpointEntry {
                endpoint: endpoint.clone(),
                description: "one".into(),
            },
            EndpointEntry {
                endpoint,
                description: "duplicate".into(),
            },
        ];
        assert!(normalize_members(members).is_err());
    }

    #[test]
    fn members_require_a_description() {
        let endpoint = iroh::SecretKey::from_bytes(&[1u8; 32]).public().to_z32();
        let members = vec![EndpointEntry {
            endpoint,
            description: "   ".into(),
        }];
        assert!(normalize_members(members).is_err());
    }

    #[test]
    fn members_are_sorted_by_endpoint() {
        let a = iroh::SecretKey::from_bytes(&[1u8; 32]).public().to_z32();
        let b = iroh::SecretKey::from_bytes(&[2u8; 32]).public().to_z32();
        let members = normalize_members(vec![
            EndpointEntry {
                endpoint: b.clone(),
                description: "B".into(),
            },
            EndpointEntry {
                endpoint: a.clone(),
                description: "A".into(),
            },
        ])
        .unwrap();
        let mut expected = [a, b];
        expected.sort();
        assert_eq!(members[0].endpoint, expected[0]);
        assert_eq!(members[1].endpoint, expected[1]);
    }

    #[test]
    fn export_sorts_by_description_then_endpoint() {
        let member = |endpoint: &str, description: &str| EndpointEntry {
            endpoint: endpoint.into(),
            description: description.into(),
        };
        let members = [
            member("b", "zeta"),
            member("c", "alpha"),
            member("a", "alpha"),
            member("d", "beta"),
            member("a2", "gamma"),
        ];
        let exported: Vec<_> = members_for_export(&members)
            .into_iter()
            .map(|member| (member.description.as_str(), member.endpoint.as_str()))
            .collect();
        assert_eq!(
            exported,
            [
                ("alpha", "a"),
                ("alpha", "c"),
                ("beta", "d"),
                ("gamma", "a2"),
                ("zeta", "b"),
            ]
        );
    }
}
