//! Composite ML-DSA-87 / ECDSA P-384 JWS/JWK grants for root-signed networks
//! (see [`super::grant_key`]).
//!
//! A self-signed root grant is the trust anchor. Importing it trusts one
//! organization/group for exactly the DNS domain in the root grant, so the
//! root key cannot later expand that authority silently. The root also names
//! the network with an optional `@`-separated identifiers so overlapping
//! networks stay distinguishable. The root signs a signing grant, which
//! inherits the name and DNS domain and carries the seed list and open/closed
//! policy and relays (see [`GrantPolicy`]). The signing key signs clients and
//! servers snapshots. This keeps the root key offline and makes the policy
//! root-controlled.

use super::grant_key::{self, GrantPublicKey, GrantSecretKey};
use super::relays::NetworkRelays;
use anyhow::{Context, Result, bail};
use data_encoding::BASE64URL_NOPAD;
use iroh::EndpointId;
use serde::{Deserialize, Serialize};
use sha3::{Digest, Sha3_256};
use std::collections::BTreeMap;
use std::fmt;
use time::OffsetDateTime;
use time::format_description::well_known::Rfc3339;

/// Autachi VPN DNS key ID: SHA3-256 over the canonical public JWK, hex encoded.
#[derive(Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct Fingerprint([u8; 32]);

impl Fingerprint {
    pub fn as_bytes(&self) -> &[u8; 32] {
        &self.0
    }

    pub fn from_bytes(bytes: [u8; 32]) -> Self {
        Self(bytes)
    }

    pub fn to_hex(self) -> String {
        data_encoding::HEXLOWER.encode(&self.0)
    }

    pub fn from_hex(value: &str) -> Result<Self> {
        let bytes = data_encoding::HEXLOWER
            .decode(value.trim().as_bytes())
            .context("key id must be hex")?;
        if bytes.len() != 32 {
            bail!("key id must be 32 bytes (64 hex characters)");
        }
        let mut out = [0u8; 32];
        out.copy_from_slice(&bytes);
        Ok(Self(out))
    }
}

/// Selects a trusted network by root key ID or by its unique network name.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum NetworkSelector {
    Root(Fingerprint),
    Name(String),
}

impl NetworkSelector {
    /// Network names contain a dot or `@`; everything else is parsed as a hex
    /// root key ID.
    pub fn parse(value: &str) -> Result<Self> {
        let value = value.trim();
        if value.contains('.') || value.contains('@') {
            Ok(Self::Name(normalize_network_name(value)?))
        } else {
            Ok(Self::Root(Fingerprint::from_hex(value)?))
        }
    }

    pub fn matches(&self, root: &RootGrant) -> bool {
        match self {
            Self::Root(fingerprint) => *fingerprint == root.kid,
            Self::Name(name) => name == &root.scope.name,
        }
    }
}

impl fmt::Display for NetworkSelector {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Root(fingerprint) => f.write_str(&fingerprint.to_hex()),
            Self::Name(name) => f.write_str(name),
        }
    }
}

impl fmt::Debug for Fingerprint {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.to_hex())
    }
}

impl fmt::Display for Fingerprint {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.to_hex())
    }
}

impl Serialize for Fingerprint {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_str(&self.to_hex())
    }
}

impl<'de> Deserialize<'de> for Fingerprint {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let value = String::deserialize(deserializer)?;
        Self::from_hex(&value).map_err(serde::de::Error::custom)
    }
}

pub fn format_time(time: OffsetDateTime) -> Result<String> {
    time.format(&Rfc3339)
        .context("failed to format UTC timestamp")
}

pub fn parse_time(value: &str) -> Result<OffsetDateTime> {
    OffsetDateTime::parse(value, &Rfc3339)
        .with_context(|| format!("invalid UTC timestamp: {value}"))
}

pub const MAX_DESCRIPTION_BYTES: usize = 512;

/// An EndpointID with a mandatory human-readable description.
///
/// Used for both the root-controlled seed list and the signed clients list.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct EndpointEntry {
    pub endpoint: String,
    pub description: String,
}

impl EndpointEntry {
    pub fn new(endpoint: EndpointId, description: impl Into<String>) -> Self {
        Self {
            endpoint: endpoint.to_z32(),
            description: description.into(),
        }
    }
}

/// Validates and canonicalizes entries: z32 endpoint, trimmed non-empty
/// description without control characters, and no duplicate endpoints.
pub(crate) fn normalize_entries(
    entries: Vec<EndpointEntry>,
    kind: &str,
) -> Result<Vec<EndpointEntry>> {
    let mut by_endpoint = BTreeMap::new();
    for entry in entries {
        let endpoint = EndpointId::from_z32(entry.endpoint.trim())
            .map_err(|e| anyhow::anyhow!("invalid {kind} endpoint '{}': {e}", entry.endpoint))?
            .to_z32();
        let description = entry.description.trim().to_string();
        if description.is_empty() {
            bail!("{kind} description for {endpoint} must not be empty");
        }
        if description.len() > MAX_DESCRIPTION_BYTES {
            bail!("{kind} description for {endpoint} is longer than {MAX_DESCRIPTION_BYTES} bytes");
        }
        if description.chars().any(char::is_control) {
            bail!("{kind} description for {endpoint} contains control characters");
        }
        if by_endpoint.insert(endpoint.clone(), description).is_some() {
            bail!("duplicate {kind} endpoint {endpoint}");
        }
    }
    Ok(by_endpoint
        .into_iter()
        .map(|(endpoint, description)| EndpointEntry {
            endpoint,
            description,
        })
        .collect())
}

pub(crate) fn b64_encode(bytes: &[u8]) -> String {
    BASE64URL_NOPAD.encode(bytes)
}

pub(super) fn b64_decode(value: &str) -> Result<Vec<u8>> {
    BASE64URL_NOPAD
        .decode(value.as_bytes())
        .context("invalid base64url data")
}

/// JWK key type of composite keys (RFC 9964).
const KTY: &str = "AKP";

/// Public composite JWK.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct PublicJwk {
    pub kty: String,
    pub alg: String,
    #[serde(rename = "pub")]
    pub public: String,
}

impl PublicJwk {
    pub fn from_public(key: &GrantPublicKey) -> Self {
        Self {
            kty: KTY.into(),
            alg: grant_key::ALG.into(),
            public: b64_encode(&key.to_bytes()),
        }
    }

    pub fn to_public_key(&self) -> Result<GrantPublicKey> {
        validate_jwk_alg(&self.kty, &self.alg)?;
        GrantPublicKey::from_bytes(&b64_decode(&self.public)?)
    }

    pub fn thumbprint(&self) -> Result<Fingerprint> {
        // Canonical public JWK: required members in lexicographic order.
        let canonical = format!(
            "{{\"alg\":\"{}\",\"kty\":\"{}\",\"pub\":\"{}\"}}",
            self.alg, self.kty, self.public
        );
        Ok(Fingerprint(Sha3_256::digest(canonical.as_bytes()).into()))
    }
}

/// Private composite JWK.  Never stored by the daemon and never put in a grant.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct PrivateJwk {
    pub kty: String,
    pub alg: String,
    #[serde(rename = "pub")]
    pub public: String,
    #[serde(rename = "priv")]
    pub private: String,
}

impl PrivateJwk {
    pub fn generate() -> Self {
        Self::from_secret(&GrantSecretKey::generate())
    }

    pub fn from_secret(key: &GrantSecretKey) -> Self {
        Self {
            kty: KTY.into(),
            alg: grant_key::ALG.into(),
            public: b64_encode(&key.public().to_bytes()),
            private: b64_encode(&key.to_bytes()),
        }
    }

    pub fn from_json(json: &str) -> Result<Self> {
        let jwk: Self = serde_json::from_str(json).context("failed to parse private JWK")?;
        jwk.secret_key()?;
        Ok(jwk)
    }

    pub fn to_json_pretty(&self) -> Result<String> {
        Ok(serde_json::to_string_pretty(self)?)
    }

    pub fn public_jwk(&self) -> PublicJwk {
        PublicJwk {
            kty: self.kty.clone(),
            alg: self.alg.clone(),
            public: self.public.clone(),
        }
    }

    pub fn secret_key(&self) -> Result<GrantSecretKey> {
        validate_jwk_alg(&self.kty, &self.alg)?;
        let key = GrantSecretKey::from_bytes(&b64_decode(&self.private)?)?;
        if b64_decode(&self.public)? != key.public().to_bytes() {
            bail!("private JWK public key does not match the private key");
        }
        Ok(key)
    }

    pub fn fingerprint(&self) -> Result<Fingerprint> {
        self.public_jwk().thumbprint()
    }
}

fn validate_jwk_alg(kty: &str, alg: &str) -> Result<()> {
    if kty != KTY || alg != grant_key::ALG {
        bail!(
            "unsupported JWK key type: {kty}/{alg} (only {KTY}/{} is supported)",
            grant_key::ALG
        );
    }
    Ok(())
}

/// The DNS domain taken over by a network and its distinct network name.
///
/// The network name is the DNS domain plus optional `@`-separated identifiers
/// (for example `vpn.example@10-dev@west`). The identifiers distinguish the
/// network and are not part of DNS names.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DomainScope {
    /// Full network name, including the optional `@`-separated identifiers.
    pub name: String,
    /// The DNS domain taken over by the network (the name before the first `@`).
    pub domain: String,
}

impl DomainScope {
    pub fn new(name: &str) -> Result<Self> {
        let name = normalize_network_name(name)?;
        let domain = name
            .split_once('@')
            .map_or_else(|| name.clone(), |(domain, _)| domain.to_string());
        Ok(Self { name, domain })
    }

    pub fn covers(&self, name: &str) -> bool {
        suffix_covers(&self.domain, &normalize_name(name))
    }

    pub fn match_name(&self, name: &str) -> Option<&str> {
        suffix_covers(&self.domain, &normalize_name(name)).then_some(self.domain.as_str())
    }

    pub fn overlaps<'a>(&'a self, other: &'a Self) -> Option<(&'a str, &'a str)> {
        if suffix_covers(&self.domain, &other.domain) || suffix_covers(&other.domain, &self.domain)
        {
            Some((self.domain.as_str(), other.domain.as_str()))
        } else {
            None
        }
    }
}

fn suffix_covers(zone: &str, name: &str) -> bool {
    name == zone
        || (name.len() > zone.len()
            && name.ends_with(zone)
            && name.as_bytes()[name.len() - zone.len() - 1] == b'.')
}

/// A deliberately small heuristic for common public-suffix second-level
/// labels. This is not the Public Suffix List.
const COMMON_SECOND_LEVEL_LABELS: &[&str] = &[
    "ac", "asso", "biz", "co", "com", "edu", "firm", "go", "gob", "gouv", "gov", "gr", "id",
    "info", "k12", "lg", "ltd", "me", "mil", "mod", "name", "ne", "net", "nhs", "nom", "or", "org",
    "plc", "police", "presse", "pro", "sch", "store", "tm", "web",
];

/// Validates a full network name: a DNS domain plus optional identifiers
/// separated by `@`. Identifiers may contain ASCII letters, digits, `-`, `_`
/// and `.`, so the whole name is safe as a single path component.
pub fn normalize_network_name(name: &str) -> Result<String> {
    let name = name.trim().to_ascii_lowercase();
    if name.len() > 253 {
        bail!("network name is longer than 253 bytes: {name}");
    }
    let (base, suffix) = match name.split_once('@') {
        Some((base, suffix)) => (base, Some(suffix)),
        None => (name.as_str(), None),
    };
    let base = normalize_root_domain(base)?;
    if let Some(suffix) = suffix {
        for identifier in suffix.split('@') {
            validate_network_identifier(identifier, &name)?;
        }
    }
    Ok(match suffix {
        Some(suffix) => format!("{base}@{suffix}"),
        None => base,
    })
}

fn validate_network_identifier(identifier: &str, name: &str) -> Result<()> {
    if identifier.is_empty() {
        bail!("network name {name} has an empty @identifier");
    }
    if identifier.starts_with('.') || identifier.ends_with('.') {
        bail!("network name identifier in {name} must not start or end with '.'");
    }
    if !identifier
        .bytes()
        .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_' | b'.'))
    {
        bail!(
            "network name identifier in {name} may only contain letters, digits, '-', '_' and '.'"
        );
    }
    Ok(())
}

pub fn normalize_root_domain(name: &str) -> Result<String> {
    let name = normalize_name(name);
    if name.split('.').any(|label| label.contains('*')) {
        bail!("wildcards are not allowed in root domain: {name}");
    }
    if !name
        .bytes()
        .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'.' | b'-' | b'_'))
    {
        bail!("root domains may only contain letters, digits, '.', '-' and '_': {name}");
    }
    validate_dns_name(&name)?;
    let labels: Vec<&str> = name.split('.').collect();
    if labels.len() < 2 {
        bail!("a root domain must have at least two labels: {name}");
    }
    let second_level = labels[labels.len() - 2];
    let tld = labels[labels.len() - 1];
    if labels.len() == 2 && tld.len() == 2 && COMMON_SECOND_LEVEL_LABELS.contains(&second_level) {
        bail!("root domain {name} is a common public suffix such as {second_level}.{tld}");
    }
    Ok(name)
}

/// Canonical form of a DNS name for comparisons: trimmed, without the
/// trailing dot, lowercase.
pub fn normalize_name(name: &str) -> String {
    name.trim().trim_end_matches('.').to_ascii_lowercase()
}

pub fn validate_dns_name(name: &str) -> Result<()> {
    if name.is_empty() || name.len() > 253 {
        bail!("invalid DNS name: '{name}'");
    }
    if !name.is_ascii() {
        bail!("DNS names must be ASCII (use punycode): {name}");
    }
    for label in name.split('.') {
        if label.is_empty() || label.len() > 63 {
            bail!("invalid DNS label in {name}");
        }
    }
    Ok(())
}

/// There is no `typ`, because one key signs several kinds of documents, but each
/// payload has a required field that the others reject. Older documents still
/// have a `typ`, which is ignored.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub(crate) struct JwsHeader {
    pub(crate) alg: String,
    pub(crate) kid: String,
}

pub(crate) struct JwsParts {
    pub(crate) header: JwsHeader,
    header_b64: String,
    payload_b64: String,
    pub(crate) payload: Vec<u8>,
    signature: Vec<u8>,
}

impl JwsParts {
    pub(crate) fn decode(jws: &str) -> Result<Self> {
        let mut parts = jws.trim().split('.');
        let header_b64 = parts.next().context("JWS has no header")?;
        let payload_b64 = parts.next().context("JWS has no payload")?;
        let signature_b64 = parts.next().context("JWS has no signature")?;
        if parts.next().is_some() {
            bail!("JWS has too many parts");
        }
        let header: JwsHeader =
            serde_json::from_slice(&b64_decode(header_b64)?).context("invalid JWS header")?;
        if header.alg != grant_key::ALG {
            bail!("unsupported JWS algorithm: {}", header.alg);
        }
        let payload = b64_decode(payload_b64)?;
        let signature = b64_decode(signature_b64)?;
        Ok(Self {
            header,
            header_b64: header_b64.to_string(),
            payload_b64: payload_b64.to_string(),
            payload,
            signature,
        })
    }

    fn signing_input(&self) -> String {
        format!("{}.{}", self.header_b64, self.payload_b64)
    }

    pub(crate) fn verify_with(&self, key: &GrantPublicKey) -> Result<()> {
        key.verify(self.signing_input().as_bytes(), &self.signature)
            .context("invalid JWS signature")
    }
}

pub(crate) fn sign_jws(header: &JwsHeader, payload: &[u8], key: &GrantSecretKey) -> Result<String> {
    let header_b64 = b64_encode(&serde_json::to_vec(header)?);
    let payload_b64 = b64_encode(payload);
    let signing_input = format!("{header_b64}.{payload_b64}");
    let signature = key.sign(signing_input.as_bytes())?;
    Ok(format!("{signing_input}.{}", b64_encode(&signature)))
}

pub(crate) fn check_key_id(parts: &JwsParts, kid: Fingerprint) -> Result<()> {
    if parts.header.kid != kid.to_hex() {
        bail!("JWS key id does not match the payload key");
    }
    Ok(())
}

/// Self-signed root grant.  The root key is the trust anchor.
#[derive(Clone, Debug)]
pub struct RootGrant {
    pub jws: String,
    pub payload: RootPayload,
    pub kid: Fingerprint,
    pub public_key: GrantPublicKey,
    pub scope: DomainScope,
    pub not_before: Option<OffsetDateTime>,
    pub not_after: Option<OffsetDateTime>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RootPayload {
    pub format: u32,
    /// Full network name (DNS domain plus optional `@`-separated identifiers).
    pub domain: String,
    pub key: PublicJwk,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub not_before: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub not_after: Option<String>,
}

impl RootGrant {
    pub fn generate(
        name: &str,
        not_before: Option<OffsetDateTime>,
        not_after: Option<OffsetDateTime>,
        root_key: &GrantSecretKey,
    ) -> Result<Self> {
        let scope = DomainScope::new(name)?;
        let key = PublicJwk::from_public(&root_key.public());
        let kid = key.thumbprint()?;
        let payload = RootPayload {
            format: 1,
            domain: scope.name.clone(),
            key,
            not_before: not_before.map(format_time).transpose()?,
            not_after: not_after.map(format_time).transpose()?,
        };
        let header = JwsHeader {
            alg: grant_key::ALG.into(),
            kid: kid.to_hex(),
        };
        let jws = sign_jws(&header, &serde_json::to_vec(&payload)?, root_key)?;
        Self::parse_and_verify(&jws)
    }

    pub fn parse_and_verify(jws: &str) -> Result<Self> {
        let parts = JwsParts::decode(jws)?;
        let payload: RootPayload =
            serde_json::from_slice(&parts.payload).context("invalid root grant payload")?;
        if payload.format != 1 {
            bail!("unsupported root grant format {}", payload.format);
        }
        let public_key = payload.key.to_public_key()?;
        let kid = payload.key.thumbprint()?;
        check_key_id(&parts, kid)?;
        parts.verify_with(&public_key)?;
        let scope = DomainScope::new(&payload.domain)?;
        let not_before = payload.not_before.as_deref().map(parse_time).transpose()?;
        let not_after = payload.not_after.as_deref().map(parse_time).transpose()?;
        Ok(Self {
            jws: jws.trim().to_string(),
            payload,
            kid,
            public_key,
            scope,
            not_before,
            not_after,
        })
    }

    pub fn is_valid_now(&self) -> bool {
        is_valid_at(self.not_before, self.not_after, OffsetDateTime::now_utc())
    }

    /// Whether `other` is the same root: same key and network name.
    pub fn is_same(&self, other: &RootGrant) -> bool {
        self.kid == other.kid && self.scope.name == other.scope.name
    }
}

/// Combined root key file: private root JWK + self-signed root grant. With a
/// password it is stored as an [`super::EncryptedRootKey`] instead.
///
/// This file is secret because it contains the root private key.  It is only
/// used to create a signing grant; clients never need it.
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RootKeyFile {
    pub format: u32,
    pub key: PrivateJwk,
    pub grant: String,
}

impl RootKeyFile {
    pub fn generate(
        name: &str,
        not_before: Option<OffsetDateTime>,
        not_after: Option<OffsetDateTime>,
        root_key: &GrantSecretKey,
    ) -> Result<Self> {
        let root = RootGrant::generate(name, not_before, not_after, root_key)?;
        Ok(Self {
            format: 1,
            key: PrivateJwk::from_secret(root_key),
            grant: root.jws,
        })
    }

    /// Parses the file without verifying it; see [`Self::parse_and_verify`].
    pub fn from_json(json: &str) -> Result<Self> {
        serde_json::from_str(json).context("failed to parse root key file")
    }

    pub fn to_json_pretty(&self) -> Result<String> {
        Ok(serde_json::to_string_pretty(self)?)
    }

    pub fn parse_and_verify(&self) -> Result<RootGrant> {
        if self.format != 1 {
            bail!("unsupported root key file format {}", self.format);
        }
        let root = RootGrant::parse_and_verify(&self.grant)?;
        if self.key.secret_key()?.public() != root.public_key {
            bail!("root key does not match the root grant");
        }
        Ok(root)
    }

    pub fn secret_key(&self) -> Result<GrantSecretKey> {
        self.key.secret_key()
    }
}

/// What only the root key can decide about a network: how to reach it and
/// whether it's open.  Whoever steals the signing key can't change it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct GrantPolicy {
    pub seeds: Vec<EndpointEntry>,
    /// Whether the network is open (the clients list is ignored for access).
    pub open: bool,
    pub relays: NetworkRelays,
}

impl GrantPolicy {
    pub fn new(seeds: &[EndpointEntry], open: bool, relays: NetworkRelays) -> Self {
        Self {
            seeds: seeds.to_vec(),
            open,
            relays,
        }
    }

    pub(super) fn normalize(self) -> Result<Self> {
        Ok(Self {
            seeds: normalize_entries(self.seeds, "seed")?,
            open: self.open,
            relays: self.relays.normalize()?,
        })
    }
}

/// Root-signed delegation to the snapshot-signing key.
#[derive(Clone, Debug)]
pub struct SigningGrant {
    pub jws: String,
    pub kid: Fingerprint,
    pub public_key: GrantPublicKey,
    /// The root grant embedded in this signing grant.
    pub root: RootGrant,
    pub policy: GrantPolicy,
    pub created_at: OffsetDateTime,
    pub not_before: Option<OffsetDateTime>,
    pub not_after: Option<OffsetDateTime>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct SigningPayload {
    format: u32,
    root_grant: String,
    key: PublicJwk,
    seeds: Vec<EndpointEntry>,
    #[serde(default)]
    open: bool,
    relays: NetworkRelays,
    created_at: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    not_before: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    not_after: Option<String>,
}

impl SigningGrant {
    pub fn sign(
        root: &RootGrant,
        root_key: &GrantSecretKey,
        signing_key: &GrantSecretKey,
        policy: &GrantPolicy,
        created_at: OffsetDateTime,
        not_before: Option<OffsetDateTime>,
        not_after: Option<OffsetDateTime>,
    ) -> Result<Self> {
        let GrantPolicy {
            seeds,
            open,
            relays,
        } = policy.clone().normalize()?;
        let key = PublicJwk::from_public(&signing_key.public());
        let kid = key.thumbprint()?;
        let payload = SigningPayload {
            format: 1,
            root_grant: root.jws.clone(),
            key,
            seeds,
            open,
            relays,
            created_at: format_time(created_at)?,
            not_before: not_before.map(format_time).transpose()?,
            not_after: not_after.map(format_time).transpose()?,
        };
        let header = JwsHeader {
            alg: grant_key::ALG.into(),
            kid: kid.to_hex(),
        };
        let jws = sign_jws(&header, &serde_json::to_vec(&payload)?, root_key)?;
        Self::parse_and_verify(&jws, root)
    }

    /// Parses a signing grant together with its embedded root grant.
    pub fn parse_embedded(jws: &str) -> Result<Self> {
        let parts = JwsParts::decode(jws)?;
        let payload: SigningPayload =
            serde_json::from_slice(&parts.payload).context("invalid signing grant payload")?;
        if payload.format != 1 {
            bail!("unsupported signing grant format {}", payload.format);
        }
        let root = RootGrant::parse_and_verify(&payload.root_grant)?;
        let public_key = payload.key.to_public_key()?;
        let kid = payload.key.thumbprint()?;
        check_key_id(&parts, kid)?;
        parts.verify_with(&root.public_key)?;

        let policy = GrantPolicy {
            seeds: payload.seeds,
            open: payload.open,
            relays: payload.relays,
        }
        .normalize()?;
        let created_at = parse_time(&payload.created_at)?;
        let not_before = payload.not_before.as_deref().map(parse_time).transpose()?;
        let not_after = payload.not_after.as_deref().map(parse_time).transpose()?;
        Ok(Self {
            jws: jws.trim().to_string(),
            policy,
            kid,
            public_key,
            root,
            created_at,
            not_before,
            not_after,
        })
    }

    /// Verifies a signing grant against the locally trusted root.  The
    /// embedded root is self-signed and is only used to verify the grant; the
    /// trusted root remains authoritative for the domain and validity.
    pub fn parse_and_verify(jws: &str, trusted_root: &RootGrant) -> Result<Self> {
        let signing = Self::parse_embedded(jws)?;
        if !signing.root.is_same(trusted_root) {
            bail!("signing grant does not belong to the trusted root");
        }
        Ok(signing)
    }

    pub fn is_valid_now(&self) -> bool {
        is_valid_at(self.not_before, self.not_after, OffsetDateTime::now_utc())
    }

    /// Whether `other` grants the same key and policy with the same
    /// creation time, i.e. both may be used together in one network state.
    pub fn is_same(&self, other: &SigningGrant) -> bool {
        self.kid == other.kid && self.created_at == other.created_at && self.policy == other.policy
    }

    pub fn seed_ids(&self) -> Result<Vec<EndpointId>> {
        self.policy
            .seeds
            .iter()
            .map(|seed| {
                EndpointId::from_z32(&seed.endpoint).map_err(|e| {
                    anyhow::anyhow!("invalid seed endpoint id '{}': {e}", seed.endpoint)
                })
            })
            .collect()
    }
}

/// Combined signing key file: private signing JWK + root-signed signing grant
/// (which embeds the root grant).
///
/// This file is secret because it contains the signing private key.  It is
/// used to sign snapshots; clients only receive the public signing grant inside
/// the servers payload.
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SigningKeyFile {
    pub format: u32,
    pub key: PrivateJwk,
    pub grant: String,
}

impl SigningKeyFile {
    pub fn generate(
        root_file: &RootKeyFile,
        policy: &GrantPolicy,
        created_at: OffsetDateTime,
        not_before: Option<OffsetDateTime>,
        not_after: Option<OffsetDateTime>,
    ) -> Result<Self> {
        let root_key = root_file.secret_key()?;
        let root = root_file.parse_and_verify()?;
        let signing_key = GrantSecretKey::generate();
        let signing = SigningGrant::sign(
            &root,
            &root_key,
            &signing_key,
            policy,
            created_at,
            not_before,
            not_after,
        )?;
        Ok(Self {
            format: 1,
            key: PrivateJwk::from_secret(&signing_key),
            grant: signing.jws,
        })
    }

    /// Parses the file without verifying it; see [`Self::parse_and_verify`].
    pub fn from_json(json: &str) -> Result<Self> {
        serde_json::from_str(json).context("failed to parse signing key file")
    }

    pub fn to_json_pretty(&self) -> Result<String> {
        Ok(serde_json::to_string_pretty(self)?)
    }

    pub fn parse_and_verify(&self) -> Result<SigningGrant> {
        if self.format != 1 {
            bail!("unsupported signing key file format {}", self.format);
        }
        let signing = SigningGrant::parse_embedded(&self.grant)?;
        if self.key.secret_key()?.public() != signing.public_key {
            bail!("signing key does not match the signing grant");
        }
        Ok(signing)
    }

    pub fn secret_key(&self) -> Result<GrantSecretKey> {
        self.key.secret_key()
    }
}

fn is_valid_at(
    not_before: Option<OffsetDateTime>,
    not_after: Option<OffsetDateTime>,
    now: OffsetDateTime,
) -> bool {
    not_before.is_none_or(|time| now >= time) && not_after.is_none_or(|time| now <= time)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn network_selector_parses_names_and_root_ids() {
        let fingerprint = Fingerprint::from_bytes([7u8; 32]);
        assert!(matches!(
            NetworkSelector::parse(&fingerprint.to_hex()).unwrap(),
            NetworkSelector::Root(value) if value == fingerprint
        ));
        assert!(matches!(
            NetworkSelector::parse("Example.Vpn").unwrap(),
            NetworkSelector::Name(name) if name == "example.vpn"
        ));
        assert!(matches!(
            NetworkSelector::parse("Example.Vpn@10-Dev").unwrap(),
            NetworkSelector::Name(name) if name == "example.vpn@10-dev"
        ));
        assert!(matches!(
            NetworkSelector::parse("example.vpn@team@west").unwrap(),
            NetworkSelector::Name(name) if name == "example.vpn@team@west"
        ));
        assert!(NetworkSelector::parse("not-a-root-or-name").is_err());
    }

    #[test]
    fn domain_is_subtree_scoped() {
        let scope = DomainScope::new("example.com").unwrap();
        assert!(scope.covers("example.com"));
        assert!(scope.covers("www.example.com"));
        assert!(scope.covers("a.b.example.com"));
        assert!(!scope.covers("badexample.com"));
        assert!(!scope.covers("example.com.net"));
    }

    #[test]
    fn identifier_is_not_part_of_dns_names() {
        let scope = DomainScope::new("Example.COM@10-Dev@west").unwrap();
        assert_eq!(scope.name, "example.com@10-dev@west");
        assert_eq!(scope.domain, "example.com");
        assert!(scope.covers("www.example.com"));
        assert!(!scope.covers("www.example.com@10-dev"));
    }

    #[test]
    fn network_name_is_validated() {
        let tests = [
            ("example.com", true),
            ("vpn.example.com", true),
            ("example.vpn", true),
            ("acme.vpn", true),
            ("com", false),
            ("co.uk", false),
            ("com.au", false),
            ("org.uk", false),
            ("com.it", false),
            ("example.co.uk", true),
            ("vpn.example.co.uk", true),
            ("example.com.it", true),
            ("com.com", true),
            ("*.example.com", false),
            ("example.com@10-dev", true),
            ("example.com@10-dev@west", true),
            ("example.com@10-dev@foo.bar", true),
            ("example.com@", false),
            ("example.com@@west", false),
            ("example.com@10-dev@", false),
            ("@10-dev", false),
            ("example.com/a", false),
            ("example:com", false),
            ("example!.com", false),
            ("under_score.example.com", true),
            ("example.com@10/dev", false),
            ("example.com@10:dev", false),
            ("example.com@a b", false),
            ("example.com@.hidden", false),
            ("example.com@trailing.", false),
        ];
        fn run_tests(case: (&str, bool)) {
            assert_eq!(
                normalize_network_name(case.0).is_ok(),
                case.1,
                "unexpected validation result for {}",
                case.0
            );
        }
        for test in tests {
            run_tests(test);
        }
    }

    #[test]
    fn network_name_round_trips_through_a_root_grant() {
        let root_key = GrantSecretKey::generate();
        let root = RootGrant::generate("Example.COM@10-dev@west", None, None, &root_key).unwrap();
        let parsed = RootGrant::parse_and_verify(&root.jws).unwrap();
        assert_eq!(parsed.scope.name, "example.com@10-dev@west");
        assert_eq!(parsed.scope.domain, "example.com");
        assert_eq!(parsed.payload.domain, "example.com@10-dev@west");
    }

    #[test]
    fn signing_grant_is_bound_to_its_root() {
        let root_a_key = GrantSecretKey::generate();
        let root_b_key = GrantSecretKey::generate();
        let signing_key = GrantSecretKey::generate();
        let root_a = RootGrant::generate("example.vpn", None, None, &root_a_key).unwrap();
        let root_b = RootGrant::generate("example.vpn", None, None, &root_b_key).unwrap();
        let signing = SigningGrant::sign(
            &root_a,
            &root_a_key,
            &signing_key,
            &GrantPolicy::new(
                &[EndpointEntry::new(
                    iroh::SecretKey::from_bytes(&[2u8; 32]).public(),
                    "seed",
                )],
                false,
                NetworkRelays::N0,
            ),
            OffsetDateTime::now_utc(),
            None,
            None,
        )
        .unwrap();
        assert!(SigningGrant::parse_and_verify(&signing.jws, &root_b).is_err());
    }

    #[test]
    fn a_network_needs_a_seed_or_server() {
        use crate::networks::servers::ServersJws;
        let root_key = GrantSecretKey::generate();
        let signing_key = GrantSecretKey::generate();
        let root = RootGrant::generate("example.com", None, None, &root_key).unwrap();
        let now = OffsetDateTime::now_utc();
        let grant = |seeds: &[EndpointEntry]| {
            SigningGrant::sign(
                &root,
                &root_key,
                &signing_key,
                &GrantPolicy::new(seeds, false, NetworkRelays::N0),
                now,
                None,
                None,
            )
            .unwrap()
        };
        let peer = iroh::SecretKey::generate().public();
        let server = format!(
            "records:\n  - name: server.example.com\n    value: {}\n",
            peer.to_z32()
        );
        let entries = |signing: &SigningGrant, yaml: &str| {
            ServersJws::sign(yaml, now, &root, signing, &signing_key)
        };

        let seedless = grant(&[]);
        assert!(entries(&seedless, "records: []\n").is_err());
        entries(&seedless, &server).unwrap();
        entries(&grant(&[EndpointEntry::new(peer, "seed")]), "records: []\n").unwrap();
    }

    #[test]
    fn root_grant_requires_a_network_name() {
        let root_key = GrantSecretKey::generate();
        assert!(
            RootGrant::generate("", None, None, &root_key).is_err(),
            "trusting a root without a network name must be impossible"
        );
    }

    #[test]
    fn root_and_signing_grants_round_trip() {
        let root_key = GrantSecretKey::generate();
        let signing_key = GrantSecretKey::generate();
        let root = RootGrant::generate("example.vpn", None, None, &root_key).unwrap();
        let signing = SigningGrant::sign(
            &root,
            &root_key,
            &signing_key,
            &GrantPolicy::new(
                &[EndpointEntry::new(
                    iroh::SecretKey::from_bytes(&[9u8; 32]).public(),
                    "seed",
                )],
                false,
                NetworkRelays::N0,
            ),
            OffsetDateTime::now_utc(),
            None,
            None,
        )
        .unwrap();
        assert_eq!(signing.root.kid, root.kid);
        assert!(SigningGrant::parse_and_verify(&signing.jws, &root).is_ok());
    }

    /// Grants had a `typ` before; their signature covers it.
    #[test]
    fn grants_with_a_type_stay_valid() {
        let root_key = GrantSecretKey::generate();
        let root = RootGrant::generate("example.vpn", None, None, &root_key).unwrap();
        let payload = root.jws.split('.').nth(1).unwrap();
        let header = serde_json::json!({
            "alg": grant_key::ALG,
            "kid": root.kid.to_hex(),
            "typ": "peerlan-network-root+jws",
        });
        let signed = format!("{}.{payload}", b64_encode(header.to_string().as_bytes()));
        let signature = root_key.sign(signed.as_bytes()).unwrap();
        let old =
            RootGrant::parse_and_verify(&format!("{signed}.{}", b64_encode(&signature))).unwrap();
        assert!(old.is_same(&root));
    }
}
