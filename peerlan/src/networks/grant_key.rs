//! Composite ML-DSA-87 / ECDSA P-384 keys for grants and snapshots.
//!
//! Implements `ML-DSA-87-ES384` from draft-ietf-jose-pq-composite-sigs, which
//! uses the Composite ML-DSA construction of RFC 10073
//! (`COMPSIG-MLDSA87-ECDSA-P384-SHA512`). A signature is only valid if both
//! components verify, so forging one needs breaking both ML-DSA-87 and P-384.
//! See doc/custom-dns.md#signatures.

use anyhow::{Context, Result, bail};
use ml_dsa::{EncodedVerifyingKey, MlDsa87, Seed};
use p384::ecdsa::signature::{Signer, Verifier};
use rand::TryRng;
use rand::rngs::SysRng;
use sha2::{Digest, Sha512};
use std::fmt;

/// JOSE `alg` of the composite algorithm (also the JWK `alg`).
pub const ALG: &str = "ML-DSA-87-ES384";

/// RFC 10073 message representative prefix.
const PREFIX: &[u8] = b"CompositeAlgorithmSignatures2025";
/// RFC 10073 label, also used as the ML-DSA context string.
const LABEL: &[u8] = b"COMPSIG-MLDSA87-ECDSA-P384-SHA512";

const MLDSA_PUBLIC_LEN: usize = 2592;
const MLDSA_SEED_LEN: usize = 32;
const MLDSA_SIGNATURE_LEN: usize = 4627;
/// Uncompressed SEC1 point: `0x04 || x || y`.
const ECDSA_PUBLIC_LEN: usize = 97;
const ECDSA_SCALAR_LEN: usize = 48;

/// The only accepted ECPrivateKey (RFC 5915) form for P-384: version 1, the
/// 48-byte scalar, the curve OID and no public key.
const EC_PRIVATE_PREFIX: [u8; 7] = [0x30, 0x3e, 0x02, 0x01, 0x01, 0x04, 0x30];
const EC_PRIVATE_SUFFIX: [u8; 9] = [0xa0, 0x07, 0x06, 0x05, 0x2b, 0x81, 0x04, 0x00, 0x22];
const EC_PRIVATE_LEN: usize = EC_PRIVATE_PREFIX.len() + ECDSA_SCALAR_LEN + EC_PRIVATE_SUFFIX.len();

pub const PUBLIC_KEY_LEN: usize = MLDSA_PUBLIC_LEN + ECDSA_PUBLIC_LEN;
pub const SECRET_KEY_LEN: usize = MLDSA_SEED_LEN + EC_PRIVATE_LEN;

/// `M' = Prefix || Label || len(ctx) || ctx || SHA-512(M)` with an empty ctx,
/// as JOSE requires.
fn message_representative(message: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(PREFIX.len() + LABEL.len() + 1 + 64);
    out.extend_from_slice(PREFIX);
    out.extend_from_slice(LABEL);
    out.push(0);
    out.extend_from_slice(&Sha512::digest(message));
    out
}

/// Composite private key.
#[derive(Clone)]
pub struct GrantSecretKey {
    mldsa: ml_dsa::SigningKey<MlDsa87>,
    ecdsa: p384::ecdsa::SigningKey,
}

impl GrantSecretKey {
    /// Generates fresh ML-DSA and ECDSA keys from the OS RNG.
    pub fn generate() -> Self {
        let mut seed = [0u8; MLDSA_SEED_LEN];
        fill_random(&mut seed);
        let ecdsa = loop {
            let mut scalar = [0u8; ECDSA_SCALAR_LEN];
            fill_random(&mut scalar);
            // Rejects zero and values >= the group order (probability ~2^-190).
            if let Ok(key) = p384::ecdsa::SigningKey::from_slice(&scalar) {
                break key;
            }
        };
        Self {
            mldsa: ml_dsa::SigningKey::from_seed(&Seed::from(seed)),
            ecdsa,
        }
    }

    /// Parses `mldsaSeed || ECPrivateKey`.
    pub fn from_bytes(bytes: &[u8]) -> Result<Self> {
        if bytes.len() != SECRET_KEY_LEN {
            bail!("{ALG} private key must be {SECRET_KEY_LEN} bytes");
        }
        let (seed, ec) = bytes.split_at(MLDSA_SEED_LEN);
        let (prefix, rest) = ec.split_at(EC_PRIVATE_PREFIX.len());
        let (scalar, suffix) = rest.split_at(ECDSA_SCALAR_LEN);
        if prefix != EC_PRIVATE_PREFIX || suffix != EC_PRIVATE_SUFFIX {
            bail!("{ALG} private key has an invalid ECPrivateKey encoding");
        }
        let seed: [u8; MLDSA_SEED_LEN] = seed.try_into().expect("checked length");
        let ecdsa = p384::ecdsa::SigningKey::from_slice(scalar)
            .map_err(|_| anyhow::anyhow!("invalid P-384 private key"))?;
        Ok(Self {
            mldsa: ml_dsa::SigningKey::from_seed(&Seed::from(seed)),
            ecdsa,
        })
    }

    /// Serializes as `mldsaSeed || ECPrivateKey`.
    pub fn to_bytes(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(SECRET_KEY_LEN);
        out.extend_from_slice(self.mldsa.as_seed());
        out.extend_from_slice(&EC_PRIVATE_PREFIX);
        out.extend_from_slice(&self.ecdsa.to_bytes());
        out.extend_from_slice(&EC_PRIVATE_SUFFIX);
        out
    }

    pub fn public(&self) -> GrantPublicKey {
        GrantPublicKey {
            mldsa: self.mldsa.expanded_key().verifying_key(),
            ecdsa: *self.ecdsa.verifying_key(),
        }
    }

    /// Signs with hedged (randomized) ML-DSA and deterministic ECDSA and
    /// returns `mldsaSig || DER(ecdsaSig)`.
    pub fn sign(&self, message: &[u8]) -> Result<Vec<u8>> {
        let m_prime = message_representative(message);
        let mldsa = self
            .mldsa
            .expanded_key()
            .sign_randomized(&m_prime, LABEL, &mut SysRng)
            .map_err(|_| anyhow::anyhow!("ML-DSA signing failed"))?;
        let ecdsa: p384::ecdsa::Signature = self.ecdsa.sign(&m_prime);
        let mut out = mldsa.encode().to_vec();
        out.extend_from_slice(ecdsa.to_der().as_bytes());
        Ok(out)
    }
}

impl fmt::Debug for GrantSecretKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("GrantSecretKey(..)")
    }
}

pub(super) fn fill_random(dest: &mut [u8]) {
    SysRng
        .try_fill_bytes(dest)
        .expect("the OS random number generator failed");
}

/// Composite public key.
#[derive(Clone, PartialEq)]
pub struct GrantPublicKey {
    mldsa: ml_dsa::VerifyingKey<MlDsa87>,
    ecdsa: p384::ecdsa::VerifyingKey,
}

impl GrantPublicKey {
    /// Parses `mldsaPK || 0x04 || x || y`.
    pub fn from_bytes(bytes: &[u8]) -> Result<Self> {
        if bytes.len() != PUBLIC_KEY_LEN {
            bail!("{ALG} public key must be {PUBLIC_KEY_LEN} bytes");
        }
        let (mldsa, ecdsa) = bytes.split_at(MLDSA_PUBLIC_LEN);
        if ecdsa[0] != 0x04 {
            bail!("P-384 public key must be an uncompressed point");
        }
        let mldsa = EncodedVerifyingKey::<MlDsa87>::try_from(mldsa).expect("checked length");
        Ok(Self {
            mldsa: ml_dsa::VerifyingKey::decode(&mldsa),
            ecdsa: p384::ecdsa::VerifyingKey::from_sec1_bytes(ecdsa)
                .context("invalid P-384 public key")?,
        })
    }

    pub fn to_bytes(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(PUBLIC_KEY_LEN);
        out.extend_from_slice(&self.mldsa.encode());
        out.extend_from_slice(self.ecdsa.to_sec1_point(false).as_bytes());
        out
    }

    /// Accepts the signature only if both components verify.
    pub fn verify(&self, message: &[u8], signature: &[u8]) -> Result<()> {
        if signature.len() <= MLDSA_SIGNATURE_LEN {
            bail!("{ALG} signature is too short");
        }
        let (mldsa, ecdsa) = signature.split_at(MLDSA_SIGNATURE_LEN);
        let mldsa = ml_dsa::Signature::<MlDsa87>::try_from(mldsa)
            .map_err(|_| anyhow::anyhow!("invalid ML-DSA signature encoding"))?;
        let ecdsa_sig = p384::ecdsa::Signature::from_der(ecdsa)
            .map_err(|_| anyhow::anyhow!("invalid ECDSA signature encoding"))?;
        // Only the canonical DER form is accepted, so signatures stay unique.
        if ecdsa_sig.to_der().as_bytes() != ecdsa {
            bail!("ECDSA signature is not canonical DER");
        }
        let m_prime = message_representative(message);
        let mldsa_ok = self.mldsa.verify_with_context(&m_prime, LABEL, &mldsa);
        let ecdsa_ok = self.ecdsa.verify(&m_prime, &ecdsa_sig).is_ok();
        if !(mldsa_ok && ecdsa_ok) {
            bail!("invalid {ALG} signature");
        }
        Ok(())
    }
}

impl fmt::Debug for GrantPublicKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("GrantPublicKey(..)")
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sign_and_verify_round_trip() {
        let key = GrantSecretKey::generate();
        let public = key.public();
        let signature = key.sign(b"message").unwrap();
        public.verify(b"message", &signature).unwrap();

        let restored = GrantSecretKey::from_bytes(&key.to_bytes()).unwrap();
        assert!(restored.public() == public, "secret key round trip");
        let public_restored = GrantPublicKey::from_bytes(&public.to_bytes()).unwrap();
        assert!(public_restored == public, "public key round trip");
    }

    #[test]
    fn verify_requires_both_components() {
        let key = GrantSecretKey::generate();
        let other = GrantSecretKey::generate();
        let signature = key.sign(b"message").unwrap();
        let other_signature = other.sign(b"message").unwrap();
        let mixed_mldsa = [
            &other_signature[..MLDSA_SIGNATURE_LEN],
            &signature[MLDSA_SIGNATURE_LEN..],
        ]
        .concat();
        let mixed_ecdsa = [
            &signature[..MLDSA_SIGNATURE_LEN],
            &other_signature[MLDSA_SIGNATURE_LEN..],
        ]
        .concat();
        let cases = [
            ("other message", b"other".as_slice(), signature.clone()),
            ("foreign ML-DSA part", b"message", mixed_mldsa),
            ("foreign ECDSA part", b"message", mixed_ecdsa),
            (
                "truncated",
                b"message",
                signature[..MLDSA_SIGNATURE_LEN].to_vec(),
            ),
        ];
        for (name, message, signature) in cases {
            assert!(
                key.public().verify(message, &signature).is_err(),
                "{name} must be rejected"
            );
        }
    }

    /// Example key of draft-ietf-jose-pq-composite-sigs-07 Appendix A.1
    /// (zero ML-DSA seed, ECDSA d = 1): its `kid` is the RFC 7638 SHA-256
    /// thumbprint over `alg`, `kty` and `pub`, which checks the composite
    /// public key encoding.
    #[test]
    fn draft_example_key_thumbprint() {
        let mut bytes = vec![0u8; MLDSA_SEED_LEN];
        bytes.extend_from_slice(&EC_PRIVATE_PREFIX);
        bytes.extend_from_slice(&[0u8; ECDSA_SCALAR_LEN - 1]);
        bytes.push(1);
        bytes.extend_from_slice(&EC_PRIVATE_SUFFIX);
        let key = GrantSecretKey::from_bytes(&bytes).unwrap();
        let canonical = format!(
            "{{\"alg\":\"{ALG}\",\"kty\":\"AKP\",\"pub\":\"{}\"}}",
            data_encoding::BASE64URL_NOPAD.encode(&key.public().to_bytes())
        );
        let thumbprint =
            data_encoding::BASE64URL_NOPAD.encode(&sha2::Sha256::digest(canonical.as_bytes()));
        assert_eq!(thumbprint, "yH7Hzh-v4jQOca8n6vLtFOG31o0pT2MDZD5FtvQ7Reg");
    }
}
