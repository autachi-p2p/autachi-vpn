//! Root key files with and without a password.
//!
//! Format 1 ([`RootKeyFile`]) has the private key in plain text. Format 2
//! ([`EncryptedRootKey`]) encrypts it with a password. The root grant is
//! readable in both, so everyone can see which network a file is for; it's
//! public, because every network profile contains it.

use super::grant::{b64_decode, b64_encode};
use super::grant_key::fill_random;
use super::{GrantSecretKey, PrivateJwk, RootGrant, RootKeyFile};
use anyhow::{Context, Result, bail, ensure};
use argon2::{Algorithm, Argon2, Params, Version};
use chacha20poly1305::aead::{Aead, KeyInit, Payload};
use chacha20poly1305::{Key, XChaCha20Poly1305, XNonce};
use serde::{Deserialize, Serialize};

const SALT_LEN: usize = 16;
const NONCE_LEN: usize = 24;

/// A root key file as it is stored.
#[derive(Clone, Debug, Serialize)]
#[serde(untagged)]
pub enum StoredRootKey {
    Plain(RootKeyFile),
    Encrypted(EncryptedRootKey),
}

/// The private key encrypted with XChaCha20-Poly1305 and a key that Argon2id
/// derives from a password. The grant is authenticated along with it.
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct EncryptedRootKey {
    format: u32,
    kdf: Kdf,
    nonce: String,
    ciphertext: String,
    grant: String,
}

/// How the password becomes a key. Stored in the file so that the cost can
/// change without making old files unreadable.
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Kdf {
    alg: String,
    memory_kib: u32,
    iterations: u32,
    lanes: u32,
    salt: String,
}

impl StoredRootKey {
    /// Encrypts the key if there is a password.
    pub fn new(key: RootKeyFile, password: Option<&str>) -> Result<Self> {
        Ok(match password {
            Some(password) => Self::Encrypted(EncryptedRootKey::encrypt(&key, password)?),
            None => Self::Plain(key),
        })
    }

    /// Parses the file without verifying it; see [`Self::parse_and_verify`].
    pub fn from_json(json: &str) -> Result<Self> {
        #[derive(Deserialize)]
        struct AnyFormat {
            format: u32,
        }
        let context = "failed to parse root key file";
        let AnyFormat { format } = serde_json::from_str(json).context(context)?;
        Ok(match format {
            1 => Self::Plain(RootKeyFile::from_json(json)?),
            2 => Self::Encrypted(serde_json::from_str(json).context(context)?),
            _ => bail!("unsupported root key file format {format}"),
        })
    }

    pub fn to_json_pretty(&self) -> Result<String> {
        Ok(serde_json::to_string_pretty(self)?)
    }

    pub fn is_encrypted(&self) -> bool {
        matches!(self, Self::Encrypted(_))
    }

    /// The verified root grant. Whether an encrypted key belongs to it only
    /// shows in [`Self::unlock`].
    pub fn parse_and_verify(&self) -> Result<RootGrant> {
        match self {
            Self::Plain(key) => key.parse_and_verify(),
            Self::Encrypted(key) => RootGrant::parse_and_verify(&key.grant),
        }
    }

    /// The verified key. `password` is only needed if it's encrypted.
    pub fn unlock(&self, password: Option<&str>) -> Result<RootKeyFile> {
        let key = match self {
            Self::Plain(key) => key.clone(),
            Self::Encrypted(key) => {
                key.decrypt(password.context("the root key needs its password")?)?
            }
        };
        key.parse_and_verify()?;
        Ok(key)
    }
}

impl EncryptedRootKey {
    fn encrypt(key: &RootKeyFile, password: &str) -> Result<Self> {
        ensure!(!password.is_empty(), "the password is empty");
        let kdf = Kdf::generate();
        let mut nonce = [0; NONCE_LEN];
        fill_random(&mut nonce);
        let secret = key.secret_key()?.to_bytes();
        let payload = Payload {
            msg: &secret,
            aad: key.grant.as_bytes(),
        };
        let ciphertext = kdf
            .cipher(password)?
            .encrypt(&XNonce::from(nonce), payload)
            .ok()
            .context("failed to encrypt the root key")?;
        Ok(Self {
            format: 2,
            kdf,
            nonce: b64_encode(&nonce),
            ciphertext: b64_encode(&ciphertext),
            grant: key.grant.clone(),
        })
    }

    fn decrypt(&self, password: &str) -> Result<RootKeyFile> {
        let nonce: [u8; NONCE_LEN] = b64_decode(&self.nonce)?
            .try_into()
            .ok()
            .context("the root key file has an invalid nonce")?;
        let payload = Payload {
            msg: &b64_decode(&self.ciphertext)?,
            aad: self.grant.as_bytes(),
        };
        let secret = self
            .kdf
            .cipher(password)?
            .decrypt(&XNonce::from(nonce), payload)
            .ok()
            .context("wrong password for the root key, or its file is damaged")?;
        Ok(RootKeyFile {
            format: 1,
            key: PrivateJwk::from_secret(&GrantSecretKey::from_bytes(&secret)?),
            grant: self.grant.clone(),
        })
    }
}

impl Kdf {
    const ALG: &str = "argon2id";
    /// Limits for files from elsewhere, which could otherwise ask for so much
    /// memory or time that the device hangs.
    const MAX_MEMORY_KIB: u32 = 2 * 1024 * 1024;
    const MAX_ITERATIONS: u32 = 64;
    const MAX_LANES: u32 = 16;

    /// A new salt with the current cost: about half a second per guess on a
    /// normal computer, and enough memory to make guessing on GPUs expensive.
    fn generate() -> Self {
        let mut salt = [0; SALT_LEN];
        fill_random(&mut salt);
        Self {
            alg: Self::ALG.into(),
            memory_kib: 256 * 1024,
            iterations: 3,
            lanes: 1,
            salt: b64_encode(&salt),
        }
    }

    fn cipher(&self, password: &str) -> Result<XChaCha20Poly1305> {
        ensure!(
            self.alg == Self::ALG,
            "unsupported key derivation {}",
            self.alg
        );
        ensure!(
            self.memory_kib <= Self::MAX_MEMORY_KIB
                && self.iterations <= Self::MAX_ITERATIONS
                && self.lanes <= Self::MAX_LANES,
            "the root key file asks for too much memory or time"
        );
        let mut key = [0; 32];
        let derived = Params::new(
            self.memory_kib,
            self.iterations,
            self.lanes,
            Some(key.len()),
        )
        .and_then(|params| {
            let argon2 = Argon2::new(Algorithm::Argon2id, Version::V0x13, params);
            let salt = b64_decode(&self.salt).unwrap_or_default();
            argon2.hash_password_into(password.as_bytes(), &salt, &mut key)
        });
        if let Err(e) = derived {
            bail!("can't derive a key from the password: {e}");
        }
        Ok(XChaCha20Poly1305::new(&Key::from(key)))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn generate() -> RootKeyFile {
        RootKeyFile::generate("example.vpn", None, None, &GrantSecretKey::generate()).unwrap()
    }

    #[test]
    fn stored_root_keys_round_trip() {
        let key = generate();
        let plain = key.to_json_pretty().unwrap();
        for password in [None, Some("pässword")] {
            let stored = StoredRootKey::new(key.clone(), password).unwrap();
            let json = stored.to_json_pretty().unwrap();
            // Keys without a password keep the format that older versions read.
            assert_eq!(json == plain, password.is_none(), "{password:?}");
            assert_eq!(
                json.contains(&key.key.private),
                password.is_none(),
                "{password:?}"
            );

            let loaded = StoredRootKey::from_json(&json).unwrap();
            assert_eq!(loaded.is_encrypted(), password.is_some(), "{password:?}");
            let root = loaded.parse_and_verify().unwrap();
            assert_eq!(root.jws, key.grant, "{password:?}");
            let unlocked = loaded.unlock(password).unwrap();
            assert_eq!(unlocked.to_json_pretty().unwrap(), plain, "{password:?}");
        }
    }

    #[test]
    fn damaged_or_foreign_encrypted_keys_are_rejected() {
        let password = Some("password");
        let encrypt = || EncryptedRootKey::encrypt(&generate(), "password").unwrap();
        let good = encrypt();
        let other = encrypt();
        type Change = fn(&mut EncryptedRootKey, &EncryptedRootKey);
        let cases: [(&str, Option<&str>, Change); 7] = [
            ("wrong password", Some("Password"), |_, _| {}),
            ("no password", None, |_, _| {}),
            ("grant of another key", password, |key, other| {
                key.grant = other.grant.clone();
            }),
            ("other ciphertext", password, |key, other| {
                key.ciphertext = other.ciphertext.clone();
            }),
            ("other salt", password, |key, other| {
                key.kdf.salt = other.kdf.salt.clone();
            }),
            ("other cost", password, |key, _| key.kdf.iterations = 1),
            ("excessive cost", password, |key, _| {
                key.kdf.memory_kib = u32::MAX;
            }),
        ];
        for (name, password, change) in cases {
            let mut key = good.clone();
            change(&mut key, &other);
            let result = StoredRootKey::Encrypted(key).unlock(password);
            assert!(result.is_err(), "{name}");
        }
        assert!(StoredRootKey::Encrypted(good).unlock(password).is_ok());
    }
}
