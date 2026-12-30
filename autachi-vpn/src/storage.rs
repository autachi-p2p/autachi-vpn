//! Encrypts the state files of the mobile apps. The key comes from the
//! Keystore (Android) or Keychain (iOS), see doc/security.md. The desktop
//! daemon doesn't set a key, so its files stay plain.

use crate::fsutil::write_file;
use crate::networks::grant_key::fill_random;
use anyhow::{Context, Result, ensure};
use chacha20poly1305::aead::{Aead, KeyInit, Payload};
use chacha20poly1305::{Key, XChaCha20Poly1305, XNonce};
use std::path::Path;
use std::sync::OnceLock;

/// The start of every encrypted file. The nonce and the ciphertext follow.
const MAGIC: &[u8] = b"autachi-encrypted-1\n";
const NONCE_LEN: usize = 24;

/// The key of this process. The apps have only one config dir.
static KEY: OnceLock<StorageKey> = OnceLock::new();

/// Encrypts the files of the state dir.
#[derive(Clone, PartialEq, Eq)]
pub struct StorageKey([u8; 32]);

/// From now on, this process encrypts its state files with `key`. Fails if
/// the identity was encrypted with another key. Encrypts the plain files that
/// older versions left behind.
pub fn open(config_dir: &Path, key: StorageKey) -> Result<()> {
    key.encrypt_dir(&crate::config::state_dir(config_dir))?;
    ensure!(
        *KEY.get_or_init(|| key.clone()) == key,
        "the storage is already open with another key"
    );
    Ok(())
}

/// What to write to `path`: `contents`, encrypted if this process has a key.
pub(crate) fn seal(path: &Path, contents: &[u8]) -> Result<Vec<u8>> {
    match KEY.get() {
        Some(key) => key.encrypt(path, contents),
        None => Ok(contents.to_vec()),
    }
}

/// The reverse of [`seal`].
pub(crate) fn unseal(path: &Path, contents: Vec<u8>) -> Result<Vec<u8>> {
    match KEY.get() {
        Some(key) => key.decrypt(path, &contents),
        None => Ok(contents),
    }
}

impl StorageKey {
    pub fn from_bytes(bytes: &[u8]) -> Result<Self> {
        let key = bytes
            .try_into()
            .context("the storage key has a wrong size")?;
        Ok(Self(key))
    }

    pub fn generate() -> Self {
        let mut key = [0; 32];
        fill_random(&mut key);
        Self(key)
    }

    pub fn as_bytes(&self) -> &[u8] {
        &self.0
    }

    fn cipher(&self) -> XChaCha20Poly1305 {
        XChaCha20Poly1305::new(&Key::from(self.0))
    }

    /// The file name is authenticated, so files can't be swapped. The whole
    /// path isn't, because iOS changes it with updates of the app.
    fn encrypt(&self, path: &Path, contents: &[u8]) -> Result<Vec<u8>> {
        let mut nonce = [0; NONCE_LEN];
        fill_random(&mut nonce);
        let payload = Payload {
            msg: contents,
            aad: file_name(path),
        };
        let ciphertext = self.cipher().encrypt(&XNonce::from(nonce), payload);
        let ciphertext = ciphertext
            .ok()
            .with_context(|| format!("failed to encrypt {}", path.display()))?;
        Ok([MAGIC, &nonce, &ciphertext].concat())
    }

    fn decrypt(&self, path: &Path, contents: &[u8]) -> Result<Vec<u8>> {
        let (nonce, msg) = contents
            .strip_prefix(MAGIC)
            .and_then(|rest| rest.split_first_chunk::<NONCE_LEN>())
            .with_context(|| format!("{} isn't encrypted", path.display()))?;
        let aad = file_name(path);
        self.cipher()
            .decrypt(&XNonce::from(*nonce), Payload { msg, aad })
            .ok()
            .with_context(|| {
                format!(
                    "failed to decrypt {}: it's damaged or belongs to another key",
                    path.display()
                )
            })
    }

    /// Encrypts all plain files in the state dir, unless its identity belongs
    /// to another key.
    fn encrypt_dir(&self, state_dir: &Path) -> Result<()> {
        let identity = state_dir.join(crate::keys::KEY_FILE);
        if let Some(contents) = read(&identity)?
            && contents.starts_with(MAGIC)
        {
            self.decrypt(&identity, &contents)?;
        }
        self.encrypt_plain_files(state_dir)
    }

    fn encrypt_plain_files(&self, dir: &Path) -> Result<()> {
        if !dir.is_dir() {
            return Ok(());
        }
        let entries =
            std::fs::read_dir(dir).with_context(|| format!("failed to list {}", dir.display()))?;
        for entry in entries {
            let path = entry?.path();
            if path.is_dir() {
                self.encrypt_plain_files(&path)?;
            } else if path.extension().is_none_or(|extension| extension != "tmp")
                && let Some(contents) = read(&path)?
                && !contents.starts_with(MAGIC)
            {
                write_file(&path, &self.encrypt(&path, &contents)?)?;
            }
        }
        Ok(())
    }
}

fn file_name(path: &Path) -> &[u8] {
    path.file_name().map_or(&[], |name| name.as_encoded_bytes())
}

/// The contents of `path`, or `None` if it does not exist.
pub(crate) fn read(path: &Path) -> Result<Option<Vec<u8>>> {
    match std::fs::read(path) {
        Ok(contents) => Ok(Some(contents)),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
        Err(e) => Err(e).with_context(|| format!("failed to read {}", path.display())),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::TempDir;

    #[test]
    fn only_the_same_key_and_name_decrypt_a_file() {
        let key = StorageKey::generate();
        let path = Path::new("/a/secret.key");
        let sealed = key.encrypt(path, b"secret").unwrap();
        let mut damaged = sealed.clone();
        *damaged.last_mut().unwrap() ^= 1;
        let other = StorageKey::generate();
        let cases = [
            ("same", &key, "/a/secret.key", &sealed[..], true),
            ("moved dir", &key, "/b/secret.key", &sealed, true),
            ("other name", &key, "/a/relay.key", &sealed, false),
            ("other key", &other, "/a/secret.key", &sealed, false),
            ("damaged", &key, "/a/secret.key", &damaged, false),
            ("cut off", &key, "/a/secret.key", &sealed[..30], false),
            ("plain", &key, "/a/secret.key", b"secret", false),
        ];
        for (name, key, path, contents, ok) in cases {
            let result = key.decrypt(Path::new(path), contents);
            assert_eq!(result.is_ok(), ok, "{name}");
            if ok {
                assert_eq!(result.unwrap(), b"secret", "{name}");
            }
        }
    }

    #[test]
    fn plain_files_are_encrypted_once() {
        let dir = TempDir::new().unwrap();
        let identity = dir.path().join("secret.key");
        let zone = dir.path().join("network/a.example/sync.json");
        std::fs::create_dir_all(zone.parent().unwrap()).unwrap();
        std::fs::write(&identity, [7; 32]).unwrap();
        std::fs::write(&zone, "{}").unwrap();

        let key = StorageKey::generate();
        key.encrypt_dir(dir.path()).unwrap();
        let sealed = std::fs::read(&identity).unwrap();
        assert_eq!(key.decrypt(&identity, &sealed).unwrap(), [7; 32]);
        let sealed_zone = std::fs::read(&zone).unwrap();
        assert_eq!(key.decrypt(&zone, &sealed_zone).unwrap(), b"{}");

        key.encrypt_dir(dir.path()).unwrap();
        assert_eq!(std::fs::read(&identity).unwrap(), sealed);

        // Another key must not touch anything.
        std::fs::write(&zone, "{}").unwrap();
        assert!(StorageKey::generate().encrypt_dir(dir.path()).is_err());
        assert_eq!(std::fs::read(&zone).unwrap(), b"{}");
    }
}
