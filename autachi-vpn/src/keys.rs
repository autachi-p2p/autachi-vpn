//! The node's persistent secret key (its EndpointID identity).

use crate::fsutil::{read_private, write_private};
use anyhow::{Context, Result};
use iroh::SecretKey;
use std::path::{Path, PathBuf};
use tracing::info;

pub(crate) const KEY_FILE: &str = "secret.key";

/// The node key stored as `<state_dir>/secret.key`, readable only by the
/// owner.
pub struct FileKeyStore {
    key_path: PathBuf,
}

impl FileKeyStore {
    /// The key file in the given state directory.
    pub fn in_dir(dir: &Path) -> Self {
        Self {
            key_path: dir.join(KEY_FILE),
        }
    }

    /// The stored key, or a newly created one if the store is empty.
    pub fn load_or_create(&self) -> Result<SecretKey> {
        match read_private(&self.key_path).context("failed to read key file")? {
            Some(bytes) => decode(bytes),
            None => {
                let key = SecretKey::generate();
                write_private(&self.key_path, key.to_bytes())
                    .context("failed to write key file")?;
                info!("Created node key {}", self.key_path.display());
                Ok(key)
            }
        }
    }

    /// The stored key; fails if there is none.
    pub fn load_key(&self) -> Result<SecretKey> {
        let bytes = read_private(&self.key_path).context("failed to read key file")?;
        decode(bytes.context("there is no key file")?)
    }
}

fn decode(bytes: Vec<u8>) -> Result<SecretKey> {
    let len = bytes.len();
    let bytes: [u8; 32] = bytes.try_into().map_err(|_| {
        anyhow::anyhow!("key file has {len} bytes instead of 32; it may be corrupted")
    })?;
    Ok(SecretKey::from_bytes(&bytes))
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::TempDir;

    #[test]
    fn generated_key_is_loaded_again() {
        let dir = TempDir::new().unwrap();
        let store = FileKeyStore::in_dir(dir.path());
        assert!(store.load_key().is_err());
        let key = store.load_or_create().unwrap();
        assert_eq!(store.load_key().unwrap().to_bytes(), key.to_bytes());
        assert_eq!(store.load_or_create().unwrap().to_bytes(), key.to_bytes());
    }

    #[test]
    fn key_with_invalid_size_is_rejected() {
        let dir = TempDir::new().unwrap();
        std::fs::write(dir.path().join(KEY_FILE), [1, 2, 3, 4, 5]).unwrap();
        assert!(FileKeyStore::in_dir(dir.path()).load_key().is_err());
    }
}
