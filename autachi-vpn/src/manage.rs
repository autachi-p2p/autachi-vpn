//! Creating and changing networks in several control requests, shared by the
//! CLI and the desktop app.

use crate::control::{
    ControlRequest, NetworkKeyExportResponse, NetworkKeyInfoResponse, request_data, request_ok,
};
use crate::networks::{
    GrantSecretKey, NetworkConfig, RootGrant, RootKeyFile, SigningGrant, SigningKeyFile,
    StoredRootKey, ZoneInfo,
};
use anyhow::{Context, Result, ensure};
use std::path::{Path, PathBuf};
use time::{Duration, OffsetDateTime};

/// `days` from `now`; 0 means that the key never expires.
pub fn expiry(now: OffsetDateTime, days: i64) -> Option<OffsetDateTime> {
    (days > 0).then(|| now + Duration::days(days))
}

/// New keys for a network.
pub struct NetworkKeys {
    pub root: RootKeyFile,
    pub signing: SigningKeyFile,
}

impl NetworkKeys {
    /// With 0 days, a key never expires.
    pub fn generate(
        config: &NetworkConfig,
        root_valid_days: i64,
        signing_valid_days: i64,
    ) -> Result<Self> {
        let now = OffsetDateTime::now_utc();
        let secret = GrantSecretKey::generate();
        let not_after = expiry(now, root_valid_days);
        let root = RootKeyFile::generate(&config.domain, None, not_after, &secret)?;
        let not_after = expiry(now, signing_valid_days);
        let signing = SigningKeyFile::generate(&root, &config.policy(), now, None, not_after)?;
        Ok(Self { root, signing })
    }
}

/// Fails if the daemon already knows a network called `name`: creating it
/// again would replace its keys, and without the root key nobody can manage
/// the old network anymore.
pub async fn ensure_new_network(config_dir: &Path, name: &str) -> Result<()> {
    let zones: Vec<ZoneInfo> = request_data(config_dir, ControlRequest::List).await?;
    let keys = key_info(config_dir, name).await?;
    ensure!(
        zones.iter().all(|zone| zone.domain != name),
        "there already is a network named {name}"
    );
    ensure!(
        keys.root.is_none() && keys.signing_grant.is_none(),
        "keys for a network named {name} are already stored; to replace them, first run \
         `autachi-vpn network key delete {name}`"
    );
    Ok(())
}

pub async fn key_info(config_dir: &Path, name: &str) -> Result<NetworkKeyInfoResponse> {
    let network = name.to_string();
    request_data(config_dir, ControlRequest::NetworkKeyInfo { network }).await
}

/// Where and how to keep the root key of a new network.
pub struct RootKeyStorage {
    /// `None` keeps it in the daemon state.
    pub file: Option<PathBuf>,
    /// `None` stores it unencrypted.
    pub password: Option<String>,
}

/// Creates the keys of a new network, imports it and returns its root. With 0
/// `signing_valid_days`, the signing key never expires.
pub async fn create_network(
    config_dir: &Path,
    config: &NetworkConfig,
    root_storage: RootKeyStorage,
    signing_valid_days: i64,
) -> Result<RootGrant> {
    ensure_new_network(config_dir, &config.domain).await?;
    let keys = NetworkKeys::generate(config, 0, signing_valid_days)?;
    // Signing first shows mistakes in the servers and clients before any key
    // is stored.
    let signing = keys.signing.parse_and_verify()?;
    config.sign(
        &signing,
        &keys.signing.secret_key()?,
        OffsetDateTime::now_utc(),
    )?;

    let root_grant = keys.root.parse_and_verify()?;
    let root = StoredRootKey::new(keys.root, root_storage.password.as_deref())?;
    let root = root.to_json_pretty()?;
    let root = match root_storage.file {
        Some(path) => {
            crate::fsutil::write_private(&path, &root)
                .with_context(|| format!("failed to write {}", path.display()))?;
            None
        }
        None => Some(root),
    };
    let store = ControlRequest::NetworkKeyStore {
        root,
        signing: Some(keys.signing.to_json_pretty()?),
    };
    request_ok(config_dir, store).await?;
    let yaml = config.to_yaml()?;
    request_ok(config_dir, ControlRequest::ImportNetworkYaml { yaml }).await?;
    Ok(root_grant)
}

/// The result of [`update_network`].
pub enum NetworkUpdate {
    Published,
    /// Nothing changed yet: the change needs the root key, which is encrypted.
    NeedsPassword,
}

/// Signs and publishes a changed network. A changed policy (open flag, seeds,
/// relays) first gets a new signing key, which needs the stored root key and is
/// valid as long as the old one was.
pub async fn update_network(
    config_dir: &Path,
    config: &NetworkConfig,
    root_password: Option<&str>,
) -> Result<NetworkUpdate> {
    let keys = key_info(config_dir, &config.domain).await?;
    let grant = keys
        .signing_grant
        .with_context(|| format!("no signing key is stored for {}", config.domain))?;
    let signing = SigningGrant::parse_embedded(&grant)?;
    if config.verify(&signing).is_err() {
        let root = keys.root.context(
            "changing the seeds, relays or the open flag needs the root key; import it first",
        )?;
        if root.is_encrypted && root_password.is_none() {
            return Ok(NetworkUpdate::NeedsPassword);
        }
        let days = valid_days(&signing);
        renew_signing_key(config_dir, config, days, root_password).await?;
        return Ok(NetworkUpdate::Published);
    }
    let yaml = config.to_yaml()?;
    request_ok(config_dir, ControlRequest::ImportNetworkYaml { yaml }).await?;
    Ok(NetworkUpdate::Published)
}

/// How long a signing key is valid in total; 0 if it never expires.
pub fn valid_days(signing: &SigningGrant) -> i64 {
    let from = signing.not_before.unwrap_or(signing.created_at);
    signing
        .not_after
        .map_or(0, |until| (until - from).whole_days().max(1))
}

/// Creates a new signing key with the stored root key and publishes `config`
/// with it. With 0 `valid_days`, the key never expires.
pub async fn renew_signing_key(
    config_dir: &Path,
    config: &NetworkConfig,
    valid_days: i64,
    root_password: Option<&str>,
) -> Result<()> {
    let root = stored_root_key(config_dir, &config.domain).await?;
    let root = root.unlock(root_password)?;
    let now = OffsetDateTime::now_utc();
    let not_after = expiry(now, valid_days);
    let signing = SigningKeyFile::generate(&root, &config.policy(), now, None, not_after)?;
    store_signing_key(config_dir, &signing).await?;
    let yaml = config.to_yaml()?;
    request_ok(config_dir, ControlRequest::ImportNetworkYaml { yaml }).await?;
    Ok(())
}

/// The root key in the daemon state. `network` is a name or root ID.
pub async fn stored_root_key(config_dir: &Path, network: &str) -> Result<StoredRootKey> {
    let selector = network.to_string();
    let keys: NetworkKeyExportResponse =
        request_data(config_dir, ControlRequest::NetworkKeyExport { selector }).await?;
    let root = keys
        .root
        .with_context(|| format!("no root key is stored for {}", keys.network))?;
    StoredRootKey::from_json(&root)
}

pub async fn store_root_key(config_dir: &Path, root: &StoredRootKey) -> Result<()> {
    let store = ControlRequest::NetworkKeyStore {
        root: Some(root.to_json_pretty()?),
        signing: None,
    };
    request_ok(config_dir, store).await?;
    Ok(())
}

/// Fails if the key is from another root than the joined network or the stored
/// root key.
pub async fn store_signing_key(config_dir: &Path, signing: &SigningKeyFile) -> Result<()> {
    let store = ControlRequest::NetworkKeyStore {
        root: None,
        signing: Some(signing.to_json_pretty()?),
    };
    request_ok(config_dir, store).await?;
    Ok(())
}

/// Encrypts the stored root key with the password `new`, or stores it
/// unencrypted without one. `current` is its password so far.
pub async fn change_root_password(
    config_dir: &Path,
    network: &str,
    current: Option<&str>,
    new: Option<&str>,
) -> Result<()> {
    let root = stored_root_key(config_dir, network).await?;
    let root = StoredRootKey::new(root.unlock(current)?, new)?;
    store_root_key(config_dir, &root).await
}
