//! Creating and changing networks in several control requests, shared by the
//! CLI and the desktop app.

use crate::control::{ControlRequest, NetworkKeyInfoResponse, request_data, request_ok};
use crate::networks::{
    GrantSecretKey, NetworkConfig, RootKeyFile, SigningGrant, SigningKeyFile, ZoneInfo,
};
use anyhow::{Context, Result, ensure};
use std::path::{Path, PathBuf};
use time::{Duration, OffsetDateTime};

/// How long a new signing key is valid unless the user chooses otherwise.
pub const SIGNING_VALID_DAYS: i64 = 365;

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
    pub fn generate(config: &NetworkConfig, root_valid_days: i64) -> Result<Self> {
        let now = OffsetDateTime::now_utc();
        let secret = GrantSecretKey::generate();
        let not_after = expiry(now, root_valid_days);
        let root = RootKeyFile::generate(&config.domain, None, not_after, &secret)?;
        let not_after = expiry(now, SIGNING_VALID_DAYS);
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
        keys.root_id.is_none() && keys.signing_grant.is_none(),
        "keys for a network named {name} are already stored; to replace them, first run \
         `peerlan network key delete {name}`"
    );
    Ok(())
}

pub async fn key_info(config_dir: &Path, name: &str) -> Result<NetworkKeyInfoResponse> {
    let network = name.to_string();
    request_data(config_dir, ControlRequest::NetworkKeyInfo { network }).await
}

/// Creates the keys of a new network and imports it. The root key goes into
/// `root_key_file` if given, otherwise into the daemon state.
pub async fn create_network(
    config_dir: &Path,
    config: &NetworkConfig,
    root_key_file: Option<PathBuf>,
) -> Result<()> {
    ensure_new_network(config_dir, &config.domain).await?;
    let keys = NetworkKeys::generate(config, 0)?;
    // Signing first shows mistakes in the servers and clients before any key
    // is stored.
    let signing = keys.signing.parse_and_verify()?;
    config.sign(
        &signing,
        &keys.signing.secret_key()?,
        OffsetDateTime::now_utc(),
    )?;

    let root = keys.root.to_json_pretty()?;
    let root = match root_key_file {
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
    Ok(())
}

/// Signs and publishes a changed network. A changed policy (open flag, seeds,
/// relays) first gets a new signing key, which needs the stored root key and is
/// valid as long as the old one was.
pub async fn update_network(config_dir: &Path, config: &NetworkConfig) -> Result<()> {
    let keys = key_info(config_dir, &config.domain).await?;
    let grant = keys
        .signing_grant
        .with_context(|| format!("no signing key is stored for {}", config.domain))?;
    let signing = SigningGrant::parse_embedded(&grant)?;
    if config.verify(&signing).is_err() {
        ensure!(
            keys.root_id.is_some(),
            "changing the seeds, relays or the open flag needs the root key; import it first"
        );
        return renew_signing_key(config_dir, config, valid_days(&signing)).await;
    }
    let yaml = config.to_yaml()?;
    request_ok(config_dir, ControlRequest::ImportNetworkYaml { yaml }).await?;
    Ok(())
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
) -> Result<()> {
    let yaml = config.to_yaml()?;
    let renew = ControlRequest::NetworkKeygenSigning {
        network_yaml: yaml.clone(),
        valid_days,
    };
    request_ok(config_dir, renew).await?;
    request_ok(config_dir, ControlRequest::ImportNetworkYaml { yaml }).await?;
    Ok(())
}
