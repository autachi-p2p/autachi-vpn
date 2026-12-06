//! Root and signing key files stored in the daemon state, one pair per
//! network (`state/networks/<name>/{root,signing}.json`).

use crate::config::{network_dir, network_root_key_file, network_signing_key_file};
use crate::fsutil::{read_optional, write_private};
use crate::networks::{
    NetworkConfig, NetworkSelector, RootGrant, RootKeyFile, SigningGrant, SigningKeyFile,
};
use anyhow::{Context, Result, bail, ensure};
use std::path::Path;

/// A parsed and verified root key file.
pub(crate) struct RootKey {
    pub file: RootKeyFile,
    pub grant: RootGrant,
}

/// A parsed and verified signing key file.
pub(crate) struct SigningKey {
    pub file: SigningKeyFile,
    pub grant: SigningGrant,
}

impl RootKey {
    pub fn parse(json: &str) -> Result<Self> {
        let file = RootKeyFile::from_json(json)?;
        let grant = file.parse_and_verify()?;
        Ok(Self { file, grant })
    }

    /// The stored root key of `network`, if any.
    pub fn load(config_dir: &Path, network: &str) -> Result<Option<Self>> {
        read_optional(&network_root_key_file(config_dir, network))?
            .map(|json| Self::parse(&json))
            .transpose()
    }
}

impl SigningKey {
    pub fn parse(json: &str) -> Result<Self> {
        let file = SigningKeyFile::from_json(json)?;
        let grant = file.parse_and_verify()?;
        Ok(Self { file, grant })
    }

    /// The stored signing key of `network`, if any.
    pub fn load(config_dir: &Path, network: &str) -> Result<Option<Self>> {
        read_optional(&network_signing_key_file(config_dir, network))?
            .map(|json| Self::parse(&json))
            .transpose()
    }

    /// The stored signing key of `network`, or an error telling the user how
    /// to provide one.
    pub fn require(config_dir: &Path, network: &str) -> Result<Self> {
        Self::load(config_dir, network)?.with_context(|| {
            format!(
                "no signing key in daemon state at {}; import it or pass --signing",
                network_signing_key_file(config_dir, network).display()
            )
        })
    }
}

/// Stores the given root and/or signing key files and returns the network
/// name. A key is refused if it belongs to a different root than the other
/// key stored for the same network.
pub(crate) fn store(
    config_dir: &Path,
    root_json: Option<&str>,
    signing_json: Option<&str>,
) -> Result<String> {
    let root = root_json.map(RootKey::parse).transpose()?;
    let signing = signing_json.map(SigningKey::parse).transpose()?;
    let network = match (&root, &signing) {
        (Some(root), Some(signing)) => {
            ensure!(
                root.grant.is_same(&signing.grant.root),
                "root and signing key files belong to different networks"
            );
            root.grant.scope.name.clone()
        }
        (Some(root), None) => root.grant.scope.name.clone(),
        (None, Some(signing)) => signing.grant.root.scope.name.clone(),
        (None, None) => bail!("provide a root key file or a signing key file"),
    };

    // An unreadable existing key does not block replacing it.
    if let (Some(root), None) = (&root, &signing)
        && let Ok(Some(existing)) = SigningKey::load(config_dir, &network)
        && existing.grant.root.kid != root.grant.kid
    {
        bail!(
            "a signing key for {network} from a different root is already stored; \
             import the matching signing key together with the root"
        );
    }
    if let (None, Some(signing)) = (&root, &signing)
        && let Ok(Some(existing)) = RootKey::load(config_dir, &network)
        && existing.grant.kid != signing.grant.root.kid
    {
        bail!(
            "a different root key for {network} is already stored; \
             import the matching root key together with the signing key"
        );
    }

    if let Some(root) = &root {
        write_private(
            &network_root_key_file(config_dir, &network),
            root.file.to_json_pretty()?,
        )?;
    }
    if let Some(signing) = &signing {
        write_private(
            &network_signing_key_file(config_dir, &network),
            signing.file.to_json_pretty()?,
        )?;
    }
    Ok(network)
}

/// Deletes the selected stored key files of a network and returns the
/// network name and which keys (`root`, `signing`) actually existed.
pub(crate) fn delete(
    config_dir: &Path,
    selector: &NetworkSelector,
    root: bool,
    signing: bool,
) -> Result<(String, Vec<String>)> {
    let network = resolve_network_name(config_dir, selector)?;
    let mut deleted = Vec::new();
    for (kind, selected, path) in [
        ("root", root, network_root_key_file(config_dir, &network)),
        (
            "signing",
            signing,
            network_signing_key_file(config_dir, &network),
        ),
    ] {
        if selected && path.exists() {
            std::fs::remove_file(&path)
                .with_context(|| format!("failed to remove {}", path.display()))?;
            deleted.push(kind.to_string());
        }
    }
    Ok((network, deleted))
}

/// The network whose stored keys match `selector`.
fn resolve_network_name(config_dir: &Path, selector: &NetworkSelector) -> Result<String> {
    let root = match selector {
        NetworkSelector::Name(name) => return Ok(name.clone()),
        NetworkSelector::Root(root) => *root,
    };
    let dir = network_dir(config_dir);
    let entries =
        std::fs::read_dir(&dir).with_context(|| format!("failed to read {}", dir.display()))?;
    for entry in entries {
        let entry = entry?;
        if !entry.file_type()?.is_dir() {
            continue;
        }
        let name = entry.file_name().to_string_lossy().into_owned();
        let kid = match RootKey::load(config_dir, &name)? {
            Some(key) => Some(key.grant.kid),
            None => SigningKey::load(config_dir, &name)?.map(|key| key.grant.root.kid),
        };
        if kid == Some(root) {
            return Ok(name);
        }
    }
    bail!("no stored root or signing key for root {root}")
}

/// Generates and stores a signing key for the network described by
/// `network_yaml`, using its stored root key. Returns the network name.
pub(crate) fn generate_signing(
    config_dir: &Path,
    network_yaml: &str,
    valid_days: i64,
) -> Result<String> {
    let config = NetworkConfig::from_yaml(network_yaml)?;
    let root = RootKey::load(config_dir, &config.domain)?.with_context(|| {
        format!(
            "no root key in daemon state at {}; import it or pass --root",
            network_root_key_file(config_dir, &config.domain).display()
        )
    })?;
    let now = time::OffsetDateTime::now_utc();
    let not_after = (valid_days > 0).then(|| now + time::Duration::days(valid_days));
    let signing_file =
        SigningKeyFile::generate(&root.file, &config.seeds, config.open, now, None, not_after)?;
    write_private(
        &network_signing_key_file(config_dir, &config.domain),
        signing_file.to_json_pretty()?,
    )?;
    Ok(config.domain)
}
