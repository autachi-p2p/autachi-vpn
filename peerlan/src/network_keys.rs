//! Root and signing key files stored in the daemon state, one pair per
//! network (`state/networks/<name>/{root,signing}.json`).

use crate::config::{
    network_dir, network_root_key_file, network_signing_key_file, network_state_dir,
};
use crate::control::NetworkKeyExportResponse;
use crate::fsutil::{read_optional, write_private};
use crate::networks::{
    NetworkConfig, NetworkSelector, Networks, RootGrant, RootKeyFile, SigningGrant, SigningKeyFile,
    Zone,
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
/// name. Keys of a different root than the stored keys or the joined network of
/// that name are refused: a lost root key can't be recovered.
pub(crate) fn store(
    config_dir: &Path,
    root_json: Option<&str>,
    signing_json: Option<&str>,
) -> Result<String> {
    let root = root_json.map(RootKey::parse).transpose()?;
    let signing = signing_json.map(SigningKey::parse).transpose()?;
    let grant = match (&root, &signing) {
        (Some(root), Some(signing)) => {
            ensure!(
                root.grant.is_same(&signing.grant.root),
                "root and signing key files belong to different networks"
            );
            &root.grant
        }
        (Some(root), None) => &root.grant,
        (None, Some(signing)) => &signing.grant.root,
        (None, None) => bail!("provide a root key file or a signing key file"),
    };
    let network = grant.scope.name.clone();
    ensure_same_root(config_dir, grant)?;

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

/// Fails if the joined network or a stored key with the name of `new` has
/// another root.
fn ensure_same_root(config_dir: &Path, new: &RootGrant) -> Result<()> {
    let name = &new.scope.name;
    let zone_file = network_state_dir(config_dir, name).join("sync.json");
    if zone_file.is_file() {
        let joined = Zone::load(zone_file)?.fingerprint;
        ensure!(
            joined == new.kid,
            "this key is for another network named {name}: its root ID is {}, but this device \
             joined {joined}",
            new.kid
        );
    }
    // An unreadable existing key does not block replacing it.
    let root = RootKey::load(config_dir, name).ok().flatten();
    let signing = SigningKey::load(config_dir, name).ok().flatten();
    let stored = [
        root.map(|key| key.grant.kid),
        signing.map(|key| key.grant.root.kid),
    ];
    for kid in stored.into_iter().flatten() {
        ensure!(
            kid == new.kid,
            "a key of another network named {name} is already stored, with root ID {kid}. If you \
             don't need it anymore, first run `peerlan network key delete {name}`"
        );
    }
    Ok(())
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

/// The contents of the stored key files of a network.
pub(crate) fn export(
    config_dir: &Path,
    selector: &NetworkSelector,
) -> Result<NetworkKeyExportResponse> {
    let network = resolve_network_name(config_dir, selector)?;
    let root = read_optional(&network_root_key_file(config_dir, &network))?;
    let signing = read_optional(&network_signing_key_file(config_dir, &network))?;
    ensure!(
        root.is_some() || signing.is_some(),
        "no root or signing key is stored for {network}"
    );
    Ok(NetworkKeyExportResponse {
        network,
        root,
        signing,
    })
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
///
/// Fails if `networks` has a network with that name but another root: the new
/// key couldn't sign it and would replace one that might.
pub(crate) fn generate_signing(
    config_dir: &Path,
    networks: &Networks,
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
    if let Some(zone) = networks.zone_for_selector(&NetworkSelector::Name(config.domain.clone())) {
        ensure!(
            zone.fingerprint == root.grant.kid,
            "the stored root key of {} is for another network with the same name: its root ID \
             is {}, but this device joined {}. Import the root key of the joined network, or \
             leave that network first",
            config.domain,
            root.grant.kid,
            zone.fingerprint
        );
    }
    let now = time::OffsetDateTime::now_utc();
    let not_after = (valid_days > 0).then(|| now + time::Duration::days(valid_days));
    let signing_file =
        SigningKeyFile::generate(&root.file, &config.policy(), now, None, not_after)?;
    write_private(
        &network_signing_key_file(config_dir, &config.domain),
        signing_file.to_json_pretty()?,
    )?;
    Ok(config.domain)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::manage::NetworkKeys;

    #[test]
    fn stored_keys_are_never_replaced_by_another_root() {
        let config = NetworkConfig::from_yaml(
            "domain: example.peerlan\nopen: true\nn0: true\nservers: []\nclients: []\nseeds: []\n",
        )
        .unwrap();
        let generate = || {
            let keys = NetworkKeys::generate(&config, 0).unwrap();
            let root = keys.root.to_json_pretty().unwrap();
            (root, keys.signing.to_json_pretty().unwrap())
        };
        let (root, signing) = generate();
        let (other_root, other_signing) = generate();
        let both = (Some(&root), Some(&signing));
        let other = [
            (Some(&other_root), Some(&other_signing)),
            (Some(&other_root), None),
            (None, Some(&other_signing)),
        ];
        // What is already stored; all of it is from the first root.
        for stored in [both, (both.0, None), (None, both.1)] {
            let dir = tempfile::TempDir::new().unwrap();
            let store = |(root, signing): (Option<&String>, Option<&String>)| {
                store(
                    dir.path(),
                    root.map(String::as_str),
                    signing.map(String::as_str),
                )
            };
            store(stored).unwrap();
            for keys in other {
                assert!(store(keys).is_err());
            }
            store(both).unwrap();
        }
    }
}
