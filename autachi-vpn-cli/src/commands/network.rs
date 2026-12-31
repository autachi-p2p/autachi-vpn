use super::password;
use anyhow::{Context, Result, bail, ensure};
use autachi_vpn::control::{ControlRequest, ControlResponse, request_data};
use autachi_vpn::fsutil::write_private;
use autachi_vpn::manage::{
    NetworkKeys, RootKeyStorage, create_network, ensure_new_network, expiry, key_info,
    store_root_key, store_signing_key, stored_root_key,
};
use autachi_vpn::networks::{
    Fingerprint, GrantPolicy, NetworkConfig, NetworkProfile, RootGrant, SigningGrant,
    SigningKeyFile, StoredRootKey, SyncOutcome, ZoneInfo, format_time,
};
use std::io::{self, BufRead, Read, Write};
use std::path::{Path, PathBuf};
use time::OffsetDateTime;

/// Root and signing keys stay next to the operator's network YAML, never in
/// the daemon's root-owned state directory.
fn operator_key_file(network_yaml: &Path, network_name: &str, kind: &str) -> PathBuf {
    network_yaml
        .parent()
        .filter(|parent| !parent.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."))
        .join(format!("{network_name}.{kind}.json"))
}

/// How to create and keep a root key.
#[derive(Debug, Default, clap::Args)]
pub struct RootOptions {
    /// Root grant validity in days (0 = no expiry)
    #[arg(long, default_value_t = 0)]
    pub root_valid_days: i64,
    /// Signing grant validity in days (0 = no expiry)
    #[arg(long, default_value_t = 0)]
    pub signing_valid_days: i64,
    /// Output file for an offline root (defaults to
    /// <network-yaml-dir>/<network-name>.root.json). Implies --offline.
    #[arg(long)]
    pub out: Option<PathBuf>,
    /// Keep the root key outside daemon state; the signing key is still
    /// stored in state unless --no-signing is used
    #[arg(long)]
    pub offline: bool,
    /// Do not generate the signing grant
    #[arg(long)]
    pub no_signing: bool,
    /// Store the root key without a password instead of asking for one
    #[arg(long)]
    pub no_password: bool,
}

/// How to create the keys of a new network.
#[derive(Debug, clap::Args)]
pub struct CreateOptions {
    /// Keep the root key outside daemon state. The signing key still goes
    /// into daemon state.
    #[arg(long)]
    pub offline: bool,
    /// Store the root key without a password instead of asking for one
    #[arg(long)]
    pub no_password: bool,
    /// Signing grant validity in days (0 = no expiry)
    #[arg(long, default_value_t = 0)]
    pub signing_valid_days: i64,
}

pub async fn create(config_dir: &Path, config: PathBuf, options: CreateOptions) -> Result<()> {
    let network = NetworkConfig::from_yaml(&read(&config)?)?;
    ensure_new_network(config_dir, &network.domain).await?;
    let file = options
        .offline
        .then(|| operator_key_file(&config, &network.domain, "root"));
    if let Some(file) = &file {
        ensure_new_root_file(file)?;
    }
    println!("Creating network {}", network.domain);
    let storage = RootKeyStorage {
        file: file.clone(),
        password: new_root_password(options.no_password)?,
    };
    let root = create_network(config_dir, &network, storage, options.signing_valid_days).await?;
    println!("Root ID: {}", root.kid);
    match file {
        Some(file) => println!("Wrote offline root key to {}", file.display()),
        None => println!("Root key stored in daemon state."),
    }
    println!("Signing key stored in daemon state.");
    println!("IMPORTANT: Back up the root key.");
    Ok(())
}

/// Replacing the file could destroy a root key.
fn ensure_new_root_file(path: &Path) -> Result<()> {
    ensure!(
        !path.exists(),
        "{} already exists and may be the only copy of a root key; move it away first",
        path.display()
    );
    Ok(())
}

fn new_root_password(no_password: bool) -> Result<Option<String>> {
    if no_password {
        return Ok(None);
    }
    let password = password::ask_new("New password for the root key (empty for none): ")?;
    Ok(Some(password).filter(|password| !password.is_empty()))
}

pub async fn generate_root(
    config_dir: &Path,
    config_path: PathBuf,
    options: RootOptions,
) -> Result<()> {
    let config = NetworkConfig::from_yaml(&read(&config_path)?)?;
    let name = config.domain.clone();
    let offline = options.offline || options.out.is_some();
    let out = options
        .out
        .unwrap_or_else(|| operator_key_file(&config_path, &name, "root"));
    if offline {
        ensure_new_root_file(&out)?;
    }
    let keys = NetworkKeys::generate(&config, options.root_valid_days, options.signing_valid_days)?;
    let root = keys.root.parse_and_verify()?;
    let signing_file = (!options.no_signing).then_some(keys.signing);
    let password = new_root_password(options.no_password)?;
    let root_file = StoredRootKey::new(keys.root, password.as_deref())?;

    if offline {
        write_private(&out, root_file.to_json_pretty()?)?;
        println!("Wrote offline root key to {}", out.display());
    }

    let mut root_json = None;
    let mut signing_json = None;
    if !offline {
        root_json = Some(root_file.to_json_pretty()?);
    }
    if let Some(file) = &signing_file {
        signing_json = Some(file.to_json_pretty()?);
    }
    if root_json.is_some() || signing_json.is_some() {
        super::request(
            config_dir,
            ControlRequest::NetworkKeyStore {
                root: root_json,
                signing: signing_json,
            },
        )
        .await?;
    }

    println!("Network: {}", root.scope.name);
    println!("Root ID: {}", root.kid);
    if let Some(not_after) = root.not_after {
        println!("Expires: {}", format_time(not_after)?);
    }
    if let Some(file) = &signing_file {
        let signing = file.parse_and_verify()?;
        println!("Signing: {}", signing.kid);
        println!("Signing key stored in daemon state.");
    }
    if !offline {
        println!("Root key stored in daemon state.");
    }
    println!(
        "IMPORTANT: Back up the root key and keep it offline if this network needs that separation."
    );
    Ok(())
}

pub async fn generate_signing(
    config_dir: &Path,
    root: Option<PathBuf>,
    config_path: PathBuf,
    valid_days: i64,
    out: Option<PathBuf>,
) -> Result<()> {
    let yaml = read(&config_path)?;
    let config = NetworkConfig::from_yaml(&yaml)?;
    let now = OffsetDateTime::now_utc();

    let root = match root {
        Some(path) => read_root_key(&path)?,
        None => stored_root_key(config_dir, &config.domain)
            .await
            .context("import the root key or pass --root")?,
    };
    let root_name = root.parse_and_verify()?.scope.name;
    ensure!(
        root_name == config.domain,
        "root grant network name {root_name} does not match network.yaml name {}",
        config.domain
    );
    let signing_file = SigningKeyFile::generate(
        &password::unlock(&root)?,
        &config.policy(),
        now,
        None,
        expiry(now, valid_days),
    )?;
    let signing = signing_file.parse_and_verify()?;
    if let Some(out) = out {
        write_private(&out, &signing_file.to_json_pretty()?)?;
        println!("Wrote {}", out.display());
    } else {
        store_signing_key(config_dir, &signing_file).await?;
        println!("Signing key stored in daemon state.");
    }

    println!("Network: {}", signing.root.scope.name);
    println!("Root ID: {}", signing.root.kid);
    println!("Signing: {}", signing.kid);
    let GrantPolicy { open, relays, .. } = &signing.policy;
    println!("Open:    {}", if *open { "yes" } else { "no" });
    println!("Created: {}", format_time(signing.created_at)?);
    if let Some(not_after) = signing.not_after {
        println!("Expires: {}", format_time(not_after)?);
    }
    println!("Seeds:");
    for seed in config.devices.iter().filter(|device| device.is_seed()) {
        println!("  {} ({})", seed.endpoint.to_z32(), seed.description);
    }
    println!("Relays:");
    if relays.n0 {
        println!("  n0");
    }
    for set in &relays.relay_sets {
        for relay in &set.relays {
            println!("  {}", relay.url);
        }
        for relay in &set.hidden_relays {
            println!("  {} (hidden)", relay.host.0.join(", "));
        }
    }
    Ok(())
}

fn read_root_key(path: &Path) -> Result<StoredRootKey> {
    let json =
        read(path).with_context(|| format!("can't read the root key file {}", path.display()))?;
    StoredRootKey::from_json(&json)
}

/// The root key whose password to change.
#[derive(Debug, clap::Args)]
#[group(required = true, multiple = false)]
pub struct RootKeySource {
    /// Root key ID (hex) or network name of a root key in daemon state
    #[arg(value_name = "ROOT_OR_NETWORK_NAME")]
    selector: Option<String>,
    /// A root key file, e.g. an offline root or a backup
    #[arg(long)]
    file: Option<PathBuf>,
}

/// Adds, changes or removes the password of a root key.
pub async fn key_password(config_dir: &Path, source: RootKeySource, remove: bool) -> Result<()> {
    let root = match (&source.file, &source.selector) {
        (Some(path), _) => read_root_key(path)?,
        (None, Some(selector)) => stored_root_key(config_dir, selector).await?,
        (None, None) => bail!("pass a network or --file <file>"),
    };
    let network = root.parse_and_verify()?.scope.name;
    if remove && !root.is_encrypted() {
        println!("The root key of {network} has no password.");
        return Ok(());
    }
    let key = password::unlock(&root)?;
    let new = if remove {
        None
    } else {
        let password = password::ask_new("New password for the root key: ")?;
        ensure!(
            !password.is_empty(),
            "the password is empty; to remove it, pass --remove"
        );
        Some(password)
    };
    let root = StoredRootKey::new(key, new.as_deref())?;
    match &source.file {
        Some(path) => write_private(path, root.to_json_pretty()?)?,
        None => store_root_key(config_dir, &root).await?,
    }
    if remove {
        println!("Removed the password of the root key of {network}.");
    } else {
        println!("The root key of {network} is protected with the new password.");
        println!("Older backups of the key still open the way they did before.");
    }
    Ok(())
}

/// Imports existing root and/or signing key files into daemon state.
pub async fn key_import(
    config_dir: &Path,
    root: Option<PathBuf>,
    signing: Option<PathBuf>,
) -> Result<()> {
    if root.is_none() && signing.is_none() {
        bail!("pass --root <file> and/or --signing <file>");
    }
    let root_json = root.map(|path| read(&path)).transpose()?;
    let signing_json = signing.map(|path| read(&path)).transpose()?;
    let response = super::request(
        config_dir,
        ControlRequest::NetworkKeyStore {
            root: root_json,
            signing: signing_json,
        },
    )
    .await?;
    println!("{}", response.message);
    Ok(())
}

/// Writes stored root and/or signing keys to files.
pub async fn key_export(
    config_dir: &Path,
    selector: String,
    root: Option<PathBuf>,
    signing: Option<PathBuf>,
) -> Result<()> {
    if root.is_none() && signing.is_none() {
        bail!("pass --root <file> and/or --signing <file>");
    }
    let keys: autachi_vpn::control::NetworkKeyExportResponse =
        super::request_data(config_dir, ControlRequest::NetworkKeyExport { selector }).await?;
    for (kind, path, key) in [
        ("root", root, keys.root),
        ("signing", signing, keys.signing),
    ] {
        let Some(path) = path else { continue };
        let key = key.with_context(|| format!("no {kind} key is stored for {}", keys.network))?;
        write_private(&path, key)?;
        println!("Wrote {}", path.display());
    }
    Ok(())
}

/// Deletes stored root and/or signing key files.
pub async fn key_delete(
    config_dir: &Path,
    selector: String,
    root: bool,
    signing: bool,
) -> Result<()> {
    let response = super::request(
        config_dir,
        ControlRequest::NetworkKeyDelete {
            selector,
            root,
            signing,
        },
    )
    .await?;
    let result: autachi_vpn::control::NetworkKeyDeleteResponse = serde_json::from_value(
        response
            .data
            .context("control response had no delete result")?,
    )?;
    if result.deleted.is_empty() {
        println!("No key files deleted for {}.", result.network);
    } else {
        for kind in result.deleted {
            println!("Deleted {kind} key for {}.", result.network);
        }
    }
    Ok(())
}

/// Returns whether `root` is already in the local trust store.
async fn root_is_known(config_dir: &Path, root: Fingerprint) -> Result<bool> {
    let response = autachi_vpn::control::request(
        config_dir,
        ControlRequest::Show {
            network: root.to_hex(),
        },
    )
    .await?;
    Ok(response.ok)
}

/// Prints a new root's full-takeover warning and asks for confirmation unless
/// `yes`.
async fn confirm_new_root(config_dir: &Path, root: &RootGrant, prompt: Prompt) -> Result<()> {
    if root_is_known(config_dir, root.kid).await? {
        return Ok(());
    }

    println!("Network:      {}", root.scope.name);
    println!("Root ID:      {}", root.kid);
    if let Some(until) = root.not_after {
        println!("Valid until:  {}", format_time(until)?);
    }
    println!();
    println!("WARNING: This network will take over DNS domain:");
    println!("  {}", root.scope.domain);
    for zone in load_zones(config_dir).await? {
        if zone.root != root.kid.to_hex() && zone.domain == root.scope.name {
            bail!(
                "network name {} is already used by root {}",
                root.scope.name,
                zone.root
            );
        }
    }
    println!();
    println!("All names under this domain and all its subdomains will be resolved");
    println!("only by this root's signed DNS records. The official Internet's DNS");
    println!("will not be reachable for these names while the root is trusted. The");
    println!("root owner controls them. Only continue if you trust that owner for");
    println!("this domain. Avoiding TLD overlap or an excessively broad takeover is");
    println!("the root owner's responsibility.");
    if prompt.assume_yes {
        println!("Accepted (--yes).");
        return Ok(());
    }

    print!("Trust this root and take over this domain? [y/N] ");
    io::stdout().flush()?;
    let answer = prompt.read_answer()?;
    match answer.trim().to_ascii_lowercase().as_str() {
        "y" | "yes" => Ok(()),
        _ => bail!("import cancelled"),
    }
}

/// Where `network import` reads its input from.
enum ImportSource {
    /// The network profile given on the command line.
    Argument,
    Stdin,
    File,
}

impl ImportSource {
    /// `-` is stdin, the text of a network profile (it starts with `eyJ`) is used
    /// as is, and anything else is a file.
    fn read(input: &str) -> Result<(Self, String)> {
        if input == "-" {
            let mut text = String::new();
            io::stdin()
                .read_to_string(&mut text)
                .context("failed to read stdin")?;
            Ok((Self::Stdin, text))
        } else if NetworkProfile::split(input).is_some() {
            Ok((Self::Argument, input.to_string()))
        } else {
            Ok((Self::File, read(Path::new(input))?))
        }
    }
}

pub async fn import(
    config_dir: &Path,
    input: String,
    signing: Option<PathBuf>,
    assume_yes: bool,
) -> Result<()> {
    let (source, text) = ImportSource::read(&input)?;
    let prompt = Prompt {
        assume_yes,
        stdin_taken: matches!(source, ImportSource::Stdin),
    };
    if let Some((servers, devices)) = NetworkProfile::split(&text) {
        if signing.is_some() {
            bail!("--signing is only used when importing network.yaml");
        }
        let profile = NetworkProfile::from_parts(servers, devices)?;
        return import_profile(config_dir, profile, prompt).await;
    }
    import_network_yaml(config_dir, &text, signing, prompt).await
}

/// How to ask whether to trust a new root.
#[derive(Clone, Copy)]
struct Prompt {
    /// `--yes`: don't ask.
    assume_yes: bool,
    /// The input came from stdin, so the answer has to come from the
    /// terminal.
    stdin_taken: bool,
}

impl Prompt {
    /// Reads one line of the user's answer.
    fn read_answer(self) -> Result<String> {
        let mut answer = String::new();
        if self.stdin_taken {
            let terminal = open_terminal()
                .context("the input came from stdin and there is no terminal to ask; pass --yes")?;
            io::BufReader::new(terminal).read_line(&mut answer)?;
        } else {
            io::stdin().read_line(&mut answer)?;
        }
        Ok(answer)
    }
}

/// The controlling terminal, for questions while stdin carries data.
fn open_terminal() -> io::Result<std::fs::File> {
    #[cfg(windows)]
    let path = "CONIN$";
    #[cfg(not(windows))]
    let path = "/dev/tty";
    std::fs::File::open(path)
}

/// Confirms a new root with the user, then lets the daemon import the
/// network profile.
async fn import_profile(config_dir: &Path, profile: NetworkProfile, prompt: Prompt) -> Result<()> {
    confirm_new_root(config_dir, profile.root(), prompt).await?;
    let response = super::request(
        config_dir,
        ControlRequest::ImportBundle {
            servers: profile.servers.jws,
            devices: profile.devices.map(|devices| devices.jws),
            replace: None,
        },
    )
    .await?;
    print_response(response)
}

async fn import_network_yaml(
    config_dir: &Path,
    yaml: &str,
    signing: Option<PathBuf>,
    prompt: Prompt,
) -> Result<()> {
    let config = NetworkConfig::from_yaml(yaml)?;
    if let Some(signing_path) = signing {
        let signing_file = SigningKeyFile::from_json(&read(&signing_path)?)?;
        let signing = signing_file.parse_and_verify()?;
        let signing_key = signing_file.secret_key()?;
        config.verify(&signing)?;
        confirm_new_root(config_dir, &signing.root, prompt).await?;
        let now = OffsetDateTime::now_utc();
        let (servers, devices) = config.sign(&signing, &signing_key, now)?;
        let response = super::request(
            config_dir,
            ControlRequest::ImportBundle {
                servers: servers.jws,
                devices: Some(devices.jws),
                replace: None,
            },
        )
        .await?;
        return print_response(response);
    }

    let info: autachi_vpn::control::NetworkKeyInfoResponse = super::request_data(
        config_dir,
        ControlRequest::NetworkKeyInfo {
            network: config.domain.clone(),
        },
    )
    .await?;
    let grant = info.signing_grant.with_context(|| {
        format!(
            "no signing key in daemon state for {}; run `autachi-vpn network key import --signing <file>` or pass --signing",
            config.domain
        )
    })?;
    let signing = SigningGrant::parse_embedded(&grant)?;
    confirm_new_root(config_dir, &signing.root, prompt).await?;
    let response = super::request(
        config_dir,
        ControlRequest::ImportNetworkYaml {
            yaml: yaml.to_string(),
        },
    )
    .await?;
    print_response(response)
}

pub async fn profile(
    config_dir: &Path,
    selector: String,
    to: Option<String>,
    out: Option<PathBuf>,
) -> Result<()> {
    let target = to
        .map(|to| iroh::EndpointId::from_z32(&to))
        .transpose()
        .map_err(|e| anyhow::anyhow!("invalid target endpoint id: {e}"))?;
    let profile: String = super::request_data(
        config_dir,
        ControlRequest::ExportNetworkProfile {
            network: selector,
            target: target.map(|target| target.to_z32()),
        },
    )
    .await?;
    match out {
        Some(path) => {
            write_public(&path, &profile)?;
            println!("Wrote {}", path.display());
        }
        None => print!("{profile}"),
    }
    Ok(())
}

pub async fn export(config_dir: &Path, selector: String, out: PathBuf) -> Result<()> {
    let yaml: String = super::request_data(
        config_dir,
        ControlRequest::ExportNetwork { network: selector },
    )
    .await?;
    write_public(&out, &yaml)?;
    println!("Wrote {}", out.display());
    Ok(())
}

pub async fn list(config_dir: &Path) -> Result<()> {
    print_network_list(&load_zones(config_dir).await?);
    Ok(())
}

/// All trusted networks, preferring the running daemon's live state.
pub(crate) async fn load_zones(config_dir: &Path) -> Result<Vec<ZoneInfo>> {
    super::request_data(config_dir, ControlRequest::List).await
}

/// The trusted network matching a root key ID or network name.
async fn load_zone(config_dir: &Path, selector: &str) -> Result<ZoneInfo> {
    let network = selector.to_string();
    super::request_data(config_dir, ControlRequest::Show { network }).await
}

/// The compact network list used by `network list` and `info`.
pub(crate) fn print_network_list(zones: &[ZoneInfo]) {
    if zones.is_empty() {
        println!("No trusted networks.");
        return;
    }
    for zone in zones {
        print_zone_summary(zone);
    }
}

fn print_zone_summary(zone: &ZoneInfo) {
    println!("Network:  {}", zone.domain);
    println!("Root ID:  {}", zone.root);
    println!("Open:     {}", if zone.open { "yes" } else { "no" });
    println!();
}

pub async fn show(config_dir: &Path, selector: String) -> Result<()> {
    print_zone_details(&load_zone(config_dir, &selector).await?);
    Ok(())
}

/// Leaves a network. Asks first if that deletes keys, unless `assume_yes`.
pub async fn remove(config_dir: &Path, selector: String, assume_yes: bool) -> Result<()> {
    let show = ControlRequest::Show {
        network: selector.clone(),
    };
    let zone: ZoneInfo = request_data(config_dir, show).await?;
    let keys = key_info(config_dir, &zone.domain).await?;
    let has_keys = keys.root.is_some() || keys.signing_grant.is_some();
    if has_keys && !assume_yes {
        println!(
            "This also deletes the keys of {} from this device. Without a backup of the",
            zone.domain
        );
        println!("root key, nobody can change the network's seeds and relays anymore.");
        println!("Back up: autachi-vpn network key export {}", zone.domain);
        print!("Delete the network and its keys? [y/N] ");
        io::stdout().flush()?;
        let mut answer = String::new();
        io::stdin().read_line(&mut answer)?;
        ensure!(
            matches!(answer.trim().to_ascii_lowercase().as_str(), "y" | "yes"),
            "cancelled"
        );
    }
    let response = super::request(config_dir, ControlRequest::Remove { network: selector }).await?;
    println!("{}", response.message);
    Ok(())
}

pub async fn refresh(config_dir: &Path, selector: String) -> Result<()> {
    let response =
        super::request(config_dir, ControlRequest::Refresh { network: selector }).await?;
    print_response(response)
}

fn print_response(response: ControlResponse) -> Result<()> {
    println!("{}", response.message);
    if let Some(data) = response.data {
        if let Ok(sync) = serde_json::from_value::<SyncOutcome>(data.clone()) {
            print_sync(Some(&sync));
        } else if let Ok(zone) = serde_json::from_value::<ZoneInfo>(data) {
            print_zone_details(&zone);
        }
    }
    Ok(())
}

fn print_sync(sync: Option<&SyncOutcome>) {
    let Some(sync) = sync else {
        return;
    };
    println!(
        "Sync:    {}/{} peer(s) reached",
        sync.succeeded, sync.attempted
    );
    if let Some(version) = &sync.version {
        println!("Version: {version}");
    }
    for error in &sync.errors {
        println!("  error: {error}");
    }
}

fn print_zone_details(zone: &ZoneInfo) {
    println!("Network:         {}", zone.domain);
    println!("Root ID:         {}", zone.root);
    println!("Open:            {}", if zone.open { "yes" } else { "no" });
    println!(
        "Root valid:      {}",
        if zone.valid_now { "yes" } else { "no" }
    );
    if let Some(until) = &zone.valid_until {
        println!("Root until:      {until}");
    }
    if let Some(kid) = &zone.signing_kid {
        println!("Signing key:     {kid}");
    }
    if let Some(created) = &zone.signing_created_at {
        println!("Signing version: {created}");
    }
    if let Some(until) = &zone.signing_valid_until {
        println!("Signing until:   {until}");
    }
    if let Some(version) = &zone.servers_version {
        println!("Servers version: {version}");
    }
    if zone.full_state {
        let version = zone.devices_version.as_deref().unwrap_or("unknown");
        println!(
            "Members:         {} (devices version {version})",
            zone.member_count
        );
    } else {
        println!("Members:         unknown (client-only node)");
    }
    println!(
        "Records:         {}{}",
        zone.record_count,
        if zone.usable {
            ""
        } else {
            " (cache not usable)"
        }
    );
    if !zone.seeds.is_empty() {
        println!("Seeds:");
        for seed in &zone.seeds {
            let id = seed.endpoint.to_z32();
            if seed.description.is_empty() {
                println!("  {id}");
            } else {
                println!("  {id} ({})", seed.description);
            }
        }
    }
    println!();
}

fn read(path: &Path) -> Result<String> {
    std::fs::read_to_string(path).with_context(|| format!("failed to read {}", path.display()))
}

fn write_public(path: &Path, contents: &str) -> Result<()> {
    if let Some(parent) = path.parent()
        && !parent.as_os_str().is_empty()
    {
        std::fs::create_dir_all(parent)?;
    }
    Ok(std::fs::write(path, contents)?)
}

// The tests run a control daemon per temp dir. On Windows the control pipe is
// the single global `\\.\pipe\autachi-vpn`, so parallel test daemons would clash.
#[cfg(all(test, unix))]
mod tests {
    use super::*;
    use autachi_vpn::control::{ControlContext, NodeHandle};
    use autachi_vpn::keys::FileKeyStore;
    use autachi_vpn::networks::Networks;
    use autachi_vpn::policy::{AlpnState, PolicyRuntime, PolicyTargets};
    use autachi_vpn::{AccessControl, PolicyDocuments, Registry};
    use std::sync::Arc;
    use tokio_util::sync::CancellationToken;

    async fn start_test_daemon(dir: &Path) -> CancellationToken {
        let networks = Networks::load(dir).unwrap();
        let registry = Arc::new(Registry::new());
        let access = Arc::new(AccessControl::new(Vec::new(), Default::default()));
        let proxy = Arc::new(
            autachi_vpn::localhost_proxy::LocalhostProxy::bind(
                std::net::IpAddr::V6(std::net::Ipv6Addr::LOCALHOST),
                &autachi_vpn::LocalhostPorts::none(),
            )
            .await,
        );
        let alpns = AlpnState::new(false);
        let policy = PolicyRuntime::new(
            access,
            PolicyTargets {
                registry,
                networks: networks.clone(),
                proxy,
                relay_pool: iroh_utils::RelayPool::new(iroh_utils::RelayPoolOptions {
                    identity: iroh_utils::NodeIdentity::new(iroh::SecretKey::generate()),
                    reachable: false,
                    targets: None,
                    hold: None,
                }),
                mdns: None,
                alpns,
                os_routes_tun: None,
            },
            None,
            PolicyDocuments::empty(),
        );
        let endpoint_id = FileKeyStore::in_dir(&autachi_vpn::config::state_dir(dir))
            .load_or_create()
            .unwrap()
            .public();
        let operator = nix::unistd::Uid::current().as_raw().to_string();
        autachi_vpn::control::set_operator(dir, &operator).unwrap();
        let shutdown = CancellationToken::new();
        autachi_vpn::control::spawn(
            ControlContext {
                config_dir: dir.to_path_buf(),
                node: Arc::new(tokio::sync::RwLock::new(Some(NodeHandle {
                    networks,
                    policy,
                    endpoint_id,
                    stats: tokio::sync::watch::Sender::default().subscribe(),
                }))),
                node_changed: tokio::sync::watch::Sender::new(()),
                changes: tokio::sync::mpsc::channel(1).0,
            },
            shutdown.clone(),
        );
        for _ in 0..100 {
            if autachi_vpn::control::is_available(dir) {
                break;
            }
            tokio::time::sleep(std::time::Duration::from_millis(10)).await;
        }
        assert!(autachi_vpn::control::is_available(dir));
        shutdown
    }

    fn no_password() -> RootOptions {
        RootOptions {
            no_password: true,
            ..RootOptions::default()
        }
    }

    #[tokio::test]
    async fn generate_root_can_skip_signing() {
        let dir = std::env::temp_dir().join(format!("vpn-root-nosign-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let seed = FileKeyStore::in_dir(&autachi_vpn::config::state_dir(&dir))
            .load_or_create()
            .unwrap()
            .public()
            .to_z32();
        let config = dir.join("network.yaml");
        std::fs::write(
            &config,
            format!(
                "domain: nosign.example\nopen: false\nn0: true\ndevices:\n  - endpoint: {seed}\n    description: Seed\n    seed: true\n"
            ),
        )
        .unwrap();

        generate_root(
            &dir,
            config,
            RootOptions {
                offline: true,
                no_signing: true,
                no_password: true,
                ..RootOptions::default()
            },
        )
        .await
        .unwrap();

        assert!(dir.join("nosign.example.root.json").is_file());
        assert!(!dir.join("nosign.example.signing.json").exists());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn generate_store_and_reuse_root_in_state() {
        let dir = std::env::temp_dir().join(format!("vpn-generate-state-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let seed = FileKeyStore::in_dir(&autachi_vpn::config::state_dir(&dir))
            .load_or_create()
            .unwrap()
            .public()
            .to_z32();
        let config = dir.join("network.yaml");
        std::fs::write(
            &config,
            format!(
                "domain: keys.example\nopen: false\nn0: true\ndevices:\n  - endpoint: {seed}\n    description: Seed\n    seed: true\n"
            ),
        )
        .unwrap();
        let shutdown = start_test_daemon(&dir).await;

        generate_root(&dir, config.clone(), no_password())
            .await
            .unwrap();
        let root_path = autachi_vpn::config::network_root_key_file(&dir, "keys.example");
        let signing_path = autachi_vpn::config::network_signing_key_file(&dir, "keys.example");
        assert!(root_path.is_file());
        assert!(signing_path.is_file());
        let first_signing = std::fs::read_to_string(&signing_path).unwrap();

        // Re-signing without a root path reuses the root stored in state.
        generate_signing(&dir, None, config.clone(), 30, None)
            .await
            .unwrap();
        let second_signing = std::fs::read_to_string(&signing_path).unwrap();
        assert_ne!(first_signing, second_signing);

        // A root key of another network with the same name must not replace the
        // signing key of the joined network.
        let yaml = std::fs::read_to_string(&config).unwrap();
        crate::commands::request(&dir, ControlRequest::ImportNetworkYaml { yaml })
            .await
            .unwrap();
        let other = autachi_vpn::networks::RootKeyFile::generate(
            "keys.example",
            None,
            None,
            &autachi_vpn::networks::GrantSecretKey::generate(),
        )
        .unwrap();
        std::fs::write(&root_path, other.to_json_pretty().unwrap()).unwrap();
        let error = generate_signing(&dir, None, config, 30, None)
            .await
            .unwrap_err();
        assert!(error.to_string().contains("another network"), "{error}");
        assert_eq!(
            std::fs::read_to_string(&signing_path).unwrap(),
            second_signing
        );

        shutdown.cancel();
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn key_delete_removes_only_existing_requested_files() {
        let dir = std::env::temp_dir().join(format!("vpn-key-delete-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let seed = FileKeyStore::in_dir(&autachi_vpn::config::state_dir(&dir))
            .load_or_create()
            .unwrap()
            .public()
            .to_z32();
        let config = dir.join("network.yaml");
        std::fs::write(
            &config,
            format!(
                "domain: delete.example\nopen: false\nn0: true\ndevices:\n  - endpoint: {seed}\n    description: Seed\n    seed: true\n"
            ),
        )
        .unwrap();
        let shutdown = start_test_daemon(&dir).await;
        generate_root(&dir, config, no_password()).await.unwrap();
        let root_path = autachi_vpn::config::network_root_key_file(&dir, "delete.example");
        let signing_path = autachi_vpn::config::network_signing_key_file(&dir, "delete.example");
        assert!(root_path.is_file());
        assert!(signing_path.is_file());

        key_delete(&dir, "delete.example".into(), true, false)
            .await
            .unwrap();
        assert!(!root_path.exists());
        assert!(signing_path.is_file());

        key_delete(&dir, "delete.example".into(), true, true)
            .await
            .unwrap();
        assert!(!root_path.exists());
        assert!(!signing_path.exists());

        shutdown.cancel();
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn create_generates_root_signing_and_sync() {
        let dir = std::env::temp_dir().join(format!("vpn-create-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let seed = FileKeyStore::in_dir(&autachi_vpn::config::state_dir(&dir))
            .load_or_create()
            .unwrap()
            .public()
            .to_z32();
        let config = dir.join("network.yaml");
        std::fs::write(
            &config,
            format!(
                "domain: create.example\nopen: false\nn0: true\ndevices:\n  - endpoint: {seed}\n    description: Seed\n    seed: true\n"
            ),
        )
        .unwrap();

        let shutdown = start_test_daemon(&dir).await;
        let options = CreateOptions {
            offline: false,
            no_password: true,
            signing_valid_days: 0,
        };
        create(&dir, config, options).await.unwrap();

        let base = autachi_vpn::config::network_state_dir(&dir, "create.example");
        assert!(base.join("root.json").is_file());
        assert!(base.join("signing.json").is_file());
        assert!(base.join("sync.json").is_file());

        let by_domain = load_zone(&dir, "create.example").await.unwrap();
        let by_root = load_zone(&dir, &by_domain.root).await.unwrap();
        assert_eq!(by_root.domain, "create.example");
        assert_eq!(by_root.root, by_domain.root);
        shutdown.cancel();
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn create_supports_multiple_identifiers() {
        let dir =
            std::env::temp_dir().join(format!("vpn-create-identifiers-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let seed = FileKeyStore::in_dir(&autachi_vpn::config::state_dir(&dir))
            .load_or_create()
            .unwrap()
            .public()
            .to_z32();
        let name = "create.example@10-dev@team";
        let config = dir.join("network.yaml");
        std::fs::write(
            &config,
            format!(
                "domain: {name}\nopen: false\nn0: true\ndevices:\n  - endpoint: {seed}\n    description: Seed\n    seed: true\n"
            ),
        )
        .unwrap();

        let shutdown = start_test_daemon(&dir).await;
        let options = CreateOptions {
            offline: false,
            no_password: true,
            signing_valid_days: 0,
        };
        create(&dir, config, options).await.unwrap();

        let base = autachi_vpn::config::network_state_dir(&dir, name);
        assert!(base.join("root.json").is_file());
        assert!(base.join("signing.json").is_file());
        assert!(base.join("sync.json").is_file());

        let zone = load_zone(&dir, name).await.unwrap();
        assert_eq!(zone.domain, name);
        shutdown.cancel();
        let _ = std::fs::remove_dir_all(&dir);
    }
}
