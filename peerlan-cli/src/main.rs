//! The `peerlan` command: runs the node (`serve`) and manages a running node
//! through its control socket.

use std::path::{Path, PathBuf};

use anyhow::Result;
use clap::{CommandFactory, Parser, Subcommand};

mod commands;

/// PeerLAN: a peer-to-peer VPN on iroh.
///
/// `serve` runs the node, which creates a TUN device and answers DNS for the
/// trusted network domains; the other commands talk to the running node.
#[derive(Debug, Parser)]
#[command(
    name = "peerlan",
    version,
    disable_help_subcommand = true,
    arg_required_else_help = true
)]
struct Cli {
    /// Config directory containing config/config.yaml and state/
    #[arg(long = "config", value_name = "DIR", global = true)]
    config: Option<String>,

    /// Remove the split-DNS settings for trusted network domains (e.g. after
    /// a crash)
    #[arg(long)]
    cleanup_dns: bool,

    #[command(subcommand)]
    command: Option<Command>,
}

#[derive(Debug, Subcommand)]
enum Command {
    /// Run the node in the foreground: TUN device, resolver and mesh connections
    ///
    /// mDNS, DNS upstreams, MTU and the forwarded port are read from
    /// config.yaml in the system config directory (e.g.
    /// /etc/peerlan/config/config.yaml). Use `--config` to specify an
    /// alternate config directory. `peerlan config` changes these settings while
    /// the node runs. Firewall and routing policy live under state/ and are
    /// managed with `peerlan firewall` and `peerlan route`.
    ///
    /// # Config format
    ///
    /// ```yaml
    /// mdns: true   # local network discovery
    /// ```
    ///
    /// Relays (n0 and custom relay sets) are configured per network in the
    /// signed network YAML (`n0:` and `relay_sets:`), see
    /// `peerlan network create`.
    Serve,

    /// Show node information
    Info,

    /// Stop the VPN until `peerlan resume` or the next start of the service
    Pause,

    /// Restart the VPN after `peerlan pause`
    Resume,

    /// Print the public key of this node's hidden relay
    ///
    /// Put it into `hidden_relays` in the network YAML, together with the
    /// relay's public addresses.  The relay itself is enabled with the `relay:`
    /// section in config.yaml.
    RelayKey,

    /// Node settings (config.yaml): discovery, DNS, MTU, ports and relay
    ///
    /// Loading changed settings restarts the VPN inside the running daemon,
    /// which interrupts connections for a moment. If the node can't start with
    /// them, it goes back to the old ones.
    Config {
        #[command(subcommand)]
        command: DocumentCommand,
    },

    /// Firewall policy
    Firewall {
        #[command(subcommand)]
        command: DocumentCommand,
    },

    /// Routing policy
    Route {
        #[command(subcommand)]
        command: DocumentCommand,
    },

    /// Local control access
    Operator {
        #[command(subcommand)]
        command: OperatorCommand,
    },

    /// Root-signed networks (roots, servers, clients and sync)
    Network {
        #[command(subcommand)]
        command: NetworkCommand,
    },

    /// Entry point of the Windows service; only the service manager can start it
    #[cfg(windows)]
    #[command(hide = true)]
    Service {
        /// SID of the user who gets operator access if nobody has it yet. The
        /// installer passes the installing user.
        #[arg(long, value_name = "SID")]
        operator: Option<String>,
    },

    /// Let peers through the Windows firewall; the installer runs this
    #[cfg(windows)]
    #[command(hide = true)]
    WindowsFirewall {
        /// Remove the rule instead
        #[arg(long)]
        remove: bool,
    },

    /// Install PeerLAN as a system service
    ///
    /// Registers PeerLAN with the platform service manager (launchd on macOS,
    /// systemd on Linux, Windows Service on Windows).  The service references
    /// the current binary path and uses system-wide config directories.
    /// Run with sudo.
    Install {
        /// Log outer-QUIC connection statistics every five seconds.
        ///
        /// Adds `PEERLAN_CONNECTION_STATS=1` to the service environment, so
        /// the lines land in journald (Linux) or the launchd log (macOS).
        #[arg(long)]
        connection_stats: bool,
    },

    /// Remove the PeerLAN system service
    ///
    /// Stops the running service and removes it from the platform service
    /// manager.  Add --purge to also delete the system config directory.
    Uninstall {
        /// Also remove the system config directory and all its contents.
        #[arg(long)]
        purge: bool,
    },
}

/// Commands shared by the documents that the daemon owns.
#[derive(Debug, Subcommand)]
enum DocumentCommand {
    /// Replace and apply the document
    Load {
        /// YAML file (`-` reads stdin)
        file: Option<PathBuf>,
        /// Load an empty document: default settings, no rules, no routes
        #[arg(long)]
        empty: bool,
    },
    /// Print the document
    Dump {
        /// Write to this file instead of stdout
        #[arg(long)]
        out: Option<PathBuf>,
    },
}

#[derive(Debug, Subcommand)]
enum OperatorCommand {
    /// Allow a local user to run mutating commands without root (root only)
    Set {
        /// Username or numeric UID
        user: String,
    },
}

#[derive(Debug, Subcommand)]
enum NetworkCommand {
    /// Create a network: root grant, signing grant and initial import
    Create {
        /// Unified network YAML
        #[arg(value_name = "NETWORK_YAML")]
        network_yaml: PathBuf,
        /// Keep the root key outside daemon state (default: state/network/<name>/root.json)
        #[arg(long)]
        offline: bool,
    },

    /// Generate or import root/signing keys
    Key {
        #[command(subcommand)]
        command: NetworkKeyCommand,
    },

    /// Export a signed invite: the client invite, or with --to a target's invite
    Invite {
        /// Root key ID (hex) or network name
        #[arg(value_name = "ROOT_OR_NETWORK_NAME")]
        selector: String,
        /// Target EndpointID: seeds and servers also get the
        /// clients snapshot (e.g. when they are offline or need a full
        /// re-sync); requires full state
        #[arg(long)]
        to: Option<String>,
        #[arg(long)]
        out: Option<PathBuf>,
    },

    /// Export the editable network YAML
    Export {
        /// Root key ID (hex) or network name
        #[arg(value_name = "ROOT_OR_NETWORK_NAME")]
        selector: String,
        /// Output file, e.g. network.yaml (overwritten if it exists)
        #[arg(long, value_name = "FILE")]
        out: PathBuf,
    },

    /// Import a network YAML or a signed invite
    Import {
        /// The invite itself (it starts with `eyJ`), `-` to read the invite or
        /// YAML from stdin, or a file (network.yaml or an invite file)
        #[arg(value_name = "INVITE|-|FILE")]
        input: String,
        /// Combined signing key file (defaults to the state file for the YAML network name)
        #[arg(long)]
        signing: Option<PathBuf>,
        /// Accept a new root without prompting
        #[arg(short = 'y', long = "yes")]
        assume_yes: bool,
    },

    /// List trusted networks
    List,

    /// Show one trusted network
    Show {
        /// Root key ID (hex) or network name
        #[arg(value_name = "ROOT_OR_NETWORK_NAME")]
        selector: String,
    },

    /// Force a refresh from the network's seeds or servers
    Refresh {
        /// Root key ID (hex) or network name
        #[arg(value_name = "ROOT_OR_NETWORK_NAME")]
        selector: String,
    },

    /// Leave a network and delete everything stored about it, including its
    /// root and signing keys
    Remove {
        /// Root key ID (hex) or network name
        #[arg(value_name = "ROOT_OR_NETWORK_NAME")]
        selector: String,
        /// Delete stored keys without prompting
        #[arg(short = 'y', long = "yes")]
        assume_yes: bool,
    },
}

#[derive(Debug, Subcommand)]
enum NetworkKeyCommand {
    /// Generate a root or signing grant
    Generate {
        #[command(subcommand)]
        command: NetworkKeyGenerateCommand,
    },
    /// Store a root and/or signing key file in daemon state
    Import {
        #[arg(long)]
        root: Option<PathBuf>,
        #[arg(long)]
        signing: Option<PathBuf>,
    },
    /// Write stored root and/or signing keys to files, e.g. for a backup
    Export {
        /// Root key ID (hex) or network name
        #[arg(value_name = "ROOT_OR_NETWORK_NAME")]
        selector: String,
        /// Output file for the root key
        #[arg(long)]
        root: Option<PathBuf>,
        /// Output file for the signing key
        #[arg(long)]
        signing: Option<PathBuf>,
    },
    /// Delete stored root and/or signing keys
    Delete {
        /// Root key ID (hex) or network name
        #[arg(value_name = "ROOT_OR_NETWORK_NAME")]
        selector: String,
        /// Delete the root key (default: true; use --root=false to keep it)
        #[arg(
            long,
            default_value_t = true,
            action = clap::ArgAction::Set,
            num_args = 0..=1,
            default_missing_value = "true",
            require_equals = true
        )]
        root: bool,
        /// Delete the signing key (default: true; use --signing=false to keep it)
        #[arg(
            long,
            default_value_t = true,
            action = clap::ArgAction::Set,
            num_args = 0..=1,
            default_missing_value = "true",
            require_equals = true
        )]
        signing: bool,
    },
}

#[derive(Debug, Subcommand)]
enum NetworkKeyGenerateCommand {
    /// Generate a root grant and, by default, its signing grant
    Root {
        /// Unified network YAML
        #[arg(value_name = "NETWORK_YAML")]
        network_yaml: PathBuf,
        /// Root grant validity in days (0 = no expiry)
        #[arg(long, default_value_t = 0)]
        root_valid_days: i64,
        /// Output file for an offline root (defaults to
        /// <network-yaml-dir>/<network-name>.root.json). Implies --offline.
        #[arg(long)]
        out: Option<PathBuf>,
        /// Keep the root key outside daemon state; the signing key is still
        /// stored in state unless --no-signing or --out is used
        #[arg(long)]
        offline: bool,
        /// Do not generate the signing grant
        #[arg(long)]
        no_signing: bool,
    },
    /// Generate a signing key and a root-signed signing grant
    Signing {
        /// Unified network YAML (network name, open and seeds)
        #[arg(value_name = "NETWORK_YAML")]
        network_yaml: PathBuf,
        /// Root key file (defaults to <config>/state/network/<network-name>/root.json)
        #[arg(long)]
        root: Option<PathBuf>,
        /// Signing grant validity in days (0 = no expiry)
        #[arg(long, default_value_t = 365)]
        valid_days: i64,
        /// Output file (defaults to <config>/state/network/<network-name>/signing.json)
        #[arg(long)]
        out: Option<PathBuf>,
    },
}

fn main() -> Result<()> {
    let cli = Cli::parse();
    // The service manager starts the service on its own thread, which sets up
    // its own runtime and logging.
    #[cfg(windows)]
    if let Some(Command::Service { operator }) = cli.command {
        let config_dir = peerlan::config::config_dir(cli.config.as_deref());
        return commands::windows_service::run(config_dir, operator);
    }
    run_cli(cli)
}

#[tokio::main]
async fn run_cli(cli: Cli) -> Result<()> {
    if needs_root(&cli) {
        ensure_root();
    }
    init_logging()?;

    if cli.cleanup_dns {
        return peerlan::dns_config::cleanup_dns(None).await;
    }
    let config_dir = peerlan::config::config_dir(cli.config.as_deref());
    match cli.command {
        Some(command) => run(command, &config_dir).await,
        // `arg_required_else_help` handles a bare `peerlan`; this covers
        // global options without a command.
        None => {
            Cli::command().print_help()?;
            println!();
            Ok(())
        }
    }
}

async fn run(command: Command, config_dir: &Path) -> Result<()> {
    use commands::document::{self, Document};
    match command {
        Command::Serve => {
            commands::serve::run(config_dir, commands::serve::shutdown_signal()).await
        }
        #[cfg(windows)]
        Command::Service { .. } => unreachable!("handled in main"),
        #[cfg(windows)]
        Command::WindowsFirewall { remove: true } => peerlan::service::remove_firewall_rule(),
        #[cfg(windows)]
        Command::WindowsFirewall { remove: false } => {
            peerlan::service::add_firewall_rule(&std::env::current_exe()?)
        }
        Command::Info => commands::info::run(config_dir).await,
        Command::Pause => set_paused(config_dir, true).await,
        Command::Resume => set_paused(config_dir, false).await,
        Command::RelayKey => {
            let request = peerlan::control::ControlRequest::RelayKey;
            let key: String = commands::request_data(config_dir, request).await?;
            println!("{key}");
            Ok(())
        }
        Command::Config { command } => document::run(config_dir, Document::Config, command).await,
        Command::Firewall { command } => {
            document::run(config_dir, Document::Firewall, command).await
        }
        Command::Route { command } => document::run(config_dir, Document::Routes, command).await,
        Command::Operator {
            command: OperatorCommand::Set { user },
        } => commands::operator::set(config_dir, &user).await,
        Command::Network { command } => run_network(command, config_dir).await,
        Command::Install { connection_stats } => commands::service::install(connection_stats).await,
        Command::Uninstall { purge } => commands::service::uninstall(purge),
    }
}

async fn set_paused(config_dir: &Path, paused: bool) -> Result<()> {
    let request = peerlan::control::ControlRequest::SetPaused { paused };
    println!("{}", commands::request(config_dir, request).await?.message);
    Ok(())
}

async fn run_network(command: NetworkCommand, config_dir: &Path) -> Result<()> {
    use commands::network;
    match command {
        NetworkCommand::Create {
            network_yaml,
            offline,
        } => network::create(config_dir, network_yaml, offline).await,
        NetworkCommand::Key {
            command: NetworkKeyCommand::Generate { command },
        } => match command {
            NetworkKeyGenerateCommand::Root {
                network_yaml,
                root_valid_days,
                out,
                offline,
                no_signing,
            } => {
                network::generate_root(
                    config_dir,
                    network_yaml,
                    root_valid_days,
                    out,
                    offline,
                    no_signing,
                )
                .await
            }
            NetworkKeyGenerateCommand::Signing {
                root,
                network_yaml,
                valid_days,
                out,
            } => network::generate_signing(config_dir, root, network_yaml, valid_days, out).await,
        },
        NetworkCommand::Key {
            command: NetworkKeyCommand::Import { root, signing },
        } => network::key_import(config_dir, root, signing).await,
        NetworkCommand::Key {
            command:
                NetworkKeyCommand::Export {
                    selector,
                    root,
                    signing,
                },
        } => network::key_export(config_dir, selector, root, signing).await,
        NetworkCommand::Key {
            command:
                NetworkKeyCommand::Delete {
                    selector,
                    root,
                    signing,
                },
        } => network::key_delete(config_dir, selector, root, signing).await,
        NetworkCommand::Invite { selector, to, out } => {
            network::invite(config_dir, selector, to, out).await
        }
        NetworkCommand::Export { selector, out } => {
            network::export(config_dir, selector, out).await
        }
        NetworkCommand::Import {
            input,
            signing,
            assume_yes,
        } => network::import(config_dir, input, signing, assume_yes).await,
        NetworkCommand::List => network::list(config_dir).await,
        NetworkCommand::Show { selector } => network::show(config_dir, selector).await,
        NetworkCommand::Refresh { selector } => network::refresh(config_dir, selector).await,
        NetworkCommand::Remove {
            selector,
            assume_yes,
        } => network::remove(config_dir, selector, assume_yes).await,
    }
}

/// Debug builds log at debug level, release builds at info (they strip
/// debug and trace at compile time via `release_max_level_info`).
/// `RUST_LOG` overrides this.
fn default_log_level() -> &'static str {
    if cfg!(debug_assertions) {
        "debug"
    } else {
        "info"
    }
}

/// The default filter, which `RUST_LOG` replaces.
fn log_filter() -> Result<tracing_subscriber::EnvFilter> {
    use tracing_subscriber::EnvFilter;
    let level = default_log_level();
    Ok(EnvFilter::try_from_default_env().or_else(|_| {
        EnvFilter::try_new(format!(
            "peerlan={level},iroh_utils={level},netwatch={level}"
        ))
    })?)
}

/// Logs to stdout in tracing-subscriber's default format (with targets, no
/// file/line or thread IDs).
fn init_logging() -> Result<()> {
    tracing_subscriber::fmt()
        .with_env_filter(log_filter()?)
        .init();
    Ok(())
}

/// `serve` creates the TUN device, `install`/`uninstall` manage the system
/// service and `--cleanup-dns` changes system DNS. Every other command uses
/// the node's authenticated control socket.
fn needs_root(cli: &Cli) -> bool {
    cli.cleanup_dns
        || matches!(
            cli.command,
            Some(Command::Serve | Command::Install { .. } | Command::Uninstall { .. })
        )
}

/// Exits with a hint unless running as root. On Windows the commands fail on
/// their own when not elevated.
fn ensure_root() {
    #[cfg(unix)]
    if !nix::unistd::Uid::effective().is_root() {
        eprintln!("This command needs root, which also selects the system config directory.");
        eprintln!("Run it with sudo.");
        std::process::exit(1);
    }
}
