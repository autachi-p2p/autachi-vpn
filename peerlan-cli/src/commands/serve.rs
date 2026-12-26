//! `peerlan serve`: runs the node in the foreground until it fails or the
//! process is told to stop.

use std::net::{Ipv4Addr, UdpSocket};
use std::path::Path;
use std::sync::Arc;
use std::time::{Duration, Instant};

use anyhow::{Context, Result};
use peerlan::config::{self, RouteTarget, RuntimeConfig, VpnEndpointConfig};
use peerlan::control::{self, ConfigApplied, ConfigChange, ControlContext, NodeHandle};
use peerlan::dns::{DnsUpstreams, MAGIC_DNS_IPV6};
use peerlan::{VpnNode, dns_config};
use tokio::sync::{RwLock, mpsc};
use tokio_util::sync::CancellationToken;
use tokio_util::task::AbortOnDropHandle;
use tracing::{error, info, warn};

/// How long a stopped node may take to close its sockets.
const PORT_RELEASE_TIMEOUT: Duration = Duration::from_secs(5);

/// `shutdown` completes when the node should stop and names the reason.
pub async fn run(config_dir: &Path, shutdown: impl Future<Output = &'static str>) -> Result<()> {
    // Checked on every start: the folder may have been created or changed
    // after the installation.
    #[cfg(windows)]
    peerlan::fsutil::secure_dir(config_dir)?;
    let mut tun_name = None;
    let result = tokio::select! {
        result = run_nodes(config_dir, &mut tun_name) => result,
        signal = shutdown => {
            info!("{signal} received, stopping");
            Ok(())
        }
    };

    if let Some(tun_name) = tun_name {
        cleanup_dns(&tun_name).await;
    }
    if let Err(e) = &result {
        error!("Node stopped with an error: {e:#}");
    }
    result
}

/// Runs the node and replaces it when the control channel loads a new
/// `config.yaml`. `tun_name` is the current interface.
async fn run_nodes(config_dir: &Path, tun_name: &mut Option<String>) -> Result<()> {
    let parsed = config::load_config(&config::config_file(config_dir))?;
    peerlan::policy::log_warnings(&parsed.warnings);
    let mut config = parsed.value;
    let mut node = RunningNode::start(config_dir, &config).await?;
    *tun_name = Some(node.tun_name.clone());

    let current = Arc::new(RwLock::new(Some(node.handle.clone())));
    let (config_changes, mut changes) = mpsc::channel(1);
    let context = ControlContext {
        config_dir: config_dir.to_path_buf(),
        node: current.clone(),
        config_changes,
    };
    control::spawn(context, CancellationToken::new());

    loop {
        let change = tokio::select! {
            result = &mut node.task => return result.context("the node crashed")?,
            Some(change) = changes.recv() => change,
        };
        let ConfigChange {
            yaml,
            config: new_config,
            reply,
        } = change;
        // Saved only once the node runs with it: a config that can't start
        // would keep the service from starting again.
        let save = || {
            peerlan::fsutil::write_private(&config::config_file(config_dir), &yaml)
                .context("the config is active but can't be saved")
        };
        if new_config == config {
            let _ = reply.send(save().map(|()| ConfigApplied::Unchanged));
            continue;
        }

        info!("Restarting the node with a new config");
        let mut handle = current.write().await;
        // The handle keeps the endpoint's sockets open.
        *handle = None;
        node.stop().await;
        wait_for_ports(&config).await;
        let result = match RunningNode::start(config_dir, &new_config).await {
            Ok(started) => {
                node = started;
                config = new_config;
                save().map(|()| ConfigApplied::Restarted)
            }
            Err(e) => {
                error!("The new config doesn't work, going back to the old one: {e:#}");
                wait_for_ports(&config).await;
                node = RunningNode::start(config_dir, &config)
                    .await
                    .context("the node doesn't start with the old config anymore")?;
                Err(e.context("the old config is active again because the new one doesn't work"))
            }
        };
        *tun_name = Some(node.tun_name.clone());
        *handle = Some(node.handle.clone());
        drop(handle);
        let _ = reply.send(result);
    }
}

struct RunningNode {
    tun_name: String,
    handle: NodeHandle,
    endpoint: Arc<iroh::Endpoint>,
    shutdown: CancellationToken,
    task: AbortOnDropHandle<Result<()>>,
    dns_watch: AbortOnDropHandle<()>,
}

impl RunningNode {
    async fn start(config_dir: &Path, endpoint: &VpnEndpointConfig) -> Result<Self> {
        let runtime = load_runtime_config(config_dir, endpoint.clone())?;
        print_summary(&runtime);

        let key_store = peerlan::keys::FileKeyStore::in_dir(&config::state_dir(config_dir));
        // With DoH/DoT upstreams every query goes into the tunnel; without them
        // only the trusted network domains do.
        let catch_all_dns = !endpoint.dns_upstreams.is_empty();
        let upstreams = Arc::new(DnsUpstreams::new());
        let node = VpnNode::new(config_dir, runtime, &key_store, None, upstreams).await?;
        let tun_name = node.tun_name().to_string();
        let dns_watch = watch_dns_domains(&node, &tun_name, catch_all_dns).await;
        info!(
            "Node {} up on {tun_name}, resolver {MAGIC_DNS_IPV6}",
            node.endpoint_id().to_z32()
        );

        let shutdown = CancellationToken::new();
        Ok(Self {
            tun_name,
            handle: node.control_handle(),
            endpoint: node.endpoint(),
            task: AbortOnDropHandle::new(tokio::spawn(node.start(shutdown.clone()))),
            shutdown,
            dns_watch,
        })
    }

    /// Returns once the TUN interface is gone and the peers know that the
    /// connections are closed.
    async fn stop(self) {
        drop(self.dns_watch);
        cleanup_dns(&self.tun_name).await;
        self.shutdown.cancel();
        match self.task.await {
            Ok(Ok(())) => {}
            Ok(Err(e)) => warn!("Node stopped with an error: {e:#}"),
            Err(e) => warn!("Node crashed: {e}"),
        }
        self.endpoint.close().await;
    }
}

/// Waits until the fixed ports of a stopped node are free: its background
/// tasks close their sockets shortly after it.
async fn wait_for_ports(config: &VpnEndpointConfig) {
    let ports = [
        config.forwarded_port.map(|port| port.internal),
        config.relay.as_ref().map(|relay| relay.port),
        config.relay_proxy_port,
    ];
    // Windows allows a socket on all addresses next to one on localhost.
    let is_free = |port| {
        [Ipv4Addr::UNSPECIFIED, Ipv4Addr::LOCALHOST]
            .iter()
            .all(|ip| UdpSocket::bind((*ip, port)).is_ok())
    };
    let deadline = Instant::now() + PORT_RELEASE_TIMEOUT;
    for port in ports.into_iter().flatten() {
        while !is_free(port) {
            if Instant::now() > deadline {
                warn!("UDP port {port} is still in use");
                return;
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    }
}

/// The OS drops per-link DNS settings with the interface; this also covers the
/// session-wide settings on macOS.
async fn cleanup_dns(tun_name: &str) {
    if let Err(e) = dns_config::cleanup_dns(Some(tun_name)).await {
        error!("DNS cleanup failed: {e:#}. Run `sudo peerlan --cleanup-dns` to retry.");
    }
}

/// Adds the policy documents under state/ to the settings of config.yaml.
fn load_runtime_config(config_dir: &Path, endpoint: VpnEndpointConfig) -> Result<RuntimeConfig> {
    let (policy, documents, warnings) = peerlan::policy::load_policy_files(config_dir)?;
    peerlan::policy::log_warnings(&warnings);
    Ok(RuntimeConfig {
        endpoint,
        policy,
        documents,
        policy_state_dir: Some(config::state_dir(config_dir)),
    })
}

/// Configures split DNS for the trusted network domains now and again
/// whenever a network is imported or removed.
async fn watch_dns_domains(
    node: &VpnNode,
    tun_name: &str,
    catch_all: bool,
) -> AbortOnDropHandle<()> {
    apply_dns(tun_name, catch_all, node.networks().domains()).await;
    let mut domains = node.networks().domains_receiver();
    let tun_name = tun_name.to_string();
    AbortOnDropHandle::new(tokio::spawn(async move {
        while domains.changed().await.is_ok() {
            let current = domains.borrow().clone();
            apply_dns(&tun_name, catch_all, current).await;
        }
    }))
}

/// A DNS setup failure is not fatal: peers stay reachable by address.
async fn apply_dns(tun_name: &str, catch_all: bool, mut domains: Vec<String>) {
    domains.sort();
    domains.dedup();
    match dns_config::setup_dns(Some(tun_name), catch_all, &domains).await {
        Ok(()) if catch_all => info!("DNS: all queries go through {tun_name}"),
        Ok(()) => info!("DNS: {} domain(s) go through {tun_name}", domains.len()),
        Err(e) => error!("DNS setup failed, continuing without it: {e:#}"),
    }
}

/// Completes on Ctrl-C or, on Unix, SIGTERM and names the signal.
pub async fn shutdown_signal() -> &'static str {
    #[cfg(unix)]
    {
        use tokio::signal::unix::{SignalKind, signal};
        match signal(SignalKind::terminate()) {
            Ok(mut term) => tokio::select! {
                _ = tokio::signal::ctrl_c() => "Ctrl-C",
                _ = term.recv() => "SIGTERM",
            },
            Err(e) => {
                warn!("SIGTERM handler unavailable, only Ctrl-C stops the node: {e}");
                let _ = tokio::signal::ctrl_c().await;
                "Ctrl-C"
            }
        }
    }
    #[cfg(not(unix))]
    {
        let _ = tokio::signal::ctrl_c().await;
        "Ctrl-C"
    }
}

/// Prints the effective settings before the node starts.
fn print_summary(runtime: &RuntimeConfig) {
    let endpoint = &runtime.endpoint;
    let routing = &runtime.policy.routing;
    let on_off = |on: bool| if on { "on" } else { "off" };

    let mut lines = vec![
        format!(
            "log level  {} (RUST_LOG overrides)",
            crate::default_log_level()
        ),
        format!("resolver   {MAGIC_DNS_IPV6} (answered in the TUN)"),
        format!("MTU        {}", endpoint.mtu),
        format!("mDNS       {}", on_off(endpoint.mdns)),
        format!("router     {}", on_off(!routing.routed_networks.is_empty())),
    ];
    if !endpoint.dns_upstreams.is_empty() {
        lines.push(format!(
            "upstreams  {} DoH/DoT (strict)",
            endpoint.dns_upstreams.len()
        ));
    }
    if let Some(port) = endpoint.forwarded_port {
        lines.push(format!(
            "forwarded  external {} -> internal {}",
            port.external, port.internal
        ));
    }
    if !runtime.policy.firewall.is_empty() {
        lines.push(format!(
            "firewall   {} rule(s)",
            runtime.policy.firewall.len()
        ));
    }
    for route in &routing.routes {
        let router = match &route.router {
            RouteTarget::Endpoint(endpoint) => endpoint.to_z32(),
            RouteTarget::Dns { name } => name.clone(),
        };
        let ranges: Vec<String> = route
            .ranges
            .iter()
            .map(|r| format!("{}/{}", r.prefix, r.prefix_len))
            .collect();
        lines.push(format!("route      {} via {router}", ranges.join(", ")));
    }

    println!("PeerLAN {}", env!("CARGO_PKG_VERSION"));
    for line in lines {
        println!("  {line}");
    }
    println!();
}
