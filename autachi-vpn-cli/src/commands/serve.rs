//! `autachi-vpn serve`: runs the node in the foreground until it fails or the
//! process is told to stop.

use std::net::{Ipv4Addr, UdpSocket};
use std::path::Path;
use std::sync::Arc;
use std::time::{Duration, Instant};

use anyhow::{Context, Result, bail};
use autachi_vpn::config::{self, RouteTarget, RuntimeConfig, VpnEndpointConfig};
use autachi_vpn::control::{self, ConfigApplied, ControlContext, DaemonChange, NodeHandle};
use autachi_vpn::dns::{DnsUpstreams, MAGIC_DNS_IPV6};
use autachi_vpn::{VpnNode, dns_config};
use tokio::sync::{RwLock, mpsc, watch};
use tokio_util::sync::CancellationToken;
use tokio_util::task::AbortOnDropHandle;
use tracing::{error, info, warn};

/// How often the log repeats that a server has no open ports.
const CLOSED_SERVER_INTERVAL: Duration = Duration::from_secs(6 * 60 * 60);

/// How long a stopped node may take to close its sockets.
const PORT_RELEASE_TIMEOUT: Duration = Duration::from_secs(5);

/// `shutdown` completes when the node should stop and names the reason.
pub async fn run(config_dir: &Path, shutdown: impl Future<Output = &'static str>) -> Result<()> {
    // Checked on every start: the folder may have been created or changed
    // after the installation.
    #[cfg(windows)]
    autachi_vpn::fsutil::secure_dir(config_dir)?;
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

/// Runs the node, replaces it when the control channel loads a new
/// `config.yaml` and stops it while the VPN is paused. `tun_name` is the
/// current interface.
async fn run_nodes(config_dir: &Path, tun_name: &mut Option<String>) -> Result<()> {
    let parsed = config::load_config(&config::config_file(config_dir))?;
    autachi_vpn::policy::log_warnings(&parsed.warnings);
    let node = RunningNode::start(config_dir, &parsed.value).await?;
    *tun_name = Some(node.tun_name.clone());

    let (changes_tx, mut changes) = mpsc::channel(1);
    let context = ControlContext {
        config_dir: config_dir.to_path_buf(),
        node: Arc::new(RwLock::new(Some(node.handle.clone()))),
        node_changed: watch::Sender::new(()),
        changes: changes_tx,
    };
    let mut daemon = Daemon {
        config: parsed.value,
        node: Some(node),
        context: context.clone(),
    };
    control::spawn(context, CancellationToken::new());

    loop {
        let change = tokio::select! {
            result = daemon.node_stopped() => return result,
            Some(change) = changes.recv() => change,
        };
        match change {
            DaemonChange::Config(change) => {
                let was_running = daemon.node.is_some();
                let result = daemon.load_config(change.yaml, change.config).await;
                let _ = change.reply.send(result);
                // The service manager restarts the daemon.
                if was_running && daemon.node.is_none() {
                    bail!("the node doesn't start with the old config anymore");
                }
            }
            DaemonChange::Paused { paused, reply } => {
                let _ = reply.send(daemon.set_paused(paused).await);
            }
        }
        *tun_name = daemon.node.as_ref().map(|node| node.tun_name.clone());
    }
}

struct Daemon {
    config: VpnEndpointConfig,
    /// `None` while the VPN is paused.
    node: Option<RunningNode>,
    context: ControlContext,
}

impl Daemon {
    /// Completes when the node stops on its own, which is always an error.
    async fn node_stopped(&mut self) -> Result<()> {
        match &mut self.node {
            Some(node) => (&mut node.task).await.context("the node crashed")?,
            None => std::future::pending().await,
        }
    }

    /// Runs with `config` and saves it. Goes back to the old config if the
    /// node can't start with the new one.
    async fn load_config(
        &mut self,
        yaml: String,
        config: VpnEndpointConfig,
    ) -> Result<ConfigApplied> {
        // Saved only once the node runs with it: a config that can't start
        // would keep the service from starting again.
        let path = config::config_file(&self.context.config_dir);
        let save = || {
            autachi_vpn::fsutil::write_private(&path, &yaml)
                .context("the config is active but can't be saved")
        };
        if config == self.config {
            return save().map(|()| ConfigApplied::Unchanged);
        }
        if self.node.is_none() {
            save()?;
            self.config = config;
            return Ok(ConfigApplied::Saved);
        }

        info!("Restarting the node with a new config");
        let old = std::mem::replace(&mut self.config, config);
        match self.restart(&old).await {
            Ok(()) => save().map(|()| ConfigApplied::Restarted),
            Err(e) => {
                error!("The new config doesn't work, going back to the old one: {e:#}");
                let new = std::mem::replace(&mut self.config, old);
                self.restart(&new)
                    .await
                    .context("the node doesn't start with the old config anymore")?;
                Err(e.context("the old config is active again because the new one doesn't work"))
            }
        }
    }

    async fn set_paused(&mut self, paused: bool) -> Result<()> {
        if paused == self.node.is_none() {
            return Ok(());
        }
        if paused {
            info!("Pausing the VPN");
            let context = self.context.clone();
            let mut handle = context.node.write().await;
            self.stop_node(&mut handle).await;
            drop(handle);
            context.node_changed.send_replace(());
            Ok(())
        } else {
            info!("Resuming the VPN");
            let config = self.config.clone();
            self.restart(&config).await
        }
    }

    /// Replaces the node, which used the ports of `old`, by one with the
    /// current config. If that one can't start, the VPN is paused.
    async fn restart(&mut self, old: &VpnEndpointConfig) -> Result<()> {
        let context = self.context.clone();
        let mut handle = context.node.write().await;
        self.stop_node(&mut handle).await;
        wait_for_ports(old).await;
        let started = RunningNode::start(&context.config_dir, &self.config).await;
        let result = started.map(|node| {
            *handle = Some(node.handle.clone());
            self.node = Some(node);
        });
        drop(handle);
        context.node_changed.send_replace(());
        result
    }

    async fn stop_node(&mut self, handle: &mut Option<NodeHandle>) {
        // The handle keeps the endpoint's sockets open.
        *handle = None;
        if let Some(node) = self.node.take() {
            node.stop().await;
        }
    }
}

struct RunningNode {
    tun_name: String,
    handle: NodeHandle,
    endpoint: Arc<iroh::Endpoint>,
    shutdown: CancellationToken,
    task: AbortOnDropHandle<Result<()>>,
    dns_watch: AbortOnDropHandle<()>,
    ports_watch: AbortOnDropHandle<()>,
}

impl RunningNode {
    async fn start(config_dir: &Path, endpoint: &VpnEndpointConfig) -> Result<Self> {
        let runtime = load_runtime_config(config_dir, endpoint.clone())?;
        print_summary(&runtime);

        let key_store = autachi_vpn::keys::FileKeyStore::in_dir(&config::state_dir(config_dir));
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

        let handle = node.control_handle();
        let policy = handle.policy.clone();
        let ports_watch = AbortOnDropHandle::new(tokio::spawn(watch_closed_servers(
            handle.networks.network_changes(),
            move || policy.servers_without_ports(),
            |networks| {
                warn!(
                    "This node is a server without open ports in: {}. Open ports with \
                     `autachi-vpn firewall load` or make it a client.",
                    networks.join(", ")
                );
            },
        )));

        let shutdown = CancellationToken::new();
        Ok(Self {
            tun_name,
            handle,
            endpoint: node.endpoint(),
            task: AbortOnDropHandle::new(tokio::spawn(node.start(shutdown.clone()))),
            shutdown,
            dns_watch,
            ports_watch,
        })
    }

    /// Returns once the TUN interface is gone and the peers know that the
    /// connections are closed.
    async fn stop(self) {
        drop(self.dns_watch);
        drop(self.ports_watch);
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
        error!("DNS cleanup failed: {e:#}. Run `sudo autachi-vpn --cleanup-dns` to retry.");
    }
}

/// Adds the policy documents under state/ to the settings of config.yaml.
fn load_runtime_config(config_dir: &Path, endpoint: VpnEndpointConfig) -> Result<RuntimeConfig> {
    let (policy, documents, warnings) = autachi_vpn::policy::load_policy_files(config_dir)?;
    autachi_vpn::policy::log_warnings(&warnings);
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

/// Calls `warn` with the networks where this node is a server without open
/// ports: at once if one is new and every [`CLOSED_SERVER_INTERVAL`] until there
/// are none.
async fn watch_closed_servers(
    mut changes: watch::Receiver<()>,
    closed_servers: impl Fn() -> Vec<String>,
    mut warn: impl FnMut(&[String]),
) {
    let mut known = Vec::new();
    let mut repeat_at = tokio::time::Instant::now();
    loop {
        let closed = closed_servers();
        let is_new = closed.iter().any(|network| !known.contains(network));
        let is_due = !closed.is_empty() && repeat_at <= tokio::time::Instant::now();
        if is_new || is_due {
            warn(&closed);
            repeat_at = tokio::time::Instant::now() + CLOSED_SERVER_INTERVAL;
        }
        known = closed;
        tokio::select! {
            result = changes.changed() => {
                if result.is_err() {
                    return;
                }
            }
            _ = tokio::time::sleep_until(repeat_at), if !known.is_empty() => {}
        }
    }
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

    println!("Autachi VPN {}", env!("CARGO_PKG_VERSION"));
    for line in lines {
        println!("  {line}");
    }
    println!();
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Mutex;

    #[tokio::test(start_paused = true)]
    async fn closed_servers_are_logged_when_new_and_every_6_hours() {
        let closed = Arc::new(Mutex::new(Vec::<String>::new()));
        let logged = Arc::new(Mutex::new(Vec::<String>::new()));
        let changes = watch::Sender::new(());
        let current = closed.clone();
        let log = logged.clone();
        let _watch = AbortOnDropHandle::new(tokio::spawn(watch_closed_servers(
            changes.subscribe(),
            move || current.lock().unwrap().clone(),
            move |networks| log.lock().unwrap().push(networks.join(",")),
        )));
        // (step, closed servers from then on, hours to wait, logged since)
        let steps: [(&str, &[&str], u64, &[&str]); 7] = [
            ("nothing to log", &[], 13, &[]),
            ("new", &["a"], 5, &["a"]),
            ("repeated", &["a"], 2, &["a"]),
            ("another one", &["a", "b"], 5, &["a,b"]),
            ("one resolved", &["b"], 8, &["b", "b"]),
            ("all resolved", &[], 13, &[]),
            ("closed again", &["b"], 1, &["b"]),
        ];
        for (step, networks, hours, expected) in steps {
            *closed.lock().unwrap() = networks.iter().map(ToString::to_string).collect();
            changes.send_replace(());
            // A bit longer, so that nothing is due at the same moment.
            tokio::time::sleep(Duration::from_secs(hours * 60 * 60 + 1)).await;
            let logged = std::mem::take(&mut *logged.lock().unwrap());
            assert_eq!(logged, expected, "{step}");
        }
    }
}
