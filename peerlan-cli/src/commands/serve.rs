//! `peerlan serve`: runs the node in the foreground until it fails or the
//! process is told to stop.

use std::path::Path;
use std::sync::Arc;

use anyhow::Result;
use peerlan::config::{self, RouteTarget, RuntimeConfig};
use peerlan::dns::{DnsUpstreams, MAGIC_DNS_IPV6};
use peerlan::{VpnNode, dns_config};
use tracing::{error, info, warn};

/// `shutdown` completes when the node should stop and names the reason.
pub async fn run(config_dir: &Path, shutdown: impl Future<Output = &'static str>) -> Result<()> {
    // Checked on every start: the folder may have been created or changed
    // after the installation.
    #[cfg(windows)]
    peerlan::fsutil::secure_dir(config_dir)?;
    let runtime = load_runtime_config(config_dir)?;
    print_summary(&runtime);

    let key_store = peerlan::keys::FileKeyStore::in_dir(&config::state_dir(config_dir));
    // With DoH/DoT upstreams every query goes into the tunnel; without them
    // only the trusted network domains do.
    let catch_all_dns = !runtime.endpoint.dns_upstreams.is_empty();
    let node = VpnNode::new(
        config_dir,
        runtime,
        &key_store,
        None,
        Arc::new(DnsUpstreams::new()),
    )
    .await?;
    let tun_name = node.tun_name().to_string();
    watch_dns_domains(&node, &tun_name, catch_all_dns).await;

    info!(
        "Node {} up on {tun_name}, resolver {MAGIC_DNS_IPV6}",
        node.endpoint_id().to_z32()
    );
    let result = tokio::select! {
        result = node.start(None) => result,
        signal = shutdown => {
            info!("{signal} received, stopping");
            Ok(())
        }
    };

    // The OS drops per-link DNS settings with the interface; this also
    // covers the session-wide settings on macOS.
    if let Err(e) = dns_config::cleanup_dns(Some(&tun_name)).await {
        error!("DNS cleanup failed: {e:#}. Run `sudo peerlan --cleanup-dns` to retry.");
    }
    if let Err(e) = &result {
        error!("Node stopped with an error: {e:#}");
    }
    result
}

/// Reads config.yaml and the policy documents under state/.
fn load_runtime_config(config_dir: &Path) -> Result<RuntimeConfig> {
    let endpoint = config::load_config(&config::config_file(config_dir))?;
    for warning in &endpoint.warnings {
        warn!("{warning}");
    }
    let (policy, documents, warnings) = peerlan::policy::load_policy_files(config_dir)?;
    peerlan::policy::log_warnings(&warnings);
    Ok(RuntimeConfig {
        endpoint: endpoint.value,
        policy,
        documents,
        policy_state_dir: Some(config::state_dir(config_dir)),
    })
}

/// Configures split DNS for the trusted network domains now and again
/// whenever a network is imported or removed.
async fn watch_dns_domains(node: &VpnNode, tun_name: &str, catch_all: bool) {
    apply_dns(tun_name, catch_all, node.networks().domains()).await;
    let mut domains = node.networks().domains_receiver();
    let tun_name = tun_name.to_string();
    tokio::spawn(async move {
        while domains.changed().await.is_ok() {
            let current = domains.borrow().clone();
            apply_dns(&tun_name, catch_all, current).await;
        }
    });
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
