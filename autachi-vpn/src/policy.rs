//! Live packet policy: firewall rules, routing, and inbound reachability.
//!
//! The daemon owns the policy documents under `state/`. Loading a document
//! replaces the running policy without restarting the endpoint.

use crate::access::{AccessControl, collect_localhost_ports};
use crate::config::{
    EMPTY_FIREWALL, EMPTY_ROUTES, PolicyConfig, PolicyDocuments, RouteConfig, RoutePolicy,
    RouteTarget, parse_firewall_config, parse_routes_config,
};
use crate::fsutil::read_optional;
use crate::localhost_proxy::LocalhostProxy;
use crate::mapping::{Registry, Route};
use crate::networks::Networks;
use crate::ports::Ipv6Range;
use crate::protocol::ALPN;
use anyhow::Result;
use iroh::Endpoint;
use iroh_utils::{MdnsLookup, RelayPool};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, OnceLock, RwLock};
use tokio::sync::Mutex;
use tracing::{info, warn};

/// Paths of the two daemon-owned policy documents.
#[derive(Debug, Clone)]
pub struct PolicyFiles {
    pub firewall: PathBuf,
    pub routes: PathBuf,
}

impl PolicyFiles {
    pub fn in_state_dir(state_dir: &Path) -> Self {
        Self {
            firewall: state_dir.join("firewall.yaml"),
            routes: state_dir.join("routes.yaml"),
        }
    }
}

/// Owns the endpoint's ALPN set.
///
/// `autachi-vpn/1` follows packet reachability; the network-sync ALPN follows the
/// node's seed/server role. Keeping both inputs here avoids two independent
/// callers overwriting each other's `set_alpns` call.
#[derive(Debug)]
pub struct AlpnState {
    endpoint: OnceLock<Arc<Endpoint>>,
    data_reachable: AtomicBool,
    sync_enabled: AtomicBool,
}

impl AlpnState {
    pub fn new(data_reachable: bool) -> Arc<Self> {
        Arc::new(Self {
            endpoint: OnceLock::new(),
            data_reachable: AtomicBool::new(data_reachable),
            sync_enabled: AtomicBool::new(false),
        })
    }

    pub fn attach(&self, endpoint: Arc<Endpoint>) {
        let _ = self.endpoint.set(endpoint);
        self.refresh();
    }

    pub fn set_data_reachable(&self, reachable: bool) {
        if self.data_reachable.swap(reachable, Ordering::Relaxed) != reachable {
            self.refresh();
        }
    }

    pub fn set_sync_enabled(&self, enabled: bool) {
        if self.sync_enabled.swap(enabled, Ordering::Relaxed) != enabled {
            self.refresh();
        }
    }

    fn refresh(&self) {
        let Some(endpoint) = self.endpoint.get() else {
            return;
        };
        let mut alpns = Vec::new();
        if self.data_reachable.load(Ordering::Relaxed) {
            alpns.push(ALPN.to_vec());
        }
        if self.sync_enabled.load(Ordering::Relaxed) {
            alpns.push(crate::networks::NETWORK_SYNC_ALPN.to_vec());
        }
        endpoint.set_alpns(alpns);
    }
}

/// Everything besides [`AccessControl`] that follows the live policy.
pub struct PolicyTargets {
    pub registry: Arc<Registry>,
    pub networks: Arc<Networks>,
    pub proxy: Arc<LocalhostProxy>,
    /// The relay pool and mDNS publish this node only while it is reachable.
    pub relay_pool: RelayPool,
    pub mdns: Option<MdnsLookup>,
    pub alpns: Arc<AlpnState>,
    /// TUN interface that receives OS routes for the accepted router ranges.
    /// `None` on mobile, where the app adds the routes itself.
    pub os_routes_tun: Option<String>,
}

#[derive(Debug, Clone, Copy)]
enum Document {
    Firewall,
    Routes,
}

/// Runtime policy handle used by the node and the control channel.
///
/// The parsed rules live in [`AccessControl`] and the [`Registry`]; this
/// type serializes reloads, keeps the source documents and applies the
/// side effects (proxies, OS routes, reachability, persistence).
pub struct PolicyRuntime {
    access: Arc<AccessControl>,
    targets: PolicyTargets,
    files: Option<PolicyFiles>,
    documents: RwLock<PolicyDocuments>,
    apply_lock: Mutex<()>,
}

impl PolicyRuntime {
    /// Wraps a policy that is already applied to `access` and the targets.
    pub fn new(
        access: Arc<AccessControl>,
        targets: PolicyTargets,
        files: Option<PolicyFiles>,
        documents: PolicyDocuments,
    ) -> Arc<Self> {
        Arc::new(Self {
            access,
            targets,
            files,
            documents: RwLock::new(documents),
            apply_lock: Mutex::new(()),
        })
    }

    /// See [`AccessControl::servers_without_ports`]. Changes are announced by
    /// [`Networks::network_changes`].
    pub fn servers_without_ports(&self) -> Vec<String> {
        let networks = &self.targets.networks;
        let Some(endpoint) = networks.self_id() else {
            return Vec::new();
        };
        self.access.servers_without_ports(endpoint, networks)
    }

    pub fn firewall_document(&self) -> String {
        self.documents
            .read()
            .expect("policy lock poisoned")
            .firewall
            .clone()
    }

    pub fn routes_document(&self) -> String {
        self.documents
            .read()
            .expect("policy lock poisoned")
            .routes
            .clone()
    }

    pub async fn load_firewall(&self, contents: &str) -> Result<Vec<String>> {
        let parsed = parse_firewall_config(contents)?;
        let localhost = collect_localhost_ports(&parsed.value)
            .map_err(|e| anyhow::anyhow!("Invalid localhost ports: {e}"))?;
        let _guard = self.apply_lock.lock().await;
        let was_reachable = self.access.is_reachable();
        self.access.set_firewall(parsed.value);
        self.targets.proxy.reconcile(&localhost).await;
        self.commit(Document::Firewall, contents, was_reachable, parsed.warnings)
    }

    pub async fn load_routes(&self, contents: &str) -> Result<Vec<String>> {
        let parsed = parse_routes_config(contents)?;
        let mut warnings = parsed.warnings;
        let _guard = self.apply_lock.lock().await;
        let was_reachable = self.access.is_reachable();
        let RoutePolicy {
            routed_networks,
            routes,
        } = parsed.value;
        let routes = resolve_routes(&self.targets.networks, &routes, &mut warnings);

        let registry = &self.targets.registry;
        let old_ranges = registry.routed_ranges();
        let new_ranges = union_ranges(&routes);
        let tun = self.targets.os_routes_tun.as_deref();
        if let Some(tun) = tun {
            let added = difference(&new_ranges, &old_ranges);
            if !added.is_empty() {
                crate::tun::add_os_routes(tun, &added)?;
            }
        }
        registry.set_routes(routes);
        self.access.set_routed_networks(routed_networks);
        if let Some(tun) = tun {
            let removed = difference(&old_ranges, &new_ranges);
            if !removed.is_empty() {
                crate::tun::remove_os_routes(tun, &removed)?;
            }
        }
        self.commit(Document::Routes, contents, was_reachable, warnings)
    }

    /// Finishes a reload: stores and persists the source document and
    /// applies the effects that depend on the whole policy.
    fn commit(
        &self,
        document: Document,
        contents: &str,
        was_reachable: bool,
        mut warnings: Vec<String>,
    ) -> Result<Vec<String>> {
        let networks = &self.targets.networks;
        self.access.warn_unusable_networks(networks);
        let (empty, path) = match document {
            Document::Firewall => (EMPTY_FIREWALL, self.files.as_ref().map(|f| &f.firewall)),
            Document::Routes => (EMPTY_ROUTES, self.files.as_ref().map(|f| &f.routes)),
        };
        let text = persisted_text(contents, empty);
        if let Some(path) = path {
            crate::fsutil::write_private(path, &text)?;
        }
        {
            let mut documents = self.documents.write().expect("policy lock poisoned");
            match document {
                Document::Firewall => documents.firewall = text,
                Document::Routes => documents.routes = text,
            }
        }

        let reachable = self.access.is_reachable();
        self.targets.alpns.set_data_reachable(reachable);
        self.targets.relay_pool.set_reachable(reachable);
        if let Some(mdns) = &self.targets.mdns {
            mdns.set_respond(reachable);
        }
        networks.notify_network_change();
        if was_reachable != reachable {
            warnings.push(if reachable {
                "inbound reachability enabled".into()
            } else {
                "no exposed ports or routing role; node is outbound-only".into()
            });
        }
        Ok(warnings)
    }
}

/// Resolves route targets: EndpointIDs directly, DNS names through the
/// trusted networks. An unresolvable name only adds a warning.
pub(crate) fn resolve_routes(
    networks: &Networks,
    configs: &[RouteConfig],
    warnings: &mut Vec<String>,
) -> Vec<Route> {
    let mut routes = Vec::new();
    for cfg in configs {
        let router = match &cfg.router {
            RouteTarget::Endpoint(endpoint) => *endpoint,
            RouteTarget::Dns { name } => match networks.resolve_endpoint_by_name(name) {
                Some(endpoint) => endpoint,
                None => {
                    warnings.push(format!(
                        "route to {name} is unavailable: no trusted DNS AAAA EndpointID entry"
                    ));
                    continue;
                }
            },
        };
        info!(
            "Route: {} range(s) via router {}",
            cfg.ranges.len(),
            router.to_z32()
        );
        routes.push(Route {
            router,
            ranges: cfg.ranges.clone(),
        });
    }
    routes
}

fn persisted_text(contents: &str, empty: &str) -> String {
    if contents.trim().is_empty() {
        empty.to_string()
    } else {
        contents.to_string()
    }
}

fn union_ranges(routes: &[Route]) -> Vec<Ipv6Range> {
    let mut ranges = Vec::new();
    for range in routes.iter().flat_map(|route| &route.ranges) {
        if !ranges.contains(range) {
            ranges.push(*range);
        }
    }
    ranges
}

fn difference(ranges: &[Ipv6Range], minus: &[Ipv6Range]) -> Vec<Ipv6Range> {
    ranges
        .iter()
        .filter(|range| !minus.contains(range))
        .copied()
        .collect()
}

/// Loads both policy documents from the daemon state directory.
pub fn load_policy_files(
    config_dir: &Path,
) -> Result<(PolicyConfig, PolicyDocuments, Vec<String>)> {
    let files = PolicyFiles::in_state_dir(&crate::config::state_dir(config_dir));
    let firewall_doc = read_optional(&files.firewall)?.unwrap_or_default();
    let routes_doc = read_optional(&files.routes)?.unwrap_or_default();
    let firewall = parse_firewall_config(&firewall_doc)?;
    let routes = parse_routes_config(&routes_doc)?;
    let mut warnings = firewall.warnings;
    warnings.extend(routes.warnings);
    Ok((
        PolicyConfig {
            firewall: firewall.value,
            routing: routes.value,
        },
        PolicyDocuments {
            firewall: persisted_text(&firewall_doc, EMPTY_FIREWALL),
            routes: persisted_text(&routes_doc, EMPTY_ROUTES),
        },
        warnings,
    ))
}

/// Validates and logs parser warnings once at startup or on a load request.
pub fn log_warnings(warnings: &[String]) {
    for warning in warnings {
        warn!("{warning}");
    }
}
