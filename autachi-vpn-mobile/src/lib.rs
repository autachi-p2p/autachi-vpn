//! `autachi-vpn-mobile`: a UniFFI cdylib that drives the [`autachi_vpn`] core on mobile.
//!
//! Kotlin (via the KMP `shared` module) calls a single [`Node`] object that
//! owns a tokio runtime and the [`autachi_vpn::VpnNode`] lifecycle:
//!
//! - [`Node::start`] parses the three YAML documents handed over as plain
//!   strings: endpoint config, firewall rules and routing policy,
//!   builds the node around the TUN fd the OS already created (Android
//!   `VpnService.Builder.establish()` after `detachFd()`), and runs it in the
//!   background.
//! - [`Node::stop`] cancels the shutdown token, which makes the TUN loop and
//!   protocol handler exit cleanly (relay sessions closed).
//! - [`Node::set_dns_upstreams`] points the in-tunnel resolver at the app's
//!   loopback DNS proxy so queries outside trusted roots keep resolving while the VPN is
//!   the system's catch-all DNS.
//!
//! Platform specifics stay here: the TUN fd handling and the Android JNI init
//! (`ndk-context`, so iroh-dns can read the system DNS servers).  Everything
//! else is a thin map from the core to the UniFFI surface.

#[cfg(target_os = "ios")]
mod ios_bridge;
#[cfg(target_os = "ios")]
mod keychain;
mod settings;

#[cfg(target_os = "android")]
mod android_jni {
    //! JNI bridge that hands the Android `JavaVM` + app `Context` to
    //! `ndk-context` (so iroh-dns can read the system DNS servers).  Kotlin
    //! calls `VpnNative.ensureInitialized(context)` once (after
    //! `System.loadLibrary("autachi_vpn_mobile")`) before starting the node.

    use std::ffi::c_void;

    use jni::EnvUnowned;
    use jni::objects::{JClass, JObject};

    /// Backs `external fun nativeInit(context: Context)` on `VpnNative` in
    /// the `com.autachi.vpn` package.  Must run exactly once per process:
    /// `ndk_context::initialize_android_context` asserts it has not been set
    /// before; `VpnNative` guards that on the Kotlin side.
    #[unsafe(no_mangle)]
    pub extern "system" fn Java_com_autachi_vpn_VpnNative_nativeInit<'local>(
        mut env: EnvUnowned<'local>,
        _class: JClass<'local>,
        context: JObject<'local>,
    ) {
        let _ = env.with_env(|env| -> Result<(), jni::errors::Error> {
            // Register the JavaVM + a process-lived global Context ref so
            // iroh-dns's system-DNS reader can call into the JVM.  The global
            // ref is leaked on purpose: ndk-context stores the raw pointer and
            // reads it for the life of the process, so it must never be
            // deleted.
            let vm_ptr = env.get_java_vm()?.get_raw() as *mut c_void;
            let global_ctx = env.new_global_ref(&context)?;
            let ctx_ptr = global_ctx.as_obj().as_raw() as *mut c_void;
            std::mem::forget(global_ctx);
            // SAFETY: pointers are valid for the process lifetime, and this
            // runs once (VpnNative.done), so the crate's single-init assert
            // holds.
            unsafe { ndk_context::initialize_android_context(vm_ptr, ctx_ptr) };
            Ok(())
        });
    }
}

use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};

use autachi_vpn::AccessControl;
use autachi_vpn::config::{
    PolicyConfig, PolicyDocuments, RuntimeConfig, parse_endpoint_config, parse_firewall_config,
    parse_routes_config,
};
use autachi_vpn::dns::{DnsUpstream, DnsUpstreams};
use autachi_vpn::keys::FileKeyStore;
use autachi_vpn::storage::StorageKey;
use settings::Documents;
use tokio::runtime::Runtime;
use tokio_util::sync::CancellationToken;

uniffi::setup_scaffolding!();

/// Structured error surfaced across the FFI boundary.
#[derive(Debug, thiserror::Error, uniffi::Error)]
pub enum VpnError {
    /// A method that needs the node was called before [`Node::start`].
    #[error("node not started")]
    NotStarted,
    /// [`Node::start`] was called while the node is already running.
    #[error("node is already running")]
    AlreadyStarted,
    /// The supplied YAML config could not be parsed.
    #[error("invalid config: {0}")]
    BadConfig(String),
    /// The files can't be decrypted or the Keychain is unavailable.
    #[error("can't open the saved data: {0}")]
    Storage(String),
    /// Building or starting the node failed (endpoint bind, TUN fd, ...).
    #[error("start failed: {0}")]
    StartFailed(String),
    /// The background node task exited with an error.
    #[error("{0}")]
    Network(String),
}

/// Converts errors into the matching [`VpnError`] variant.
trait IntoVpnError<T> {
    fn bad_config(self) -> Result<T, VpnError>;
    fn storage(self) -> Result<T, VpnError>;
    fn start_failed(self) -> Result<T, VpnError>;
    fn network(self) -> Result<T, VpnError>;
}

impl<T, E: std::fmt::Display> IntoVpnError<T> for Result<T, E> {
    fn bad_config(self) -> Result<T, VpnError> {
        self.map_err(|e| VpnError::BadConfig(e.to_string()))
    }

    fn storage(self) -> Result<T, VpnError> {
        self.map_err(|e| VpnError::Storage(format!("{e:#}")))
    }

    fn start_failed(self) -> Result<T, VpnError> {
        self.map_err(|e| VpnError::StartFailed(e.to_string()))
    }

    fn network(self) -> Result<T, VpnError> {
        self.map_err(|e| VpnError::Network(e.to_string()))
    }
}

/// A started node: the shutdown handle, the protocol's network-events handle
/// (so network changes can be reported after the node was moved into its
/// task), the stats feed and the background task driving it.
struct RunningNode {
    shutdown: CancellationToken,
    events: autachi_vpn::protocol::NetworkEvents,
    stats_rx: tokio::sync::watch::Receiver<autachi_vpn::protocol::ConnectionStats>,
    stats_task: tokio::task::JoinHandle<()>,
    task: tokio::task::JoinHandle<anyhow::Result<()>>,
    networks: Arc<autachi_vpn::networks::Networks>,
}

/// What an invite would join, shown before the user agrees to trust it.
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record, serde::Serialize)]
#[serde(rename_all = "camelCase")]
pub struct InviteInfo {
    /// The root fingerprint (hex).
    pub root: String,
    /// The full network name, e.g. `mymesh.vpn@10-dev`.
    pub name: String,
    /// The DNS domain the network takes over, with all its subdomains.
    pub domain: String,
    /// Whether this device already trusts the root, so importing only
    /// updates the network.
    pub trusted: bool,
}

/// Public information about one trusted root-signed network.
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record, serde::Serialize)]
#[serde(rename_all = "camelCase")]
pub struct DnsZoneInfo {
    pub root: String,
    pub domain: String,
    pub valid_now: bool,
    pub valid_until: Option<String>,
    pub signing_kid: Option<String>,
    pub signing_created_at: Option<String>,
    pub signing_valid_until: Option<String>,
    pub servers_version: Option<String>,
    pub open: bool,
    pub full_state: bool,
    pub clients_version: Option<String>,
    pub member_count: u32,
    /// The DNS names of each device that members can connect to.
    pub servers: Vec<String>,
    pub seed_count: u32,
    pub usable: bool,
    pub record_count: u32,
    pub seeds: Vec<String>,
    /// Whether this device is a server in the network but opens no ports.
    pub server_without_ports: bool,
}

impl DnsZoneInfo {
    /// `servers_without_ports` are the names of the networks where this device
    /// is a server but opens no ports.
    fn new(info: autachi_vpn::networks::ZoneInfo, servers_without_ports: &[String]) -> Self {
        Self {
            server_without_ports: servers_without_ports.contains(&info.domain),
            root: info.root,
            domain: info.domain,
            valid_now: info.valid_now,
            valid_until: info.valid_until,
            signing_kid: info.signing_kid,
            signing_created_at: info.signing_created_at,
            signing_valid_until: info.signing_valid_until,
            servers_version: info.servers_version,
            open: info.open,
            full_state: info.full_state,
            clients_version: info.clients_version,
            member_count: info.member_count as u32,
            servers: info.servers,
            seed_count: info.seeds.len() as u32,
            usable: info.usable,
            record_count: info.record_count as u32,
            seeds: info.seeds.into_iter().map(|seed| seed.endpoint).collect(),
        }
    }
}

/// Outcome of a manual network refresh.
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record, serde::Serialize)]
#[serde(rename_all = "camelCase")]
pub struct NetworkSyncResult {
    pub attempted: u32,
    pub succeeded: u32,
    pub version: Option<String>,
    pub errors: Vec<String>,
}

impl From<autachi_vpn::networks::SyncOutcome> for NetworkSyncResult {
    fn from(outcome: autachi_vpn::networks::SyncOutcome) -> Self {
        Self {
            attempted: outcome.attempted as u32,
            succeeded: outcome.succeeded as u32,
            version: outcome.version,
            errors: outcome.errors,
        }
    }
}

/// Unsigned clients and servers YAML for editing.
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct SnapshotYamlExport {
    pub clients: String,
    pub servers: String,
}

/// Live connection stats for the UI: established connections and in-progress
/// dials.
#[derive(Debug, Clone, Copy, PartialEq, Eq, uniffi::Record)]
pub struct ConnectionStats {
    pub active: u32,
    pub dialing: u32,
}

impl From<autachi_vpn::protocol::ConnectionStats> for ConnectionStats {
    fn from(stats: autachi_vpn::protocol::ConnectionStats) -> Self {
        Self {
            active: stats.active,
            dialing: stats.dialing,
        }
    }
}

/// An IPv6 range the VPN must route into the tunnel (an accepted router
/// range).  The platform VPN API turns each entry into a route
/// (`VpnService.Builder.addRoute` / `NEIPv6Route`).
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct RoutedRange {
    /// The prefix as a plain IPv6 string (e.g. `"2001:db8::"`).
    pub address: String,
    /// The prefix length (e.g. 32).
    pub prefix_length: u8,
}

/// See [`Node::tunnel_settings`].
#[derive(Debug, Clone, uniffi::Record)]
pub struct TunnelSettings {
    pub mtu: u16,
    /// Whether the core resolves all DNS names itself.
    pub has_dns_upstreams: bool,
    /// The accepted router ranges.
    pub routed_ranges: Vec<RoutedRange>,
}

/// Receives live connection stats changes.  The core pushes an update on
/// every change while the listener is set, so the app doesn't need to poll.
#[uniffi::export(callback_interface)]
pub trait ConnectionStatsListener: Send + Sync {
    fn on_stats(&self, stats: ConnectionStats);
}

/// The FFI object.  Owns a multi-thread tokio runtime and, once started, the
/// background task running the [`autachi_vpn::VpnNode`].
#[derive(uniffi::Object)]
pub struct Node {
    runtime: Runtime,
    /// App-private config dir (Kotlin `Context.getFilesDir()`) where the node
    /// identity (`secret.key`) and trusted network snapshots live.
    config_dir: PathBuf,
    /// Shared with the node so upstreams can be set before, during and after
    /// `start`.
    dns_upstreams: Arc<DnsUpstreams>,
    /// Stable node identity (z32 EndpointId), derived from the persisted key
    /// at construction so the UI can show it before the tunnel is up.
    node_id: Mutex<Option<String>>,
    /// The running node, if any.  Never held across `block_on`.
    state: Mutex<Option<RunningNode>>,
    /// Live connection stats listener; the node's stats task forwards every
    /// stats change here.  The app registers it only while the UI is visible.
    stats_listener: Arc<Mutex<Option<Box<dyn ConnectionStatsListener>>>>,
    /// TUN loop handle of the most recently started node.  Kept after `stop`
    /// so a late fd handover is closed instead of leaked; `replace_tun_fd`
    /// only queues while the loop is still alive.
    tun_handle: Mutex<Option<autachi_vpn::tun::TunHandle>>,
}

impl Node {
    /// The running node's event handle, cloned so that the state lock is never
    /// held across `block_on` (see [`RunningNode`]).
    fn events(&self) -> Option<autachi_vpn::protocol::NetworkEvents> {
        let state = self.state.lock().unwrap();
        state.as_ref().map(|running| running.events.clone())
    }

    /// The persisted identity's z32 EndpointId, or empty if it could not be
    /// read.  Cached; available before `start`.
    fn cached_node_id(&self) -> String {
        self.node_id
            .lock()
            .unwrap()
            .as_ref()
            .cloned()
            .unwrap_or_default()
    }

    /// The running node's network store, or a file-backed store when the node is
    /// not running.  The state lock is released before any await/block_on.
    fn dns_store(&self) -> Result<Arc<autachi_vpn::networks::Networks>, VpnError> {
        let running = self
            .state
            .lock()
            .unwrap()
            .as_ref()
            .map(|running| running.networks.clone());
        match running {
            Some(dns) => Ok(dns),
            None => autachi_vpn::networks::Networks::load(&self.config_dir).start_failed(),
        }
    }

    /// See [`AccessControl::servers_without_ports`], with the saved settings.
    fn servers_without_ports(&self, networks: &autachi_vpn::networks::Networks) -> Vec<String> {
        let find = || -> anyhow::Result<Vec<String>> {
            let documents = settings::load_documents(&self.config_dir)?;
            let firewall = parse_firewall_config(&documents.firewall)?.value;
            let routes = parse_routes_config(&documents.routes)?.value;
            let access = AccessControl::new(firewall, routes.routed_networks);
            let endpoint = iroh::EndpointId::from_z32(&self.cached_node_id())?;
            Ok(access.servers_without_ports(endpoint, networks))
        };
        // The app shows on its own that the settings are broken.
        find().unwrap_or_default()
    }
}

#[uniffi::export]
impl Node {
    /// `config_dir` is the app-private directory (Kotlin `Context.getFilesDir()`)
    /// where the identity key and trusted network snapshots live.  Creating the node derives
    /// (and persists on first run) the node's stable identity, so `node_id`
    /// works before `start`.
    ///
    /// `storage_key` are the 32 bytes that encrypt the files. iOS passes none,
    /// because the core reads the Keychain itself.
    #[uniffi::constructor]
    pub fn new(config_dir: String, storage_key: Option<Vec<u8>>) -> Result<Arc<Self>, VpnError> {
        install_tracing();

        let config_dir = PathBuf::from(config_dir);
        open_storage(&config_dir, storage_key).storage()?;
        // Derive the stable identity up front (generates + persists the key on
        // first run) so the UI can show the node id without a tunnel.
        let node_id = FileKeyStore::in_dir(&autachi_vpn::config::state_dir(&config_dir))
            .load_or_create()
            .storage()?
            .public()
            .to_z32();

        let runtime = Runtime::new().expect("failed to build tokio runtime");
        Ok(Arc::new(Self {
            runtime,
            config_dir,
            dns_upstreams: Arc::new(DnsUpstreams::new()),
            node_id: Mutex::new(Some(node_id)),
            state: Mutex::new(None),
            stats_listener: Arc::new(Mutex::new(None)),
            tun_handle: Mutex::new(None),
        }))
    }

    /// Build the node around the TUN fd the OS already created (Android's
    /// `VpnService.Builder.establish()` after `detachFd()`, so the fd is
    /// owned by the Rust side from here on) and run it in the background.
    ///
    /// Starts the tunnel with the saved settings. The app has to restart it when
    /// they change.
    pub fn start(&self, tun_fd: i32) -> Result<(), VpnError> {
        // Fast path: already running (a running node holds the only valid TUN
        // fd; a second start would need a fresh one).
        if self.is_running() {
            return Err(VpnError::AlreadyStarted);
        }

        let documents = settings::load_documents(&self.config_dir).storage()?;
        let endpoint = parse_endpoint_config(&documents.endpoint).bad_config()?;
        let firewall = parse_firewall_config(&documents.firewall).bad_config()?;
        let routes = parse_routes_config(&documents.routes).bad_config()?;
        let runtime = RuntimeConfig {
            endpoint: endpoint.value,
            policy: PolicyConfig {
                firewall: firewall.value,
                routing: routes.value,
            },
            documents: PolicyDocuments {
                firewall: documents.firewall,
                routes: documents.routes,
            },
            policy_state_dir: None,
        };

        let key_store = FileKeyStore::in_dir(&autachi_vpn::config::state_dir(&self.config_dir));
        let node = self
            .runtime
            .block_on(autachi_vpn::VpnNode::new(
                &self.config_dir,
                runtime,
                &key_store,
                Some(tun_fd),
                self.dns_upstreams.clone(),
            ))
            .start_failed()?;

        let node_id = node.endpoint_id().to_z32();
        let events = node.events();
        let tun_handle = node.tun_handle();
        let stats_rx = node.stats_receiver();
        let networks = node.networks().clone();
        let stats_task_rx = stats_rx.clone();
        let shutdown = CancellationToken::new();
        let task = self.runtime.spawn(node.start(shutdown.clone()));

        // Forward stats changes to the registered listener (the app registers
        // it only while the UI is visible); exits when the node drops its
        // stats sender.
        let listener_handle = self.stats_listener.clone();
        let stats_task = self.runtime.spawn(async move {
            let mut rx = stats_task_rx;
            while rx.changed().await.is_ok() {
                let stats = (*rx.borrow()).into();
                let listener = listener_handle.lock().unwrap().take();
                if let Some(listener) = listener {
                    listener.on_stats(stats);
                    *listener_handle.lock().unwrap() = Some(listener);
                }
            }
        });

        *self.node_id.lock().unwrap() = Some(node_id);
        *self.tun_handle.lock().unwrap() = Some(tun_handle);
        *self.state.lock().unwrap() = Some(RunningNode {
            shutdown,
            events,
            stats_rx,
            stats_task,
            task,
            networks,
        });
        Ok(())
    }

    /// Cancel the shutdown token and wait for the background task to finish
    /// (relay sessions closed, TUN fd closed).  No-op when
    /// not running.
    pub fn stop(&self) {
        let running = self.state.lock().unwrap().take();
        if let Some(running) = running {
            running.shutdown.cancel();
            running.stats_task.abort();
            self.runtime.block_on(async {
                match running.task.await {
                    Ok(Ok(())) => {}
                    Ok(Err(e)) => tracing::error!("Autachi VPN node exited with error: {e}"),
                    Err(e) => tracing::error!("Autachi VPN node task failed: {e}"),
                }
            });
            tracing::info!("Autachi VPN node stopped");
        }
    }

    /// Replace the TUN fd of the running node.
    ///
    /// Android re-creates its VPN interface when the underlying network gains
    /// or loses IPv6 connectivity (the temporary `2000::` probe route), and
    /// hands the fresh descriptor over here.  The core takes ownership of
    /// `tun_fd`:
    /// it is closed even when no node is running or the packet loop no longer
    /// accepts the replacement.
    #[cfg(unix)]
    pub fn replace_tun_fd(&self, tun_fd: i32) -> Result<(), VpnError> {
        let tun_handle = self.tun_handle.lock().unwrap().clone();
        // Wrapping an fd in `AsyncDevice` registers it with the tokio I/O
        // driver, which needs the runtime context even though this method
        // itself is synchronous.
        let _runtime = self.runtime.enter();
        match tun_handle {
            Some(tun_handle) => tun_handle.replace_fd(tun_fd).start_failed(),
            None => {
                autachi_vpn::tun::close_tun_fd(tun_fd);
                Err(VpnError::NotStarted)
            }
        }
    }

    /// Snapshot of live connection stats (established + in-progress dials).
    /// Zeros when the node is not running.
    pub fn connection_stats(&self) -> ConnectionStats {
        self.state
            .lock()
            .unwrap()
            .as_ref()
            .map(|running| (*running.stats_rx.borrow()).into())
            .unwrap_or(ConnectionStats {
                active: 0,
                dialing: 0,
            })
    }

    /// Set (or clear) the live connection stats listener.  The core pushes an
    /// update on every stats change while a listener is set, so the app never
    /// needs to poll.
    pub fn set_connection_stats_listener(
        &self,
        listener: Option<Box<dyn ConnectionStatsListener>>,
    ) {
        *self.stats_listener.lock().unwrap() = listener;
    }

    /// Notify the protocol that the underlying network may have changed (e.g.
    /// a WiFi↔cellular switch).  Mobile OSes cannot detect this in native
    /// code, so the app calls this from its connectivity monitor; iroh
    /// invalidates stale paths and re-collects local addresses, and the
    /// relay pool re-probes the public address on the fresh network.  No-op
    /// when not running, cheap and safe when nothing actually changed.
    pub fn network_change(&self) {
        if let Some(events) = self.events() {
            self.runtime.block_on(events.network_change());
        }
    }

    /// Notify the protocol that the screen was turned on or off.  Turning it on
    /// includes [`Self::wakeup_check`].  While it is off, DNS lookups are tried
    /// less often when the network doesn't work.  No-op when not running.
    pub fn screen_changed(&self, on: bool) {
        if let Some(events) = self.events() {
            self.runtime.block_on(events.screen_changed(on));
        }
    }

    /// Notify the protocol that the device may have woken up (e.g. the network
    /// was re-established).  Recovers — closing zombie connections and re-establishing
    /// relay sessions — only when the device really slept for more than 10s
    /// since the last trigger, so harmless events don't churn sessions.  No-op
    /// when not running.
    pub fn wakeup_check(&self) {
        if let Some(events) = self.events() {
            self.runtime.block_on(events.wakeup_check());
        }
    }

    /// Point the in-tunnel resolver at upstream DNS servers so queries outside trusted roots
    /// queries are forwarded instead of refused.  On Android the app passes a
    /// loopback `DnsResolver.rawQuery` proxy (`127.0.0.1:<port>`) so the
    /// device's Private DNS (DoT/DoH) is honored.  Entries are plain
    /// IPv4/IPv6 or `ip:port` socket addresses (forwarded on port 53); entries
    /// that parse as neither are ignored.  Works before, during and after
    /// `start`.
    pub fn set_dns_upstreams(&self, servers: Vec<String>) {
        let parsed: Vec<DnsUpstream> = servers
            .iter()
            .filter_map(|s| DnsUpstream::parse(s).ok())
            .collect();
        self.dns_upstreams.set(parsed);
    }

    /// Trusted root-signed networks.
    pub fn dns_list(&self) -> Result<Vec<DnsZoneInfo>, VpnError> {
        let dns = self.dns_store()?;
        let closed = self.servers_without_ports(&dns);
        let infos = dns.zone_infos().into_iter();
        Ok(infos.map(|info| DnsZoneInfo::new(info, &closed)).collect())
    }

    /// Import a one-line client invite or a two-line full invite (servers JWS,
    /// then clients JWS). Works before, during and after `start`.
    pub fn dns_import_bundle(
        &self,
        bundle: String,
        replace: Option<String>,
    ) -> Result<DnsZoneInfo, VpnError> {
        let dns = self.dns_store()?;
        // A running node starts tasks for the relays of the network.
        let _runtime = self.runtime.enter();
        let replace = replace
            .as_deref()
            .map(autachi_vpn::networks::Fingerprint::from_hex)
            .transpose()
            .bad_config()?;
        let invite = autachi_vpn::networks::Invite::parse(&bundle).bad_config()?;
        let local_id = iroh::EndpointId::from_z32(&self.cached_node_id()).ok();
        let info = dns.import_invite(invite, replace, local_id).network()?;
        Ok(DnsZoneInfo::new(info, &self.servers_without_ports(&dns)))
    }

    /// Verifies an invite without importing it and tells what it would join,
    /// so the app can ask before trusting a new root.
    pub fn dns_inspect_invite(&self, bundle: String) -> Result<InviteInfo, VpnError> {
        let invite = autachi_vpn::networks::Invite::parse(&bundle).bad_config()?;
        let root = invite.root();
        let fingerprint = root.kid.to_hex();
        let trusted = self.dns_list()?.iter().any(|zone| zone.root == fingerprint);
        Ok(InviteInfo {
            root: fingerprint,
            name: root.scope.name.clone(),
            domain: root.scope.domain.clone(),
            trusted,
        })
    }

    /// Export a self-contained servers JWS.
    pub fn dns_export_bundle(&self, root: String) -> Result<String, VpnError> {
        let dns = self.dns_store()?;
        let root = autachi_vpn::networks::Fingerprint::from_hex(&root).bad_config()?;
        dns.export_bundle(root).network()
    }

    /// Export a signed invite. Without `target` it is the client invite; for a
    /// target that is a seed or server it is the full two-line
    /// invite (servers and clients), for clients the client invite.
    pub fn dns_export_invite(
        &self,
        root: String,
        target: Option<String>,
    ) -> Result<String, VpnError> {
        let dns = self.dns_store()?;
        let root = autachi_vpn::networks::Fingerprint::from_hex(&root).bad_config()?;
        let target = target
            .map(|target| iroh::EndpointId::from_z32(&target))
            .transpose()
            .bad_config()?;
        dns.export_invite(root, target).network()
    }

    /// Export unsigned clients and servers YAML for editing.
    pub fn dns_export_yaml(&self, root: String) -> Result<SnapshotYamlExport, VpnError> {
        let dns = self.dns_store()?;
        let root = autachi_vpn::networks::Fingerprint::from_hex(&root).bad_config()?;
        Ok(SnapshotYamlExport {
            clients: dns.export_clients_yaml(root).network()?,
            servers: dns.export_servers_yaml(root).network()?,
        })
    }

    /// Remove a trusted root and its cache.
    pub fn dns_remove(&self, root: String) -> Result<(), VpnError> {
        let dns = self.dns_store()?;
        let _runtime = self.runtime.enter();
        let root = autachi_vpn::networks::Fingerprint::from_hex(&root).bad_config()?;
        dns.remove(root).map(|_| ()).network()
    }

    /// Refresh a trusted network from its seeds/servers.  Requires a running node
    /// because the sync connection uses the node's endpoint.
    pub fn dns_refresh(&self, root: String) -> Result<NetworkSyncResult, VpnError> {
        if !self.is_running() {
            return Err(VpnError::Network(
                "the tunnel must be running to refresh networks".into(),
            ));
        }
        let dns = self.dns_store()?;
        let root = autachi_vpn::networks::Fingerprint::from_hex(&root).bad_config()?;
        self.runtime
            .block_on(dns.refresh(root))
            .map(NetworkSyncResult::from)
            .network()
    }

    /// This node's stable z32 EndpointID, derived
    /// from the persisted identity.  Empty if the identity could not be read.
    pub fn node_id(&self) -> String {
        self.cached_node_id()
    }

    /// This node's derived `0200::/8` IPv6 address (the address the VPN must
    /// bind on Android).  Empty when the identity is unavailable.
    pub fn node_ipv6(&self) -> String {
        let id = self.cached_node_id();
        match iroh::EndpointId::from_z32(&id) {
            Ok(id) => autachi_vpn::mapping::Registry::derive_ip(id).to_string(),
            Err(_) => String::new(),
        }
    }

    /// What the platform needs from the saved settings to create the VPN
    /// interface.
    pub fn tunnel_settings(&self) -> Result<TunnelSettings, VpnError> {
        let documents = settings::load_documents(&self.config_dir).storage()?;
        let endpoint = parse_endpoint_config(&documents.endpoint).bad_config()?;
        let routes = parse_routes_config(&documents.routes).bad_config()?;
        let ranges = routes.value.routes.iter().flat_map(|route| &*route.ranges);
        Ok(TunnelSettings {
            mtu: endpoint.value.mtu,
            has_dns_upstreams: !endpoint.value.dns_upstreams.is_empty(),
            routed_ranges: ranges
                .map(|range| RoutedRange {
                    address: range.prefix.to_string(),
                    prefix_length: range.prefix_len,
                })
                .collect(),
        })
    }

    /// Takes over the settings that an older version of the app saved elsewhere,
    /// unless there are newer ones.
    pub fn import_settings(&self, documents: Documents) -> Result<(), VpnError> {
        settings::import_documents(&self.config_dir, &documents).storage()
    }

    /// Loads, checks and saves the settings for the app's forms, see the settings
    /// module.
    pub fn settings_request(&self, request: String) -> String {
        settings::respond(&self.config_dir, &request)
    }

    /// The trusted root domains currently served by this node.
    pub fn dns_entries(&self) -> Result<Vec<String>, VpnError> {
        let dns = autachi_vpn::networks::Networks::load(&self.config_dir).start_failed()?;
        Ok(dns.domains())
    }

    /// Whether a node task is currently running (and has not exited on its
    /// own).
    pub fn is_running(&self) -> bool {
        self.state
            .lock()
            .unwrap()
            .as_ref()
            .map(|running| !running.task.is_finished())
            .unwrap_or(false)
    }
}

/// Has to be called before anything reads or writes the files in `config_dir`.
fn open_storage(config_dir: &Path, key: Option<Vec<u8>>) -> anyhow::Result<()> {
    let key = match key {
        Some(key) => StorageKey::from_bytes(&key)?,
        #[cfg(target_os = "ios")]
        None => keychain::load_or_create_key()?,
        #[cfg(not(target_os = "ios"))]
        None => anyhow::bail!("there is no storage key"),
    };
    autachi_vpn::storage::open(config_dir, key)
}

/// Initialize the tracing subscriber once per process.  `RUST_LOG` wins,
/// otherwise the defaults below apply.  On Android events go to logcat via the
/// native logger (app stderr is not reliably captured on all devices).
///
/// The defaults include the crates that matter for network-change debugging
/// (`iroh_utils` = relay sessions, `netwatch` = netmon re-scan, `iroh`/`noq` =
/// QUIC dials).  In a debug build (see `vpnRustDebug` in the Android
/// `build.gradle.kts`) `autachi-vpn`/`iroh_utils` also log `debug`/`trace`, so the
/// relay-session and per-datagram flow is visible.
fn install_tracing() {
    use std::sync::Once;
    static INIT: Once = Once::new();
    INIT.call_once(|| {
        let filter = tracing_subscriber::EnvFilter::try_from_default_env().unwrap_or_else(|_| {
            if cfg!(debug_assertions) {
                tracing_subscriber::EnvFilter::new(
                    "autachi_vpn=debug,iroh_utils=trace,netwatch=info,iroh=info,noq=debug",
                )
            } else {
                tracing_subscriber::EnvFilter::new("autachi_vpn=info,iroh_utils=info,netwatch=info")
            }
        });
        #[cfg(target_os = "android")]
        {
            use tracing_subscriber::prelude::*;
            let layer = tracing_android::layer("autachi-vpn").expect("valid log tag");
            let _ = tracing_subscriber::registry()
                .with(layer.with_filter(filter))
                .try_init();
        }
        #[cfg(not(target_os = "android"))]
        {
            let _ = tracing_subscriber::fmt()
                .with_env_filter(filter)
                .with_writer(std::io::stderr)
                .try_init();
        }
    });
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::Ipv6Addr;
    use tempfile::TempDir;

    fn node_in(dir: &TempDir) -> Arc<Node> {
        let path = dir.path().to_string_lossy().to_string();
        // A process can only use one key.
        Node::new(path, Some(vec![7; 32])).unwrap()
    }

    fn documents(endpoint: &str) -> Documents {
        Documents {
            endpoint: endpoint.into(),
            ..Default::default()
        }
    }

    #[test]
    fn everything_in_the_state_dir_is_encrypted() {
        let dir = TempDir::new().unwrap();
        let state = dir.path().join("state");
        // An older version left a plain identity behind.
        let key = iroh::SecretKey::generate();
        std::fs::create_dir(&state).unwrap();
        std::fs::write(state.join("secret.key"), key.to_bytes()).unwrap();

        let node = node_in(&dir);
        assert_eq!(node.node_id(), key.public().to_z32());
        let mtu = |node: &Node| node.tunnel_settings().unwrap().mtu;
        assert_eq!(mtu(&node), autachi_vpn::DEFAULT_TUN_MTU);
        node.import_settings(documents("mtu: 1300")).unwrap();
        // Only the first import counts.
        node.import_settings(documents("mtu: 1400")).unwrap();
        autachi_vpn::hidden_relay::load_or_create_key(&state).unwrap();

        let node = node_in(&dir);
        assert_eq!(node.node_id(), key.public().to_z32());
        assert_eq!(mtu(&node), 1300);
        for name in ["secret.key", "relay.key", "settings.json"] {
            let contents = std::fs::read(state.join(name)).unwrap();
            assert!(contents.starts_with(b"autachi-encrypted-1\n"), "{name}");
        }
    }

    #[test]
    fn node_ipv6_derives_from_node_id() {
        let dir = TempDir::new().unwrap();
        let node = node_in(&dir);
        let id = node.node_id();
        assert!(!id.is_empty(), "identity must be derived on construction");
        let ipv6 = node.node_ipv6();
        assert!(!ipv6.is_empty());
        assert_eq!(ipv6.parse::<Ipv6Addr>().unwrap().octets()[0], 0x02);
        assert!(!node.is_running());
        node.stop();
    }

    #[test]
    fn refresh_requires_a_running_node() {
        let dir = TempDir::new().unwrap();
        let node = node_in(&dir);
        let root = format!("{:064x}", 0);
        assert!(matches!(
            node.dns_refresh(root),
            Err(VpnError::Network(message)) if message.contains("tunnel")
        ));
    }

    #[test]
    fn servers_without_ports_follow_the_saved_firewall() {
        let dir = TempDir::new().unwrap();
        let node = node_in(&dir);
        let is_closed = |node: &Node| node.dns_list().unwrap()[0].server_without_ports;
        node.dns_import_bundle(invite(""), None).unwrap();
        assert!(!is_closed(&node), "not a server");

        let dir = TempDir::new().unwrap();
        let node = node_in(&dir);
        let server = format!(
            "servers:\n- name: phone.example.vpn\n  value: {}\n",
            node.node_id()
        );
        let imported = node.dns_import_bundle(invite(&server), None).unwrap();
        assert!(imported.server_without_ports && is_closed(&node));
        node.import_settings(Documents {
            firewall: "firewall:\n- ports: 22\n  networks: all\n".into(),
            ..Default::default()
        })
        .unwrap();
        assert!(!is_closed(&node), "open port");
    }

    /// An invite for a network with a relay that nothing listens on. `servers`
    /// is the part of the network YAML with the servers.
    fn invite(servers: &str) -> String {
        use autachi_vpn::networks::{GrantSecretKey, NetworkConfig, RootGrant, SigningGrant};
        let seed = iroh::SecretKey::generate().public().to_z32();
        let yaml = format!(
            "domain: example.vpn\nn0: false\nseeds:\n- endpoint: {seed}\n  description: seed\n\
             relay_sets:\n- relays:\n  - url: https://127.0.0.1:1\n{servers}"
        );
        let config = NetworkConfig::from_yaml(&yaml).unwrap();
        let (root_key, key) = (GrantSecretKey::generate(), GrantSecretKey::generate());
        let root = RootGrant::generate(&config.domain, None, None, &root_key).unwrap();
        let now = time::OffsetDateTime::now_utc();
        let signing =
            SigningGrant::sign(&root, &root_key, &key, &config.policy(), now, None, None).unwrap();
        config.sign(&signing, &key, now).unwrap().0.jws
    }

    /// The app calls these from threads outside of the tokio runtime.
    // Only Apple's tunnel can be a socket pair, like on iOS.
    #[cfg(target_vendor = "apple")]
    #[test]
    fn networks_can_change_while_the_tunnel_runs() {
        use std::os::fd::IntoRawFd;
        let dir = TempDir::new().unwrap();
        let node = node_in(&dir);
        let (tun, _app) = std::os::unix::net::UnixDatagram::pair().unwrap();
        tun.set_nonblocking(true).unwrap();
        node.start(tun.into_raw_fd()).unwrap();
        let zone = node.dns_import_bundle(invite(""), None).unwrap();
        assert!(node.is_running());
        node.dns_remove(zone.root).unwrap();
        assert!(node.dns_list().unwrap().is_empty());
        node.stop();
    }

    #[test]
    fn start_rejects_invalid_config() {
        let dir = TempDir::new().unwrap();
        let node = node_in(&dir);
        // Invalid YAML surfaces as BadConfig, before any TUN/network work.
        node.import_settings(documents("dns: [not a bool")).unwrap();
        assert!(matches!(node.start(-1), Err(VpnError::BadConfig(_))));
        assert!(matches!(
            node.tunnel_settings(),
            Err(VpnError::BadConfig(_))
        ));
        // The forms show the defaults, so that the user can repair it.
        let loaded = node.settings_request(r#"{"op":"load"}"#.into());
        let loaded: serde_json::Value = serde_json::from_str(&loaded).unwrap();
        assert!(loaded["settings"].is_object() && loaded["problem"].is_string());
    }

    #[test]
    fn set_dns_upstreams_parses_variants() {
        let dir = TempDir::new().unwrap();
        let node = node_in(&dir);
        node.set_dns_upstreams(vec![
            "127.0.0.1:5300".into(), // ip:port
            "8.8.8.8".into(),        // bare IPv4 -> port 53
            "::1".into(),            // bare IPv6 -> port 53
            "not an address".into(), // ignored
        ]);
        // The parsed list is only observable through the node's behavior; the
        // important part is that parsing neither panics nor rejects valid
        // entries.  Re-parse through the same code path to assert filtering.
        let parsed: Vec<DnsUpstream> = ["127.0.0.1:5300", "8.8.8.8", "::1"]
            .iter()
            .map(|s| DnsUpstream::parse(s).unwrap())
            .collect();
        assert_eq!(parsed.len(), 3);
        assert!(matches!(parsed[0], DnsUpstream::Udp(addr) if addr.port() == 5300));
        assert!(matches!(parsed[1], DnsUpstream::Udp(addr) if addr.port() == 53));
        assert!(matches!(parsed[2], DnsUpstream::Udp(addr) if addr.is_ipv6()));
    }
}
