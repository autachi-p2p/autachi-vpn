//! DNS forwarding and trusted-network DNS handling.
//!
//! Queries inside trusted root domains are answered from signed snapshots;
//! everything else is forwarded to the configured upstreams when Autachi VPN is the
//! system's DNS proxy. The resolver is reached exclusively through the TUN
//! packet path: the system resolver and tools query the virtual address
//! [`MAGIC_DNS_IPV6`], the packet is routed into the TUN, and
//! [`handle_dns_payload_with_custom`] answers it in-process. No host-level DNS
//! socket is bound.

use crate::log_rate::RateLimit;
use crate::mapping::Registry;
use crate::networks::{CustomAnswer, Networks};
use anyhow::{Context, Result};
use hickory_proto::op::{Message, OpCode, ResponseCode};
use hickory_proto::rr::{LowerName, RData, RecordType};
use hickory_proto::serialize::binary::{BinEncodable, BinEncoder};
use n0_future::boxed::BoxFuture;
use n0_future::{FutureExt, FuturesUnordered, StreamExt};
use std::collections::{HashMap, HashSet};
use std::fmt;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, OnceLock, RwLock};
use std::time::{Duration, SystemTime};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::UdpSocket;
use tokio::sync::{Notify, OnceCell, Semaphore, watch};
use tokio::time::{Instant, timeout};
use tracing::{debug, warn};

/// The virtual IPv6 address Autachi VPN's DNS server answers on.
///
/// System resolvers (macOS SCDynamicStore, Linux per-link DNS, Windows NRPT)
/// always query port 53, and port 53 on a shared host address may already be
/// owned by another DNS server. Instead of binding `:53` on the host, DNS
/// queries to this address are routed into the TUN (it lives in Autachi VPN's own
/// `0200::/8`) and answered in the packet path — no host-level `:53` socket is
/// needed.
pub const MAGIC_DNS_IPV6: Ipv6Addr = Ipv6Addr::new(0x0200, 0, 0, 0, 0, 0, 0, 0x53);

/// Upstream DNS servers for queries outside trusted roots.
///
/// Desktop DNS configuration only routes trusted roots to the virtual
/// resolver, so everything else never reaches Autachi VPN.  On Android the VPN
/// captures *every* system query (the resolver is set via
/// `VpnService.Builder.addDnsServer`), so Autachi VPN must forward the queries it
/// cannot answer or internet browsing breaks while the VPN is up.  The app
/// points this at a loopback `DnsResolver.rawQuery` proxy so the device's
/// Private DNS (DoT/DoH) is honored.
///
/// The config option `dns_upstreams` replaces that mechanism: it lists DoH /
/// DoT servers which Autachi VPN queries directly (no app-side proxy).
///
/// Failover, connection reuse and the behavior during outages are described
/// in doc/dns-setup.md ("Failover").
pub struct DnsUpstreams {
    state: RwLock<UpstreamState>,
    /// Bumped by [`Self::reset_transport`]. Results of exchanges that started
    /// on the previous network are ignored, and held queries restart.
    generation: watch::Sender<u64>,
    timing: Timing,
    /// DoH clients by origin, built on first use. One client per server, so
    /// dropping a dead connection leaves the other servers' connections alone.
    doh: Mutex<HashMap<String, Arc<DohServer>>>,
    /// DoT connections by host and port.
    dot: Mutex<HashMap<(String, u16), Arc<DotServer>>>,
    /// TLS configuration for DoT/DoH forwarding, built lazily on first use.
    tls: OnceLock<Arc<tokio_rustls::rustls::ClientConfig>>,
    /// TTL-based cache of forwarded answers (bounded by [`MAX_CACHE_BYTES`]).
    cache: Mutex<DnsCache>,
    /// Lookups being forwarded right now; identical queries share one.
    in_flight: Mutex<HashMap<CacheKey, watch::Receiver<Option<LookupResult>>>>,
    /// Held by the only lookup that may ask the upstreams during a long outage.
    outage_attempt: tokio::sync::Mutex<()>,
    /// Whether nobody is using the device (the phone's screen is off).
    in_background: AtomicBool,
    /// The base resolver used to resolve the configured upstreams' hostnames,
    /// replacing the system resolver.  Set once at startup.
    base: OnceLock<Arc<BaseResolver>>,
    /// When the transport was last used (an uncached upstream query started),
    /// driving the idle disconnect.
    last_used: Mutex<SystemTime>,
    /// Wakes the idle-disconnect task when the transport is used again after
    /// an idle period, so it only runs while connections exist.
    idle_notify: Notify,
    /// Spawn guard for the idle-disconnect task (spawned lazily on first use,
    /// so `new()` stays runtime-free).
    idle_task: OnceLock<()>,
}

/// The answer of a finished lookup, `None` when no upstream was reachable.
type LookupResult = Option<Arc<Vec<u8>>>;

/// When to move on to the next upstream.
#[derive(Clone, Copy)]
struct Timing {
    /// How long a lookup waits for an upstream before also asking the next.
    hedge_delay: Duration,
    /// How long an upstream is avoided after its first failure.
    negative_window: Duration,
    /// After this long a lookup asks no further upstreams.
    ask_limit: Duration,
}

impl Default for Timing {
    fn default() -> Self {
        Self {
            hedge_delay: HEDGE_DELAY,
            negative_window: NEGATIVE_CACHE_WINDOW,
            ask_limit: Duration::MAX,
        }
    }
}

/// The configured upstreams plus their health.
#[derive(Default)]
struct UpstreamState {
    upstreams: Vec<DnsUpstream>,
    /// The health of each upstream, by index.
    health: Vec<Health>,
    /// Whether a background re-test of negative entries is running.
    probe_in_flight: bool,
    /// Set while no upstream is reachable.
    outage: Option<Outage>,
}

/// A time during which no upstream has been reachable.
struct Outage {
    since: SystemTime,
    /// The names that couldn't be looked up, up to [`OUTAGE_NAMES`].
    names: HashSet<String>,
    /// Lookups that were tried since the outage is a long one.
    attempts: u32,
    last_attempt: SystemTime,
}

impl Outage {
    /// Whether lookups are limited. A few different names must have failed, as
    /// a single one may only have an unreachable name server.
    fn is_long(&self) -> bool {
        elapsed(self.since) >= OUTAGE_HOLD && self.names.len() >= OUTAGE_NAMES
    }

    fn attempt_due(&self, in_background: bool) -> bool {
        let pause = if in_background {
            backoff(NEGATIVE_CACHE_WINDOW, self.attempts)
        } else {
            OUTAGE_RETRY
        };
        self.attempts == 0 || elapsed(self.last_attempt) >= pause
    }
}

/// The wall-clock time since `time`, zero if the clock was set back.
fn elapsed(time: SystemTime) -> Duration {
    time.elapsed().unwrap_or_default()
}

/// `window`, doubled with each failure after the first.
fn backoff(window: Duration, failures: u32) -> Duration {
    window * (1 << failures.saturating_sub(1).min(MAX_WINDOW_DOUBLINGS))
}

#[derive(Default, Clone)]
struct Health {
    /// When the upstream last failed (`None` = working).
    negative_since: Option<SystemTime>,
    /// Consecutive failures; each one doubles the time until the re-test.
    failures: u32,
    /// Why it last failed, for the log.
    last_error: String,
}

impl Health {
    fn retest_due(&self, window: Duration) -> bool {
        self.negative_since
            .is_some_and(|since| elapsed(since) >= backoff(window, self.failures))
    }
}

/// The upstreams one lookup uses.
struct LookupPlan {
    generation: u64,
    /// Working upstreams in configured order, then the negative ones as a
    /// last resort.
    order: Vec<DnsUpstream>,
    /// Negative upstreams to re-test in the background. Non-empty only for
    /// the lookup that claimed the probe slot.
    probes: Vec<DnsUpstream>,
}

/// The connection to one DoH server.
struct DohServer {
    client: reqwest::Client,
    /// Set once a request succeeded. Until then only one request runs, so a
    /// burst of queries opens a single connection instead of one each.
    connected: OnceCell<()>,
}

type DotStream = tokio_rustls::client::TlsStream<tokio::net::TcpStream>;

/// The connections to one DoT server.
struct DotServer {
    /// Kept for reuse. A stream is taken out for the duration of an exchange.
    idle: Mutex<Vec<DotStream>>,
    /// Limits parallel connections, as each one serves one query at a time.
    permits: Semaphore,
}

/// A reqwest DNS resolver for DoH requests.
///
/// Resolves the DoH server's hostname through the base resolver — the
/// configured IP-only DoH/DoT/UDP servers, never the system resolver — so a
/// catch-all desktop DNS cannot route the lookup back through the tunnel into
/// the magic resolver.  IP literals pass through unchanged.
#[derive(Clone)]
struct BaseDnsResolver {
    base: Option<Arc<BaseResolver>>,
}

impl reqwest::dns::Resolve for BaseDnsResolver {
    fn resolve(&self, name: reqwest::dns::Name) -> reqwest::dns::Resolving {
        let base = self.base.clone();
        let host = name.as_str().to_string();
        Box::pin(async move {
            let ips = resolve_upstream_host(base.as_deref(), &host).await?;
            let addrs: reqwest::dns::Addrs =
                Box::new(ips.into_iter().map(|ip| SocketAddr::new(ip, 0)));
            Ok(addrs)
        })
    }
}

/// Resolves an upstream hostname via the base resolver, never the system
/// resolver.  IP literals are returned as they are.
async fn resolve_upstream_host(
    base: Option<&BaseResolver>,
    host: &str,
) -> std::io::Result<Vec<IpAddr>> {
    if let Ok(ip) = host.parse() {
        return Ok(vec![ip]);
    }
    let ips = match base {
        Some(base) => base.resolve_host(host).await,
        None => Vec::new(),
    };
    if ips.is_empty() {
        return Err(std::io::Error::other(format!(
            "base resolver could not resolve {host}"
        )));
    }
    Ok(ips)
}

impl Default for DnsUpstreams {
    fn default() -> Self {
        Self::with_timing(Timing::default())
    }
}

impl DnsUpstreams {
    pub fn new() -> Self {
        Self::default()
    }

    fn with_timing(timing: Timing) -> Self {
        Self {
            state: RwLock::default(),
            generation: watch::Sender::new(0),
            timing,
            doh: Mutex::default(),
            dot: Mutex::default(),
            tls: OnceLock::new(),
            cache: Mutex::default(),
            in_flight: Mutex::default(),
            outage_attempt: tokio::sync::Mutex::default(),
            in_background: AtomicBool::new(false),
            base: OnceLock::new(),
            last_used: Mutex::new(SystemTime::now()),
            idle_notify: Notify::new(),
            idle_task: OnceLock::new(),
        }
    }

    /// Replace the upstream set and reset all health state.  Entries are tried
    /// in order on failure.
    pub fn set(&self, servers: Vec<DnsUpstream>) {
        let n = servers.len();
        *self.state.write().expect("dns upstreams lock poisoned") = UpstreamState {
            upstreams: servers,
            health: vec![Health::default(); n],
            ..Default::default()
        };
    }

    /// A snapshot of the configured upstreams.
    pub fn list(&self) -> Vec<DnsUpstream> {
        self.state
            .read()
            .expect("dns upstreams lock poisoned")
            .upstreams
            .clone()
    }

    /// Whether any upstream is configured.
    pub fn is_empty(&self) -> bool {
        self.state
            .read()
            .expect("dns upstreams lock poisoned")
            .upstreams
            .is_empty()
    }

    /// Picks the upstreams for one lookup and claims the re-test of negative
    /// entries that are due. Without a working upstream no re-test is needed:
    /// the lookup itself tries every entry.
    fn plan_lookup(&self) -> LookupPlan {
        let mut state = self.state.write().expect("dns upstreams lock poisoned");
        let select = |keep: &dyn Fn(&Health) -> bool| -> Vec<DnsUpstream> {
            let entries = state.upstreams.iter().zip(&state.health);
            entries
                .filter(|(_, health)| keep(health))
                .map(|(upstream, _)| upstream.clone())
                .collect()
        };
        let mut order = select(&|health| health.negative_since.is_none());
        let probes = if order.is_empty() || state.probe_in_flight {
            Vec::new()
        } else {
            select(&|health| health.retest_due(self.timing.negative_window))
        };
        order.extend(select(&|health| health.negative_since.is_some()));
        state.probe_in_flight |= !probes.is_empty();
        LookupPlan {
            generation: *self.generation.borrow(),
            order,
            probes,
        }
    }

    /// Updates an upstream's health after an exchange. Ignored when the
    /// network changed since the lookup started at `generation`.
    fn record(&self, generation: u64, upstream: &DnsUpstream, result: &ForwardResult) {
        let mut state = self.state.write().expect("dns upstreams lock poisoned");
        if *self.generation.borrow() != generation {
            return;
        }
        let Some(idx) = state.upstreams.iter().position(|u| u == upstream) else {
            return;
        };
        if !matches!(result, ForwardResult::Unreachable(_)) {
            state.outage = None;
        }
        let health = &mut state.health[idx];
        match result {
            ForwardResult::Answer(_) => *health = Health::default(),
            // The error may be specific to this query, so a working server
            // stays working. A negative one waits for another window.
            ForwardResult::Error(_) => {
                if health.negative_since.is_some() {
                    health.negative_since = Some(SystemTime::now());
                }
            }
            ForwardResult::Rejected(reason) | ForwardResult::Unreachable(reason) => {
                // A burst of failing queries counts as one failure.
                if health.negative_since.is_none() || health.retest_due(self.timing.negative_window)
                {
                    health.negative_since = Some(SystemTime::now());
                    health.failures = health.failures.saturating_add(1);
                }
                health.last_error.clone_from(reason);
                drop(state);
                // The connection to a server that rejects queries works.
                if matches!(result, ForwardResult::Unreachable(_)) {
                    self.disconnect(upstream);
                }
            }
        }
    }

    /// Drops the connections to a failing server, which may be dead without
    /// the OS having noticed, and has its address looked up again.
    fn disconnect(&self, upstream: &DnsUpstream) {
        match upstream {
            DnsUpstream::Udp(_) => {}
            DnsUpstream::DoT { hostname, port } => {
                let mut dot = self.dot.lock().expect("dot lock poisoned");
                dot.remove(&(hostname.clone(), *port));
            }
            DnsUpstream::DoH(url) => {
                let mut doh = self.doh.lock().expect("doh lock poisoned");
                doh.remove(&url.origin().ascii_serialization());
            }
        }
        if let (Some(host), Some(base)) = (upstream.hostname(), self.base.get()) {
            base.expire_host(host);
        }
    }

    /// Releases the re-test slot, unless a network change already did.
    fn release_probe(&self, generation: u64) {
        let mut state = self.state.write().expect("dns upstreams lock poisoned");
        if *self.generation.borrow() == generation {
            state.probe_in_flight = false;
        }
    }

    /// Notes that no upstream was reachable to look up `name`. Ignored when
    /// the network changed since the lookup started at `generation`.
    fn record_outage(&self, generation: u64, name: String) {
        let mut state = self.state.write().expect("dns upstreams lock poisoned");
        if *self.generation.borrow() != generation {
            return;
        }
        let outage = state.outage.get_or_insert_with(|| Outage {
            since: SystemTime::now(),
            names: HashSet::new(),
            attempts: 0,
            last_attempt: SystemTime::now(),
        });
        if outage.names.len() < OUTAGE_NAMES {
            outage.names.insert(name);
        }
    }

    /// Whether a query that reached no upstream should be held and retried:
    /// only at the start of an outage, so a device that stays offline is not
    /// kept awake.
    fn hold_during_outage(&self) -> bool {
        let state = self.state.read().expect("dns upstreams lock poisoned");
        let outage = state.outage.as_ref();
        outage.is_none_or(|outage| elapsed(outage.since) < OUTAGE_HOLD)
    }

    fn in_long_outage(&self) -> bool {
        let state = self.state.read().expect("dns upstreams lock poisoned");
        state.outage.as_ref().is_some_and(Outage::is_long)
    }

    /// Whether another lookup may be tried now in a long outage. If so, the
    /// pause until the next one starts.
    fn claim_outage_attempt(&self) -> bool {
        let in_background = self.in_background.load(Ordering::Relaxed);
        let mut state = self.state.write().expect("dns upstreams lock poisoned");
        let Some(outage) = &mut state.outage else {
            return true;
        };
        let due = outage.attempt_due(in_background);
        if due {
            outage.attempts = outage.attempts.saturating_add(1);
            outage.last_attempt = SystemTime::now();
        }
        due
    }

    /// Sets whether nobody is using the device (the phone's screen is off).
    /// Lookups are then tried less often during an outage. Once the device is
    /// used again, an ongoing outage counts as a new one, so the next queries
    /// are tried at once.
    pub fn set_in_background(&self, in_background: bool) {
        self.in_background.store(in_background, Ordering::Relaxed);
        if !in_background {
            let mut state = self.state.write().expect("dns upstreams lock poisoned");
            state.outage = None;
        }
        if let Some(base) = self.base.get() {
            base.upstreams.set_in_background(in_background);
        }
    }

    /// Why each negative upstream last failed, for the log.
    fn failure_summary(&self) -> String {
        let state = self.state.read().expect("dns upstreams lock poisoned");
        let entries = state.upstreams.iter().zip(&state.health);
        entries
            .filter(|(_, health)| health.negative_since.is_some())
            .map(|(upstream, health)| format!("{upstream}: {}", health.last_error))
            .collect::<Vec<_>>()
            .join("; ")
    }

    /// The connection to the DoH server at `url`, created on first use.
    fn doh_server(&self, url: &url::Url) -> Arc<DohServer> {
        let mut doh = self.doh.lock().expect("doh lock poisoned");
        let server = doh
            .entry(url.origin().ascii_serialization())
            .or_insert_with(|| {
                let mut tls = (*self.tls_config()).clone();
                // Preconfigured TLS does not add ALPN itself; without h2 some
                // DoH servers (e.g. Quad9) reject the HTTP/1.1 request with
                // 505.
                tls.alpn_protocols = vec![b"h2".to_vec(), b"http/1.1".to_vec()];
                let client = reqwest::Client::builder()
                    .tls_backend_preconfigured(tls)
                    .dns_resolver(BaseDnsResolver {
                        base: self.base.get().cloned(),
                    })
                    // Idle pooled connections are closed after
                    // DNS_IDLE_TIMEOUT and HTTP/2 never pings idle
                    // connections, so no keepalive traffic keeps the radio
                    // busy in the background.
                    .pool_idle_timeout(DNS_IDLE_TIMEOUT)
                    .http2_keep_alive_while_idle(false)
                    .build()
                    .expect("failed to build DoH HTTP client");
                Arc::new(DohServer {
                    client,
                    connected: OnceCell::new(),
                })
            });
        server.clone()
    }

    /// The connections to the DoT server at `hostname:port`.
    fn dot_server(&self, hostname: &str, port: u16) -> Arc<DotServer> {
        let mut dot = self.dot.lock().expect("dot lock poisoned");
        let server = dot.entry((hostname.to_string(), port)).or_insert_with(|| {
            Arc::new(DotServer {
                idle: Mutex::default(),
                permits: Semaphore::new(MAX_DOT_CONNECTIONS),
            })
        });
        server.clone()
    }

    /// Drops all connections and health state, and restarts held queries.
    ///
    /// Called on a network change (see
    /// [`crate::protocol::NetworkEvents::network_change`]): connections that
    /// survived a network switch are zombies, and failures on the old network
    /// say nothing about the new one.  The base resolver is reset the same
    /// way, but keeps the resolved upstream addresses.
    pub fn reset_transport(&self) {
        self.reset(false);
    }

    /// Like [`Self::reset_transport`], after a standby.  An outage goes on if
    /// the device only woke up in the background: a phone without reception
    /// does that all the time.
    pub fn reset_after_standby(&self) {
        self.reset(self.in_background.load(Ordering::Relaxed));
    }

    fn reset(&self, keep_outage: bool) {
        if let Some(base) = self.base.get() {
            base.upstreams.reset(keep_outage);
        }
        let mut state = self.state.write().expect("dns upstreams lock poisoned");
        state.health.fill(Health::default());
        state.probe_in_flight = false;
        if !keep_outage {
            state.outage = None;
        }
        self.idle_disconnect();
        self.in_flight
            .lock()
            .expect("dns in-flight lock poisoned")
            .clear();
        // Last, so restarted queries see the new state.
        self.generation.send_modify(|generation| *generation += 1);
    }

    /// Records transport use and wakes the idle-disconnect task.  Called for
    /// every uncached upstream query, so the transport is only considered
    /// idle once no query has touched it for [`DNS_IDLE_TIMEOUT`].
    fn touch_used(&self) {
        *self.last_used.lock().expect("dns last-used lock poisoned") = SystemTime::now();
        self.idle_notify.notify_one();
    }

    /// Spawns the idle-disconnect task once, on the first transport use.
    ///
    /// The task only runs while connections exist: after the first use it
    /// sleeps exactly until the transport has been idle for
    /// [`DNS_IDLE_TIMEOUT`], disconnects, then waits for the next use — an
    /// idle VPN has no periodic timer at all.
    fn ensure_idle_task(self: &Arc<Self>) {
        self.idle_task.get_or_init(|| {
            let this = Arc::clone(self);
            tokio::spawn(async move { this.idle_disconnect_loop().await });
        });
    }

    async fn idle_disconnect_loop(self: Arc<Self>) {
        loop {
            // Wait for a transport use (connections may now exist).
            self.idle_notify.notified().await;
            loop {
                // Sleep exactly until the transport has been idle for
                // DNS_IDLE_TIMEOUT, re-arming from last_used on every wake
                // (a query that raced the sleep moves the deadline).
                let sleep_for = {
                    let elapsed = self
                        .last_used
                        .lock()
                        .expect("dns last-used lock poisoned")
                        .elapsed()
                        .unwrap_or_default();
                    DNS_IDLE_TIMEOUT.saturating_sub(elapsed)
                };
                if sleep_for.is_zero() {
                    debug!("DNS transport idle, disconnecting");
                    self.idle_disconnect();
                    break;
                }
                tokio::time::sleep(sleep_for).await;
            }
        }
    }

    /// Drops all DoH and DoT connections.  Health state is preserved, so a
    /// healthy upstream stays healthy across idle disconnects.
    fn idle_disconnect(&self) {
        self.doh.lock().expect("doh lock poisoned").clear();
        self.dot.lock().expect("dot lock poisoned").clear();
    }

    /// The shared TLS configuration for DoH/DoT (created on first use).
    fn tls_config(&self) -> Arc<tokio_rustls::rustls::ClientConfig> {
        self.tls
            .get_or_init(|| {
                // iroh's default TLS config verifies against the compiled-in
                // Mozilla roots — the same roots DoH/DoT resolvers are
                // certified against.
                Arc::new(
                    iroh::tls::CaTlsConfig::default()
                        .client_config(iroh::tls::default_provider())
                        .expect("iroh's default TLS configuration is valid"),
                )
            })
            .clone()
    }

    /// Installs the base resolver used to resolve the configured upstreams'
    /// hostnames, replacing the system resolver.  Must be called before any
    /// hostname-based upstream is used.
    pub fn set_base_resolver(&self, resolver: BaseResolver) {
        let _ = self.base.set(Arc::new(resolver));
    }

    /// Looks up `query` in the answer cache.  On a hit the cached response is
    /// returned with the query's transaction id patched in.
    fn cache_get(&self, query: &[u8]) -> Option<Vec<u8>> {
        let key = cache_key(query)?;
        let now = SystemTime::now();
        let mut cache = self.cache.lock().expect("dns cache lock poisoned");
        if cache.entries.get(&key).is_some_and(|e| e.expires <= now) {
            if let Some(evicted) = cache.entries.remove(&key) {
                cache.total_bytes = cache.total_bytes.saturating_sub(evicted.response.len());
            }
            return None;
        }
        let entry = cache.entries.get_mut(&key)?;
        entry.last_used = now;
        let mut response = (*entry.response).clone();
        // The query is a valid DNS message (cache_key parsed it), so the id is
        // the first two bytes.
        response[..2].copy_from_slice(&query[..2]);
        Some(response)
    }

    /// Stores `response` for `query` under its TTL.  Answers with a zero TTL,
    /// failures and unparseable answers are not cached.
    fn cache_put(&self, query: &[u8], response: &[u8]) {
        let Some(key) = cache_key(query) else {
            return;
        };
        let Some(ttl) = response_ttl(response) else {
            return;
        };
        if ttl.is_zero() {
            return;
        }
        let now = SystemTime::now();
        let mut cache = self.cache.lock().expect("dns cache lock poisoned");
        // Drop expired entries first (they would otherwise be re-counted).
        let expired_bytes: usize = cache
            .entries
            .values()
            .filter(|e| e.expires <= now)
            .map(|e| e.response.len())
            .sum();
        cache.total_bytes = cache.total_bytes.saturating_sub(expired_bytes);
        cache.entries.retain(|_, e| e.expires > now);

        let size = response.len();
        cache.total_bytes += size;
        cache.entries.insert(
            key,
            CacheEntry {
                response: Arc::new(response.to_vec()),
                expires: now + ttl,
                last_used: now,
            },
        );
        // Keep the cache within its byte budget, evicting least-recently-used
        // entries first.
        while cache.total_bytes > MAX_CACHE_BYTES {
            let oldest = cache
                .entries
                .iter()
                .min_by_key(|(_, e)| e.last_used)
                .map(|(k, _)| k.clone());
            let Some(oldest) = oldest else { break };
            if let Some(evicted) = cache.entries.remove(&oldest) {
                cache.total_bytes = cache.total_bytes.saturating_sub(evicted.response.len());
            }
        }
    }
}

/// One upstream DNS server the magic resolver forwards foreign queries to.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DnsUpstream {
    /// Classic DNS over UDP.
    Udp(SocketAddr),
    /// DNS over TLS (RFC 7858): `tls://host[:port]`, default port 853.
    DoT {
        /// Hostname used for TLS SNI and certificate verification.
        hostname: String,
        /// Server port.
        port: u16,
    },
    /// DNS over HTTPS (RFC 8484), wire format (`application/dns-message`).
    DoH(url::Url),
}

impl DnsUpstream {
    /// Parses a single upstream spec: a DoH URL (`https://.../dns-query`), a
    /// DoT URL (`tls://host[:port]`), or a plain IP / `ip:port` (UDP, default
    /// port 53).
    pub fn parse(spec: &str) -> Result<Self, String> {
        let spec = spec.trim();
        if spec.is_empty() {
            return Err("empty DNS upstream".into());
        }
        if spec.starts_with("https://") {
            let mut url: url::Url = spec
                .parse()
                .map_err(|e| format!("Invalid DoH URL: {spec} ({e})"))?;
            if url.host_str().is_none() {
                return Err(format!("DoH URL has no host: {spec}"));
            }
            // A bare origin (no path) posts to the standard DoH endpoint.
            if url.path().is_empty() || url.path() == "/" {
                url.set_path("/dns-query");
            }
            return Ok(Self::DoH(url));
        }
        if let Some(rest) = spec.strip_prefix("tls://") {
            let (hostname, port) = parse_host_port(rest, 853)?;
            return Ok(Self::DoT { hostname, port });
        }
        let addr = parse_socket_addr(spec, 53)?;
        Ok(Self::Udp(addr))
    }

    /// The upstream's host when it is a name that has to be resolved first
    /// (not an IP literal).
    pub fn hostname(&self) -> Option<&str> {
        match self {
            Self::Udp(_) => None,
            Self::DoT { hostname, .. } => hostname.parse::<IpAddr>().is_err().then_some(hostname),
            Self::DoH(url) => match url.host() {
                Some(url::Host::Domain(domain)) => Some(domain),
                _ => None,
            },
        }
    }
}

impl fmt::Display for DnsUpstream {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Udp(addr) => write!(f, "{addr}"),
            Self::DoT { hostname, port } => write!(f, "tls://{hostname}:{port}"),
            Self::DoH(url) => write!(f, "{url}"),
        }
    }
}

/// Parses `host[:port]` (IPv6 literals as `[addr]:port`), defaulting the port
/// to `default_port`.
fn parse_host_port(spec: &str, default_port: u16) -> Result<(String, u16), String> {
    let spec = spec.trim();
    let (host, port) = if let Some(rest) = spec.strip_prefix('[') {
        // [IPv6]:port or [IPv6]
        let (addr, port) = rest.split_once(']').ok_or("unterminated '[' in address")?;
        let port = if let Some(rest) = port.strip_prefix(':') {
            parse_port(rest)?
        } else if port.is_empty() {
            default_port
        } else {
            return Err(format!("invalid address: {spec}"));
        };
        (addr.to_string(), port)
    } else if let Some((host, port)) = spec.rsplit_once(':') {
        // host:port — only valid when host is not an IPv6 literal (those are
        // handled above) and the port parses.
        (host.to_string(), parse_port(port)?)
    } else {
        (spec.to_string(), default_port)
    };
    if host.is_empty() {
        return Err("missing host".into());
    }
    Ok((host, port))
}

fn parse_port(spec: &str) -> Result<u16, String> {
    spec.trim()
        .parse()
        .map_err(|e| format!("Invalid port: {spec} ({e})"))
}

/// Parses an IP / `ip:port` (IPv6 literals as `[addr]:port`), defaulting the
/// port to `default_port`.
fn parse_socket_addr(spec: &str, default_port: u16) -> Result<SocketAddr, String> {
    if let Ok(addr) = spec.parse::<SocketAddr>() {
        return Ok(addr);
    }
    if let Ok(ip) = spec.parse::<IpAddr>() {
        return Ok(SocketAddr::new(ip, default_port));
    }
    Err(format!("Invalid DNS server address: {spec}"))
}

// ── Base resolver ──────────────────────────────────────────────

/// Default base resolver entries: Quad9, Google and Cloudflare (IPv4 and
/// IPv6) via DoH, with the same servers again as plain UDP fallbacks for the
/// case that a provider's DoH certificate does not cover its IP address.
const DEFAULT_BASE_RESOLVER_SPECS: &[&str] = &[
    "https://[2620:fe::fe]/dns-query",
    "https://[2620:fe::9]/dns-query",
    "https://9.9.9.9/dns-query",
    "https://[2606:4700:4700::1111]/dns-query",
    "https://[2606:4700:4700::1001]/dns-query",
    "https://1.1.1.1/dns-query",
    "https://8.8.8.8/dns-query",
    "9.9.9.9",
    "1.1.1.1",
    "8.8.8.8",
    "2620:fe::fe",
    "2620:fe::9",
    "2606:4700:4700::1111",
    "2606:4700:4700::1001",
];

/// The default base resolver entries (see `DEFAULT_BASE_RESOLVER_SPECS`).
pub fn default_base_resolver() -> Vec<DnsUpstream> {
    DEFAULT_BASE_RESOLVER_SPECS
        .iter()
        .map(|spec| DnsUpstream::parse(spec).expect("valid base resolver spec"))
        .collect()
}

/// Parses one base resolver entry: an IP-only DoH (`https://<ip>/dns-query`),
/// DoT (`tls://<ip>[:<port>]`) or plain UDP (`<ip>[:<port>]`) server.
///
/// Hostnames are rejected — a base resolver cannot resolve itself, and IP
/// literals are what keep it usable even when the system DNS routes into the
/// tunnel.  (DoQ/`quic://` is not supported yet.)
pub fn parse_base_resolver_entry(spec: &str) -> Result<DnsUpstream, String> {
    let upstream = DnsUpstream::parse(spec)?;
    if let Some(host) = upstream.hostname() {
        return Err(format!(
            "base resolver host must be an IP literal, got: {host}"
        ));
    }
    Ok(upstream)
}

/// Resolved addresses and when they expire.
type CachedAddrs = (Vec<IpAddr>, SystemTime);

/// Our own DNS resolver used to resolve the `dns_upstreams` hostnames,
/// replacing the system resolver.
///
/// The entries are IP-only DoH/DoT/UDP servers (see
/// [`parse_base_resolver_entry`]); resolving the configured upstream
/// hostnames through them works at any time — even while the VPN is up and
/// the system DNS routes into the tunnel — because the base servers never
/// need the system resolver themselves.  Failover works as for the forwarding
/// upstreams.
#[derive(Clone)]
pub struct BaseResolver {
    upstreams: Arc<DnsUpstreams>,
    /// Resolved upstream hostnames, cached for [`BASE_CACHE_TTL`] regardless
    /// of the answer's TTL.  Expired addresses are kept as a fallback.
    /// Shared across clones (they resolve the same upstream hostnames).
    cache: Arc<Mutex<HashMap<String, CachedAddrs>>>,
}

impl BaseResolver {
    /// Creates a resolver over the given IP-only servers, tried in order.
    pub fn new(entries: Vec<DnsUpstream>) -> Self {
        let upstreams = Arc::new(DnsUpstreams::with_timing(Timing {
            hedge_delay: BASE_HEDGE_DELAY,
            ask_limit: BASE_LOOKUP_TIMEOUT,
            ..Timing::default()
        }));
        upstreams.set(entries);
        Self {
            upstreams,
            cache: Arc::new(Mutex::new(HashMap::new())),
        }
    }

    /// The upstreams backing this resolver (the IP-only base servers).
    ///
    /// Shared with [`VpnResolver`] as the fallback when no DoH/DoT upstreams
    /// are configured.
    pub fn upstreams(&self) -> Arc<DnsUpstreams> {
        self.upstreams.clone()
    }

    /// Resolves `host` to its IPv4 and IPv6 addresses via the base servers;
    /// empty when that fails.
    ///
    /// The result is cached for `BASE_CACHE_TTL`, ignoring the answer's
    /// TTL: upstream hostnames change rarely.  When the server at a cached
    /// address fails, `expire_host` has it looked up again, but the
    /// old addresses stay in use if the base servers don't answer in time.
    ///
    /// Returns a boxed future: resolving forwards a query again (on the base
    /// servers), which would otherwise form an unboxed async-future cycle.
    pub fn resolve_host(&self, host: &str) -> BoxFuture<Vec<IpAddr>> {
        let this = self.clone();
        let host = host.to_string();
        Box::pin(async move {
            let cached = this.lock_cache().get(&host).cloned();
            let stale = match cached {
                Some((ips, expires)) if expires > SystemTime::now() => return ips,
                Some((ips, _)) => ips,
                None => Vec::new(),
            };
            // Asks even during a long outage: the lookup that needs the
            // address is limited already.
            let (upstreams, name) = (&this.upstreams, &host);
            let lookup = |qtype| async move {
                let query = build_host_query(name, qtype)?;
                let lookup = ask_upstreams(upstreams, &query);
                let raw = timeout(BASE_LOOKUP_TIMEOUT, lookup).await.ok()??;
                Some(parse_records(&raw, qtype))
            };
            let (v4, v6) = tokio::join!(lookup(RecordType::A), lookup(RecordType::AAAA));
            let records = v4.iter().chain(&v6).flatten();
            let ips: Vec<IpAddr> = records.filter_map(rdata_ip).collect();
            let (ips, ttl) = if ips.is_empty() {
                (stale, BASE_STALE_TTL)
            } else {
                (ips, BASE_CACHE_TTL)
            };
            if !ips.is_empty() {
                let entry = (ips.clone(), SystemTime::now() + ttl);
                this.lock_cache().insert(host, entry);
            }
            ips
        })
    }

    /// Has `host` looked up again on its next use, called when the server at
    /// the cached address fails.
    fn expire_host(&self, host: &str) {
        if let Some((_, expires)) = self.lock_cache().get_mut(host) {
            *expires = SystemTime::UNIX_EPOCH;
        }
    }

    fn lock_cache(&self) -> std::sync::MutexGuard<'_, HashMap<String, CachedAddrs>> {
        self.cache.lock().expect("base cache lock poisoned")
    }
}

/// Builds a raw A/AAAA query for `host` with the recursion-desired bit set.
fn build_host_query(host: &str, qtype: RecordType) -> Option<Vec<u8>> {
    use hickory_proto::op::{MessageType, Query};
    use hickory_proto::rr::Name;
    let name = Name::from_utf8(host).ok()?;
    let mut msg = Message::new(0, MessageType::Query, OpCode::Query);
    msg.metadata.recursion_desired = true;
    msg.add_query(Query::query(name, qtype));
    msg.to_vec().ok()
}

/// The IP address in an A or AAAA record.
fn rdata_ip(data: &RData) -> Option<IpAddr> {
    match data {
        RData::A(ip) => Some(IpAddr::V4(ip.0)),
        RData::AAAA(ip) => Some(IpAddr::V6(ip.0)),
        _ => None,
    }
}

/// Parses all records of `qtype` from a raw DNS answer.
fn parse_records(raw: &[u8], qtype: RecordType) -> Vec<RData> {
    let Ok(msg) = Message::from_vec(raw) else {
        return Vec::new();
    };
    msg.answers
        .iter()
        .filter(|r| r.record_type() == qtype)
        .map(|r| r.data.clone())
        .collect()
}

/// Looks up records of `qtype` for `host` via `upstreams`, returning the raw
/// `RData` values.  Uses the same forwarding (with its health management and
/// per-query cache) as the magic resolver's foreign-query path.
async fn lookup_records(
    upstreams: &Arc<DnsUpstreams>,
    host: &str,
    qtype: RecordType,
) -> Vec<RData> {
    let Some(query) = build_host_query(host, qtype) else {
        return Vec::new();
    };
    let Some(raw) = forward_to_upstream(upstreams, &query).await else {
        return Vec::new();
    };
    parse_records(&raw, qtype)
}

/// [`iroh::dns::Resolver`] backed by Autachi VPN's own upstreams, injected into
/// iroh and iroh-utils so **no** hostname resolution ever touches the system
/// resolver (which on Android with a VPN up points at the tunnel's magic
/// resolver, unreachable from the node's own sockets).
///
/// The upstreams are either the configured DoH/DoT upstreams or — when none
/// are configured — the IP-literal base resolver.  Whichever object is used,
/// forwarding goes through `forward_to_upstream`, so the health management,
/// negative caching and per-query cache of [`DnsUpstreams`] apply.
#[derive(Clone)]
pub struct VpnResolver {
    upstreams: Arc<DnsUpstreams>,
}

impl VpnResolver {
    /// Creates a resolver over `upstreams`.
    pub fn new(upstreams: Arc<DnsUpstreams>) -> Self {
        Self { upstreams }
    }

    /// Looks up the `qtype` addresses of `host` and returns those `select`
    /// keeps.
    async fn lookup<T: Send + 'static>(
        self,
        host: String,
        qtype: RecordType,
        select: fn(IpAddr) -> Option<T>,
    ) -> Result<iroh::dns::BoxIter<T>, iroh::dns::DnsError> {
        let records = lookup_records(&self.upstreams, &host, qtype).await;
        let addrs = records.iter().filter_map(rdata_ip);
        non_empty(addrs.filter_map(select).collect())
    }

    /// The upstreams backing this resolver.
    pub fn upstreams(&self) -> Arc<DnsUpstreams> {
        self.upstreams.clone()
    }
}

impl fmt::Debug for VpnResolver {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("VpnResolver").finish_non_exhaustive()
    }
}

/// A lookup result for iroh; no records at all is an error.
fn non_empty<T: Send + 'static>(
    records: Vec<T>,
) -> Result<iroh::dns::BoxIter<T>, iroh::dns::DnsError> {
    if records.is_empty() {
        return Err(iroh::dns::DnsError::NoResponse {
            meta: Default::default(),
        });
    }
    Ok(Box::new(records.into_iter()))
}

impl iroh::dns::Resolver for VpnResolver {
    fn lookup_ipv4(
        &self,
        host: String,
    ) -> BoxFuture<Result<iroh::dns::BoxIter<Ipv4Addr>, iroh::dns::DnsError>> {
        let lookup = self.clone().lookup(host, RecordType::A, |ip| match ip {
            IpAddr::V4(ip) => Some(ip),
            IpAddr::V6(_) => None,
        });
        Box::pin(lookup)
    }

    fn lookup_ipv6(
        &self,
        host: String,
    ) -> BoxFuture<Result<iroh::dns::BoxIter<Ipv6Addr>, iroh::dns::DnsError>> {
        let lookup = self.clone().lookup(host, RecordType::AAAA, |ip| match ip {
            IpAddr::V6(ip) => Some(ip),
            IpAddr::V4(_) => None,
        });
        Box::pin(lookup)
    }

    fn lookup_txt(
        &self,
        host: String,
    ) -> BoxFuture<Result<iroh::dns::BoxIter<iroh::dns::TxtRecordData>, iroh::dns::DnsError>> {
        let upstreams = self.upstreams.clone();
        Box::pin(async move {
            let records: Vec<iroh::dns::TxtRecordData> =
                lookup_records(&upstreams, &host, RecordType::TXT)
                    .await
                    .into_iter()
                    .filter_map(|rd| match rd {
                        RData::TXT(txt) => {
                            Some(iroh::dns::TxtRecordData::from(txt.txt_data.to_vec()))
                        }
                        _ => None,
                    })
                    .collect();
            non_empty(records)
        })
    }

    fn clear_cache(&self) {}

    fn reset(&self) -> Box<dyn iroh::dns::Resolver> {
        // The upstream servers are fixed (IP literals or configured DoH/DoT);
        // the shared transport is reset separately by
        // `DnsUpstreams::reset_transport` on network change.
        Box::new(self.clone())
    }
}

/// Answer a raw DNS query payload, as it arrives through the TUN to
/// [`MAGIC_DNS_IPV6`]. Returns the raw response bytes, or `None` if the payload
/// is not a valid DNS message (the caller drops it).
///
/// Names covered by a trusted root are answered by [`Networks`]. Names
/// outside all trusted roots are forwarded when an upstream is configured and
/// refused otherwise.
pub async fn handle_dns_payload(
    registry: &Arc<Registry>,
    upstreams: &Arc<DnsUpstreams>,
    payload: &[u8],
) -> Option<Vec<u8>> {
    handle_dns_payload_with_custom(registry, upstreams, None, payload).await
}

/// Like [`handle_dns_payload`], but also checks trusted root-signed zones.
pub async fn handle_dns_payload_with_custom(
    registry: &Arc<Registry>,
    upstreams: &Arc<DnsUpstreams>,
    networks: Option<&Arc<Networks>>,
    payload: &[u8],
) -> Option<Vec<u8>> {
    let msg = Message::from_vec(payload).ok()?;
    let query = msg.queries.first()?;
    let name = query.name().clone();
    debug!("DNS query for {name} ({} bytes)", payload.len());
    let mut response = Message::response(msg.metadata.id, OpCode::Query);
    response.queries.push(query.clone());

    if let Some(custom) = networks {
        match custom
            .answer(registry, &mut response, &name, query.query_type())
            .await
        {
            CustomAnswer::NotMatched => {}
            CustomAnswer::Answered => return response.to_vec().ok(),
            CustomAnswer::ServFail => {
                response.metadata.response_code = ResponseCode::ServFail;
                return response.to_vec().ok();
            }
        }
    }

    // With an upstream configured this resolver is the system's catch-all
    // (Android, or a configured DoH/DoT strict mode), so pass foreign queries
    // through unchanged. Without one (desktop split-DNS) they never reach us;
    // refuse them defensively.
    if !upstreams.is_empty() {
        debug!("Forwarding query outside trusted roots to upstream");
        return match forward_or_hold(upstreams, payload).await {
            Some(answer) => Some(answer),
            None => {
                if UPSTREAM_FAILURE_LOG.allow() {
                    warn!(
                        "All DNS upstreams failed for {name}: {}",
                        upstreams.failure_summary()
                    );
                }
                response.metadata.response_code = ResponseCode::ServFail;
                response.to_vec().ok()
            }
        };
    }
    debug!("No upstream configured; refusing query outside trusted roots");
    response.metadata.response_code = ResponseCode::Refused;
    response.to_vec().ok()
}

/// Smallest DNS payload every UDP client accepts (RFC 1035 §4.2.1).
const MIN_UDP_PAYLOAD: u16 = 512;

/// Fits `response` into one UDP datagram for the client that sent `query`:
/// at most the EDNS payload size it advertised (512 bytes without EDNS) and
/// at most `max_payload`, what fits one TUN packet. An oversized response
/// keeps the records that fit and gets the TC bit (see doc/dns-setup.md).
pub fn fit_udp_response(query: &[u8], response: Vec<u8>, max_payload: u16) -> Vec<u8> {
    let client = Message::from_vec(query)
        .ok()
        .and_then(|query| query.edns.map(|edns| edns.max_payload()))
        .unwrap_or(MIN_UDP_PAYLOAD);
    let limit = client.max(MIN_UDP_PAYLOAD).min(max_payload);
    if response.len() <= usize::from(limit) {
        return response;
    }
    let Ok(message) = Message::from_vec(&response) else {
        debug!(
            "Cannot parse {}-byte DNS reply to truncate it",
            response.len()
        );
        return response;
    };
    let mut buf = Vec::with_capacity(usize::from(limit));
    let mut encoder = BinEncoder::new(&mut buf);
    encoder.set_max_size(limit);
    match message.emit(&mut encoder) {
        Ok(()) => buf,
        // Not even the question fits: header, question and OPT only.
        Err(_) => message.truncate().to_vec().unwrap_or(response),
    }
}

/// Timeout for one UDP upstream exchange.
const UDP_FORWARD_TIMEOUT: Duration = Duration::from_secs(3);
/// Timeout for one DoT/DoH upstream exchange (includes the TLS handshake).
const TUNNELED_FORWARD_TIMEOUT: Duration = Duration::from_secs(5);
/// While all upstreams are unreachable every lookup fails, so the aggregate
/// warning is limited to one per minute.
static UPSTREAM_FAILURE_LOG: RateLimit = RateLimit::new(Duration::from_secs(60));
/// A rate-limited upstream rejects every query, so log one per minute.
static UPSTREAM_REJECT_LOG: RateLimit = RateLimit::new(Duration::from_secs(60));
/// How long an upstream is avoided after its first failure before it is
/// re-tested.  Doubles with each further failure.
const NEGATIVE_CACHE_WINDOW: Duration = Duration::from_secs(20);
/// Limits the doubling of [`NEGATIVE_CACHE_WINDOW`] (to about 5 minutes).
const MAX_WINDOW_DOUBLINGS: u32 = 4;
/// How long a lookup waits before it also asks the next upstream.  Long enough
/// for a TLS handshake over a slow mobile link, so a healthy upstream does not
/// cost a second connection.
const HEDGE_DELAY: Duration = Duration::from_secs(1);
/// [`HEDGE_DELAY`] for the base resolver.  Shorter, because its lookups are
/// rare and have to fit into the timeout of the exchange that needs them.
const BASE_HEDGE_DELAY: Duration = Duration::from_millis(500);
/// How long queries are held while no upstream is reachable, e.g. until the
/// network is back after a wakeup.  A longer outage limits the lookups.
const OUTAGE_HOLD: Duration = Duration::from_secs(6);
/// How many different names must have failed before an outage limits lookups.
const OUTAGE_NAMES: usize = 3;
/// Pause between lookups in a long outage while somebody uses the device.  In
/// the background it starts at [`NEGATIVE_CACHE_WINDOW`] and doubles.
const OUTAGE_RETRY: Duration = Duration::from_secs(10);
/// Pause before a held query is retried; doubles up to [`MAX_RETRY_DELAY`].
const MIN_RETRY_DELAY: Duration = Duration::from_millis(250);
const MAX_RETRY_DELAY: Duration = Duration::from_secs(1);
/// Parallel connections per DoT server.
const MAX_DOT_CONNECTIONS: usize = 4;
/// Maximum TTL for cached answers, so a misbehaving upstream cannot pin an
/// entry in the cache forever.
const MAX_CACHE_TTL: Duration = Duration::from_secs(24 * 60 * 60);
/// Byte budget of the forwarded-answer cache (LRU-evicted once exceeded).
const MAX_CACHE_BYTES: usize = 4 * 1024 * 1024;

/// How long DNS connections (the DoH client's pooled connections, cached DoT
/// streams — base resolver and upstream alike) stay open without any query
/// before being disconnected: keepalive traffic on idle connections would
/// otherwise eat battery in the background for no benefit.
const DNS_IDLE_TIMEOUT: Duration = Duration::from_secs(10);

/// How long a base resolver result is cached, regardless of the answer's TTL.
/// Upstream hostnames change rarely, so re-resolving them on every connection
/// would keep the base connections busy for no benefit.
const BASE_CACHE_TTL: Duration = Duration::from_secs(24 * 60 * 60);
/// How long an expired address is used again when it cannot be looked up.
const BASE_STALE_TTL: Duration = Duration::from_secs(5 * 60);
/// Limit for looking up an upstream hostname, so that enough of
/// [`TUNNELED_FORWARD_TIMEOUT`] is left to use the address.
const BASE_LOOKUP_TIMEOUT: Duration = Duration::from_millis(2500);

/// A TTL-based cache of forwarded DNS answers.
///
/// Keyed by question (name, type, class) — not the raw query — so every
/// client query is a potential hit regardless of its transaction id.  On a hit
/// the cached response is returned with the client's transaction id patched
/// in.  Entries expire after their (capped) TTL; negative answers (NXDOMAIN /
/// NODATA) are cached for the SOA minimum TTL per RFC 2308; failures are not
/// cached at all.  The cache is bounded by [`MAX_CACHE_BYTES`], evicting
/// least-recently-used entries first.
#[derive(Default)]
struct DnsCache {
    entries: HashMap<CacheKey, CacheEntry>,
    total_bytes: usize,
}

/// Cache key: the question's (lowercased name, type, class).
type CacheKey = (String, RecordType, u16);

struct CacheEntry {
    response: Arc<Vec<u8>>,
    expires: SystemTime,
    last_used: SystemTime,
}

/// Derives the cache key from a raw query, or `None` for a malformed one.
fn cache_key(query: &[u8]) -> Option<CacheKey> {
    let msg = Message::from_vec(query).ok()?;
    let q = msg.queries.first()?;
    let name = LowerName::new(q.name()).to_string();
    Some((name, q.query_type(), q.query_class().into()))
}

/// The TTL to cache `response` for, or `None` when it must not be cached
/// (failures, answers without any TTL-carrying record).
fn response_ttl(response: &[u8]) -> Option<Duration> {
    let msg = Message::from_vec(response).ok()?;
    let mut ttl: Option<u32> = None;
    let mut consider = |t: u32| ttl = Some(ttl.map_or(t, |cur| cur.min(t)));
    if msg.metadata.response_code == ResponseCode::NoError {
        for record in &msg.answers {
            consider(record.ttl);
        }
    }
    // Negative answers (NXDOMAIN, or NODATA) are cached for the SOA minimum
    // TTL (RFC 2308).
    if msg.answers.is_empty() || msg.metadata.response_code == ResponseCode::NXDomain {
        for record in &msg.authorities {
            if let RData::SOA(soa) = &record.data {
                consider(soa.minimum);
            }
        }
    }
    if msg.metadata.response_code != ResponseCode::NoError
        && msg.metadata.response_code != ResponseCode::NXDomain
    {
        return None;
    }
    let ttl = ttl?.min(MAX_CACHE_TTL.as_secs() as u32);
    Some(Duration::from_secs(ttl as u64))
}

/// Forwards a client's query like [`forward_to_upstream`], but holds it for up
/// to [`OUTAGE_HOLD`] while no upstream is reachable: after a wakeup the first
/// queries arrive seconds before the network is back.  A network change
/// restarts the query, as its exchanges would hang on the old network.
async fn forward_or_hold(upstreams: &Arc<DnsUpstreams>, query: &[u8]) -> Option<Vec<u8>> {
    let started = Instant::now();
    let mut network = upstreams.generation.subscribe();
    let mut delay = MIN_RETRY_DELAY;
    loop {
        tokio::select! {
            answer = forward_to_upstream(upstreams, query) => {
                if answer.is_some()
                    || !upstreams.hold_during_outage()
                    || started.elapsed() + delay > OUTAGE_HOLD
                {
                    return answer;
                }
            }
            Ok(()) = network.changed(), if started.elapsed() < OUTAGE_HOLD => {
                delay = MIN_RETRY_DELAY;
                continue;
            }
        }
        tokio::select! {
            () = tokio::time::sleep(delay) => delay = (delay * 2).min(MAX_RETRY_DELAY),
            Ok(()) = network.changed() => delay = MIN_RETRY_DELAY,
        }
    }
}

/// Answers a raw DNS query from the cache or the configured upstreams.
///
/// During a long outage only one lookup at a time asks the upstreams, with
/// growing pauses, so a phone without reception saves its battery.  The other
/// queries wait for that lookup and fail if it does.
async fn forward_to_upstream(upstreams: &Arc<DnsUpstreams>, query: &[u8]) -> Option<Vec<u8>> {
    if upstreams.in_long_outage() {
        if let Some(answer) = upstreams.cache_get(query) {
            return Some(answer);
        }
        let _attempt = upstreams.outage_attempt.lock().await;
        // The previous attempt may have ended the outage.
        if upstreams.in_long_outage() {
            if !upstreams.claim_outage_attempt() {
                return None;
            }
            return ask_upstreams(upstreams, query).await;
        }
    }
    ask_upstreams(upstreams, query).await
}

/// Like [`forward_to_upstream`], but without a limit during outages.
///
/// Identical queries share one lookup.  It runs in its own task, so it
/// completes and updates cache and health even if the caller gives up.
async fn ask_upstreams(upstreams: &Arc<DnsUpstreams>, query: &[u8]) -> Option<Vec<u8>> {
    if let Some(answer) = upstreams.cache_get(query) {
        return Some(answer);
    }
    let mut lookup = join_lookup(upstreams, cache_key(query)?, query);
    let result = lookup.wait_for(Option::is_some).await.ok()?.clone();
    let mut answer = result.flatten()?.to_vec();
    // The lookup may have been started by a query with another id.
    answer[..2].copy_from_slice(&query[..2]);
    Some(answer)
}

/// Joins the running lookup for `key` or starts one.
fn join_lookup(
    upstreams: &Arc<DnsUpstreams>,
    key: CacheKey,
    query: &[u8],
) -> watch::Receiver<Option<LookupResult>> {
    let mut in_flight = upstreams
        .in_flight
        .lock()
        .expect("dns in-flight lock poisoned");
    // Finished lookups have closed their channel.
    in_flight.retain(|_, lookup| lookup.has_changed().is_ok());
    if let Some(lookup) = in_flight.get(&key) {
        return lookup.clone();
    }
    let (tx, rx) = watch::channel(None);
    in_flight.insert(key.clone(), rx.clone());
    let generation = *upstreams.generation.borrow();
    let upstreams = upstreams.clone();
    let query = query.to_vec();
    tokio::spawn(async move {
        let answer = forward_uncached(&upstreams, &query).await;
        match &answer {
            Some(answer) => upstreams.cache_put(&query, answer),
            None => upstreams.record_outage(generation, key.0),
        }
        let _ = tx.send(Some(answer.map(Arc::new)));
    });
    rx
}

/// The outcome of forwarding a query to one upstream.
enum ForwardResult {
    /// A definitive answer the client can use (NOERROR or NXDOMAIN).
    Answer(Vec<u8>),
    /// The server responded, but with an error rcode.  Another upstream may
    /// still answer successfully, so this is not final; the response is kept
    /// in case every upstream fails.
    Error(Vec<u8>),
    /// The server is reachable but doesn't want to answer (an HTTP error, e.g.
    /// because of rate limiting), with the reason.
    Rejected(String),
    /// The exchange itself failed (timeout, connect error, no response), with
    /// the reason.
    Unreachable(String),
}

impl ForwardResult {
    fn from_response(response: Vec<u8>) -> Self {
        match response_rcode(&response) {
            // NOERROR and NXDOMAIN are definitive answers.
            Some(0 | 3) => Self::Answer(response),
            // SERVFAIL, REFUSED and other server-side errors mean another
            // upstream may still resolve the query.
            Some(_) => Self::Error(response),
            None => Self::Unreachable("invalid response".into()),
        }
    }
}

/// The rcode of a DNS response, or `None` when `response` is not a DNS
/// response (too short or not marked as a response).
fn response_rcode(response: &[u8]) -> Option<u8> {
    // A DNS header is 12 bytes.  The QR bit is the high bit of the flags'
    // first byte; the RCODE is the low nibble of the second.
    if response.len() < 12 || response[2] & 0x80 == 0 {
        return None;
    }
    Some(response[3] & 0x0f)
}

/// Asks the upstreams in order until one gives a usable answer.
///
/// The next upstream is asked as soon as one fails, or in addition when none
/// has answered within the hedge delay; the first answer wins.  When all fail,
/// an upstream's error response is returned if there was one.  No further
/// upstream is asked once the ask limit is over.
async fn forward_uncached(upstreams: &Arc<DnsUpstreams>, query: &[u8]) -> Option<Vec<u8>> {
    // Record transport use and make sure the idle-disconnect task is running
    // (it sleeps while no connections exist, so an idle VPN has no timer).
    upstreams.ensure_idle_task();
    upstreams.touch_used();

    let LookupPlan {
        generation,
        order,
        probes,
    } = upstreams.plan_lookup();
    if !probes.is_empty() {
        tokio::spawn(probe(upstreams.clone(), generation, probes, query.to_vec()));
    }

    let exchange = |i: usize| {
        let upstream = &order[i];
        async move { (i, forward_via(upstreams, upstream, query).await) }
    };
    let mut running = FuturesUnordered::new();
    let mut unanswered = Vec::new();
    let mut error_response = None;
    let mut next = 0;
    let started = Instant::now();
    let may_ask = |next| next < order.len() && started.elapsed() < upstreams.timing.ask_limit;
    loop {
        if may_ask(next) {
            running.push(exchange(next));
            unanswered.push(next);
            next += 1;
        } else if running.is_empty() {
            return error_response;
        }
        // Wait until another upstream has to be asked.
        let hedge = tokio::time::sleep(upstreams.timing.hedge_delay);
        tokio::pin!(hedge);
        loop {
            let (i, result) = tokio::select! {
                Some(finished) = running.next() => finished,
                () = &mut hedge, if may_ask(next) => break,
            };
            unanswered.retain(|&other| other != i);
            upstreams.record(generation, &order[i], &result);
            match result {
                ForwardResult::Answer(answer) => {
                    // Avoid the servers that were overtaken despite their
                    // head start, so the next lookup doesn't wait for them.
                    for &slow in unanswered.iter().filter(|&&other| other < i) {
                        let result = ForwardResult::Unreachable("slower than the next".into());
                        upstreams.record(generation, &order[slow], &result);
                    }
                    return Some(answer);
                }
                ForwardResult::Error(response) => {
                    error_response.get_or_insert(response);
                }
                // Not an outage, so the query must not be held and retried.
                ForwardResult::Rejected(_) => {
                    if let Some(response) = servfail(query) {
                        error_response.get_or_insert(response);
                    }
                }
                ForwardResult::Unreachable(_) => {}
            }
            if may_ask(next) || running.is_empty() {
                break;
            }
        }
    }
}

/// A SERVFAIL response to `query`.
fn servfail(query: &[u8]) -> Option<Vec<u8>> {
    let query = Message::from_vec(query).ok()?;
    let mut response = Message::response(query.metadata.id, OpCode::Query);
    response.metadata.response_code = ResponseCode::ServFail;
    response.queries = query.queries;
    response.to_vec().ok()
}

/// Re-tests negative upstreams with a client's query, without delaying the
/// client.  Tied to a query so that an idle device sends nothing.
async fn probe(
    upstreams: Arc<DnsUpstreams>,
    generation: u64,
    probes: Vec<DnsUpstream>,
    query: Vec<u8>,
) {
    let mut running: FuturesUnordered<_> = probes
        .iter()
        .map(|upstream| async {
            let result = forward_via(&upstreams, upstream, &query).await;
            upstreams.record(generation, upstream, &result);
        })
        .collect();
    while running.next().await.is_some() {}
    drop(running);
    upstreams.release_probe(generation);
}

/// Forward a raw DNS query over a single upstream.
async fn forward_via(
    upstreams: &Arc<DnsUpstreams>,
    upstream: &DnsUpstream,
    query: &[u8],
) -> ForwardResult {
    let (limit, forward) = match upstream {
        DnsUpstream::Udp(addr) => (UDP_FORWARD_TIMEOUT, forward_udp(*addr, query).boxed()),
        DnsUpstream::DoT { hostname, port } => (
            TUNNELED_FORWARD_TIMEOUT,
            forward_dot(upstreams, hostname, *port, query).boxed(),
        ),
        DnsUpstream::DoH(url) => (
            TUNNELED_FORWARD_TIMEOUT,
            forward_doh(upstreams, url, query).boxed(),
        ),
    };
    let result = match timeout(limit, forward).await {
        Ok(Ok(result)) => result,
        Ok(Err(e)) => ForwardResult::Unreachable(format!("{e:#}")),
        Err(_) => ForwardResult::Unreachable("timed out".into()),
    };
    match &result {
        ForwardResult::Answer(answer) => {
            debug!("DNS upstream {upstream} answered {} bytes", answer.len());
        }
        ForwardResult::Error(_) => debug!("DNS upstream {upstream} returned an error"),
        ForwardResult::Rejected(reason) => {
            if UPSTREAM_REJECT_LOG.allow() {
                warn!("DNS upstream {upstream} rejected a query: {reason}");
            }
        }
        ForwardResult::Unreachable(reason) => {
            debug!("DNS forward to {upstream} failed: {reason}");
        }
    }
    result
}

/// Forward a raw DNS query over classic UDP.
async fn forward_udp(upstream: SocketAddr, query: &[u8]) -> Result<ForwardResult> {
    let bind = match upstream {
        SocketAddr::V4(_) => "0.0.0.0:0",
        SocketAddr::V6(_) => "[::]:0",
    };
    let socket = UdpSocket::bind(bind).await.context("bind")?;
    socket.connect(upstream).await.context("connect")?;
    socket.send(query).await.context("send")?;
    let mut buf = vec![0u8; 4096];
    let n = socket.recv(&mut buf).await.context("recv")?;
    buf.truncate(n);
    Ok(ForwardResult::from_response(buf))
}

/// Forward a raw DNS query over DNS-over-TLS (RFC 7858).  The connection is
/// reused across queries.
async fn forward_dot(
    upstreams: &Arc<DnsUpstreams>,
    hostname: &str,
    port: u16,
    query: &[u8],
) -> Result<ForwardResult> {
    let server = upstreams.dot_server(hostname, port);
    let _permit = server.permits.acquire().await?;
    let keep = |stream| server.idle.lock().expect("dot lock poisoned").push(stream);

    let reused = server.idle.lock().expect("dot lock poisoned").pop();
    if let Some(mut stream) = reused {
        // Servers close idle connections at any time, which says nothing about
        // their health: reconnect in that case.
        if let Ok(answer) = dot_exchange(&mut stream, query).await {
            keep(stream);
            return Ok(ForwardResult::from_response(answer));
        }
    }

    let base = upstreams.base.get().map(Arc::as_ref);
    let ips = resolve_upstream_host(base, hostname).await?;
    let addrs: Vec<SocketAddr> = ips.iter().map(|ip| SocketAddr::new(*ip, port)).collect();
    let tcp = tokio::net::TcpStream::connect(&addrs[..]).await?;
    let connector = tokio_rustls::TlsConnector::from(upstreams.tls_config());
    let server_name = tokio_rustls::rustls::pki_types::ServerName::try_from(hostname.to_string())?;
    let mut stream = connector.connect(server_name, tcp).await?;
    let answer = dot_exchange(&mut stream, query).await?;
    keep(stream);
    Ok(ForwardResult::from_response(answer))
}

/// Sends one query and reads its answer, each framed by a two-byte length.
async fn dot_exchange(stream: &mut DotStream, query: &[u8]) -> Result<Vec<u8>> {
    let len = u16::try_from(query.len())?;
    stream.write_all(&len.to_be_bytes()).await?;
    stream.write_all(query).await?;
    stream.flush().await?;

    let mut len_buf = [0u8; 2];
    stream.read_exact(&mut len_buf).await?;
    let mut answer = vec![0u8; u16::from_be_bytes(len_buf) as usize];
    stream.read_exact(&mut answer).await?;
    Ok(answer)
}

/// Forward a raw DNS query over DNS-over-HTTPS (RFC 8484).
async fn forward_doh(
    upstreams: &Arc<DnsUpstreams>,
    url: &url::Url,
    query: &[u8],
) -> Result<ForwardResult> {
    let server = upstreams.doh_server(url);
    let mut answer = None;
    server
        .connected
        .get_or_try_init(|| async {
            answer = Some(doh_exchange(&server.client, url, query).await?);
            anyhow::Ok(())
        })
        .await?;
    match answer {
        Some(answer) => Ok(answer),
        None => doh_exchange(&server.client, url, query).await,
    }
}

/// Sends one query as a POST with an `application/dns-message` body.  The
/// answer is returned verbatim so EDNS(0)/DNSSEC records survive.
async fn doh_exchange(
    client: &reqwest::Client,
    url: &url::Url,
    query: &[u8],
) -> Result<ForwardResult> {
    let response = client
        .post(url.clone())
        .header("Content-Type", "application/dns-message")
        .header("Accept", "application/dns-message")
        .body(query.to_vec())
        .send()
        .await?;
    if !response.status().is_success() {
        let reason = format!("returned {}", response.status());
        return Ok(ForwardResult::Rejected(reason));
    }
    let answer = response.bytes().await?.to_vec();
    Ok(ForwardResult::from_response(answer))
}

#[cfg(test)]
mod tests {
    use super::*;
    use hickory_proto::op::{Message, MessageType, OpCode, Query};
    use hickory_proto::rr::{Name, Record, RecordType as HickoryRecordType};

    fn query(name: &str, qtype: HickoryRecordType) -> Vec<u8> {
        let mut msg = Message::new(0, MessageType::Query, OpCode::Query);
        msg.add_query(Query::query(Name::from_ascii(name).unwrap(), qtype));
        msg.to_vec().unwrap()
    }

    #[test]
    fn fit_udp_response_truncates_with_tc() {
        use hickory_proto::op::Edns;
        use hickory_proto::rr::rdata::AAAA;
        let name = Name::from_ascii("sync.example.vpn.").unwrap();
        let request = |edns: Option<u16>| {
            let mut msg = Message::new(7, MessageType::Query, OpCode::Query);
            msg.add_query(Query::query(name.clone(), HickoryRecordType::AAAA));
            msg.edns = edns.map(|size| {
                let mut edns = Edns::new();
                edns.set_max_payload(size);
                edns
            });
            msg.to_vec().unwrap()
        };
        let answer = |count: u16| {
            let mut msg = Message::response(7, OpCode::Query);
            msg.add_query(Query::query(name.clone(), HickoryRecordType::AAAA));
            for i in 0..count {
                let ip = Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, i);
                msg.answers
                    .push(Record::from_rdata(name.clone(), 60, RData::AAAA(AAAA(ip))));
            }
            msg.to_vec().unwrap()
        };
        // (case, client EDNS size, answers, TUN payload limit, expected limit, truncated)
        let cases = [
            ("fits", None, 5, 1232, 512, false),
            ("no EDNS caps at 512", None, 100, 1232, 512, true),
            (
                "EDNS below 512 still gets 512",
                Some(256),
                100,
                1232,
                512,
                true,
            ),
            ("EDNS capped by the TUN", Some(4096), 100, 1232, 1232, true),
            ("EDNS large enough", Some(4096), 100, 4000, 4000, false),
        ];
        for (case, edns, count, max_payload, limit, truncated) in cases {
            let full = Message::from_vec(&answer(count)).unwrap();
            let fitted = fit_udp_response(&request(edns), answer(count), max_payload);
            assert!(fitted.len() <= limit, "{case}: {} > {limit}", fitted.len());
            let msg = Message::from_vec(&fitted).unwrap();
            assert_eq!(msg.metadata.truncation, truncated, "{case}: TC");
            assert_eq!(msg.metadata.id, 7, "{case}: id");
            assert_eq!(msg.queries.len(), 1, "{case}: question");
            if truncated {
                assert!(!msg.answers.is_empty(), "{case}: keeps what fits");
                assert!(
                    msg.answers.len() < full.answers.len(),
                    "{case}: drops the rest"
                );
            } else {
                assert_eq!(msg.answers.len(), full.answers.len(), "{case}: unchanged");
            }
        }
    }

    #[tokio::test]
    async fn foreign_query_without_upstream_is_refused() {
        let registry = std::sync::Arc::new(Registry::new());
        let upstreams = std::sync::Arc::new(DnsUpstreams::new());
        let raw = query("example.com.", HickoryRecordType::A);
        let response = handle_dns_payload_with_custom(&registry, &upstreams, None, &raw)
            .await
            .unwrap();
        let msg = Message::from_vec(&response).unwrap();
        assert_eq!(msg.metadata.response_code, ResponseCode::Refused);
    }

    #[test]
    fn response_ttl_uses_lowest_answer_ttl() {
        let mut msg = Message::new(0, MessageType::Response, OpCode::Query);
        msg.metadata.response_code = ResponseCode::NoError;
        msg.answers.push(Record::from_rdata(
            Name::from_ascii("example.com.").unwrap(),
            120,
            RData::A("192.0.2.1".parse().unwrap()),
        ));
        msg.answers.push(Record::from_rdata(
            Name::from_ascii("example.com.").unwrap(),
            30,
            RData::A("192.0.2.2".parse().unwrap()),
        ));
        let ttl = response_ttl(&msg.to_vec().unwrap()).unwrap();
        assert_eq!(ttl, Duration::from_secs(30));
    }

    /// What a [`FakeServer`] does with a query.
    #[derive(Clone, Copy, Debug)]
    enum Reply {
        Ok,
        ServFail,
        Silent,
    }

    /// A local UDP DNS server that counts its queries.
    struct FakeServer {
        upstream: DnsUpstream,
        reply: Arc<Mutex<Reply>>,
        queries: Arc<std::sync::atomic::AtomicUsize>,
    }

    impl FakeServer {
        async fn start(reply: Reply) -> Self {
            Self::start_at("127.0.0.1:0".parse().unwrap(), reply).await
        }

        async fn start_at(addr: SocketAddr, reply: Reply) -> Self {
            let socket = UdpSocket::bind(addr).await.unwrap();
            let server = Self {
                upstream: DnsUpstream::Udp(socket.local_addr().unwrap()),
                reply: Arc::new(Mutex::new(reply)),
                queries: Arc::default(),
            };
            let (reply, queries) = (server.reply.clone(), server.queries.clone());
            tokio::spawn(async move {
                let mut buf = [0; 1500];
                while let Ok((n, from)) = socket.recv_from(&mut buf).await {
                    queries.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                    let reply = *reply.lock().unwrap();
                    let query = Message::from_vec(&buf[..n]).unwrap();
                    let mut msg = Message::response(query.metadata.id, OpCode::Query);
                    msg.metadata.response_code = match reply {
                        Reply::Ok => ResponseCode::NoError,
                        Reply::ServFail => ResponseCode::ServFail,
                        Reply::Silent => continue,
                    };
                    msg.add_query(query.queries[0].clone());
                    // Lets concurrent queries overlap.
                    tokio::time::sleep(Duration::from_millis(20)).await;
                    socket.send_to(&msg.to_vec().unwrap(), from).await.unwrap();
                }
            });
            server
        }

        fn set(&self, reply: Reply) {
            *self.reply.lock().unwrap() = reply;
        }

        fn take_queries(&self) -> usize {
            self.queries.swap(0, std::sync::atomic::Ordering::SeqCst)
        }
    }

    const TEST_TIMING: Timing = Timing {
        hedge_delay: Duration::from_millis(200),
        negative_window: Duration::from_millis(600),
        ask_limit: Duration::MAX,
    };

    fn upstreams(servers: &[&FakeServer]) -> Arc<DnsUpstreams> {
        let upstreams = Arc::new(DnsUpstreams::with_timing(TEST_TIMING));
        upstreams.set(servers.iter().map(|s| s.upstream.clone()).collect());
        upstreams
    }

    /// The rcode a client gets for `name`, `None` if every upstream failed.
    async fn ask(upstreams: &Arc<DnsUpstreams>, name: &str) -> Option<u8> {
        let raw = forward_or_hold(upstreams, &query(name, HickoryRecordType::A)).await?;
        response_rcode(&raw)
    }

    #[tokio::test]
    async fn failover_asks_only_the_servers_it_needs() {
        use Reply::{Ok, ServFail, Silent};
        // (replies, rcode, queries for the first lookup, for the second)
        let cases = [
            ([Ok, Ok, Ok], 0, [1, 0, 0], [1, 0, 0]),
            ([Silent, Ok, Ok], 0, [1, 1, 0], [0, 1, 0]),
            ([Silent, Silent, Ok], 0, [1, 1, 1], [0, 0, 1]),
            ([ServFail, Ok, Ok], 0, [1, 1, 0], [1, 1, 0]),
            ([ServFail; 3], 2, [1; 3], [1; 3]),
        ];
        for (replies, rcode, first, second) in cases {
            let mut servers = Vec::new();
            for reply in replies {
                servers.push(FakeServer::start(reply).await);
            }
            let upstreams = upstreams(&servers.iter().collect::<Vec<_>>());
            for (name, expected) in [("a.example.", first), ("b.example.", second)] {
                let result = ask(&upstreams, name).await;
                assert_eq!(result, Some(rcode), "{replies:?} {name}");
                let queries: Vec<_> = servers.iter().map(FakeServer::take_queries).collect();
                assert_eq!(queries, expected, "{replies:?} {name}");
            }
        }
    }

    #[tokio::test]
    async fn avoided_server_is_the_last_resort() {
        let (a, b) = tokio::join!(
            FakeServer::start(Reply::Silent),
            FakeServer::start(Reply::Ok)
        );
        let upstreams = upstreams(&[&a, &b]);
        assert_eq!(ask(&upstreams, "a.example.").await, Some(0));
        a.set(Reply::Ok);
        b.set(Reply::Silent);
        let started = Instant::now();
        assert_eq!(ask(&upstreams, "b.example.").await, Some(0));
        assert!(started.elapsed() < Duration::from_secs(1));
    }

    #[tokio::test]
    async fn avoided_server_is_retested_without_delaying_queries() {
        let (a, b) = tokio::join!(
            FakeServer::start(Reply::Silent),
            FakeServer::start(Reply::Ok)
        );
        let upstreams = upstreams(&[&a, &b]);
        assert_eq!(ask(&upstreams, "a.example.").await, Some(0));
        a.take_queries();
        tokio::time::sleep(TEST_TIMING.negative_window).await;
        a.set(Reply::Ok);
        assert_eq!(ask(&upstreams, "b.example.").await, Some(0));
        tokio::time::sleep(Duration::from_millis(100)).await;
        assert_eq!(a.take_queries(), 1, "re-tested");
        b.take_queries();
        assert_eq!(ask(&upstreams, "c.example.").await, Some(0));
        assert_eq!((a.take_queries(), b.take_queries()), (1, 0), "preferred");
    }

    #[test]
    fn failures_back_off_once_per_window() {
        let upstreams = DnsUpstreams::new();
        let server = DnsUpstream::parse("192.0.2.1").unwrap();
        upstreams.set(vec![server.clone()]);
        let failures = || upstreams.state.read().unwrap().health[0].failures;
        let failed = ForwardResult::Unreachable(String::new());
        for _ in 0..5 {
            upstreams.record(0, &server, &failed);
        }
        assert_eq!(failures(), 1, "burst");
        let past = SystemTime::now() - NEGATIVE_CACHE_WINDOW;
        upstreams.state.write().unwrap().health[0].negative_since = Some(past);
        upstreams.record(0, &server, &failed);
        assert_eq!(failures(), 2, "failed re-test");
        upstreams.reset_transport();
        upstreams.record(0, &server, &failed);
        assert_eq!(failures(), 0, "failure on the old network");
    }

    #[tokio::test]
    async fn queries_are_held_only_at_the_start_of_an_outage() {
        let addr = {
            let socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
            socket.local_addr().unwrap()
        };
        let upstreams = Arc::new(DnsUpstreams::new());
        upstreams.set(vec![DnsUpstream::Udp(addr)]);
        let (answer, server) = tokio::join!(ask(&upstreams, "a.example."), async {
            tokio::time::sleep(Duration::from_millis(600)).await;
            FakeServer::start_at(addr, Reply::Ok).await
        });
        assert_eq!(answer, Some(0), "held until the server is back");
        assert_eq!(server.take_queries(), 1);

        let dead = DnsUpstream::Udp("127.0.0.1:1".parse().unwrap());
        upstreams.set(vec![dead]);
        let failed = outage(1, Duration::ZERO);
        upstreams.state.write().unwrap().outage = Some(failed);
        let started = Instant::now();
        assert_eq!(ask(&upstreams, "b.example.").await, None);
        assert!(started.elapsed() < Duration::from_millis(200), "not held");
    }

    /// An outage past its start in which `names` names have failed, with
    /// attempts until `last_attempt` ago.
    fn outage(names: usize, last_attempt: Duration) -> Outage {
        Outage {
            since: SystemTime::now() - OUTAGE_HOLD,
            names: (0..names).map(|i| i.to_string()).collect(),
            attempts: 1,
            last_attempt: SystemTime::now() - last_attempt,
        }
    }

    #[tokio::test]
    async fn long_outage_limits_lookups() {
        let server = FakeServer::start(Reply::Silent).await;
        let upstreams = upstreams(&[&server]);
        let long = |last_attempt| {
            upstreams.state.write().unwrap().outage = Some(outage(OUTAGE_NAMES, last_attempt));
        };
        let ask_all = || async {
            let names = ["a.example.", "b.example.", "c.example."];
            tokio::join!(
                ask(&upstreams, names[0]),
                ask(&upstreams, names[1]),
                ask(&upstreams, names[2])
            )
        };

        long(Duration::ZERO);
        assert_eq!(ask_all().await, (None, None, None));
        assert_eq!(server.take_queries(), 0, "pause");

        long(OUTAGE_RETRY);
        assert_eq!(ask_all().await, (None, None, None));
        assert_eq!(server.take_queries(), 1, "one attempt");

        server.set(Reply::Ok);
        long(OUTAGE_RETRY);
        assert_eq!(ask_all().await, (Some(0), Some(0), Some(0)), "recovered");

        long(Duration::ZERO);
        upstreams.set_in_background(true);
        upstreams.reset_after_standby();
        assert_eq!(ask(&upstreams, "d.example.").await, None, "woke up briefly");
        upstreams.set_in_background(false);
        assert_eq!(ask(&upstreams, "d.example.").await, Some(0), "screen on");
    }

    #[test]
    fn outage_attempts_pause_longer_in_the_background() {
        // (in the background, attempts so far, pause in seconds)
        let cases = [
            (false, 1, 10),
            (false, 9, 10),
            (true, 1, 20),
            (true, 2, 40),
            (true, 9, 320),
        ];
        for (in_background, attempts, pause) in cases {
            for (elapsed, due) in [(pause - 1, false), (pause, true)] {
                let outage = Outage {
                    attempts,
                    ..outage(OUTAGE_NAMES, Duration::from_secs(elapsed))
                };
                let case = format!("{in_background} {attempts} after {elapsed} s");
                assert_eq!(outage.attempt_due(in_background), due, "{case}");
            }
        }
    }

    #[tokio::test]
    async fn lookups_stop_asking_after_the_limit() {
        let mut servers = Vec::new();
        for _ in 0..4 {
            servers.push(FakeServer::start(Reply::Silent).await);
        }
        let upstreams = Arc::new(DnsUpstreams::with_timing(Timing {
            ask_limit: TEST_TIMING.hedge_delay * 3 / 2,
            ..TEST_TIMING
        }));
        upstreams.set(servers.iter().map(|s| s.upstream.clone()).collect());
        let raw = query("a.example.", HickoryRecordType::A);
        assert_eq!(ask_upstreams(&upstreams, &raw).await, None);
        let queries: Vec<_> = servers.iter().map(FakeServer::take_queries).collect();
        assert_eq!(queries, [1, 1, 0, 0]);
    }

    #[tokio::test]
    async fn network_change_restarts_a_stuck_query() {
        let server = FakeServer::start(Reply::Silent).await;
        let upstreams = upstreams(&[&server]);
        let started = Instant::now();
        let (answer, ()) = tokio::join!(ask(&upstreams, "a.example."), async {
            tokio::time::sleep(Duration::from_millis(200)).await;
            server.set(Reply::Ok);
            upstreams.reset_transport();
        });
        assert_eq!(answer, Some(0));
        assert!(started.elapsed() < Duration::from_secs(1));
    }

    #[tokio::test]
    async fn identical_queries_share_one_lookup() {
        let server = FakeServer::start(Reply::Ok).await;
        let upstreams = upstreams(&[&server]);
        let ask = |id: u16| {
            let mut raw = query("a.example.", HickoryRecordType::A);
            raw[..2].copy_from_slice(&id.to_be_bytes());
            let upstreams = &upstreams;
            async move { forward_or_hold(upstreams, &raw).await.unwrap() }
        };
        let (a, b, c) = tokio::join!(ask(1), ask(2), ask(3));
        for (id, raw) in [(1, a), (2, b), (3, c)] {
            assert_eq!(Message::from_vec(&raw).unwrap().metadata.id, id);
        }
        assert_eq!(server.take_queries(), 1);
    }

    #[tokio::test]
    async fn expired_upstream_address_is_a_fallback() {
        let dead = DnsUpstream::Udp("127.0.0.1:1".parse().unwrap());
        let base = BaseResolver::new(vec![dead]);
        let ip: IpAddr = "192.0.2.9".parse().unwrap();
        let expires = SystemTime::now() + BASE_CACHE_TTL;
        base.lock_cache()
            .insert("dns.example".into(), (vec![ip], expires));
        base.expire_host("dns.example");
        assert_eq!(base.resolve_host("dns.example").await, [ip]);
        assert!(base.resolve_host("other.example").await.is_empty());
    }

    /// A local TLS server that counts its connections. DoT queries get an
    /// empty answer, DoH ones a `403 Forbidden`.
    struct TlsServer {
        addr: SocketAddr,
        connections: Arc<std::sync::atomic::AtomicUsize>,
        /// Whether the connections opened so far stay open but dead, like
        /// after a NAT lost its state (`true`), or get closed (`false`).
        stop: watch::Sender<bool>,
    }

    impl TlsServer {
        async fn start(doh: bool) -> Self {
            let (_, config) = iroh_relay::server::testing::self_signed_tls_certs_and_config();
            let acceptor = tokio_rustls::TlsAcceptor::from(Arc::new(config));
            let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            let server = Self {
                addr: listener.local_addr().unwrap(),
                connections: Arc::default(),
                stop: watch::Sender::new(false),
            };
            let (count, stop) = (server.connections.clone(), server.stop.clone());
            tokio::spawn(async move {
                while let Ok((tcp, _)) = listener.accept().await {
                    count.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                    let mut stop = stop.subscribe();
                    let acceptor = acceptor.clone();
                    tokio::spawn(async move {
                        let mut stream = acceptor.accept(tcp).await?;
                        tokio::select! {
                            result = Self::serve(&mut stream, doh) => result,
                            _ = stop.changed() => {
                                if *stop.borrow() {
                                    std::future::pending::<()>().await;
                                }
                                Ok(())
                            }
                        }
                    });
                }
            });
            server
        }

        async fn serve(
            stream: &mut tokio_rustls::server::TlsStream<tokio::net::TcpStream>,
            doh: bool,
        ) -> std::io::Result<()> {
            loop {
                if doh {
                    let mut buf = [0; 4096];
                    if stream.read(&mut buf).await? == 0 {
                        return Ok(());
                    }
                    let reply = b"HTTP/1.1 403 Forbidden\r\nContent-Length: 0\r\n\r\n";
                    stream.write_all(reply).await?;
                } else {
                    let mut query = vec![0; stream.read_u16().await?.into()];
                    stream.read_exact(&mut query).await?;
                    query[2] |= 0x80;
                    tokio::time::sleep(Duration::from_millis(20)).await;
                    stream.write_u16(query.len() as u16).await?;
                    stream.write_all(&query).await?;
                }
                stream.flush().await?;
            }
        }

        fn upstreams(&self, spec: &str) -> Arc<DnsUpstreams> {
            let upstreams = Arc::new(DnsUpstreams::new());
            let spec = spec.replace("ADDR", &self.addr.to_string());
            upstreams.set(vec![DnsUpstream::parse(&spec).unwrap()]);
            let tls = iroh::tls::CaTlsConfig::insecure_skip_verify()
                .client_config(iroh::tls::default_provider())
                .unwrap();
            upstreams.tls.set(Arc::new(tls)).unwrap();
            upstreams
        }

        fn take_connections(&self) -> usize {
            self.connections
                .swap(0, std::sync::atomic::Ordering::SeqCst)
        }
    }

    #[tokio::test]
    async fn dot_connections_are_reused_and_replaced() {
        let server = TlsServer::start(false).await;
        let upstreams = server.upstreams("tls://ADDR");
        let names: Vec<_> = (0..20).map(|i| format!("{i}.example.")).collect();
        let burst: FuturesUnordered<_> = names.iter().map(|name| ask(&upstreams, name)).collect();
        let answers: Vec<_> = burst.collect().await;
        assert_eq!(answers, [Some(0); 20]);
        assert_eq!(server.take_connections(), MAX_DOT_CONNECTIONS, "burst");

        for (case, dead) in [("closed", false), ("dead", true)] {
            server.stop.send(dead).unwrap();
            assert_eq!(ask(&upstreams, case).await, Some(0), "{case}");
            assert_eq!(server.take_connections(), 1, "{case}");
        }
    }

    #[tokio::test]
    async fn rejected_queries_are_not_retried() {
        let server = TlsServer::start(true).await;
        let upstreams = server.upstreams("https://ADDR");
        let started = Instant::now();
        for name in ["a.example.", "b.example."] {
            assert_eq!(ask(&upstreams, name).await, Some(2), "{name}");
        }
        assert!(started.elapsed() < Duration::from_secs(1));
        assert_eq!(server.take_connections(), 1);
    }
}
