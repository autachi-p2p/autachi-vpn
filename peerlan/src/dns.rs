//! DNS forwarding and trusted-network DNS handling.
//!
//! Queries inside trusted root domains are answered from signed snapshots;
//! everything else is forwarded to the configured upstreams when peerlan is the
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
use n0_future::FutureExt;
use n0_future::boxed::BoxFuture;
use std::collections::HashMap;
use std::fmt;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::{Arc, Mutex, OnceLock, RwLock};
use std::time::{Duration, SystemTime};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::UdpSocket;
use tokio::sync::Notify;
use tokio::time::timeout;
use tracing::{debug, warn};

/// The virtual IPv6 address PeerLAN's DNS server answers on.
///
/// System resolvers (macOS SCDynamicStore, Linux per-link DNS, Windows NRPT)
/// always query port 53, and port 53 on a shared host address may already be
/// owned by another DNS server. Instead of binding `:53` on the host, DNS
/// queries to this address are routed into the TUN (it lives in PeerLAN's own
/// `0200::/8`) and answered in the packet path — no host-level `:53` socket is
/// needed.
pub const MAGIC_DNS_IPV6: Ipv6Addr = Ipv6Addr::new(0x0200, 0, 0, 0, 0, 0, 0, 0x53);

/// Upstream DNS servers for queries outside trusted roots.
///
/// Desktop DNS configuration only routes trusted roots to the virtual
/// resolver, so everything else never reaches peerlan.  On Android the VPN
/// captures *every* system query (the resolver is set via
/// `VpnService.Builder.addDnsServer`), so PeerLAN must forward the queries it
/// cannot answer or internet browsing breaks while the VPN is up.  The app
/// points this at a loopback `DnsResolver.rawQuery` proxy so the device's
/// Private DNS (DoT/DoH) is honored.
///
/// The config option `dns_upstreams` replaces that mechanism: it lists DoH /
/// DoT servers which peerlan queries directly (no app-side proxy).  Entries are
/// tried in order until one returns a usable answer.
///
/// # Negative caching
///
/// A transport failure marks the upstream *negative* for
/// `NEGATIVE_CACHE_WINDOW`: lookups skip it and only use the known-working
/// entries, so a dead server does not cost every query its timeout.  A DNS
/// error response (SERVFAIL, REFUSED, ...) causes the next upstream to be
/// tried but does not mark a working server negative, because the error may
/// be query-specific; an already-negative server has its window extended.  Once
/// a negative entry's window has passed, the next lookup re-tests it in
/// parallel with the known-working entry and returns the first usable answer
/// immediately; the other branches finish in the background and update the
/// cache (recovered entries become working again, unreachable ones stay
/// negative for another window).  Only one lookup performs that parallel
/// re-test at a time — while it runs, other lookups use the known-working
/// entries, or try all entries if none is known-working.
pub struct DnsUpstreams {
    state: RwLock<UpstreamState>,
    /// HTTP client for DoH forwarding, built lazily on first use and replaced
    /// by [`reset_transport`] after a network change (the old client's pooled
    /// connections are then dropped).
    http: Mutex<Option<Arc<reqwest::Client>>>,
    /// TLS configuration for DoT/DoH forwarding, built lazily on first use.
    tls: OnceLock<Arc<tokio_rustls::rustls::ClientConfig>>,
    /// Reusable DoT connections, one per server.  A connection is taken out of
    /// the cache for one exchange and put back afterwards, so it is never used
    /// by two queries at once; concurrent queries (DNS is answered in spawned
    /// tasks) simply open a second connection.
    dot_conns: Mutex<Vec<DotConn>>,
    /// TTL-based cache of forwarded answers (bounded by [`MAX_CACHE_BYTES`]).
    cache: Mutex<DnsCache>,
    /// How long a negative entry stays out of rotation before being re-tested
    /// (in nanoseconds; atomic so the test-only setter needs no `&mut`).
    negative_window_nanos: std::sync::atomic::AtomicU64,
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

/// The configured upstreams plus their negative-cache health state.
#[derive(Default)]
struct UpstreamState {
    upstreams: Vec<DnsUpstream>,
    /// When each upstream was last marked negative (`None` = healthy).  A
    /// negative entry is skipped for [`DnsUpstreams::negative_window`], then
    /// re-tested by a parallel probe.
    negative_since: Vec<Option<SystemTime>>,
    /// Whether a parallel re-test of expired negative entries is running.
    /// While set, lookups use only the known-working entries.
    probe_in_flight: bool,
}

impl Default for DnsUpstreams {
    fn default() -> Self {
        Self {
            state: RwLock::new(UpstreamState::default()),
            http: Mutex::new(None),
            tls: OnceLock::new(),
            dot_conns: Mutex::new(Vec::new()),
            cache: Mutex::new(DnsCache::default()),
            negative_window_nanos: std::sync::atomic::AtomicU64::new(
                NEGATIVE_CACHE_WINDOW.as_nanos() as u64,
            ),
            base: OnceLock::new(),
            last_used: Mutex::new(SystemTime::now()),
            idle_notify: Notify::new(),
            idle_task: OnceLock::new(),
        }
    }
}

/// A cached DNS-over-TLS connection for one server.
struct DotConn {
    hostname: String,
    port: u16,
    stream: Option<tokio_rustls::client::TlsStream<tokio::net::TcpStream>>,
}

/// A reqwest DNS resolver for DoH requests.
///
/// Resolves the DoH server's hostname through the base resolver — the
/// configured IP-only DoH/DoT/UDP servers, never the system resolver — so a
/// catch-all desktop DNS cannot route the lookup back through the tunnel into
/// the magic resolver.  IP literals pass through unchanged.
#[derive(Clone)]
struct BaseDnsResolver {
    upstreams: Arc<DnsUpstreams>,
}

impl reqwest::dns::Resolve for BaseDnsResolver {
    fn resolve(&self, name: reqwest::dns::Name) -> reqwest::dns::Resolving {
        let upstreams = self.upstreams.clone();
        let host = name.as_str().to_string();
        Box::pin(async move {
            let ip = upstreams.resolve_upstream_host(&host).await.ok_or_else(
                || -> Box<dyn std::error::Error + Send + Sync> {
                    Box::new(std::io::Error::other(format!(
                        "base resolver could not resolve {host}"
                    )))
                },
            )?;
            let addrs: reqwest::dns::Addrs = Box::new(std::iter::once(SocketAddr::new(ip, 0)));
            Ok(addrs)
        })
    }
}

impl DnsUpstreams {
    pub fn new() -> Self {
        Self::default()
    }

    /// Replace the upstream set and reset all health state.  Entries are tried
    /// in order on failure.
    pub fn set(&self, servers: Vec<DnsUpstream>) {
        let n = servers.len();
        *self.state.write().expect("dns upstreams lock poisoned") = UpstreamState {
            upstreams: servers,
            negative_since: vec![None; n],
            probe_in_flight: false,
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

    /// Snapshot of the upstreams, their health and the probe flag for one
    /// lookup.
    fn snapshot(&self) -> (Vec<DnsUpstream>, Vec<Option<SystemTime>>, bool) {
        let state = self.state.read().expect("dns upstreams lock poisoned");
        (
            state.upstreams.clone(),
            state.negative_since.clone(),
            state.probe_in_flight,
        )
    }

    /// Marks an upstream healthy (`working`) or negative (cache window starts
    /// now).  A no-op when the upstream is no longer configured.
    fn mark_health(&self, upstream: &DnsUpstream, working: bool) {
        let mut state = self.state.write().expect("dns upstreams lock poisoned");
        if let Some(idx) = state.upstreams.iter().position(|u| u == upstream) {
            state.negative_since[idx] = if working {
                None
            } else {
                Some(SystemTime::now())
            };
        }
    }

    /// Extends the negative window of an upstream that was already negative
    /// and just answered with a DNS error, so it is not re-probed on every
    /// lookup.  A working upstream is left working: the error may be specific
    /// to this query.
    fn mark_error(&self, upstream: &DnsUpstream) {
        let mut state = self.state.write().expect("dns upstreams lock poisoned");
        if let Some(idx) = state.upstreams.iter().position(|u| u == upstream)
            && state.negative_since[idx].is_some()
        {
            state.negative_since[idx] = Some(SystemTime::now());
        }
    }

    /// Atomically claims the parallel re-test slot; returns `false` when a
    /// re-test is already running (then the lookup must use the working
    /// entries directly).
    fn try_claim_probe(&self) -> bool {
        let mut state = self.state.write().expect("dns upstreams lock poisoned");
        if state.probe_in_flight {
            return false;
        }
        state.probe_in_flight = true;
        true
    }

    /// Releases the parallel re-test slot once all probe branches finished.
    fn release_probe(&self) {
        self.state
            .write()
            .expect("dns upstreams lock poisoned")
            .probe_in_flight = false;
    }

    /// The current negative-cache window.
    fn negative_window(&self) -> Duration {
        use std::sync::atomic::Ordering;
        Duration::from_nanos(self.negative_window_nanos.load(Ordering::Relaxed))
    }

    /// The shared DoH HTTP client (created on first use, replaced by
    /// [`reset_transport`] so a network change drops the stale pooled
    /// connections).  Hostname resolution goes through [`BaseDnsResolver`],
    /// which resolves the DoH server's hostname via the base resolver (never
    /// the system resolver) — so a catch-all desktop DNS cannot loop the
    /// lookup back through the tunnel.
    fn http_client(self: &Arc<Self>) -> Arc<reqwest::Client> {
        let mut guard = self.http.lock().expect("dns http client lock poisoned");
        if let Some(client) = guard.as_ref() {
            return client.clone();
        }
        let mut tls = (*self.tls_config()).clone();
        // Preconfigured TLS does not add ALPN itself; without h2 some DoH
        // servers (e.g. Quad9) reject the HTTP/1.1 request with 505.
        tls.alpn_protocols = vec![b"h2".to_vec(), b"http/1.1".to_vec()];
        let resolver = BaseDnsResolver {
            upstreams: self.clone(),
        };
        let client = Arc::new(
            reqwest::Client::builder()
                .tls_backend_preconfigured(tls)
                .dns_resolver(resolver)
                // Idle pooled connections are closed after DNS_IDLE_TIMEOUT
                // and HTTP/2 never pings idle connections, so no keepalive
                // traffic keeps the radio busy in the background.
                .pool_idle_timeout(DNS_IDLE_TIMEOUT)
                .http2_keep_alive_while_idle(false)
                .build()
                .expect("failed to build DoH HTTP client"),
        );
        *guard = Some(client.clone());
        client
    }

    /// Drops all cached transport state: the DoH client's pooled connections,
    /// cached DoT streams and the upstream negative-health marks.
    ///
    /// Called on standby wakeup / network change (see
    /// [`crate::protocol::NetworkEvents::network_change`]): connections that
    /// survived a sleep or a network switch are zombies — the peers closed
    /// their side while the network was away — so the first query on them
    /// would hang until the per-query timeout instead of reconnecting right
    /// away.  Dropping them makes the next query start fresh, and clearing
    /// the negative marks lets every upstream be re-tested on the new network
    /// immediately.  The base resolver's transport is reset the same way.
    /// The base resolver's 24h hostname cache is deliberately *not* cleared:
    /// if the new network makes a DoH/DoT upstream fail, that failure already
    /// clears the affected entry (see `Self::clear_base_host`).
    pub fn reset_transport(&self) {
        *self.http.lock().expect("dns http client lock poisoned") = None;
        self.dot_conns
            .lock()
            .expect("dot conns lock poisoned")
            .clear();
        self.state
            .write()
            .expect("dns upstreams lock poisoned")
            .negative_since
            .fill(None);
        if let Some(base) = self.base.get() {
            base.upstreams.reset_transport();
        }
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

    /// Disconnects the idle transport: drops the DoH client (closing its
    /// pooled connections) and the cached DoT streams.  Health state is
    /// preserved, so a healthy upstream stays healthy across idle disconnects.
    fn idle_disconnect(&self) {
        *self.http.lock().expect("dns http client lock poisoned") = None;
        self.dot_conns
            .lock()
            .expect("dot conns lock poisoned")
            .clear();
    }

    /// Clears the base resolver's cached address for `host`, called when the
    /// DoH/DoT upstream using it starts failing — a stale resolved address
    /// can be the cause, so the next attempt re-resolves.
    fn clear_base_host(&self, host: &str) {
        if let Some(base) = self.base.get() {
            base.clear_host(host);
        }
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

    /// Resolves an upstream hostname via the base resolver.  The base resolver
    /// is IP-only, so it works safely at any time — including while the VPN is
    /// up and the system DNS routes into the tunnel.  The system resolver is
    /// never used.
    ///
    /// IP literals are returned as they are.
    async fn resolve_upstream_host(&self, host: &str) -> Option<IpAddr> {
        if let Ok(ip) = host.parse() {
            return Some(ip);
        }
        let base = self.base.get()?;
        base.resolve_host(host).await
    }

    /// Takes the cached connection for `hostname:port`, if any.
    fn take_dot_conn(
        &self,
        hostname: &str,
        port: u16,
    ) -> Option<tokio_rustls::client::TlsStream<tokio::net::TcpStream>> {
        self.dot_conns
            .lock()
            .expect("dot conns lock poisoned")
            .iter_mut()
            .find(|c| c.hostname == hostname && c.port == port)
            .and_then(|c| c.stream.take())
    }

    /// Returns a used connection for `hostname:port` to the cache.  `None`
    /// clears the cache slot so the next query reconnects.
    fn put_dot_conn(
        &self,
        hostname: &str,
        port: u16,
        stream: Option<tokio_rustls::client::TlsStream<tokio::net::TcpStream>>,
    ) {
        let mut conns = self.dot_conns.lock().expect("dot conns lock poisoned");
        match conns
            .iter_mut()
            .find(|c| c.hostname == hostname && c.port == port)
        {
            Some(c) => c.stream = stream,
            None => {
                if stream.is_some() {
                    conns.push(DotConn {
                        hostname: hostname.to_string(),
                        port,
                        stream,
                    });
                }
            }
        }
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

/// Our own DNS resolver used to resolve the `dns_upstreams` hostnames,
/// replacing the system resolver.
///
/// The entries are IP-only DoH/DoT/UDP servers (see
/// [`parse_base_resolver_entry`]); resolving the configured upstream
/// hostnames through them works at any time — even while the VPN is up and
/// the system DNS routes into the tunnel — because the base servers never
/// need the system resolver themselves.  Negative caching and fallback apply
/// exactly as for the forwarding upstreams.
#[derive(Clone)]
pub struct BaseResolver {
    upstreams: Arc<DnsUpstreams>,
    /// Resolved upstream hostnames (→ address), cached for [`BASE_CACHE_TTL`]
    /// regardless of the answer's TTL.  Entries survive network changes; a
    /// failing DoH/DoT server clears its own hostname's entry (see
    /// [`DnsUpstreams::clear_base_host`]) so the next attempt re-resolves.
    /// Shared across clones (they resolve the same upstream hostnames).
    cache: Arc<Mutex<HashMap<String, (IpAddr, SystemTime)>>>,
}

impl BaseResolver {
    /// Creates a resolver over the given IP-only servers, tried in order.
    pub fn new(entries: Vec<DnsUpstream>) -> Self {
        let upstreams = Arc::new(DnsUpstreams::new());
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

    /// Resolves `host` to an IPv4 or IPv6 address via the base servers.  An
    /// A query is tried first, then AAAA.
    ///
    /// The result is cached for `BASE_CACHE_TTL`, ignoring the answer's
    /// TTL: upstream hostnames change rarely, so re-resolving them on every
    /// connection would keep the base connections busy for no benefit.  The
    /// cache survives network changes and is only cleared when the DoH/DoT
    /// server that uses the hostname starts failing.
    ///
    /// Returns a boxed future: resolving goes through
    /// `forward_to_upstream` again (on the base servers), which would
    /// otherwise form an unboxed async-future cycle with the forwarding path
    /// that calls back into this method.
    pub fn resolve_host<'a>(
        &'a self,
        host: &'a str,
    ) -> std::pin::Pin<Box<dyn std::future::Future<Output = Option<IpAddr>> + Send + 'a>> {
        Box::pin(async move {
            if let Some(ip) = self.cached_address(host) {
                return Some(ip);
            }
            for qtype in [RecordType::A, RecordType::AAAA] {
                let query = build_host_query(host, qtype)?;
                if let Some(raw) = forward_to_upstream(&self.upstreams, &query).await
                    && let Some(ip) = parse_host_answer(&raw, qtype)
                {
                    self.cache_address(host, ip);
                    return Some(ip);
                }
            }
            None
        })
    }

    /// The cached address for `host`, if any (and not expired).
    fn cached_address(&self, host: &str) -> Option<IpAddr> {
        let now = SystemTime::now();
        let cache = self.cache.lock().expect("base cache lock poisoned");
        cache
            .get(host)
            .and_then(|(ip, expires)| (*expires > now).then_some(*ip))
    }

    /// Stores `host → ip` for [`BASE_CACHE_TTL`].
    fn cache_address(&self, host: &str, ip: IpAddr) {
        self.cache
            .lock()
            .expect("base cache lock poisoned")
            .insert(host.to_string(), (ip, SystemTime::now() + BASE_CACHE_TTL));
    }

    /// Clears the cached address for `host`, called when the DoH/DoT server
    /// using it starts failing — a stale resolved address can be the cause.
    pub(crate) fn clear_host(&self, host: &str) {
        self.cache
            .lock()
            .expect("base cache lock poisoned")
            .remove(host);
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

/// Extracts the first A/AAAA address of the given type from a raw DNS answer.
fn parse_host_answer(raw: &[u8], qtype: RecordType) -> Option<IpAddr> {
    let msg = Message::from_vec(raw).ok()?;
    msg.answers.iter().find_map(|record| {
        if record.record_type() != qtype {
            return None;
        }
        match &record.data {
            RData::A(ip) => Some(IpAddr::V4(ip.0)),
            RData::AAAA(ip) => Some(IpAddr::V6(ip.0)),
            _ => None,
        }
    })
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

/// [`iroh::dns::Resolver`] backed by PeerLAN's own upstreams, injected into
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

impl iroh::dns::Resolver for VpnResolver {
    fn lookup_ipv4(
        &self,
        host: String,
    ) -> BoxFuture<Result<iroh::dns::BoxIter<Ipv4Addr>, iroh::dns::DnsError>> {
        let upstreams = self.upstreams.clone();
        Box::pin(async move {
            let addrs: Vec<Ipv4Addr> = lookup_records(&upstreams, &host, RecordType::A)
                .await
                .into_iter()
                .filter_map(|rd| match rd {
                    RData::A(ip) => Some(ip.0),
                    _ => None,
                })
                .collect();
            if addrs.is_empty() {
                return Err(iroh::dns::DnsError::NoResponse {
                    meta: Default::default(),
                });
            }
            Ok(Box::new(addrs.into_iter()) as iroh::dns::BoxIter<Ipv4Addr>)
        })
    }

    fn lookup_ipv6(
        &self,
        host: String,
    ) -> BoxFuture<Result<iroh::dns::BoxIter<Ipv6Addr>, iroh::dns::DnsError>> {
        let upstreams = self.upstreams.clone();
        Box::pin(async move {
            let addrs: Vec<Ipv6Addr> = lookup_records(&upstreams, &host, RecordType::AAAA)
                .await
                .into_iter()
                .filter_map(|rd| match rd {
                    RData::AAAA(ip) => Some(ip.0),
                    _ => None,
                })
                .collect();
            if addrs.is_empty() {
                return Err(iroh::dns::DnsError::NoResponse {
                    meta: Default::default(),
                });
            }
            Ok(Box::new(addrs.into_iter()) as iroh::dns::BoxIter<Ipv6Addr>)
        })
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
            if records.is_empty() {
                return Err(iroh::dns::DnsError::NoResponse {
                    meta: Default::default(),
                });
            }
            Ok(Box::new(records.into_iter()) as iroh::dns::BoxIter<iroh::dns::TxtRecordData>)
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
        return match forward_to_upstream(upstreams, payload).await {
            Some(answer) => Some(answer),
            None => {
                if UPSTREAM_FAILURE_LOG.allow() {
                    warn!("All DNS upstreams failed for {name}");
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
/// How long an upstream stays out of rotation after a failure before it is
/// re-tested.
const NEGATIVE_CACHE_WINDOW: Duration = Duration::from_secs(20);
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
/// would keep the base connections busy for no benefit.  Entries survive
/// network changes; they are cleared only when the DoH/DoT server that uses
/// the hostname starts failing (a stale resolved address can be the cause).
const BASE_CACHE_TTL: Duration = Duration::from_secs(24 * 60 * 60);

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

/// Forward a raw DNS query to the configured upstreams and return the first
/// raw answer.
///
/// Cached answers are served within their TTL (see [`DnsUpstreams::cache_get`]
/// / [`DnsUpstreams::cache_put`]).  Negative entries (failed within
/// [`NEGATIVE_CACHE_WINDOW`]) are skipped, so a dead server does not cost every
/// query its timeout.  Once an entry's window has passed, the next lookup
/// re-tests it in parallel with the known-working entry (see
/// [`DnsUpstreams::parallel_probe`]) and returns the first answer immediately;
/// only one lookup runs that re-test at a time.
///
/// A response with a DNS error rcode (SERVFAIL, REFUSED, ...) is not a final
/// answer: the next upstream is tried, because the error can be specific to
/// that server's recursion or policy.  A working server stays in rotation; an
/// upstream that is already negative has its window extended so it is not
/// re-probed on every lookup.  If every upstream fails, an upstream error
/// response is returned to the client.
///
async fn forward_to_upstream(upstreams: &Arc<DnsUpstreams>, query: &[u8]) -> Option<Vec<u8>> {
    if let Some(answer) = upstreams.cache_get(query) {
        return Some(answer);
    }
    let answer = forward_to_upstream_uncached(upstreams, query).await;
    if let Some(answer) = &answer {
        upstreams.cache_put(query, answer);
        return Some(answer.clone());
    }
    answer
}

/// The outcome of forwarding a query to one upstream.
enum ForwardResult {
    /// A definitive answer the client can use (NOERROR or NXDOMAIN).
    Answer(Vec<u8>),
    /// The server responded, but with an error rcode.  Another upstream may
    /// still answer successfully, so this is not final; the response is kept
    /// in case every upstream fails.
    Error(Vec<u8>),
    /// The exchange itself failed (timeout, connect error, no response).
    Unreachable,
}

impl ForwardResult {
    fn from_response(response: Option<Vec<u8>>) -> Self {
        let Some(response) = response else {
            return Self::Unreachable;
        };
        match response_rcode(&response) {
            // NOERROR and NXDOMAIN are definitive answers.
            Some(0 | 3) => Self::Answer(response),
            // SERVFAIL, REFUSED and other server-side errors mean another
            // upstream may still resolve the query.
            Some(_) => Self::Error(response),
            None => Self::Unreachable,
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

async fn forward_to_upstream_uncached(
    upstreams: &Arc<DnsUpstreams>,
    query: &[u8],
) -> Option<Vec<u8>> {
    // Record transport use and make sure the idle-disconnect task is running
    // (it sleeps while no connections exist, so an idle VPN has no timer).
    upstreams.ensure_idle_task();
    upstreams.touch_used();

    let (list, negative_since, probe_in_flight) = upstreams.snapshot();
    let now = SystemTime::now();

    // Negative entries whose cache window has passed are due for a parallel
    // re-test alongside the first known-working entry.
    let expired: Vec<usize> = negative_since
        .iter()
        .enumerate()
        .filter_map(|(i, since)| {
            let passed = since
                .and_then(|t| now.duration_since(t).ok())
                .is_some_and(|d| d >= upstreams.negative_window());
            passed.then_some(i)
        })
        .collect();
    if !expired.is_empty() && !probe_in_flight && upstreams.try_claim_probe() {
        return upstreams
            .parallel_probe(list, negative_since, expired, query.to_vec())
            .await;
    }

    // Normal path: ordered fallback over the known-working entries; a failed
    // entry becomes negative for the cache window.  When nothing is known to
    // be working (e.g. right after a total outage, or while a parallel re-test
    // is running), every entry is tried in order so a recovery is picked up
    // without waiting for the re-test.  A DNS error response also falls
    // through to the next entry: a working server stays in rotation (the
    // error may be specific to this query), while an already-negative one has
    // its window extended so it is not re-probed on every lookup.
    let working: Vec<usize> = negative_since
        .iter()
        .enumerate()
        .filter_map(|(i, s)| s.is_none().then_some(i))
        .collect();
    let candidates = if working.is_empty() {
        (0..list.len()).collect()
    } else {
        working
    };

    let mut error_response = None;
    for i in candidates {
        let upstream = &list[i];
        match forward_via(upstreams, upstream, query).await {
            ForwardResult::Answer(answer) => {
                upstreams.mark_health(upstream, true);
                return Some(answer);
            }
            ForwardResult::Error(response) => {
                debug!("DNS upstream {upstream:?} returned an error, trying next");
                upstreams.mark_error(upstream);
                error_response.get_or_insert(response);
            }
            ForwardResult::Unreachable => {
                debug!("DNS upstream {upstream:?} failed, trying next");
                upstreams.mark_health(upstream, false);
            }
        }
    }
    error_response
}

impl DnsUpstreams {
    /// Re-tests expired negative entries in parallel with the first
    /// known-working entry (if any): the first usable answer is returned to
    /// the caller immediately, while the remaining branches finish in the
    /// background and update the negative cache — a recovered entry becomes
    /// working again, an unreachable one stays negative for another window.
    /// An error response does not count as recovery, but is returned to the
    /// caller if no branch produces an answer.  The probe slot is released
    /// once all branches have finished.
    async fn parallel_probe(
        self: &Arc<Self>,
        list: Vec<DnsUpstream>,
        negative_since: Vec<Option<SystemTime>>,
        expired: Vec<usize>,
        query: Vec<u8>,
    ) -> Option<Vec<u8>> {
        // Candidates: the expired negative entries plus the first
        // known-working entry (deduplicated).
        let mut candidates: Vec<DnsUpstream> = expired.iter().map(|&i| list[i].clone()).collect();
        if let Some(working) = negative_since
            .iter()
            .position(|s| s.is_none())
            .map(|i| list[i].clone())
            && !candidates.contains(&working)
        {
            candidates.push(working);
        }
        // Each branch forwards the query and updates its own health; results
        // are collected by a background task that forwards the first answer
        // to the caller and releases the probe slot when all branches are
        // done.
        let (first_tx, first_rx) = tokio::sync::oneshot::channel();
        let (result_tx, mut result_rx) = tokio::sync::mpsc::unbounded_channel();
        for upstream in candidates {
            let this = self.clone();
            let result_tx = result_tx.clone();
            let query = query.clone();
            tokio::spawn(async move {
                let result = forward_via(&this, &upstream, &query).await;
                match &result {
                    ForwardResult::Answer(_) => this.mark_health(&upstream, true),
                    ForwardResult::Unreachable => this.mark_health(&upstream, false),
                    // The server is reachable but failed this query.  A working
                    // server stays working; an already-negative one has its
                    // window extended so it is not re-probed on every lookup.
                    ForwardResult::Error(_) => this.mark_error(&upstream),
                }
                let _ = result_tx.send(result);
            });
        }
        drop(result_tx);

        let probe = self.clone();
        tokio::spawn(async move {
            // Forward the first usable answer to the caller immediately, then
            // keep draining so every branch's health update lands and the
            // probe slot is only released once all branches are done.
            let mut first_tx = Some(first_tx);
            let mut error_response = None;
            while let Some(result) = result_rx.recv().await {
                match result {
                    ForwardResult::Answer(answer) => {
                        if let Some(tx) = first_tx.take() {
                            let _ = tx.send(Some(answer));
                        }
                    }
                    ForwardResult::Error(response) => {
                        error_response.get_or_insert(response);
                    }
                    ForwardResult::Unreachable => {}
                }
            }
            if let Some(tx) = first_tx.take() {
                // Nothing recovered; pass an upstream error through if there
                // was one, otherwise the caller answers SERVFAIL.
                let _ = tx.send(error_response);
            }
            probe.release_probe();
        });

        first_rx.await.ok().flatten()
    }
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
    let answer = match timeout(limit, forward).await {
        Ok(Ok(answer)) => {
            debug!("DNS upstream {upstream} answered {} bytes", answer.len());
            Some(answer)
        }
        Ok(Err(e)) => {
            debug!("DNS forward to {upstream} failed: {e:#}");
            None
        }
        Err(_) => {
            debug!("DNS forward to {upstream} timed out");
            None
        }
    };
    if answer.is_none()
        && let Some(host) = upstream.hostname()
    {
        // The server started failing: a stale base-resolved address can be
        // the cause, so drop it and re-resolve on the next attempt.
        upstreams.clear_base_host(host);
    }
    ForwardResult::from_response(answer)
}

/// Forward a raw DNS query over classic UDP.
async fn forward_udp(upstream: SocketAddr, query: &[u8]) -> Result<Vec<u8>> {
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
    Ok(buf)
}

/// Forward a raw DNS query over DNS-over-TLS (RFC 7858): message framed by a
/// two-byte length prefix.  The TLS connection is reused across queries (it is
/// taken out of the cache for the duration of one exchange); a dead connection
/// is dropped and the next query reconnects.
async fn forward_dot(
    upstreams: &Arc<DnsUpstreams>,
    hostname: &str,
    port: u16,
    query: &[u8],
) -> Result<Vec<u8>> {
    let mut stream = match upstreams.take_dot_conn(hostname, port) {
        Some(stream) => stream,
        None => {
            // Hostnames are resolved via the base resolver (never the system
            // resolver — a catch-all desktop DNS must not route this lookup
            // back through the tunnel).
            let ip = upstreams
                .resolve_upstream_host(hostname)
                .await
                .context("could not resolve the server")?;
            let tcp = tokio::net::TcpStream::connect(SocketAddr::new(ip, port)).await?;
            let connector = tokio_rustls::TlsConnector::from(upstreams.tls_config());
            let server_name =
                tokio_rustls::rustls::pki_types::ServerName::try_from(hostname.to_string())?;
            connector.connect(server_name, tcp).await?
        }
    };

    let len = u16::try_from(query.len())?;
    stream.write_all(&len.to_be_bytes()).await?;
    stream.write_all(query).await?;
    stream.flush().await?;

    let mut len_buf = [0u8; 2];
    stream.read_exact(&mut len_buf).await?;
    let mut answer = vec![0u8; u16::from_be_bytes(len_buf) as usize];
    stream.read_exact(&mut answer).await?;

    // A healthy connection is cached for the next query; on any failure
    // above the stream is dropped so the next query reconnects.
    upstreams.put_dot_conn(hostname, port, Some(stream));
    Ok(answer)
}

/// Forward a raw DNS query over DNS-over-HTTPS (RFC 8484): a POST with the
/// raw query as `application/dns-message` body, the answer returned verbatim
/// so EDNS(0)/DNSSEC records survive.
async fn forward_doh(
    upstreams: &Arc<DnsUpstreams>,
    url: &url::Url,
    query: &[u8],
) -> Result<Vec<u8>> {
    let response = upstreams
        .http_client()
        .post(url.clone())
        .header("Content-Type", "application/dns-message")
        .header("Accept", "application/dns-message")
        .body(query.to_vec())
        .send()
        .await?;
    anyhow::ensure!(
        response.status().is_success(),
        "returned {}",
        response.status()
    );
    Ok(response.bytes().await?.to_vec())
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
        let name = Name::from_ascii("sync.example.peerlan.").unwrap();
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

    #[test]
    fn parse_host_answer_extracts_addresses() {
        let mut msg = Message::new(0, MessageType::Response, OpCode::Query);
        msg.answers.push(Record::from_rdata(
            Name::from_ascii("example.com.").unwrap(),
            60,
            RData::A("192.0.2.9".parse().unwrap()),
        ));
        let raw = msg.to_vec().unwrap();
        assert_eq!(
            parse_host_answer(&raw, RecordType::A),
            Some(IpAddr::V4("192.0.2.9".parse().unwrap()))
        );
    }
}
