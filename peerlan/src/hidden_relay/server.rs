//! The relay server behind a hidden UDP port.
//!
//! A packet of an existing session goes to `Sessions`.  Everything else is
//! either a handshake datagram or dropped.  A handshake goes through the
//! checks cheapest first and is dropped silently at the first failure, so
//! unauthorized senders cost almost nothing and learn nothing:
//!
//! 1. the datagram's MAC: only people who know the relay's public key can
//!    create it, so other people's junk can't use up the rate limits.  Its
//!    key changes every 2 minutes, so recorded datagrams stop working after
//!    a few minutes,
//!    - while the relay is busy, a cookie that proves the client's address
//!      (see `cookie`); without one, the relay only answers with a cookie,
//! 2. rate limits per sender (IPv4 address or IPv6 /64) and per IPv6 /48,
//! 3. reassembly: a handshake arrives as several datagrams, which wait in
//!    `Reassembly` until the last one is there,
//! 4. replay check: every handshake is accepted at most once,
//! 5. decryption (the expensive part; limited per second across all senders),
//! 6. the encrypted timestamp within ±`MAX_CLOCK_SKEW`,
//! 7. the client is a member of one of the relay's closed networks,
//! 8. its signature.
//!
//! Only then does the relay create its part of the session secret (see
//! [`iroh_utils::hidden_relay::handshake`]) and answer.

use super::RelayServerConfig;
use super::cookie::Cookies;
use super::rate::{Limit, MovingWindow, SenderLimits};
use super::reassembly::{Chunk, Reassembly};
use super::sessions::{Route, Sessions};
use crate::networks::{Fingerprint, Networks};
use anyhow::{Context, Result};
use iroh::EndpointId;
use iroh_utils::hidden_relay::handshake::{
    AcceptedHiddenRelayHandshake, HiddenRelayHandshake, HiddenRelayHandshakeId, MAC_LIFETIME_MS,
    check_fragment, cookie_reply,
};
use iroh_utils::hidden_relay::keys::RelaySecretKey;
use iroh_utils::hidden_relay::session::HiddenRelaySessionId;
use noq_udp::{BATCH_SIZE, RecvMeta, Transmit, UdpSocketState};
use std::collections::HashMap;
use std::io::{self, IoSliceMut};
use std::net::{Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::Arc;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};
use tokio::io::Interest;
use tokio::net::UdpSocket;
use tokio::sync::mpsc;
use tokio_util::task::AbortOnDropHandle;
use tracing::{debug, info, warn};

/// Largest accepted difference between a handshake's timestamp and our clock.
const MAX_CLOCK_SKEW: Duration = Duration::from_secs(120);
/// Handshake datagrams accepted per sender: a client sends a handshake of 3
/// datagrams up to once a second.
const SENDER_LIMIT: Limit = Limit {
    max: 45,
    per: Duration::from_secs(10),
};
/// Handshake datagrams accepted per IPv6 /48 together, as much as for ten
/// senders.  Some mobile carriers put many customers into one /48; an
/// attacker among them would rarely use up 150 handshakes per 10 s.
const NETWORK_LIMIT: Limit = Limit {
    max: 450,
    per: Duration::from_secs(10),
};
/// Handshakes decrypted across all senders, bounding the CPU spent.
const DECRYPT_LIMIT: Limit = Limit {
    max: 200,
    per: Duration::from_secs(1),
};
/// Cookie replies across all senders.  Each one is a 41-byte packet to a
/// possibly forged address, so this bounds what the relay sends to victims of
/// forged addresses to about 80 KB/s.
const COOKIE_REPLY_LIMIT: Limit = Limit {
    max: 2000,
    per: Duration::from_secs(1),
};
/// How long the relay keeps asking for cookies after it was last busy, so
/// that it doesn't switch back and forth during an attack.
const BUSY_TIME: Duration = Duration::from_secs(10);
/// How often unused sessions end and expired memberships are noticed.
const REFRESH_INTERVAL: Duration = Duration::from_secs(10);
/// Absorbs bursts while the relay is busy.
const SOCKET_BUFFER: usize = 4 << 20;
/// Room for one received datagram.
const DATAGRAM_SIZE: usize = 1500;

/// Binds the port and serves the relay until the handle is dropped.
pub fn start(
    config: RelayServerConfig,
    key: RelaySecretKey,
    networks: Arc<Networks>,
) -> Result<AbortOnDropHandle<()>> {
    if !networks.can_check_members(&config.networks) {
        warn!(
            "Hidden relay: this node doesn't have the members list of any selected network yet, so \
             nobody can use the relay. It must be a seed or DNS-listed server of a closed network."
        );
    }
    spawn(config, key, networks, Handshakes::default())
}

fn spawn(
    config: RelayServerConfig,
    key: RelaySecretKey,
    networks: Arc<Networks>,
    handshakes: Handshakes,
) -> Result<AbortOnDropHandle<()>> {
    let sockets = Sockets::bind(config.port)
        .with_context(|| format!("hidden relay: cannot bind UDP port {}", config.port))?;
    info!("Hidden relay serves UDP port {}", config.port);
    let relay = Relay {
        sessions: Sessions::new(key.public().id()),
        handshakes,
        key: Arc::new(key),
        config,
        networks,
    };
    Ok(AbortOnDropHandle::new(tokio::spawn(relay.run(sockets))))
}

struct Relay {
    key: Arc<RelaySecretKey>,
    config: RelayServerConfig,
    networks: Arc<Networks>,
    sessions: Sessions,
    handshakes: Handshakes,
}

/// What is remembered to reject handshakes.
struct Handshakes {
    reassembly: Reassembly,
    senders: SenderLimits,
    decrypted: MovingWindow,
    cookies: Cookies,
    cookie_replies: MovingWindow,
    /// Until when the relay asks for cookies.
    busy_until: Option<Instant>,
    /// Accepted handshakes and when (in Unix milliseconds) they can be
    /// forgotten: their MAC is then too old anyway.
    accepted: HashMap<[u8; 32], u64>,
}

impl Handshakes {
    /// Whether the relay asks for cookies: while it decrypts at least half
    /// of its limit or a table is at least half full, and `BUSY_TIME` after.
    fn is_busy(&mut self, now: Instant) -> bool {
        if self.decrypted.count(now, DECRYPT_LIMIT) >= DECRYPT_LIMIT.max / 2
            || self.reassembly.is_half_full()
            || self.senders.is_half_full()
        {
            if self.busy_until.is_none_or(|until| until <= now) {
                info!("Hidden relay: busy, asking for cookies");
            }
            self.busy_until = Some(now + BUSY_TIME);
        }
        self.busy_until.is_some_and(|until| now < until)
    }
}

impl Default for Handshakes {
    fn default() -> Self {
        Self {
            reassembly: Reassembly::default(),
            senders: SenderLimits::new(SENDER_LIMIT, NETWORK_LIMIT),
            decrypted: MovingWindow::default(),
            cookies: Cookies::new(Instant::now()),
            cookie_replies: MovingWindow::default(),
            busy_until: None,
            accepted: HashMap::new(),
        }
    }
}

/// A handshake that passed all checks.
struct Verified {
    accepted: AcceptedHiddenRelayHandshake,
    msg_id: HiddenRelayHandshakeId,
    replay_id: [u8; 32],
    networks: Vec<Fingerprint>,
    route: Route,
}

impl Relay {
    async fn run(mut self, sockets: Sockets) {
        let (verified_tx, mut verified_rx) = mpsc::channel(64);
        let mut changes = self.networks.network_changes();
        let mut refresh = tokio::time::interval(REFRESH_INTERVAL);
        let mut batch = Batch::new(&sockets);
        loop {
            tokio::select! {
                received = sockets.recv(&mut batch) => {
                    let now = Instant::now();
                    batch.for_each(received, |packet, route| {
                        if HiddenRelaySessionId::of_packet(packet).is_some_and(|id| self.sessions.contains(&id)) {
                            if let Some((packet, to)) = self.sessions.receive(packet, route, now) {
                                sockets.send(&packet, to);
                            }
                        } else if let Some((msg_id, message)) = self.handshake(packet, route, now, &sockets) {
                            self.verify(msg_id, message, route, verified_tx.clone());
                        }
                    });
                }
                Some(verified) = verified_rx.recv() => self.accept(verified, &sockets),
                Ok(()) = changes.changed() => self.refresh(),
                _ = refresh.tick() => self.refresh(),
            }
        }
    }

    /// Steps 1–5 up to the decryption, for a single datagram.  Returns the
    /// handshake when its last missing datagram arrives.
    fn handshake(
        &mut self,
        datagram: &[u8],
        route: Route,
        now: Instant,
        sockets: &Sockets,
    ) -> Option<(HiddenRelayHandshakeId, HiddenRelayHandshake)> {
        let fragment = check_fragment(self.key.public(), datagram, unix_ms())?;
        let handshakes = &mut self.handshakes;
        let proven = fragment.has_cookie_mac()
            && handshakes
                .cookies
                .is_valid(route.client, now, |cookie| fragment.has_cookie(cookie));
        if !proven && handshakes.is_busy(now) {
            // One reply per handshake, not per datagram.
            if fragment.index == 0 && handshakes.cookie_replies.allow(now, COOKIE_REPLY_LIMIT) {
                let cookie = handshakes.cookies.cookie(route.client, now);
                let reply = cookie_reply(self.key.public(), &fragment.msg_id, &cookie);
                sockets.send(&reply, route);
            }
            return None;
        }
        if !handshakes.senders.allow(route.client.ip(), now) {
            return None;
        }
        let msg_id = fragment.msg_id;
        let chunk = Chunk {
            msg_id: fragment.msg_id,
            index: fragment.index,
            chunk: fragment.chunk,
        };
        let message = handshakes.reassembly.add(route.client, chunk, now)?;
        let message = HiddenRelayHandshake::parse(&message)?;
        if handshakes.accepted.contains_key(&message.replay_id())
            || !handshakes.decrypted.allow(now, DECRYPT_LIMIT)
        {
            return None;
        }
        Some((msg_id, message))
    }

    /// Steps 5–8, on a blocking thread because of the decryption.
    fn verify(
        &self,
        msg_id: HiddenRelayHandshakeId,
        message: HiddenRelayHandshake,
        route: Route,
        verified: mpsc::Sender<Verified>,
    ) {
        let key = self.key.clone();
        let networks = self.networks.clone();
        let selection = self.config.networks.clone();
        tokio::task::spawn_blocking(move || {
            let Some(opened) = message.open(&key) else {
                debug!("handshake does not decrypt");
                return;
            };
            if opened.timestamp_ms.abs_diff(unix_ms()) > MAX_CLOCK_SKEW.as_millis() as u64 {
                debug!("handshake with a wrong timestamp");
                return;
            }
            let networks = networks.memberships(&selection, opened.client);
            let client = opened.client.fmt_short();
            if networks.is_empty() {
                debug!("handshake of {client}: not a member");
                return;
            }
            if !opened.verify() {
                debug!("handshake of {client}: wrong signature");
                return;
            }
            let _ = verified.blocking_send(Verified {
                accepted: opened.accept(),
                msg_id,
                replay_id: message.replay_id(),
                networks,
                route,
            });
        });
    }

    /// Creates the session and answers.
    fn accept(&mut self, verified: Verified, sockets: &Sockets) {
        let Verified {
            accepted,
            msg_id,
            replay_id,
            networks,
            route,
        } = verified;
        let forget_at = unix_ms().saturating_add(MAC_LIFETIME_MS);
        // Checked again: two copies may have been verified at the same time.
        let known = self.handshakes.accepted.insert(replay_id, forget_at);
        if known.is_some() {
            return;
        }
        let secret = accepted.session_secret();
        let now = Instant::now();
        let Some(id) = self
            .sessions
            .add_member(accepted.client, networks, secret, route, now)
        else {
            warn!("Hidden relay: too many sessions, ignoring a member");
            return;
        };
        info!(
            "Hidden relay: new session for {} ({} in total)",
            accepted.client.fmt_short(),
            self.sessions.len()
        );
        for datagram in accepted.answer(&msg_id, id) {
            sockets.send(&datagram, route);
        }
    }

    /// Ends the sessions of former members and forgets what has expired.
    fn refresh(&mut self) {
        let now = Instant::now();
        let now_ms = unix_ms();
        let handshakes = &mut self.handshakes;
        handshakes.accepted.retain(|_, until| *until >= now_ms);
        handshakes.reassembly.remove_expired(now);
        handshakes.senders.remove_expired(now);
        let members = self.networks.members_by_network(&self.config.networks);
        let memberships = |endpoint: EndpointId| {
            members
                .iter()
                .filter(|(_, members)| members.contains(&endpoint))
                .map(|(network, _)| *network)
                .collect()
        };
        self.sessions.refresh(&memberships, now);
    }
}

/// The current time in milliseconds since the Unix epoch.
fn unix_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or_default()
}

struct Socket {
    io: UdpSocket,
    state: UdpSocketState,
}

impl Socket {
    fn bind(addr: SocketAddr) -> io::Result<Self> {
        let socket = socket2::Socket::new(
            socket2::Domain::for_address(addr),
            socket2::Type::DGRAM,
            Some(socket2::Protocol::UDP),
        )?;
        if addr.is_ipv6() {
            socket.set_only_v6(true)?;
        }
        socket.bind(&addr.into())?;
        // Best effort: the OS may allow less.
        let _ = socket.set_recv_buffer_size(SOCKET_BUFFER);
        let _ = socket.set_send_buffer_size(SOCKET_BUFFER);
        let state = UdpSocketState::new((&socket).into())?;
        #[cfg(target_os = "linux")]
        allow_fragmentation(&socket, addr.is_ipv4())?;
        let io = UdpSocket::from_std(socket.into())?;
        Ok(Self { io, state })
    }

    /// Receives up to [`BATCH_SIZE`] buffers, if there are any.
    fn try_recv(&self, batch: &mut Batch) -> io::Result<usize> {
        let mut slices: Vec<IoSliceMut<'_>> = batch
            .buffer
            .chunks_mut(batch.slot)
            .map(IoSliceMut::new)
            .collect();
        self.io.try_io(Interest::READABLE, || {
            self.state
                .recv((&self.io).into(), &mut slices, &mut batch.metas)
        })
    }
}

/// `UdpSocketState` forbids IP fragmentation, which QUIC wants for finding the
/// largest packet size.  Our packets are up to 97 bytes larger than the
/// clients' QUIC packets (an app's datagram with its sender and target), which already are as small as QUIC allows in some
/// networks (e.g. within another VPN), so let the OS split them there.
#[cfg(target_os = "linux")]
fn allow_fragmentation(socket: &socket2::Socket, ipv4: bool) -> io::Result<()> {
    use std::os::fd::AsRawFd;
    let set = |level, name, value: libc::c_int| {
        // SAFETY: `value` is a valid c_int for the duration of the call.
        let result = unsafe {
            libc::setsockopt(
                socket.as_raw_fd(),
                level,
                name,
                (&raw const value).cast(),
                size_of::<libc::c_int>() as libc::socklen_t,
            )
        };
        if result == 0 {
            Ok(())
        } else {
            Err(io::Error::last_os_error())
        }
    };
    if ipv4 {
        return set(
            libc::IPPROTO_IP,
            libc::IP_MTU_DISCOVER,
            libc::IP_PMTUDISC_WANT,
        );
    }
    set(
        libc::IPPROTO_IPV6,
        libc::IPV6_MTU_DISCOVER,
        libc::IPV6_PMTUDISC_WANT,
    )?;
    set(libc::IPPROTO_IPV6, libc::IPV6_DONTFRAG, 0)
}

/// One socket per address family; at least one exists.
struct Sockets {
    v4: Option<Socket>,
    v6: Option<Socket>,
}

impl Sockets {
    fn bind(port: u16) -> io::Result<Self> {
        let v4 = Socket::bind((Ipv4Addr::UNSPECIFIED, port).into());
        let v6 = Socket::bind((Ipv6Addr::UNSPECIFIED, port).into());
        match (v4, v6) {
            (Ok(v4), v6) => {
                if let Err(e) = &v6 {
                    warn!("Hidden relay: no IPv6: {e}");
                }
                Ok(Self {
                    v4: Some(v4),
                    v6: v6.ok(),
                })
            }
            (Err(e), Ok(v6)) if e.kind() != io::ErrorKind::AddrInUse => {
                warn!("Hidden relay: no IPv4: {e}");
                Ok(Self {
                    v4: None,
                    v6: Some(v6),
                })
            }
            (Err(e), _) => Err(e),
        }
    }

    /// Waits for datagrams; returns how many buffers of `batch` have some.
    async fn recv(&self, batch: &mut Batch) -> usize {
        loop {
            let (socket, ready) = tokio::select! {
                ready = readable(&self.v4) => (&self.v4, ready),
                ready = readable(&self.v6) => (&self.v6, ready),
            };
            let Some(socket) = socket else { continue };
            match ready.and_then(|()| socket.try_recv(batch)) {
                Ok(received) => return received,
                Err(e) if e.kind() == io::ErrorKind::WouldBlock => {}
                Err(e) => {
                    debug!("hidden relay: receiving failed: {e}");
                    tokio::time::sleep(Duration::from_millis(10)).await;
                }
            }
        }
    }

    /// Sends a packet, or drops it if the socket's buffer is full.
    fn send(&self, packet: &[u8], to: Route) {
        let socket = if to.client.is_ipv4() {
            &self.v4
        } else {
            &self.v6
        };
        let Some(socket) = socket else { return };
        let transmit = Transmit {
            destination: to.client,
            ecn: None,
            contents: packet,
            segment_size: None,
            src_ip: to.local,
        };
        let sent = socket.io.try_io(Interest::WRITABLE, || {
            socket.state.try_send((&socket.io).into(), &transmit)
        });
        if let Err(e) = sent {
            debug!("hidden relay: sending failed: {e}");
        }
    }
}

async fn readable(socket: &Option<Socket>) -> io::Result<()> {
    match socket {
        Some(socket) => socket.io.readable().await,
        None => std::future::pending().await,
    }
}

/// Buffers for datagrams received with one system call.
struct Batch {
    buffer: Vec<u8>,
    /// Size of one buffer.  The OS may put several datagrams of the same
    /// sender into it.
    slot: usize,
    metas: [RecvMeta; BATCH_SIZE],
}

impl Batch {
    fn new(sockets: &Sockets) -> Self {
        let per_slot = [&sockets.v4, &sockets.v6]
            .into_iter()
            .flatten()
            .map(|socket| socket.state.gro_segments().get())
            .max()
            .unwrap_or(1);
        let slot = DATAGRAM_SIZE * per_slot;
        Self {
            buffer: vec![0; slot * BATCH_SIZE],
            slot,
            metas: [RecvMeta::default(); BATCH_SIZE],
        }
    }

    /// Calls `f` for each datagram in the first `count` buffers.
    fn for_each(&mut self, count: usize, mut f: impl FnMut(&mut [u8], Route)) {
        let buffers = self.buffer.chunks_mut(self.slot);
        for (buffer, meta) in buffers.zip(&self.metas).take(count) {
            let route = Route {
                client: meta.addr,
                local: meta.dst_ip,
            };
            let len = meta.len.min(buffer.len());
            for datagram in buffer[..len].chunks_mut(meta.stride.max(1)) {
                f(datagram, route);
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::access::NetworkSelection;
    use crate::networks::{
        EndpointEntry, EntriesJws, GrantPolicy, GrantSecretKey, NetworkRelays, RootGrant,
        SigningGrant,
    };
    use iroh::SecretKey;
    use iroh_utils::hidden_relay::proxy::{
        HiddenRelayProxy, HiddenRelayProxyTarget, HiddenRelayProxyTargets, relay_sets,
    };
    use iroh_utils::hidden_relay::{HiddenRelay, RelayId};
    use iroh_utils::{NodeIdentity, RelayPool, RelayPoolOptions, RelaySetSpec};
    use time::OffsetDateTime;

    const ALPN: &[u8] = b"hidden-relay-test";

    /// A closed network with the given seeds, who are its members.
    async fn network(dir: &std::path::Path, members: &[EndpointId]) -> Arc<Networks> {
        let now = OffsetDateTime::now_utc();
        let (root_key, signing_key) = (GrantSecretKey::generate(), GrantSecretKey::generate());
        let root = RootGrant::generate("test.peerlan", None, None, &root_key).unwrap();
        let seeds: Vec<_> = members
            .iter()
            .map(|id| EndpointEntry::new(*id, "member"))
            .collect();
        let signing = SigningGrant::sign(
            &root,
            &root_key,
            &signing_key,
            &GrantPolicy::new(&seeds, false, NetworkRelays::N0),
            now,
            None,
            None,
        )
        .unwrap();
        let entries =
            EntriesJws::sign("records: []\n", now, &root, &signing, &signing_key).unwrap();
        let networks = Networks::load(dir).unwrap();
        networks
            .import_bundle(&entries.jws, None, None, None)
            .await
            .unwrap();
        networks
    }

    struct Node {
        endpoint: iroh::Endpoint,
        pool: RelayPool,
        /// The proxy that this node, an app, uses.
        _proxy: Option<HiddenRelayProxy>,
    }

    async fn node(key: &SecretKey, relay: &HiddenRelay) -> Node {
        let pool = RelayPool::new(RelayPoolOptions {
            identity: NodeIdentity::new(key.clone()),
            reachable: true,
            targets: None,
            hold: None,
        });
        let set = RelaySetSpec::hidden(vec![relay.clone()], true);
        pool.set_sets(vec![Arc::new(set)]);
        let endpoint = pool
            .endpoint_builder()
            .alpns(vec![ALPN.to_vec()])
            .bind()
            .await
            .unwrap();
        Node {
            endpoint,
            pool,
            _proxy: None,
        }
    }

    /// Offers one relay to apps, in every network.
    struct OneRelay(RelayId);

    impl HiddenRelayProxyTargets for OneRelay {
        fn relays(&self, _network: &str) -> Vec<HiddenRelayProxyTarget> {
            let id = self.0;
            vec![HiddenRelayProxyTarget {
                id,
                data_over_relay: true,
            }]
        }
    }

    /// An app on the device of `owner`, which is its proxy.
    async fn app(owner: &Node, relay: &HiddenRelay) -> Node {
        let proxy = HiddenRelayProxy::bind(0, owner.pool.clone(), OneRelay(relay.id()))
            .await
            .unwrap();
        let network = format!("{}/test.peerlan", proxy.addr()).parse().unwrap();
        let sets = relay_sets(&network).await.unwrap();
        let [set] = &sets[..] else { panic!("{sets:?}") };
        Node {
            _proxy: Some(proxy),
            ..node(&SecretKey::generate(), &set.hidden_relays[0]).await
        }
    }

    /// Connects by endpoint ID; neither side knows the other's IP address.
    async fn connect(from: &Node, to: &Node) -> Option<()> {
        let accept = async {
            let connection = to.endpoint.accept().await?.await.ok()?;
            connection.read_datagram().await.ok()
        };
        let dial = async {
            let connection = from.endpoint.connect(to.endpoint.id(), ALPN).await.ok()?;
            connection.send_datagram(b"hi"[..].into()).ok()?;
            connection.closed().await;
            Some(())
        };
        let received = async {
            tokio::select! {
                received = accept => received,
                None = dial => None,
            }
        };
        let received = tokio::time::timeout(Duration::from_secs(3), received).await;
        (received.ok()?? == b"hi"[..]).then_some(())
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn members_connect_through_the_relay() {
        let keys: Vec<_> = (0..3).map(|_| SecretKey::generate()).collect();
        let dir = tempfile::TempDir::new().unwrap();
        let networks = network(dir.path(), &[keys[0].public(), keys[1].public()]).await;
        let port = std::net::UdpSocket::bind("127.0.0.1:0")
            .and_then(|socket| socket.local_addr())
            .unwrap()
            .port();
        let key = RelaySecretKey::generate();
        let public = Arc::new(key.public().clone());
        let config = RelayServerConfig {
            port,
            networks: NetworkSelection::All,
        };
        let _relay = start(config, key, networks).unwrap();

        let relay = HiddenRelay::new(public, vec![format!("127.0.0.1:{port}")]);
        let a = node(&keys[0], &relay).await;
        let b = node(&keys[1], &relay).await;
        let stranger = node(&keys[2], &relay).await;
        connect(&a, &b).await.expect("members connect");

        // Apps use the relay through a member on their device, and reach
        // members and other apps.
        let app_a = app(&a, &relay).await;
        let app_b = app(&b, &relay).await;
        connect(&app_a, &b).await.expect("an app reaches a member");
        connect(&b, &app_a).await.expect("a member reaches an app");
        connect(&app_a, &app_b)
            .await
            .expect("apps reach each other");

        // Strangers just get no answer.
        assert!(connect(&stranger, &b).await.is_none());
        let stranger_app = app(&stranger, &relay).await;
        assert!(connect(&stranger_app, &b).await.is_none());

        // The relay never answers junk.
        let socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        for len in [1, 8, 100, 613, 1200] {
            let junk = vec![7; len];
            socket.send_to(&junk, ("127.0.0.1", port)).await.unwrap();
        }
        let mut buf = [0; 100];
        let answer = tokio::time::timeout(Duration::from_millis(300), socket.recv(&mut buf));
        assert!(answer.await.is_err());
    }

    /// While busy, the relay only takes handshakes with a cookie, so members
    /// only get in if they answer the cookie reply.
    #[tokio::test]
    async fn members_connect_through_a_busy_relay() {
        let keys: Vec<_> = (0..3).map(|_| SecretKey::generate()).collect();
        let dir = tempfile::TempDir::new().unwrap();
        let networks = network(dir.path(), &[keys[0].public(), keys[1].public()]).await;
        let port = std::net::UdpSocket::bind("127.0.0.1:0")
            .and_then(|socket| socket.local_addr())
            .unwrap()
            .port();
        let key = RelaySecretKey::generate();
        let public = Arc::new(key.public().clone());
        let config = RelayServerConfig {
            port,
            networks: NetworkSelection::All,
        };
        let handshakes = Handshakes {
            busy_until: Some(Instant::now() + Duration::from_secs(3600)),
            ..Handshakes::default()
        };
        let _relay = spawn(config, key, networks, handshakes).unwrap();

        let relay = HiddenRelay::new(public, vec![format!("127.0.0.1:{port}")]);
        let a = node(&keys[0], &relay).await;
        let b = node(&keys[1], &relay).await;
        let stranger = node(&keys[2], &relay).await;
        connect(&a, &b).await.expect("members connect");
        assert!(connect(&stranger, &b).await.is_none());
    }
}
