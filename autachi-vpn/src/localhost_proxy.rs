//! In-process proxies for ports marked `/localhost_v4` or `/localhost_v6`.
//!
//! A service bound to a loopback address never receives packets addressed to
//! the node's overlay IPv6 address.  For every explicitly marked port this
//! module binds an ordinary TCP listener / UDP socket on the overlay address
//! and forwards the payload to the selected loopback address.  The kernel
//! keeps handling TCP, so Autachi VPN's packet path and firewall are unchanged: the
//! firewall admits inbound packets for exposed ports exactly as before, and
//! the listener receives them after the packet has been written to the TUN.
//!
//! `/localhost_v4` ports additionally get a `::1` listener so local clients
//! that use `::1` or `localhost` reach the same service. A `/localhost_v6`
//! service already listens on `::1` and needs no alias.
//!
//! Individual bind failures are logged and skipped so that one unavailable
//! port does not take down the whole node (and its SSH exposure).
//!
//! On Android the VPN app is excluded from its own tunnel, so a reply from an
//! accepted socket to a peer's overlay address bypasses the TUN and the
//! connection cannot complete.  Binding still succeeds and the rest of the node
//! is unaffected; the node logs a warning at startup.  On iOS the extension's
//! replies are read back through the packet flow, so the proxy works there.

use crate::ports::{LocalhostPorts, LoopbackFamily, PortProtocol};
use dashmap::DashMap;
use std::collections::HashMap;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;
use tokio::io::copy_bidirectional;
use tokio::net::{TcpListener, TcpStream, UdpSocket};
use tokio::sync::mpsc;
use tokio::sync::mpsc::error::TrySendError;
use tokio::task::JoinHandle;
use tokio_util::sync::CancellationToken;
use tracing::{debug, info, trace, warn};

/// Bound on connecting to the loopback service (a full accept queue must not
/// accumulate proxy tasks indefinitely).
const TCP_CONNECT_TIMEOUT: Duration = Duration::from_secs(5);

/// UDP session idle timeout, matching the firewall's UDP activity window.
const UDP_IDLE_TIMEOUT: Duration = Duration::from_secs(90);

/// Upper bound on concurrent UDP peers per proxied port.
const MAX_UDP_SESSIONS: usize = 1024;

/// Per-session channel capacity (datagrams).
const UDP_SESSION_QUEUE: usize = 32;

struct TcpProxy {
    listener: TcpListener,
    target: SocketAddr,
    port: u16,
}

struct UdpProxy {
    socket: Arc<UdpSocket>,
    target: SocketAddr,
    port: u16,
}

struct UdpSession {
    id: u64,
    tx: mpsc::Sender<Vec<u8>>,
}

/// Live listeners for all localhost-marked ports.
///
/// Firewall reloads reconcile this set in place: listeners for removed ports
/// are cancelled and dropped, listeners for newly marked ports are bound.
pub struct LocalhostProxy {
    overlay: IpAddr,
    shutdown: CancellationToken,
    reconcile_lock: tokio::sync::Mutex<()>,
    active: std::sync::Mutex<HashMap<ProxyKey, ProxyHandle>>,
}

/// One listener to bind: where clients connect, the port, and the loopback
/// service to forward to.
#[derive(Clone, Copy)]
struct ProxyEndpoint {
    addr: IpAddr,
    port: u16,
    target: SocketAddr,
    family: LoopbackFamily,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
struct ProxyKey {
    addr: IpAddr,
    port: u16,
    proto: PortProtocol,
}

struct ProxyHandle {
    cancel: CancellationToken,
    task: JoinHandle<()>,
}

impl LocalhostProxy {
    /// Binds every requested endpoint on `overlay`.
    ///
    /// Services marked `/localhost_v4` additionally get a `::1` listener for
    /// local clients; `/localhost_v6` services already listen on `::1`.
    ///
    /// A failed bind (for example because another process already listens on
    /// all interfaces on that port) is logged and skipped; the remaining
    /// ports stay available.  Config errors are rejected earlier by
    /// [`crate::access::collect_localhost_ports`].
    pub async fn bind(overlay: IpAddr, ports: &LocalhostPorts) -> Self {
        let proxy = Self {
            overlay,
            shutdown: CancellationToken::new(),
            reconcile_lock: tokio::sync::Mutex::new(()),
            active: std::sync::Mutex::new(HashMap::new()),
        };
        proxy.reconcile(ports).await;
        proxy
    }

    /// Replaces the bound listener set with `ports`.
    pub async fn reconcile(&self, ports: &LocalhostPorts) {
        let _guard = self.reconcile_lock.lock().await;
        let mut desired = Vec::new();
        for (port, proto, family) in ports.iter() {
            let target = match family {
                LoopbackFamily::V4 => SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), port),
                LoopbackFamily::V6 => SocketAddr::new(IpAddr::V6(Ipv6Addr::LOCALHOST), port),
            };

            // The overlay listener serves remote peers.  A localhost_v4
            // service only owns 127.0.0.1, so add a ::1 listener for local
            // clients; a localhost_v6 service already owns ::1.
            let mut endpoints = vec![ProxyEndpoint {
                addr: self.overlay,
                port,
                target,
                family,
            }];
            let ipv6_loopback = IpAddr::V6(Ipv6Addr::LOCALHOST);
            if family == LoopbackFamily::V4 && self.overlay != ipv6_loopback {
                endpoints.push(ProxyEndpoint {
                    addr: ipv6_loopback,
                    port,
                    target,
                    family,
                });
            }
            for endpoint in endpoints {
                desired.push((
                    ProxyKey {
                        addr: endpoint.addr,
                        port: endpoint.port,
                        proto,
                    },
                    endpoint,
                    proto,
                ));
            }
        }

        // Remove listeners that are no longer requested.
        let removed = {
            let mut active = self.active.lock().expect("localhost proxy lock poisoned");
            let desired_keys: std::collections::HashSet<ProxyKey> =
                desired.iter().map(|(key, _, _)| *key).collect();
            let stale: Vec<ProxyKey> = active
                .keys()
                .filter(|key| !desired_keys.contains(key))
                .copied()
                .collect();
            let mut removed = Vec::new();
            for key in stale {
                if let Some(handle) = active.remove(&key) {
                    handle.cancel.cancel();
                    removed.push(handle.task);
                }
            }
            removed
        };
        for task in removed {
            let _ = task.await;
        }

        // Bind listeners that are not active yet.
        let to_bind: Vec<(ProxyKey, ProxyEndpoint, PortProtocol)> = {
            let active = self.active.lock().expect("localhost proxy lock poisoned");
            desired
                .into_iter()
                .filter(|(key, _, _)| !active.contains_key(key))
                .collect()
        };
        let attempted = to_bind.len();
        let mut active_count = 0usize;
        for (key, endpoint, proto) in to_bind {
            if self.bind_one(key, endpoint, proto).await {
                active_count += 1;
            }
        }
        if attempted > 0 {
            info!("localhost proxy: {active_count} of {attempted} endpoint(s) active");
        }
    }

    async fn bind_one(&self, key: ProxyKey, endpoint: ProxyEndpoint, proto: PortProtocol) -> bool {
        let ProxyEndpoint {
            addr,
            port,
            target,
            family,
        } = endpoint;
        let cancel = self.shutdown.child_token();
        let task = match proto {
            PortProtocol::Tcp => match TcpListener::bind((addr, port)).await {
                Ok(listener) => {
                    debug!(
                        "localhost proxy: {addr}:{port}/tcp -> {target} (localhost_{})",
                        family.as_str()
                    );
                    let proxy = TcpProxy {
                        listener,
                        target,
                        port,
                    };
                    let cancel = cancel.clone();
                    tokio::spawn(async move {
                        if let Err(e) = run_tcp(proxy, cancel).await {
                            warn!("localhost proxy: TCP listener stopped: {e}");
                        }
                    })
                }
                Err(e) => {
                    warn!(
                        "localhost proxy: cannot bind {addr}:{port}/tcp \
                         (target {target}, localhost_{}): {e}",
                        family.as_str()
                    );
                    return false;
                }
            },
            PortProtocol::Udp => match UdpSocket::bind((addr, port)).await {
                Ok(socket) => {
                    debug!(
                        "localhost proxy: {addr}:{port}/udp -> {target} (localhost_{})",
                        family.as_str()
                    );
                    let proxy = UdpProxy {
                        socket: Arc::new(socket),
                        target,
                        port,
                    };
                    let cancel = cancel.clone();
                    tokio::spawn(async move {
                        run_udp(proxy, cancel).await;
                    })
                }
                Err(e) => {
                    warn!(
                        "localhost proxy: cannot bind {addr}:{port}/udp \
                         (target {target}, localhost_{}): {e}",
                        family.as_str()
                    );
                    return false;
                }
            },
            PortProtocol::Both => unreachable!("LocalhostPorts::iter expands Both"),
        };
        self.active
            .lock()
            .expect("localhost proxy lock poisoned")
            .insert(key, ProxyHandle { cancel, task });
        true
    }

    /// Cancels every listener.
    pub fn shutdown(&self) {
        self.shutdown.cancel();
    }
}

impl Drop for LocalhostProxy {
    fn drop(&mut self) {
        self.shutdown.cancel();
    }
}

async fn run_tcp(proxy: TcpProxy, shutdown: CancellationToken) -> std::io::Result<()> {
    loop {
        let (mut client, peer) = tokio::select! {
            _ = shutdown.cancelled() => return Ok(()),
            result = proxy.listener.accept() => match result {
                Ok(accepted) => accepted,
                Err(e) => {
                    warn!(
                        "localhost proxy: TCP accept on port {} failed: {e}",
                        proxy.port
                    );
                    tokio::time::sleep(Duration::from_secs(1)).await;
                    continue;
                }
            },
        };

        let target = proxy.target;
        tokio::spawn(async move {
            match tokio::time::timeout(TCP_CONNECT_TIMEOUT, TcpStream::connect(target)).await {
                Ok(Ok(mut upstream)) => {
                    if let Err(e) = copy_bidirectional(&mut client, &mut upstream).await {
                        trace!("localhost proxy: {peer} <-> {target} ended: {e}");
                    }
                }
                Ok(Err(e)) => {
                    debug!("localhost proxy: cannot connect to {target} for {peer}: {e}");
                }
                Err(_) => {
                    debug!("localhost proxy: connecting to {target} for {peer} timed out");
                }
            }
        });
    }
}

async fn run_udp(proxy: UdpProxy, shutdown: CancellationToken) {
    let sessions: Arc<DashMap<(IpAddr, u16), UdpSession>> = Arc::new(DashMap::new());
    let next_session_id = AtomicU64::new(0);
    let mut buf = vec![0u8; 65536];

    loop {
        let (n, peer) = tokio::select! {
            _ = shutdown.cancelled() => return,
            result = proxy.socket.recv_from(&mut buf) => match result {
                Ok(received) => received,
                Err(e) => {
                    trace!(
                        "localhost proxy: UDP receive on port {} failed: {e}",
                        proxy.port
                    );
                    tokio::time::sleep(Duration::from_millis(10)).await;
                    continue;
                }
            },
        };

        // The overlay is IPv6 in production; `IpAddr` keeps the loopback
        // forwarding testable with either address family.
        let key = (peer.ip(), peer.port());
        let mut payload = Some(buf[..n].to_vec());

        let mut existing = false;
        if let Some(session) = sessions.get(&key) {
            match session
                .tx
                .try_send(payload.take().expect("payload present"))
            {
                Ok(()) => existing = true,
                Err(TrySendError::Full(_)) => {
                    // Drop the datagram under overload; the peer retries.
                    trace!(
                        "localhost proxy: UDP queue full for {peer} on port {}",
                        proxy.port
                    );
                    existing = true;
                }
                Err(TrySendError::Closed(dropped)) => {
                    // Stale session; replace it below with this datagram.
                    payload = Some(dropped);
                }
            }
        }
        if existing {
            continue;
        }
        sessions.remove(&key);

        if sessions.len() >= MAX_UDP_SESSIONS {
            trace!(
                "localhost proxy: UDP session limit reached on port {}",
                proxy.port
            );
            continue;
        }

        let (tx, rx) = mpsc::channel(UDP_SESSION_QUEUE);
        if let Some(payload) = payload {
            // A fresh channel always has capacity.
            let _ = tx.try_send(payload);
        }
        let id = next_session_id.fetch_add(1, Ordering::Relaxed);
        sessions.insert(key, UdpSession { id, tx });

        let socket = proxy.socket.clone();
        let target = proxy.target;
        let sessions = sessions.clone();
        let shutdown = shutdown.clone();
        tokio::spawn(async move {
            run_udp_session(socket, peer, target, rx, shutdown).await;
            // Remove only this session — a newer one may have replaced it.
            if sessions.get(&key).is_some_and(|session| session.id == id) {
                sessions.remove(&key);
            }
        });
    }
}

async fn run_udp_session(
    inbound: Arc<UdpSocket>,
    peer: SocketAddr,
    target: SocketAddr,
    mut rx: mpsc::Receiver<Vec<u8>>,
    shutdown: CancellationToken,
) {
    let bind_addr = match target {
        SocketAddr::V4(_) => SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0),
        SocketAddr::V6(_) => SocketAddr::new(IpAddr::V6(Ipv6Addr::LOCALHOST), 0),
    };
    let upstream = match UdpSocket::bind(bind_addr).await {
        Ok(socket) => socket,
        Err(e) => {
            debug!("localhost proxy: cannot bind UDP upstream socket: {e}");
            return;
        }
    };
    if let Err(e) = upstream.connect(target).await {
        debug!("localhost proxy: cannot connect UDP upstream socket to {target}: {e}");
        return;
    }

    let mut buf = vec![0u8; 65536];
    loop {
        tokio::select! {
            _ = shutdown.cancelled() => return,
            payload = rx.recv() => match payload {
                Some(payload) => {
                    if let Err(e) = upstream.send(&payload).await {
                        trace!("localhost proxy: UDP send to {target} failed: {e}");
                    }
                }
                None => return,
            },
            result = upstream.recv(&mut buf) => match result {
                Ok(n) => {
                    if let Err(e) = inbound.send_to(&buf[..n], peer).await {
                        trace!("localhost proxy: UDP reply to {peer} failed: {e}");
                    }
                }
                Err(e) => {
                    trace!("localhost proxy: UDP receive from {target} failed: {e}");
                    return;
                }
            },
            // Recreated after every event: an idle timeout since the last
            // activity, not a total session lifetime.
            _ = tokio::time::sleep(UDP_IDLE_TIMEOUT) => return,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::HashSet;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    fn localhost_ports(specs: &[String]) -> LocalhostPorts {
        crate::config::parse_port_config(specs)
            .expect("valid localhost port specs")
            .localhost
    }

    /// Starts a TCP echo server on the given address and returns its port.
    async fn tcp_echo_listener(addr: SocketAddr) -> u16 {
        let listener = TcpListener::bind(addr).await.unwrap();
        let port = listener.local_addr().unwrap().port();
        tokio::spawn(async move {
            loop {
                let Ok((mut stream, _)) = listener.accept().await else {
                    return;
                };
                tokio::spawn(async move {
                    let (mut read, mut write) = stream.split();
                    let _ = tokio::io::copy(&mut read, &mut write).await;
                });
            }
        });
        port
    }

    /// Starts a UDP echo server on the given address and returns its port.
    async fn udp_echo_socket(addr: SocketAddr) -> u16 {
        let socket = UdpSocket::bind(addr).await.unwrap();
        let port = socket.local_addr().unwrap().port();
        tokio::spawn(async move {
            let mut buf = vec![0u8; 65536];
            loop {
                let Ok((n, peer)) = socket.recv_from(&mut buf).await else {
                    return;
                };
                let _ = socket.send_to(&buf[..n], peer).await;
            }
        });
        port
    }

    #[tokio::test]
    async fn test_tcp_proxy_localhost_v4() {
        let target_port =
            tcp_echo_listener(SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0)).await;
        let proxy = LocalhostProxy::bind(
            IpAddr::V6(Ipv6Addr::LOCALHOST),
            &localhost_ports(&[format!("{target_port}/tcp/localhost_v4")]),
        )
        .await;

        let mut client = TcpStream::connect((Ipv6Addr::LOCALHOST, target_port))
            .await
            .unwrap();
        client.write_all(b"hello v4").await.unwrap();
        let mut buf = [0u8; 8];
        client.read_exact(&mut buf).await.unwrap();
        assert_eq!(&buf, b"hello v4");
        proxy.shutdown();
    }

    #[tokio::test]
    async fn test_tcp_proxy_localhost_v6() {
        let target_port =
            tcp_echo_listener(SocketAddr::new(IpAddr::V6(Ipv6Addr::LOCALHOST), 0)).await;
        let proxy = LocalhostProxy::bind(
            IpAddr::V4(Ipv4Addr::LOCALHOST),
            &localhost_ports(&[format!("{target_port}/tcp/localhost_v6")]),
        )
        .await;

        let mut client = TcpStream::connect((Ipv4Addr::LOCALHOST, target_port))
            .await
            .unwrap();
        client.write_all(b"hello v6").await.unwrap();
        let mut buf = [0u8; 8];
        client.read_exact(&mut buf).await.unwrap();
        assert_eq!(&buf, b"hello v6");
        proxy.shutdown();
    }

    #[tokio::test]
    async fn test_udp_proxy_localhost_v4() {
        let target_port =
            udp_echo_socket(SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0)).await;
        let proxy = LocalhostProxy::bind(
            IpAddr::V6(Ipv6Addr::LOCALHOST),
            &localhost_ports(&[format!("{target_port}/udp/localhost_v4")]),
        )
        .await;

        let client = UdpSocket::bind((Ipv6Addr::LOCALHOST, 0)).await.unwrap();
        client
            .send_to(b"ping v4", (Ipv6Addr::LOCALHOST, target_port))
            .await
            .unwrap();
        let mut buf = [0u8; 16];
        let (n, _) = tokio::time::timeout(Duration::from_secs(5), client.recv_from(&mut buf))
            .await
            .expect("UDP reply timed out")
            .unwrap();
        assert_eq!(&buf[..n], b"ping v4");
        proxy.shutdown();
    }

    #[tokio::test]
    async fn test_udp_proxy_localhost_v6() {
        let target_port =
            udp_echo_socket(SocketAddr::new(IpAddr::V6(Ipv6Addr::LOCALHOST), 0)).await;
        let proxy = LocalhostProxy::bind(
            IpAddr::V4(Ipv4Addr::LOCALHOST),
            &localhost_ports(&[format!("{target_port}/udp/localhost_v6")]),
        )
        .await;

        let client = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
        client
            .send_to(b"ping v6", (Ipv4Addr::LOCALHOST, target_port))
            .await
            .unwrap();
        let mut buf = [0u8; 16];
        let (n, _) = tokio::time::timeout(Duration::from_secs(5), client.recv_from(&mut buf))
            .await
            .expect("UDP reply timed out")
            .unwrap();
        assert_eq!(&buf[..n], b"ping v6");
        proxy.shutdown();
    }

    /// `/localhost_v4` also listens on `::1` for local clients. The target
    /// occupies the IPv4 loopback address here, proving the alias binds
    /// independently.
    #[tokio::test]
    async fn test_tcp_proxy_localhost_v4_ipv6_loopback_alias() {
        let target_port =
            tcp_echo_listener(SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0)).await;
        let proxy = LocalhostProxy::bind(
            IpAddr::V4(Ipv4Addr::LOCALHOST),
            &localhost_ports(&[format!("{target_port}/tcp/localhost_v4")]),
        )
        .await;

        let mut client = TcpStream::connect((Ipv6Addr::LOCALHOST, target_port))
            .await
            .expect("::1 alias must accept local clients");
        client.write_all(b"via ipv6").await.unwrap();
        let mut buf = [0u8; 8];
        client.read_exact(&mut buf).await.unwrap();
        assert_eq!(&buf, b"via ipv6");
        proxy.shutdown();
    }

    #[tokio::test]
    async fn test_udp_proxy_localhost_v4_ipv6_loopback_alias() {
        let target_port =
            udp_echo_socket(SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0)).await;
        let proxy = LocalhostProxy::bind(
            IpAddr::V4(Ipv4Addr::LOCALHOST),
            &localhost_ports(&[format!("{target_port}/udp/localhost_v4")]),
        )
        .await;

        let client = UdpSocket::bind((Ipv6Addr::LOCALHOST, 0)).await.unwrap();
        client
            .send_to(b"via ipv6", (Ipv6Addr::LOCALHOST, target_port))
            .await
            .unwrap();
        let mut buf = [0u8; 16];
        let (n, _) = tokio::time::timeout(Duration::from_secs(5), client.recv_from(&mut buf))
            .await
            .expect("UDP reply timed out")
            .unwrap();
        assert_eq!(&buf[..n], b"via ipv6");
        proxy.shutdown();
    }

    /// A port that is already bound on the proxy's overlay address must not
    /// prevent the other ports from being proxied.
    #[tokio::test]
    async fn test_bind_failure_is_not_fatal() {
        // One port is deliberately occupied on the overlay address; the
        // other has a working loopback target.
        let occupied = TcpListener::bind((Ipv6Addr::LOCALHOST, 0)).await.unwrap();
        let occupied_port = occupied.local_addr().unwrap().port();
        let fallback_port =
            tcp_echo_listener(SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0)).await;

        let ports = localhost_ports(&[
            format!("{occupied_port}/tcp/localhost_v4"),
            format!("{fallback_port}/tcp/localhost_v4"),
        ]);

        let proxy = LocalhostProxy::bind(IpAddr::V6(Ipv6Addr::LOCALHOST), &ports).await;

        // The failing port is still held by `occupied`; the fallback proxy
        // must work.
        let mut client = TcpStream::connect((Ipv6Addr::LOCALHOST, fallback_port))
            .await
            .unwrap();
        client.write_all(b"ok").await.unwrap();
        let mut buf = [0u8; 2];
        client.read_exact(&mut buf).await.unwrap();
        assert_eq!(&buf, b"ok");
        proxy.shutdown();
    }

    /// Ranges are expanded by the iterator; adjacent ports work independently.
    #[tokio::test]
    async fn test_tcp_proxy_range() {
        // Search for two adjacent ports that are free on both families.
        let mut pair = None;
        for base in (20000u16..60000).step_by(2) {
            let Ok(first) = TcpListener::bind((Ipv4Addr::LOCALHOST, base)).await else {
                continue;
            };
            let Ok(second) = TcpListener::bind((Ipv4Addr::LOCALHOST, base + 1)).await else {
                continue;
            };
            let Ok(_v6_first) = TcpListener::bind((Ipv6Addr::LOCALHOST, base)).await else {
                continue;
            };
            let Ok(_v6_second) = TcpListener::bind((Ipv6Addr::LOCALHOST, base + 1)).await else {
                continue;
            };
            // Keep the echo servers, drop the IPv6 probes so the proxy can
            // bind those ports.
            drop(_v6_first);
            drop(_v6_second);
            pair = Some((base, first, second));
            break;
        }
        let (base, first, second) = pair.expect("no adjacent free port pair found");

        // Turn the already-bound listeners into echo servers.
        for listener in [first, second] {
            tokio::spawn(async move {
                loop {
                    let Ok((mut stream, _)) = listener.accept().await else {
                        return;
                    };
                    tokio::spawn(async move {
                        let (mut read, mut write) = stream.split();
                        let _ = tokio::io::copy(&mut read, &mut write).await;
                    });
                }
            });
        }

        let proxy = LocalhostProxy::bind(
            IpAddr::V6(Ipv6Addr::LOCALHOST),
            &localhost_ports(&[format!("{base}-{}/tcp/localhost_v4", base + 1)]),
        )
        .await;

        let mut seen = HashSet::new();
        for port in [base, base + 1] {
            let mut client = TcpStream::connect((Ipv6Addr::LOCALHOST, port))
                .await
                .unwrap();
            client.write_all(b"range").await.unwrap();
            let mut buf = [0u8; 5];
            client.read_exact(&mut buf).await.unwrap();
            assert_eq!(&buf, b"range");
            seen.insert(port);
        }
        assert_eq!(seen.len(), 2);
        proxy.shutdown();
    }
}
