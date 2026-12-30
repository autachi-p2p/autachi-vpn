# Autachi VPN architecture

## Introduction

Autachi VPN exposes iroh's dial-by-public-key connectivity to the operating system.
It creates a TUN interface for a private IPv6 overlay and a DNS resolver for
root-signed network domains, so unmodified applications can reach peers
without public DNS, CAs or inbound port forwards.

A network is a self-signed root key plus signed clients and servers snapshots.
The root key signs a signing grant (with the seeds and relays); the signing key
signs both snapshots.
Both keys live in daemon state by default; `--offline`/`--out` keep the root
outside state for deployments that require that separation. The clients list is distributed only to seeds and servers.

## Components

1. **TUN interface** — routes `0200::/8` and configured router ranges into
   Autachi VPN. The registry maps overlay IPv6 addresses to EndpointIDs.
2. **Root-signed trust store** — per-root JSON files under
   `state/network/<network-name>/sync.json`, holding the root grant, signing grant,
   clients and servers snapshot.
3. **DNS handling** — queries under trusted root domains are answered from
   the signed servers snapshot in the TUN packet path at `200::53`. Queries
   outside all roots stay on the system resolver, unless strict mode is
   configured.
4. **Protocol** — one QUIC connection per peer over ALPN `autachi-vpn/1`.
   Application packets use QUIC datagrams. Packets larger than the current
   datagram limit are fragmented below IP and reassembled by the peer; whole
   IP packets are sent unchanged. There is no separate handshake: QUIC
   authenticates the EndpointID, and the server checks its trusted clients and servers
   snapshots.
5. **Firewall/routing** — daemon-owned firewall and routing documents map
   matching networks to allowed ports and select who may use this node as a
   router. They apply live through the local control socket.
6. **CLI** — an unprivileged client of the daemon; only install/uninstall and
   foreground `serve` need root.
7. **Desktop app** — another client of the daemon with a tray icon and a window,
   see [desktop.md](desktop.md).

## Packet flow

### OS → network

1. The OS routes a packet for `0200::/8`, or an accepted router range, to the
   TUN interface. The TUN reader hands packets to the protocol; a separate
   writer task drains up to 64 packets per wakeup for the return direction. On
   Linux desktop the device uses virtio-net GSO/GRO through tun-rs's framed
   reader/writer; macOS and iOS move up to 64 packets per
   `recvmsg_x`/`sendmsg_x` call (`tun_apple.rs`); Windows and Android drain
   the device without a syscall wait per packet.
2. Autachi VPN reads the IPv6 header, maps the destination to an EndpointID (directly
   for overlay addresses, or via the registry for router ranges), and queues
   the packet in that peer's send queue, which is managed by CoDel (see
   [Connection management](networking.md#connection-management)).
3. The per-peer sender drains up to 32 packets, obtains a pooled QUIC
   connection or dials the peer, and sends the batch with one
   `send_many_datagrams` call. If the
   packet exceeds the peer's announced receive MTU, Autachi VPN writes a synthetic
   ICMPv6 Packet Too Big to the local TUN and drops it. Otherwise it fragments
   the packet if it exceeds the current datagram limit and sends it as one or
   more datagrams. TCP/UDP flows enter the connection tracker only once the
   packet has passed these checks, so dropped packets do not open an inbound
   path.

### Network → OS

1. QUIC authenticates the sender's EndpointID.
2. On a new inbound connection, the accept path evaluates the peer against the
   trusted snapshots and closes connections from peers that are neither
   servers nor clients (open networks accept everyone).
3. The datagram reader takes up to 32 datagrams per `read_many_datagrams`
   call and reassembles Autachi VPN fragments into complete IP packets. Whole IP packets carry their version nibble; fragments start with
   `0x00`, so every datagram describes itself and no fragmentation mode is
   negotiated.
4. The datagram reader verifies that the IPv6 source address matches the
   authenticated EndpointID, or an accepted router range for that peer.
5. The stateful firewall allows tracked return traffic first, then ports
   granted by the peer's matching firewall rules. IPv6 extension headers are
   parsed before this decision, so TCP/UDP cannot hide behind them. If the
   reassembled IP packet is itself an IPv6 fragment, the first fragment is
   checked normally and later fragments are admitted only while that verdict is
   live; unparseable packets are dropped, and only ICMPv6 is allowed without a
   port check. Router destinations outside `0200::/8` additionally require the
   peer to be a member of a network in `routed_networks`.
6. Accepted packets are written to the TUN device.

## Details

Each topic has one home; this file only gives the overview.

- [Networking details](networking.md) — overlay addressing, DNS answers,
  firewall, router role, loopback proxy, transport and connection management.
- [Root-signed networks](custom-dns.md) — trust chain, network names and DNS
  domains, `network.yaml`, CLI, servers and clients.
- [Hidden relays](hidden-relay.md) — self-hosted relays that only members can
  see, also for other iroh-based apps.
- [Network sync](sync.md) — how snapshots reach every node.
- [DNS setup and troubleshooting](dns-setup.md) — OS DNS configuration per
  platform and strict mode.
- [Security model](security.md) — threat model and attack vectors.
- [Testing limitations](testing-limitations.md) — what needs two nodes and
  which test suites exist.

## Configuration reference

Paths:

- `config/config.yaml` — transport/discovery config (`autachi-vpn config load`; a manual edit needs a service restart)
- `state/secret.key` — node identity
- `state/relay.key` — secret key of this node's hidden relay
- `state/network/<network-name>/root.json` — root key and self-signed root grant (unless kept offline)
- `state/network/<network-name>/signing.json` — signing key and root-signed signing grant
- `state/network/<network-name>/sync.json` — trusted root snapshots
- `state/firewall.yaml` — live firewall policy
- `state/routes.yaml` — live router/client routing policy
- `state/operator` — local user authorized to mutate the daemon
- `state/settings.json` — settings of the mobile apps, which [encrypt](security.md#mobile-storage) the whole state folder
- `state/control.sock` — CLI/daemon control socket (system installs use the platform runtime dir)

A changed `config.yaml` restarts the node inside the daemon, because most of its
settings are fixed when the iroh endpoint and the TUN device are created. The
control channel outlives the node. Requests wait during the restart, and
`config load` answers once the new node runs or the old config is active again.
The new config is only saved after the node started with it.

```yaml
# Discovery (relays are configured per network, see custom-dns.md)
mdns: true           # local discovery
mtu: 1280

# Optional: serve a hidden relay for the members of your networks, see
# hidden-relay.md.
relay:
  port: 7341       # no default: pick your own
  networks: all    # no default: all, or a list of networks

# Optional: let other apps on this device use the hidden relays of your
# networks, see hidden-relay.md.
relay_proxy:
  port: 7342       # UDP port on 127.0.0.1, no default

# Optional strict DNS: forward queries outside trusted roots to these servers.
dns_upstreams:
  - "https://dns.quad9.net/dns-query"
  - "tls://1.1.1.1"

# IP-only resolvers used for dns_upstreams hostnames.
base_resolver:
  - "https://1.1.1.1/dns-query"
  - "tls://9.9.9.9"

# Forwarded public UDP port for direct reachability.
# forwarded_port: 4242         # internal == external
# forwarded_port: "4242:4243"  # internal:external
```

Port specs accept `80`, `443/tcp`, `53/udp`, ranges, and
`/localhost_v4`/`/localhost_v6` delivery marks. Firewall and routing documents
are loaded with `autachi-vpn firewall load` / `autachi-vpn route load`; see
[Networking Details](networking.md).
