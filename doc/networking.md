# Autachi VPN networking details

## IPv6 address allocation

Autachi VPN uses `0200::/8` for its overlay. The first byte is fixed; the remaining
120 bits come from the last 15 bytes of the 32-byte EndpointID.

```
Public key (hex): 197f6b23e16c8532c6abc838facd5ea789be0c76b2920334039bfa8b3d368d61
IPv6:       02be:0c76:b292:0334:039b:fa8b:3d36:8d61
```

The mapping is deterministic and collision-resistant within the overlay. It
is used for direct peer traffic, `AAAA` records whose value is an EndpointID,
and source-address verification.

Every trusted servers snapshot is scanned when it changes. `AAAA` values that
parse as EndpointIDs pre-populate the IPv6 ↔ EndpointID map, so an application
can receive an overlay address from the OS DNS cache or another resolver and
still reach the peer. Removing the last reference drops the mapping unless an
authenticated connection still backs it.

## DNS

Queries under trusted root domains go to the virtual resolver `200::53`, which
is routed into the TUN and answered in the packet path from the signed DNS
snapshots. Which names a network takes over and how overlapping networks are
searched is described in
[Network names and DNS domains](custom-dns.md#network-names-and-dns-domains);
record formats in [Devices](custom-dns.md#devices). How the OS routes
queries to `200::53` (split DNS per platform, strict mode with
`dns_upstreams`) is in [DNS setup](dns-setup.md).

## Firewall

The members (servers and clients) come from trusted snapshots, not from the config file.
The daemon owns the firewall document under `state/firewall.yaml`; load it with
`autachi-vpn firewall load firewall.yaml` (or clear it with `--empty`). Entries only
map permissions to ports:

```yaml
firewall:
  - ports: all
    networks:
      - "<root-kid-or-network-name>"
  - ports:
      - 22
      - 443/tcp
    networks: all
```

- `ports` accepts `all`, a single spec or a list.
- `networks` accepts `all`, one root key ID or network name, or a list of
  them. A root key ID pins a rule to that root; a network name selects the
  trusted root with that exact name (including any `@`-separated identifiers).
- Rule ports are the union of every matching rule.
- `networks: all` matches any trusted network the peer belongs to. A trusted
  open network matches every peer.
- In a closed network, rules match its members, i.e. servers and clients. Seeds
  only distribute snapshots: a seed that is neither listed as a server nor as a
  client gets no access.
- A node that lacks a closed network's clients snapshot only knows its
  servers. Those get access, clients don't, and a warning is logged.
- A server that neither opens ports nor [routes](#router-role) for a network is
  useless there. The daemon logs a warning with the names of these networks at
  once and every 6 hours, and the desktop app shows it, too.
- Loading a new document applies immediately: peer permissions are recomputed,
  listener changes are reconciled, and first-rule reachability is enabled or
  disabled dynamically.

The inbound decision:

1. If the packet's reverse 5-tuple matches a tracked outbound flow, allow it
   (stateful return traffic).
2. Otherwise, allow the destination port if it is in the peer's rule port
   union.
3. Packets outside `0200::/8` take the router path described below; they are
   dropped unless this node routes for the sender, whatever the port rules
   say.

TCP packets that end a connection (FIN or RST) go through the same check. If
they were always let through, a peer could find out which services listen on
ports it may not use, because a closed port answers with RST.

IPv6 extension headers are parsed before this decision, so TCP/UDP behind a
Hop-by-Hop, Routing, Destination Options, Fragment, or Authentication header is
checked against the same rules. If the IP packet is itself an IPv6 fragment
(after Autachi VPN reassembly), the first fragment carries the transport header and
is checked normally; later fragments are admitted only while that first-fragment
verdict is live (5 seconds). Packets the parser cannot classify are dropped.
Only ICMPv6 is allowed without a port check; other non-TCP/UDP protocols are
denied because they can encapsulate traffic the port rules cannot inspect.

## Router role

A router forwards packets for selected IPv6 ranges on behalf of members of
selected networks. Autachi VPN only moves the packets across the tunnel; the OS does
the actual forwarding/NAT.

Router side (`state/routes.yaml`, loaded with `autachi-vpn route load routes.yaml`):

```yaml
routed_networks:
  - "<root-kid-or-network-name>"
# or
routed_networks: all
```

- `routed_networks` accepts `all`, one root key ID or network name, or a list
  of them.
- Only members of a selected network may use the router.
- A router must be a seed or server. A client-only network logs a
  warning.
- A router registers the data ALPN even without exposed app ports, so clients
  can dial it.
- Inbound packets whose destination is outside `0200::/8` are written to the
  TUN if the sender is allowed to route.
- Overlay destinations still go through the normal firewall.

Client side:

```yaml
routes:
  - router: "router.mymesh.vpn"
    ranges:
      - "2001:db8::/32"
```

- `router` is an EndpointID or a DNS name that resolves to an EndpointID in a
  trusted snapshot. DNS names use the same first-matching-root rule as DNS
  queries.
- A DNS target that is missing from the trusted snapshot produces a warning and
  the route is skipped; reload the document after the snapshot updates.
- The OS routes the accepted ranges into the TUN (desktop daemon reconciles
  them on load, mobile app via the platform VPN API).
- Return traffic carries the remote host's source address inside the accepted
  range; source verification accepts it for that router, and the connection
  tracker allows the return flow.

## Exposing loopback-only services

A service bound only to `127.0.0.1` or `::1` can still be reached through the
overlay. Mark the port in a firewall rule:

```yaml
firewall:
  - ports:
      - 8080/tcp/localhost_v4
    networks: all
```

- `/localhost_v4` forwards to `127.0.0.1`; the proxy also listens on `::1`.
- `/localhost_v6` forwards to `::1`.
- The mark is node-wide for a port; marking the same port for both loopback
  families in different rules is rejected.
- The proxy binds the node's derived overlay IPv6 address; `/localhost_v4`
  also gets a `::1` listener for local clients.

## Connection management

- ALPN: `autachi-vpn/1` for packet data, `autachi-vpn/network-sync/2` for snapshot
  sync.
- One QUIC connection per peer, pooled and reused for datagrams. The TUN
  reader/writer drain up to 64 packets per wakeup; the per-peer sender drains
  its queue in batches of up to 32 packets and sends each batch with one
  `send_many_datagrams` call, and the datagram reader takes up to 32 datagrams
  per `read_many_datagrams` call.
- The per-peer queue uses CoDel (RFC 8289). When the sojourn time stays above
  the target (a tenth of the interval) for a whole interval, CoDel drops single
  packets at an increasing rate, or sets CE on ECN-capable packets. The
  interval is four times the selected path's RTT, clamped to 20-100 ms, and is
  re-derived every second. A hard limit of 2048 packets tail-drops only if
  CoDel cannot keep up. Inner TCP then sees isolated early losses instead of
  burst losses from a full queue.
- QUIC starts at its 1200-byte datagram budget and PMTUD raises it. Packets
  larger than the current limit are fragmented below IP. Whole IPv6 packets
  start with their version nibble, fragments start with `0x00`, and the
  receiver reassembles before the firewall and TUN. At most 16 fragments per
  packet, 16 incomplete packets per peer, a 5-second timeout, and an 8 MiB
  process-wide budget apply. When the budget is full, the peer holding the
  most gives back its oldest incomplete packet, so a peer that only sends first
  fragments can't block other peers' packets. The sender's fragmentation decision is per packet,
  so no mode change or handshake is needed when the path MTU changes.
- Peers exchange their TUN receive MTU at connection start over one
  unidirectional stream each. The exchange is mandatory: a missing or malformed
  value fails the dial or closes the connection. A packet larger than the peer's
  receive MTU is then dropped and answered with a synthetic ICMPv6 Packet Too
  Big written to the local TUN, so local TCP/UDP reduces its packet size.
- Accepted connections enter the pool on their first datagram and are
  re-inserted if their pool entry disappeared while the connection stayed
  alive, so the return path for outbound-only peers survives.
- Desktop keeps idle connections open; keepalives every 5 seconds keep them
  alive. Only connections iroh has closed are swept (every 15 seconds).
- Mobile closes a connection after 90 seconds without packets, because the
  keepalives would keep the phone's radio awake. The next packet to the peer
  reconnects. Until then the peer can't reach an outbound-only phone. An app
  that waits for messages from a server therefore has to send something at
  least once a minute, e.g. a WebSocket ping or a TCP keepalive. Without it, a
  reply that takes longer than 90 seconds only arrives after the app sends
  again.
- After a standby, connections are closed and reopened on demand, because the
  peers have given up on them. Standby means that the device slept for more
  than 10 seconds: the wall clock advanced, but the clock that stops during a
  sleep didn't. Mobile checks this when the screen turns on, on a DNS query and
  before a dial; desktop also checks every 5 seconds.
- Dead connections are detected by iroh's QUIC idle timeout (15 seconds); the
  send path reconnects when `close_reason()` reports the close. A 30-second
  no-received-packet backstop (sampled once per second) covers a missed close
  signal without racing the 5-second keepalives.
- Failed dials are suppressed for 2 seconds per peer unless a live connection
  exists.
- Application data is never forwarded over an n0 relay; custom relay sets can
  opt in with `data_over_relay: true`.
- Mesh addresses (`0200::/8`) are never advertised, accepted from lookups or
  preferred as paths (iroh-utils excludes `0200::/7`), so iroh connections,
  Autachi VPN's own included, never run through the tunnel. This includes the
  addresses iroh sends to connected peers for hole punching
  (`Builder::local_addr_filter`): a peer would probe them through its own
  tunnel, which dials this node as if an app had sent traffic.

`Path::is_selected` is iroh's transmit preference, not a reachability signal.
It is chosen by iroh's endpoint-level path selector across all connections to
an EndpointID and can be unset on a freshly accepted connection. Autachi VPN's data
gate therefore evaluates the selected path when there is one, and otherwise
allows any candidate path whose transport type the relay policy permits.

Inbound access is checked when the connection is accepted:

- A peer must be a member (server or client) of at least one trusted closed
  network, or any trusted open network exists. Being a seed is not enough.
- A client-only node does not know the other clients of a closed network; it
  only accepts inbound app connections from servers.
- When the clients list or trust changes, cached permissions are recomputed
  within the next protocol event. A peer that loses its last authorized network
  is disconnected.
- The peer does not send a network list or membership proof. QUIC authenticates
  its EndpointID and the local node checks its own trusted snapshots.

## Sync

Each network's nodes push snapshot summaries to each other and pull only
snapshots that are newer than their own. Seeds and servers select
up to three peers per network, clients one; each peer pair shares one
connection over `autachi-vpn/network-sync/2` for all its networks. See
[Network sync](sync.md) for peer selection, the protocol and mobile behavior.

## Security properties

- QUIC/iroh authenticates EndpointIDs; packet source addresses are checked
  against the authenticated identity or an accepted router range.
- Inbound application connections are accepted only for trusted members
  (closed networks) or when an open network is trusted.
- IPv6 extension headers are parsed before the firewall decision; a first
  fragment's verdict admits later fragments only while it is live, unparseable
  packets are dropped, and only ICMPv6 bypasses the port check.
- TUN MTUs are exchanged only over authenticated QUIC connections. Synthetic
  ICMPv6 Packet Too Big messages never advertise an MTU below 1280.
- The clients snapshot is signed as a whole and versioned; equal versions
  with different bytes are rejected.
- Removing a member takes effect with the next snapshot. Cached permissions
  are recomputed and connections to peers that lose their last authorized
  network are closed.
- Open networks are public and offer no revocation.
