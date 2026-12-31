# Network sync

Signed devices and servers snapshots spread between the nodes of a network.
Snapshot summaries are pushed; snapshots are pulled. Code:
`autachi-vpn/src/networks/sync/`.

## Roles and peer selection

- Per network, seeds and servers select up to three random
  seeds/servers. Clients select one. Selection rotates every 30
  minutes plus jitter and after each applied update.
- A failed connection, fetch or rejection empties the slot. The slot picks
  another random peer after 1 second, doubling up to 60 seconds with every
  further failure of the slot; the failed peer is not used for that network
  for at least 3 seconds.
- Clients are offered the servers snapshot only; seeds and servers are also
  offered the devices snapshot. Both servers of a pair pull from each other over the
  shared connection. Clients only pull and never serve.

## Connections

- There is at most one sync connection per peer pair, over
  `autachi-vpn/network-sync/2`, whichever side opened it. If both sides connect at
  the same time, the connection opened by the lower EndpointID wins once both
  are up; the other is closed as a duplicate. A connection carries every
  network the two peers share, so overlapping networks never need extra
  connections.
- The connection closes once neither side sets `keep_open`.

## Protocol

Every stream starts with one length-prefixed JSON message (u32 big-endian
length).

- The initiator opens one control stream and sends a summary first. A summary
  carries `want` (the networks in which the receiver is a seed or server), `offer` (for each network the receiver wants: the sender's snapshot
  summaries, or a rejection reason such as `not_authorized`) and `keep_open`
  (whether the sender still selects the receiver). The other side answers only
  for the networks the initiator named, so it never reveals other networks.
- On the wire and in `sync.json`, the devices snapshot is still called `members`,
  and the servers snapshot `dns` or `entries`. Renaming them would break the sync
  with older versions.
- Nodes still accept and pass on snapshots in the previous signed format, but
  never sign it. Older nodes reject the current one, see
  [Older versions](custom-dns.md#older-versions).
- A snapshot summary is `{signing_created_at, version, hash}`. Ordering follows
  the trust store: a newer signing grant wins regardless of the version; with
  the same grant, the later version wins. `hash` is SHA3-256 over the compact
  JWS.
- Whenever a side's offers change, it pushes a new summary. Pushes to
  clients are limited to 100 per second (bursts of 10) across all
  connections; seeds and servers are not throttled, so they spread updates
  first. Only summaries are announced; no snapshot data is pushed.
- A node pulls a network when an offer is newer than its own snapshot, from
  the peer with the newest offer and from one peer at a time. A pull is a
  separate stream: `Fetch {network, have}` returns only the snapshots newer
  than `have`, or a rejection reason. The same offer is not pulled twice.
  Responses are limited to 16 at a time per node. Joining and manual or
  mobile refreshes send the same fetch on a fresh connection.
- A node whose new servers snapshot makes it a server accepts the devices
  snapshot that arrives with it. Expired snapshots are ignored individually.

## Mobile

- Desktop nodes sync continuously. Mobile nodes sync only while at least one
  application-data Iroh connection is open; a network where the device is a
  server also syncs continuously. Passive mobile clients close all
  sync connections. A mobile seed without app-data connections is passive;
  only server networks stay active. Tunnel and UI
  foreground/background state do not trigger sync.
- A passive mobile DNS lookup under a trusted domain refreshes a cache older
  than four hours. Cached records answer immediately while the refresh runs in
  the background; unknown records wait up to five seconds. Manual refresh
  remains available; desktop does not perform lookup-triggered sync.
