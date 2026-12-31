# Autachi VPN security model

This document describes Autachi VPN's trust model, what protects each layer and
the known limitations. Mechanisms are described in their own documents and
only summarized here:

- [Networking details](networking.md) — firewall, inbound access, source
  checks and connection management.
- [Root-signed networks](custom-dns.md) — trust chain, network names and
  snapshots.
- [Network sync](sync.md) — who receives which snapshot.
- [DNS setup](dns-setup.md) — how the OS routes queries to Autachi VPN.
- [Hidden relays](hidden-relay.md) — handshake, sessions and what they don't
  protect against.

## Contents

- [Trust model](#trust-model)
- [Authentication and encryption](#authentication-and-encryption)
- [Source address verification](#source-address-verification)
- [Node key](#node-key)
- [Networks and DNS](#networks-and-dns)
- [Local control channel](#local-control-channel)
- [Resource limits](#resource-limits)
- [Attack vectors](#attack-vectors)
- [Limitations](#limitations)
- [Recommendations](#recommendations)

## Trust model

Autachi VPN trusts:

- iroh's QUIC/TLS 1.3 implementation and Ed25519 keys;
- the composite ML-DSA-87 / ECDSA P-384 signatures of grants and snapshots,
  which stay secure as long as either algorithm is unbroken (see
  [Signatures](custom-dns.md#signatures));
- the local operating system: file permissions, process isolation and the
  TUN device, which only root can create;
- roots that the operator explicitly imported with `autachi-vpn network import`.

Autachi VPN does not trust:

- the network path, relays or ISPs: all traffic is encrypted end to end
  between the two endpoints, and relays only see encrypted QUIC packets;
- packet source addresses: they are checked against the authenticated sender
  (see [Source address verification](#source-address-verification));
- data received from peers: snapshots are only accepted when their signature
  chain leads to a locally trusted root;
- other local users: they may read status, but only root or the configured
  operator can change the daemon.

## Authentication and encryption

A node's identity is an Ed25519 key pair; the public key is its EndpointID and
its overlay IPv6 address is derived from it. Every connection is a QUIC
connection with a TLS 1.3 handshake in which both sides prove possession of
their secret keys, so the sender of every received packet is known.

- Each connection uses ephemeral key exchange. A later theft of a node key
  lets the thief impersonate that node, but does not decrypt recorded past
  traffic.
- Inbound application connections are accepted only from members (servers
  and clients) of a trusted closed network, not from mere seeds, or from anyone
  while a trusted open network
  exists. Access is recomputed when snapshots or trust change; see
  [Connection management](networking.md#connection-management).
- The firewall then grants only the ports of matching rules; tracked outbound
  flows admit their return traffic. See [Firewall](networking.md#firewall).

## Source address verification

A malicious peer could put any source address into its IPv6 packets, for
example another peer's overlay address. Autachi VPN therefore checks every
received packet before the firewall:

1. QUIC authenticates the connection, so the sender's EndpointID is known.
2. The expected source is the overlay address derived from that EndpointID.
3. A packet whose source differs is dropped, unless the source lies inside a
   route range this node accepted from that sender as a router (routed return
   traffic).

A peer therefore cannot impersonate another peer: the OS only sees packets
whose source address belongs to the authenticated sender or to a range the
local `routes` policy explicitly assigned to it.

## Node key

The node key is `state/secret.key` in the system config directory
(`/etc/autachi-vpn/` on Linux, `/Library/Application Support/autachi-vpn/` on macOS,
`%ProgramData%\autachi-vpn\` on Windows). It holds the raw 32-byte Ed25519 secret
key.

- The daemon generates it on first start from the OS random number generator
  and is its only reader and writer. The CLI never touches it; `autachi-vpn info`
  asks the daemon for the public identity.
- On Unix it is written atomically with mode `0600`, owned by root. All other
  private state files (root and signing keys, policies) are written the same
  way. On Windows, where files inherit the permissions of their folder, the
  daemon and `autachi-vpn install` restrict `%ProgramData%\autachi-vpn\` to
  SYSTEM and Administrators. By default every user can read folders under
  `%ProgramData%` and create new ones, so the daemon first checks that the
  folder and everything in it belong to SYSTEM or Administrators. Otherwise
  another user could have created it before the installation to read the
  keys later, and the daemon refuses to start.
- There is no rotation or revocation of a node key itself. To retire a node,
  remove it from the clients and servers of its networks; to reset an
  identity, stop the service, delete the key and start the service again.
- The mobile apps store the same `secret.key` [encrypted](#mobile-storage).

## Mobile storage

The mobile apps encrypt all files in their state folder: the node key, the
relay key, the networks and the settings (`storage.rs`). Copied files are useless
without the phone. It doesn't help against malware that controls the app or the
phone, because that can use the key like the app does.

- The files are encrypted with XChaCha20-Poly1305 and a random 32-byte storage
  key. The file name is authenticated, so files can't be swapped.
- On Android, the storage key is in `storage.key`, encrypted with an AES-256-GCM
  key that can't leave the Android Keystore (`StorageKey.kt`).
- On iOS, the storage key is in the Keychain, where only the app and its tunnel
  extension can read it (`keychain.rs`). It never leaves the device.
- The VPN also starts in the background, so the key is available without
  Face ID or a fingerprint. On iOS, that's from the first unlock after a reboot.
- If the storage key is lost or doesn't fit, the app shows an error and
  doesn't create a new identity. To start over, delete the app's data (Android)
  or the app (iOS).
- Files of older versions are encrypted at the first start. The flash memory can
  still contain remains of the plain files.
- Not encrypted: whether the VPN should run after a reboot (Android) and
  whether the data of PeerLAN was imported (iOS). A network profile that you share is a
  plain file in the app's cache (Android) or temporary folder (iOS), but it
  contains no secret keys.

The apps keep their data out of backups and transfers to a new phone, because
two devices must not have the same identity. A new phone gets a new EndpointID
and has to join its networks again.

## Networks and DNS

### Root-signed networks

The data model (root grant → signing grant → devices and servers snapshots) is
described in [Root-signed networks](custom-dns.md). Security-relevant rules:

- Trusting a root takes over its full DNS domain and all subdomains. The
  import confirmation lists the network name and DNS domain and warns that
  public DNS is unreachable for it; the root owner is responsible for avoiding
  TLD overlap and excessive takeover. A short second-level denylist rejects
  obvious public-suffix roots; it is not the Public Suffix List.
- A full network name can belong to only one trusted root. Different names may
  share or nest DNS domains; the lexically first network that defines a name
  wins.
- The signing key cannot change the DNS domain scope, the seeds, the relays or
  the open/closed policy; those require a new root-signed signing grant.
- Seeds are optional. A network without seeds syncs only from servers, which the signing key controls: a stolen signing key can then
  point every member at the thief's servers, and the replacement signing
  grant has to be imported by hand on each device.
- The embedded root grant is not an implicit trust anchor. Sync only accepts
  it when its key ID and network name match the locally trusted root. The trust
  decision is the explicit `autachi-vpn network import`.
- An expired signing grant is not used to serve state; importing an expired
  snapshot only uses its seeds to fetch a current chain.
- Clients only receive the servers snapshot; the devices list is only
  served to seeds and servers. A node that stops being one drops
  its cached devices snapshot.
- Root and signing keys are stored in daemon state by default; `--offline` /
  `--out` keep the root outside state. Private keys are never included in
  network profiles. Over IPC, only root and the operator can export them.
- A root key can be [encrypted with a password](custom-dns.md#root-key-password).
  A copied file, disk or backup is then useless without guessing the password,
  so choose a strong one. It doesn't help against malware on the device where you
  enter the password.

### OS DNS configuration

- Only root (or the mobile VPN service) can change the OS DNS configuration.
- In the default split mode, only trusted root domains are routed to
  Autachi VPN's resolver at `200::53`; other queries stay on the system resolver.
  With `dns_upstreams` (strict mode), all queries go through Autachi VPN to the
  configured DoH/DoT servers.
- The configuration is tied to the process or TUN interface on macOS and
  Linux and disappears when Autachi VPN stops; `/etc/resolv.conf` is never
  touched. Windows NRPT rules are removed on shutdown or with
  `autachi-vpn --cleanup-dns`.

## Local control channel

The daemon owns a Unix socket (Linux `/run/autachi-vpn/autachi-vpn.sock`, macOS
`/var/run/autachi-vpn.sock`) or a Windows named pipe. The socket is reachable by
local users, but authority comes from kernel-authenticated peer credentials:

- read-only requests (status/info, network list/show, policy dumps) are open to
  every local user;
- mutations, including changes to `config.yaml`, require root or the configured
  operator. So does reading `config.yaml`, because DNS server URLs can contain a
  personal ID;
- `autachi-vpn operator set <user>` itself requires root.

The daemon verifies the Windows pipe owner is LocalSystem before the CLI talks
to it, and refuses a squatted pipe. State files remain root-owned; the CLI
never reads them directly and sends policy documents over the control channel
instead of asking the daemon to open client paths. Requests are limited to
16 MiB and 64 concurrent clients.

## Resource limits

Autachi VPN bounds the memory and work a peer can cause:

- Failed dials to a peer are suppressed for 2 seconds.
- Per-peer send queues are bounded (CoDel plus a hard limit of 2048 packets).
- Fragment reassembly allows 16 fragments per packet, 16 incomplete packets
  per peer and 8 MiB process-wide; incomplete packets expire after 5 seconds.
  When the 8 MiB are used up, the peer holding the most memory gives back
  first, so peers can only use up their own share.
- The firewall caches at most 256 fragment verdicts per connection and parses
  at most 8 extension headers.
- Sync limits message sizes (1 MiB control, 16 MiB per fetch response) and
  serves at most 16 fetches concurrently; see [Network sync](sync.md).
- Snapshot size is bounded by the fetch response limit.
- The loopback proxy keeps at most 1024 UDP sessions.

There is no general per-peer bandwidth or packet-rate limit. An authenticated
member can still saturate the link or the CPU of a node it may reach.

## Attack vectors

### Node key theft

**Attack**: steal `state/secret.key` (needs root or physical access).

**Impact**: the thief can impersonate the node towards its networks until the
node is removed from the clients and servers. Past traffic stays
encrypted.

**Mitigation**: file permissions, full-disk encryption, secure backups.

### Signing or root key theft

**Attack**: steal a network's signing key or root key.

**Impact**: a signing key can publish arbitrary clients and servers for
that network until the root issues a newer signing grant. It can't redirect the
nodes to other relays, so the newer grant still reaches them. A root key controls
the network completely and cannot be replaced; the network must be recreated
and re-imported by every node.

**Mitigation**: protect the root key with a password, keep it offline
(`--offline`) where that separation is needed, give signing files only to nodes
that publish, and set an expiry date for signing keys that could get stolen.

### Overlay address collision

**Attack**: generate an EndpointID whose last 120 bits match a victim's.

**Impact**: none in practice. A targeted collision needs about 2^120 key
generations, and even a collision would not let the attacker authenticate as
the victim: connections are bound to the full EndpointID.

### Local DNS spoofing

**Attack**: a local process or a compromised resolver injects answers for a
trusted domain.

**Impact**: an application may connect to the wrong overlay address. The
connection is still authenticated as the EndpointID behind that address, so
the attacker can only redirect traffic to peers that already exist in the
overlay, not impersonate the intended peer.

**Mitigation**: answers for trusted domains come from signed snapshots
inside the TUN path; injecting answers requires local privileges.
Applications that need certainty should verify the peer they reach (for
example with TLS).

### DNS domain takeover by a malicious root

**Attack**: an operator imports a root that claims a domain it does not own,
such as a public domain.

**Impact**: names under that domain resolve to the root's entries on that
node only.

**Mitigation**: importing a root is an explicit, confirmed decision that
shows the domain being taken over; obvious public-suffix roots are rejected.

### Fragmentation or extension-header firewall bypass

**Attack**: a member sends a fragmented TCP or UDP packet, or one behind an
IPv6 extension header, hoping the firewall misses the ports.

**Mitigation**: the extension-header chain is parsed before the firewall
decision; later fragments are admitted only while the first fragment's
verdict is live (5 seconds); unparseable packets are dropped; only ICMPv6 is
allowed without a port check.

### Local network redirects `200::53`

IPv6 routers can announce routes, and the most specific route wins. A malicious
Wi-Fi could announce `200::/64`, which beats the tunnel's `200::/8`, and then
answer Autachi VPN's DNS queries.

**Mitigation**: Autachi VPN routes exactly `200::53/128` into the tunnel, and no
route is more specific. On Linux it also has the lowest metric.

### QUIC or dependency vulnerabilities

Bugs in iroh, QUIC, TLS or other dependencies may break these guarantees.
Keep Autachi VPN updated and watch iroh's security advisories.

## Limitations

- **Revocation is snapshot-based.** Removing a member takes effect when the
  newer devices snapshot reaches a node; until then a removed member is still
  accepted. Open networks have no revocation at all.
- **Metadata is visible.** Packet sizes and timing are not padded. Discovery
  (n0 DNS/pkarr, mDNS on the LAN) publishes the EndpointID with its addresses,
  and relays see which EndpointIDs they connect.
- **Client-only nodes don't know other clients.** Without the devices
  snapshot, a client-only node accepts inbound application connections only
  from the servers of a closed network.
- **No security audit log.** Connections and rejections are only visible in
  the regular, rate-limited log.

## Recommendations

- Protect and back up `state/secret.key` and network root keys; use full-disk
  encryption.
- Exchange EndpointIDs and network profiles over a channel you trust.
- Expose only the ports each network needs; prefer `/localhost_v4` and
  `/localhost_v6` to binding services to all interfaces.
- Keep the root key offline for networks where a stolen signing key must be
  recoverable without recreating the network.
- Report vulnerabilities privately to the maintainers instead of filing a
  public issue.
