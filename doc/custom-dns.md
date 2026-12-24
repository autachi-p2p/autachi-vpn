# Root-signed PeerLAN networks

PeerLAN networks are root-signed. This document describes the data model,
the `peerlan network` CLI, DNS entries and members. How snapshots reach other
nodes is in [Network sync](sync.md); how members are used for access control
is in [Networking details](networking.md); how the OS routes DNS queries is in
[DNS setup](dns-setup.md).

## Trust chain

```text
root grant (self-signed; network name + DNS domain; optionally offline)
    └── signing grant (root-signed; signing key, seeds, relays, open, validity)
            ├── members snapshot (signed by the signing key)
            └── DNS entries snapshot (signed by the signing key)
```

Both keys are stored in daemon state by default; `--offline` keeps the root
outside state. The signing key signs both snapshots. Each
snapshot embeds the signing grant, which embeds the root, so it is
self-contained up to the trusted root.

- The signing grant carries the signing key, seed list, relays (`n0` and
  `relay_sets`), open flag and validity. Changing seeds, relays or the open flag
  requires a new root-signed signing grant; a newer `created_at` wins over higher snapshot versions and may reset
  the members/DNS version sequences.
- Members and DNS versions are independent. Equal versions with different
  bytes are rejected.

### Signatures

Grants and snapshots are compact JWS, and root and signing keys are JWKs,
using the post-quantum/traditional composite `ML-DSA-87-ES384` from
draft-ietf-jose-pq-composite-sigs (Composite ML-DSA of RFC 10073,
`COMPSIG-MLDSA87-ECDSA-P384-SHA512`):

- A JWK has `kty` `AKP`, `alg` `ML-DSA-87-ES384`, `pub` (ML-DSA-87 public key
  `||` uncompressed P-384 point, 2689 bytes) and, for private keys, `priv`
  (32-byte ML-DSA seed `||` RFC 5915 ECPrivateKey, 96 bytes).
- Both algorithms sign `M' = Prefix || Label || 0x00 || SHA-512(signing
  input)`; ML-DSA uses the label as its context and hedged signing, ECDSA
  uses SHA-384. A signature (ML-DSA signature `||` DER ECDSA signature, about
  4.7 KB) is only valid if both components verify, so forging one requires
  breaking both ML-DSA-87 and P-384.
- The key ID is SHA3-256 over the canonical public JWK
  `{"alg":…,"kty":"AKP","pub":…}`.
- Because every snapshot embeds its signing grant and the root grant, the
  keys and signatures add up: a root grant is about 11 KB, a signing grant
  about 27 KB and each snapshot about 42 KB, so a two-line invite is about
  85 KB.

## Network names and DNS domains

- A root is identified by exactly one network name. It is a DNS domain plus
  optional identifiers separated by `@`, for example `mymesh.peerlan`,
  `mymesh.peerlan@10-dev` or `mymesh.peerlan@10-dev@team`. Identifiers may
  contain ASCII letters, digits, `-`, `_` and `.`, must not be empty and must
  not start or end with `.`; `/`, whitespace and other filesystem-problematic
  symbols are rejected. Everything is lowercase.
- The DNS domain is the part before the first `@`. `mymesh.peerlan@10-dev`
  takes over `mymesh.peerlan` and all its subdomains, exactly like the
  unsuffixed name. The identifiers are not part of any DNS name; they only
  make overlapping networks distinguishable in commands, config selectors and
  the trust store.
- Multiple networks may share the same DNS domain (or use nested domains).
  Their full network names must still be unique.
- DNS lookups consider every trusted network whose DNS domain covers the
  query, ordered lexically by full network name. The first network that
  defines the queried name wins, so `mymesh.peerlan` overrides
  `mymesh.peerlan@10-dev`, which overrides `mymesh.peerlan@20-sales`. Later
  networks still supply names that earlier networks do not define.
- A query for an unknown name inside the DNS domain is answered from the
  current snapshot (NXDOMAIN). A passive mobile client refreshes a cache older
  than four hours first. If no matching network has a usable snapshot, the
  answer is SERVFAIL. There is no system-resolver fallback inside a root.
- The root owner is responsible for choosing a domain it controls, avoiding
  TLD overlap and not taking over more of a public domain than intended.
- Basic validation rejects wildcards, TLD-only roots, invalid DNS names, and
  a root that is itself a common public suffix: exactly two labels with a
  two-letter TLD and a common suffix label such as `co`, `com`, `org`, `net`,
  `gov`, `edu`, `ac`, `sch`, `nhs`, `ltd`, `plc`. Examples are `co.uk`,
  `com.au`, `org.uk` and `com.it`. Ordinary subdomains such as
  `example.co.uk` and `vpn.example.co.uk` are allowed with the takeover
  warning. This is a short heuristic, not the Public Suffix List.
- The import confirmation lists the network name and the DNS domain it takes
  over, and warns that the official Internet's DNS is not reachable for those
  names while the root is trusted.

## Network YAML

`network.yaml` is the editable source for one network:

```yaml
domain: mymesh.peerlan@10-dev
open: false
seeds:
  - endpoint: <endpoint-id-z32>
    description: Seed server
n0: false
relay_sets:
  - relays:
      - url: https://relay1.example.com
      - url: https://relay2.example.com
        token: optional-token
    data_over_relay: false
  - hidden_relays:
      - host: relay3.example.com:7341
        key: <output of `peerlan relay-key` on the relay>
    data_over_relay: true
dns:
  - name: server.mymesh.peerlan
    value: <endpoint-id-z32>
members:
  - endpoint: <endpoint-id-z32>
    description: Alice's laptop
```

- `domain` holds the full network name. The optional `@`-separated identifiers
  distinguish overlapping networks; DNS records stay below the DNS domain
  before the first `@`.
- `seeds` is optional; every seed needs a description. Seeds only distribute
  the snapshots; to give a seed access to exposed ports or routers, also list
  it under `members` or `dns`. A network needs at
  least one seed or DNS-listed server (an AAAA record whose value is an
  endpoint ID), because members only sync from those; a DNS snapshot without
  either is rejected. Seeds are worth having if you keep the root key apart:
  only the root key can change them, while the signing key controls DNS
  records. Example: someone steals the signing key and publishes DNS entries
  in which their own node is the only server. Without a seed, members then
  sync only from that evil node. With a seed under your control, you could
  create a new signing grant (with your root key) and override any evil
  changes done by the attacker.
- Every member needs a description.
- `n0` is required: `true` makes the members reachable via n0's public relays
  and DNS (iroh.link), which then learn their endpoint IDs and addresses.
  `relay_sets` lists custom relays; their tokens are part of the
  signing grant and visible to every node that receives it. `hidden_relays` are
  served by PeerLAN nodes, see [Hidden relays](hidden-relay.md); a set has
  either `relays` or `hidden_relays`, not both. A network needs
  `n0: true` or at least one relay set, otherwise it is unreachable and
  rejected on import and sync. n0's own relays may not appear in
  `relay_sets`.
- A peer is only looked up and dialed through the relays of the networks
  listing it (as seed, DNS-listed server or member). Example: a node is in
  network A (`n0: true`) and network B (`n0: false`, relay set R). Dialing a
  member of B uses only R, so n0 never learns that member's endpoint ID from
  this node; dialing a member of A uses only n0. A peer in both networks is
  reachable through both. Peers outside every network are not looked up at
  all, but can still dial in and get replies.
- Every node of a relay set must list the same relays: each node holds the
  first two reachable relays of a per-endpoint ranking that dialers compute
  too, and dialers try those first, then the rest of the set after 2
  seconds. Two networks listing the same relay share one session to it.
- `data_over_relay: true` lets tunneled traffic use the set's relays when no
  direct path exists; otherwise they only help with hole punching. n0 relays
  never carry tunneled traffic.
- `dns` records default to `type: AAAA` and `ttl: 60`, so most only need
  `name` and `value`.

## Commands

Create the root and signing keys from `network.yaml`. By default both are
stored in daemon state and reused by later commands:

```bash
peerlan network key generate root network.yaml --root-valid-days 0
```

Keep the root offline only when that separation is wanted:

```bash
peerlan network key generate root network.yaml --offline
# root: <network-yaml-dir>/<network-name>.root.json
# signing key: still stored in daemon state
```

`--out <file>` chooses a different offline root path. `--no-signing` skips
signing-key generation; create it later with:

```bash
peerlan network key generate signing \
  network.yaml \
  --root <network-name>.root.json \
  --valid-days 365
```

Without `--root`, `key generate signing` uses the root stored in daemon state.
Without `--out`, the new signing key is stored in daemon state. `--out` writes
a local signing file instead.

Import existing keys into daemon state:

```bash
peerlan network key import --root root.json --signing signing.json
```

Importing only `--signing` is enough when the root stays offline. A provided
root grant must belong to the YAML's network name.

Delete stored keys with:

```bash
peerlan network key delete <root-key-id-or-network-name>
# delete only the root:
peerlan network key delete <root-key-id-or-network-name> --signing=false
```

Both `--root` and `--signing` default to true. Missing files are ignored; only
files that actually existed are reported as deleted. Deleting keys does not
remove the trusted network snapshot.

Publish the network:

```bash
peerlan network import network.yaml
```

Import signs with the signing key already in daemon state. `--signing <file>`
uses an external signing file for this import without storing it. The signing
grant must have the same network name, seeds (order does not matter), relays and
`open` flag as `network.yaml`.

To change seeds, relays or the `open` flag, edit `network.yaml`, create a new
signing grant with the root key and import again:

```bash
peerlan network key generate signing network.yaml   # --root <file> if it's offline
peerlan network import network.yaml
```

Nodes receive the new grant through the relays they already know. So when you
replace a relay, first add the new one, and only remove the old one after all
nodes have synced. A relay whose IP address changes needs no new grant if its
`host` is a DNS name.

Import only stores the signed state. A running node keeps it in sync
automatically; there is no post-import one-shot sync. The
`create` command runs `key generate root`, `key generate signing` and the initial import
in one step:

```bash
peerlan network create network.yaml
# or, with an offline root:
peerlan network create network.yaml --offline
```

### State layout

The daemon state holds the reusable keys and signed snapshots:

```text
<config dir>/
  state/
    secret.key
    network/
      <network-name>/
        root.json      # root private key + self-signed root grant
        signing.json   # signing private key + root-signed signing grant
        sync.json      # cached signed DNS and members snapshots
```

With `--offline`/`--out`, the root file lives outside state instead. The root
file must be backed up. The signing file may be copied to other nodes that need
to publish members or DNS updates. `sync.json` is managed by PeerLAN. All
private files are mode `0600`.

### Exporting

Dump the current full state as an editable `network.yaml` (seed/DNS-server
nodes only):

```bash
peerlan network export <root-key-id-or-network-name> --out ./network.yaml
```

The YAML is written in the order `domain`, `open`, `seeds`, `n0`,
`relay_sets`, `dns`, `members`.
Members and seeds are sorted by description and then by the z32 endpoint, so
related entries stay together. Edit the file, then re-import it:

```bash
peerlan network import ./network.yaml --signing mymesh.signing
```

### Invites

Invites are the only way to join a network. The usual invite is the DNS
bundle: the signed DNS snapshot, which carries everything a new member needs
(domain, seeds and servers to sync from). Any node that trusts the network can
export it:

```bash
peerlan network invite <root-key-id-or-network-name> --out network.peerlan
```

The new member's EndpointID must already be in the members list (or the
network must be open); it then syncs the rest from the seeds and servers.

When the target is offline from the seeds or needs a full state re-sync, a
node with full state can export an invite for one target endpoint instead:

```bash
peerlan network invite <root-key-id-or-network-name> --to <endpoint-id> --out server.peerlan
```

- A seed or DNS-listed server gets a full two-line invite: DNS JWS, then
  members JWS.
- An ordinary member gets a one-line DNS-only invite.
- A target that is not a member or seed is rejected.
- Export always writes a trailing newline. Import accepts an optional final
  newline and rejects more than two non-empty lines.

Import a client or full invite:

```bash
peerlan network import client.peerlan
peerlan network import server.peerlan
```

Instead of a file, the invite can be passed directly or through stdin, e.g.
when it was sent as text:

```bash
peerlan network import 'eyJhbGciOi...'
ssh seed 'peerlan network invite mymesh.peerlan' | peerlan network import -
```

An argument that starts with `eyJ` is the invite itself, `-` reads the invite
(or a network YAML) from stdin, and anything else is a file. A one-line
invite works directly; a two-line full invite needs quoting with its line
break, so a file or stdin is easier there.

The first trust of a new root prints the full-takeover warning and prompts.
`-y` / `--yes` skips the prompt but still prints the warning. With the input
on stdin, the prompt reads the answer from the terminal; without one (e.g.
in a script), pass `--yes`. A full invite is
rejected for ordinary clients even if the file leaks. A full network name can
belong to only one trusted root; importing a second root with the same name is
rejected. Different names may share a DNS domain.

### Inspecting

```bash
peerlan network list
peerlan network show <root-key-id-or-network-name>
peerlan network refresh <root-key-id-or-network-name>
peerlan network remove <root-key-id-or-network-name>
```

`list` shows each network's name, root ID and open status. `show`
additionally prints the signing grant version, members (when known), DNS
version, record count and seeds.

## DNS entries

The `dns` section of `network.yaml`:

```yaml
dns:
  - name: alice.mymesh.peerlan
    value: <endpoint-id-z32>

  - name: www.mymesh.peerlan
    type: A
    value: 192.0.2.10

  - name: long-lived.mymesh.peerlan
    ttl: 3600
    value: <endpoint-id-z32>

  # Several names for one peer.
  - name: [db.mymesh.peerlan, cache.mymesh.peerlan]
    value: <endpoint-id-z32>

  # Several addresses for one name (returned in random order).
  - name: sync.mymesh.peerlan
    value: [<endpoint-id-z32>, <endpoint-id-z32>, 2001:db8::5]

  # TXT: the list is the character-strings of one TXT record.
  - name: info.mymesh.peerlan
    type: TXT
    value: [first string, second string]
```

- `type` defaults to `AAAA`; `ttl` defaults to 60 seconds. Answers count the
  TTL down from the last successful sync of the network, so it never
  promises data older than that.
- `name` and `value` each take one string or a list. Every listed name gets
  every listed value, so one entry can map many names to many addresses.
  Duplicates are removed and lists are sorted, except for TXT.
- For `TXT`, the `value` list holds the character-strings (up to 255 bytes
  each) of a single record; use separate entries for separate TXT records.
- A `CNAME` takes exactly one value, and no other record may share any of its
  names.
- Owner names must be at or below the network's DNS domain (the part before
  the first `@`).
- `AAAA` values may be IPv6 literals or EndpointID z32 strings. An EndpointID
  resolves to the peer's overlay IPv6 address.
- `A` values are IPv4 literals.
- CNAME/MX/NS/SRV/PTR values are DNS names.
- The `.peerlan` suffix is not special.

## Members

```yaml
members:
  - endpoint: <endpoint-id-z32>
    description: Alice's laptop
```

Every member needs a non-empty description.

- The whole members snapshot is signed once; descriptions are plain signed
  payload fields.
- At most 1000 explicit members are allowed.
- Seeds from the signing grant don't need a members entry to sync, but being a
  seed grants no access: the firewall and routers only accept members and
  DNS-listed servers.
- A node that stops being a seed or DNS-listed server for a network drops its
  cached members snapshot.
- For closed networks, every `AAAA` value that is an EndpointID must be a
  member or a seed. Extra members
  without DNS records are allowed.
- Open networks still store the members list but ignore it for access.

## Sync and access

- Sync keeps every node's snapshots current; see [Network sync](sync.md).
  Ordinary clients are offered DNS only; seeds and DNS-listed servers are also
  offered the members snapshot.
- Because a DNS-only client never receives the members snapshot, it can only
  report the number of seeds; the mobile UI labels the total member count as
  unknown in that case.
- Inbound access, `firewall` and `routed_networks` selectors and router
  targets are described in [Networking details](networking.md).
