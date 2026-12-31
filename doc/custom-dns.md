# Root-signed Autachi VPN networks

Autachi VPN networks are root-signed. This document describes the data model,
the `autachi-vpn network` CLI, devices and DNS records. A network's
*members* are its servers and clients; seeds only distribute its state. How snapshots reach other
nodes is in [Network sync](sync.md); how members are used for access control
is in [Networking details](networking.md); how the OS routes DNS queries is in
[DNS setup](dns-setup.md).

## Trust chain

```text
root grant (self-signed; network name + DNS domain; optionally offline)
    └── signing grant (root-signed; signing key, seeds, relays, open, validity)
            ├── devices snapshot (signed by the signing key)
            └── servers snapshot (signed by the signing key)
```

Both keys are stored in daemon state by default; `--offline` keeps the root
outside state. The signing key signs both snapshots. Each
snapshot embeds the signing grant, which embeds the root, so it is
self-contained up to the trusted root.

- The signing grant carries the signing key, seed list, relays (`n0` and
  `relay_sets`), open flag and validity. Changing seeds, relays or the open flag
  requires a new root-signed signing grant; a newer `created_at` wins over higher snapshot versions and may reset
  the devices/servers version sequences.
- Devices and servers versions are independent. Equal versions with different
  bytes are rejected.

### Signatures

Grants and snapshots are compact JWS, and root and signing keys are JWKs,
using the post-quantum/traditional composite `ML-DSA-87-ES384` from
draft-ietf-jose-pq-composite-sigs (Composite ML-DSA of RFC 10073,
`COMPSIG-MLDSA87-ECDSA-P384-SHA512`):

- The JWS header has only `alg` and `kid`. A `typ`, which older documents have, is
  ignored: each kind of document has a required payload field that the others
  reject, so one can't pass as another.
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
  about 27 KB and each snapshot about 42 KB, so a two-line network profile is about
  85 KB.

## Network names and DNS domains

- A root is identified by exactly one network name. It is a DNS domain plus
  optional identifiers separated by `@`, for example `mymesh.vpn`,
  `mymesh.vpn@10-dev` or `mymesh.vpn@10-dev@team`. Identifiers may
  contain ASCII letters, digits, `-`, `_` and `.`, must not be empty and must
  not start or end with `.`; `/`, whitespace and other filesystem-problematic
  symbols are rejected. Everything is lowercase.
- The DNS domain is the part before the first `@`. `mymesh.vpn@10-dev`
  takes over `mymesh.vpn` and all its subdomains, exactly like the
  unsuffixed name. The identifiers are not part of any DNS name; they only
  make overlapping networks distinguishable in commands, config selectors and
  the trust store.
- Multiple networks may share the same DNS domain (or use nested domains).
  Their full network names must still be unique.
- DNS lookups consider every trusted network whose DNS domain covers the
  query, ordered lexically by full network name. The first network that
  defines the queried name wins, so `mymesh.vpn` overrides
  `mymesh.vpn@10-dev`, which overrides `mymesh.vpn@20-sales`. Later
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
domain: mymesh.vpn@10-dev
open: false
n0: false
relay_sets:
  - relays:
      - url: https://relay1.example.com
      - url: https://relay2.example.com
        token: optional-token
    data_over_relay: false
  - hidden_relays:
      - host: relay3.example.com:7341
        key: <output of `autachi-vpn relay-key` on the relay>
    data_over_relay: true
devices:
  # A server
  - description: NAS
    endpoint: <endpoint-id-z32>
    dns: nas.mymesh.vpn
  # A client
  - description: Alice's laptop
    endpoint: <endpoint-id-z32>
  # Just a seed
  - description: Seeder
    endpoint: <endpoint-id-z32>
    seed: true
dns_records:
  - name: www.mymesh.vpn
    type: A
    value: 192.0.2.10
```

- `domain` holds the full network name. The optional `@`-separated identifiers
  distinguish overlapping networks; DNS records stay below the DNS domain
  before the first `@`.
- `devices` lists all devices, see [Devices](#devices). `dns_records` has the
  [other DNS records](#other-dns-records).
- A network needs at least one seed or server, because nodes only sync from
  those; a servers snapshot without either is rejected. Seeds are worth having if you keep the root key apart:
  only the root key can change them, while the signing key controls the
  servers. Example: someone steals the signing key and publishes a servers list
  in which their own node is the only server. Without a seed, all nodes then
  sync only from that evil node. With a seed under your control, you could
  create a new signing grant (with your root key) and override any evil
  changes done by the attacker.
- `n0` is required: `true` makes the members reachable via n0's public relays
  and DNS (iroh.link), which then learn their endpoint IDs and addresses.
  `relay_sets` lists custom relays; their tokens are part of the
  signing grant and visible to every node that receives it. `hidden_relays` are
  served by Autachi VPN nodes, see [Hidden relays](hidden-relay.md); a set has
  either `relays` or `hidden_relays`, not both. A network needs
  `n0: true` or at least one relay set, otherwise it is unreachable and
  rejected on import and sync. n0's own relays may not appear in
  `relay_sets`.
- A peer is only looked up and dialed through the relays of the networks
  listing it (as seed, server or client). Example: a node is in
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

## Commands

Create the root and signing keys from `network.yaml`. By default both are
stored in daemon state and reused by later commands:

```bash
autachi-vpn network key generate root network.yaml --root-valid-days 0
```

Keep the root offline only when that separation is wanted:

```bash
autachi-vpn network key generate root network.yaml --offline
# root: <network-yaml-dir>/<network-name>.root.json
# signing key: still stored in daemon state
```

Both commands ask for a password for the root key. Leave it empty or pass
`--no-password` to store the key unencrypted, e.g. in scripts. See
[Root key password](#root-key-password).

`--out <file>` chooses a different offline root path. `--no-signing` skips
signing-key generation; create it later with:

```bash
autachi-vpn network key generate signing \
  network.yaml \
  --root <network-name>.root.json
```

Signing keys never expire by default. An expiry date limits the damage if someone
steals the key, but nobody can change the network anymore until you replace the
expired key. Set it with `--valid-days 365`, or with `--signing-valid-days 365` for
`network create` and `key generate root`.

Without `--root`, `key generate signing` uses the root stored in daemon state.
Without `--out`, the new signing key is stored in daemon state. `--out` writes
a local signing file instead.

Import existing keys into daemon state:

```bash
autachi-vpn network key import --root root.json --signing signing.json
```

Importing only `--signing` is enough when the root stays offline. A provided
root grant must belong to the YAML's network name.

A stored key is never replaced by the key of another network with the same name,
because a lost root key can't be recovered. Delete the old keys first if you
really don't need them anymore.

Back up stored keys, or move the root key offline by deleting it afterwards:

```bash
autachi-vpn network key export <root-key-id-or-network-name> --root root.json --signing signing.json
```

### Root key password

Add or change the password of a root key, or remove it:

```bash
autachi-vpn network key password <root-key-id-or-network-name>
autachi-vpn network key password <root-key-id-or-network-name> --remove
# for an offline root or a backup:
autachi-vpn network key password --file <network-name>.root.json
```

`key generate signing` asks for the password when it needs the root key. Publishing
changed servers and clients doesn't need it. The daemon never gets the password:
the command decrypts the key and only sends the new signing key.

A forgotten password can't be reset. Backups keep the password that they were
made with, or none, so make a new backup after changing it.

Without a password, the file has the private key in plain text (`"format": 1`).
With one (`"format": 2`), the private key is encrypted with XChaCha20-Poly1305 and
a key that Argon2id derives from the password (256 MiB of memory, 3 iterations).
The parameters are in the file. The root grant stays readable; it's public anyway,
because every network profile contains it.

### Deleting keys

Delete stored keys with:

```bash
autachi-vpn network key delete <root-key-id-or-network-name>
# delete only the root:
autachi-vpn network key delete <root-key-id-or-network-name> --signing=false
```

Both `--root` and `--signing` default to true. Missing files are ignored; only
files that actually existed are reported as deleted. Deleting keys does not
remove the trusted network snapshot.

### Publishing

Publish the network:

```bash
autachi-vpn network import network.yaml
```

Import signs with the signing key already in daemon state. `--signing <file>`
uses an external signing file for this import without storing it. The signing
grant must have the same network name, seeds, relays and `open` flag as
`network.yaml`.

To change seeds, relays or the `open` flag, edit `network.yaml`, create a new
signing grant with the root key and import again:

```bash
autachi-vpn network key generate signing network.yaml   # --root <file> if it's offline
autachi-vpn network import network.yaml
```

Nodes receive the new grant through the relays they already know. So when you
replace a relay, first add the new one, and only remove the old one after all
nodes have synced. A relay whose IP address changes needs no new grant if its
`host` is a DNS name.

Import only stores the signed state. A running node keeps it in sync
automatically; there is no post-import one-shot sync.

`create` creates the keys and does the initial import in one step:

```bash
autachi-vpn network create network.yaml
# or, with an offline root:
autachi-vpn network create network.yaml --offline
```

It refuses to replace a network or stored keys with the same name. To start over,
remove the network first.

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
        sync.json      # cached signed servers and devices snapshots
```

With `--offline`/`--out`, the root file lives outside state instead. The root
file must be backed up. The signing file may be copied to other nodes that need
to publish devices or servers updates. `sync.json` is managed by Autachi VPN. All
private files are mode `0600`.

### Exporting

Dump the current full state as an editable `network.yaml` (seeds and
servers only):

```bash
autachi-vpn network export <root-key-id-or-network-name> --out ./network.yaml
```

The devices are sorted by description, so related entries stay together. Edit the file, then re-import it:

```bash
autachi-vpn network import ./network.yaml --signing mymesh.signing
```

### Network profiles

Network profiles are the only way to join a network. The usual one is the
client profile: the signed servers snapshot, which carries everything a new node needs
(domain, seeds and servers to sync from). Any node that trusts the network can
export it:

```bash
autachi-vpn network profile <root-key-id-or-network-name> --out network.autachi-vpn
```

The new node's EndpointID must already be listed as a client or server (or the
network must be open); it then syncs the rest from the seeds and servers.

When the target is offline from the seeds or needs a full state re-sync, a
node with full state can export a network profile for one target endpoint instead:

```bash
autachi-vpn network profile <root-key-id-or-network-name> --to <endpoint-id> --out server.autachi-vpn
```

- A seed or server gets a full two-line profile: servers JWS, then
  devices JWS.
- A client gets the one-line client profile.
- A target that is neither a member nor a seed is rejected.
- Export always writes a trailing newline. Import accepts an optional final
  newline and rejects more than two non-empty lines.

Import a client or full profile:

```bash
autachi-vpn network import client.autachi-vpn
autachi-vpn network import server.autachi-vpn
```

Instead of a file, the profile can be passed directly or through stdin, e.g.
when it was sent as text:

```bash
autachi-vpn network import 'eyJhbGciOi...'
ssh seed 'autachi-vpn network profile mymesh.vpn' | autachi-vpn network import -
```

An argument that starts with `eyJ` is the profile itself, `-` reads the profile
(or a network YAML) from stdin, and anything else is a file. A one-line
profile works directly; a two-line full profile needs quoting with its line
break, so a file or stdin is easier there.

The first trust of a new root prints the full-takeover warning and prompts.
`-y` / `--yes` skips the prompt but still prints the warning. With the input
on stdin, the prompt reads the answer from the terminal; without one (e.g.
in a script), pass `--yes`. A full profile is
rejected for ordinary clients even if the file leaks. A full network name can
belong to only one trusted root; importing a second root with the same name is
rejected. Different names may share a DNS domain.

### Inspecting

```bash
autachi-vpn network list
autachi-vpn network show <root-key-id-or-network-name>
autachi-vpn network refresh <root-key-id-or-network-name>
autachi-vpn network remove <root-key-id-or-network-name>
```

`remove` leaves the network and deletes everything stored about it, including its
root and signing keys. It asks first if there are any; `--yes` skips the
question. Back up the root key before if you still want to manage the network.

`list` shows each network's name, root ID and open status. `show`
additionally prints the signing grant version, member count (when known), servers
version, record count and seeds.

## Devices

```yaml
devices:
  - description: NAS
    endpoint: <endpoint-id-z32>
    dns: [nas.mymesh.vpn, files.mymesh.vpn]
```

- `dns` has one or several DNS names and makes the device a *server*: other
  members can find and reach it, and it helps to distribute the network's
  state. Its names resolve to its overlay IPv6 address. Several devices may
  share a name; then their addresses are returned in random order.
- A device without `dns` is a *client*. It connects to servers, but other
  clients can't find it.
- `seed: true` makes the device a seed, which distributes the network's state.
  Without `dns` it's just a seed: it has no access, i.e. the firewall and routers
  don't accept it.
- `seed: client` is for a seed that is a client, too. It can't be combined with
  `dns`, because servers have access anyway.
- Every device needs a non-empty `description`. Each EndpointID can only be listed
  once.

Check the EndpointIDs carefully: every device that isn't just a seed gets access.

The signed state splits the list:

| Part | Content | Who gets it |
|------|---------|-------------|
| Signing grant | EndpointIDs of the seeds | all nodes |
| Servers snapshot | EndpointIDs and DNS names of the servers, `dns_records` | all nodes |
| Devices snapshot | EndpointIDs, descriptions and `seed` of all devices | seeds and servers |

- Only the root key can change which devices are seeds. Their descriptions and
  whether they are clients don't need it.
- A node that stops being a seed or server for a network drops its
  cached devices snapshot.
- Open networks still store the devices snapshot but ignore it for access.

## Other DNS records

`dns_records` holds records for names that don't belong to a device. They don't
make anybody a member.

```yaml
dns_records:
  - name: www.mymesh.vpn
    type: A
    value: 192.0.2.10

  # Several addresses for several names.
  - name: [db.mymesh.vpn, cache.mymesh.vpn]
    ttl: 3600
    value: ["2001:db8::5", "2001:db8::6"]

  # TXT: the list is the character-strings of one TXT record.
  - name: info.mymesh.vpn
    type: TXT
    value: [first string, second string]
```

- `type` defaults to `AAAA`; `ttl` defaults to 60 seconds, which the names of
  devices always use. Answers count the TTL down from the last successful sync of
  the network, so it never promises data older than that.
- `name` and `value` each take one string or a list. Every listed name gets
  every listed value. Duplicates are removed and lists are sorted, except for
  TXT.
- For `TXT`, the `value` list holds the character-strings (up to 255 bytes
  each) of a single record; use separate entries for separate TXT records.
- A `CNAME` takes exactly one value, and no other record or device may share any
  of its names.
- Names must be at or below the network's DNS domain (the part before
  the first `@`). This is also true for the names of devices.
- `A` values are IPv4 literals, `AAAA` values IPv6 literals. EndpointIDs are
  rejected; use `dns` of the device.
- CNAME/MX/NS/SRV/PTR values are DNS names.
- The `.vpn` suffix is not special.

## Older versions

Up to version 0.2.0, the signed state had separate lists of seeds, servers and
clients. Nodes still load it and sync it from older peers, but everything they
sign has the new format, which older nodes can't read. **So update all nodes
before you change a network.** Otherwise the older ones keep using the last state
they understood, in which removed devices still have access, until they are
updated.

Only the current format of `network.yaml` can be imported. To convert an older
file, publish it with the old version, update and export the network again:

- A server without a description gets its first DNS name as the description.
- The TTL of names that point to devices is lost.

## Sync and access

- Sync keeps every node's snapshots current; see [Network sync](sync.md).
  Clients are offered the servers snapshot only; seeds and servers are also
  offered the devices snapshot.
- Because a client never receives the devices snapshot, it only knows the
  servers and seeds.
- Inbound access, `firewall` and `routed_networks` selectors and router
  targets are described in [Networking details](networking.md).
