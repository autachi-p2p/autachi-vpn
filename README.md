# Autachi VPN

**Autachi VPN** creates a peer-to-peer IPv6 VPN with a stateful firewall and
virtual networks for access-rights management.

## Features

- **Peer-to-peer IPv6 VPN** — every node gets a stable IPv6 address in
  `0200::/8`, derived from its public key (EndpointID). Traffic flows directly
  between peers. Relays by default only help with hole-punching. Relay forwarding of
  application data is opt-in per custom relay set and is never used for the default n0 relays.
- **Decentralized** — care was taken to not depend on third-party services as much as possible and to allow easily self-hostable alternatives.
  Only an iroh relay must exist.
  You can use the n0 provided default relay or self-host your own (a hidden relay is embedded in the desktop apps - see next point).
  Apart from that, the management of servers and clients is decentralized and synchronized directly between the peers.
  Updates can be triggered from any seed or server.
  There is no central coordinator and everything is designed to be redundant.
  Note: Within your LAN, mDNS is used, so discovery and state update works even without Internet access (though limited to your LAN of course).
- **Hidden relays** — Autachi VPN can serve a [hidden relay](doc/hidden-relay.md), which only responds to your network's members (port scanners can't see it).
- **Minimal power consumption** — the mobile app only opens connections on demand, closes them after 90 seconds without traffic and stays completely offline otherwise, except when it serves a network as a server.
  Even the Iroh relay connection is closed, so there is no battery drain in the background.
- **Virtual networks** — the VPN is split into virtual networks.
  Peers must be members of the same network in order to allow communication.
  A member is either a server or a client:
  - Servers are listed with a DNS name (e.g. phone.mymesh.vpn) and can be reached by other members.
  - Clients have no DNS name. They only connect to servers, can't be connected to and are invisible to other clients.
  - Seeds only distribute the network's state. They aren't members unless they're also listed as a server or client.

  A signing grant (certificate and private key) is required in order to edit/sign the servers and clients.
- **DNS** — each network defines which domain belongs to it (e.g. mymesh.vpn).
  You manage all DNS records for that domain (e.g. phone.mymesh.vpn points to your phone) via the signing grant.
  The network name may carry `@`-separated identifiers (e.g. mymesh.vpn@10-dev) so overlapping networks can share a domain.
  Clients don't get any information about the clients list. They only know the network's servers and seeds.
- **Firewall rules** — expose no ports, all ports, or specific
  ports/ranges/protocols to members of selected networks. Outbound
  connections are tracked, so replies are allowed without exposing anything.
- **Loopback service proxying** — mark an exposed port with `/localhost_v4` or
  `/localhost_v6` to reach a service that only listens on `127.0.0.1` or
  `::1`, both from peers and locally via the node's overlay address.
  This way you can more easily expose services only to yourself and trusted networks,
  but not your LAN/WiFi.
- **Encrypted transport** — iroh QUIC with node-ID authentication and
  end-to-end encryption; hole punching for NAT traversal.
- **Discovery** — mDNS on the LAN, plus per network n0 DNS/relays and/or
  custom relay sets (normal or hidden relays). A peer is only looked up through the relays of its own
  networks, so a network without n0 stays fully private.
- **Router role** — forward selected IPv6 ranges for members of selected
  networks.
- **Desktop app** — a tray icon and a window for macOS, Windows and Linux to
  [manage everything](doc/desktop.md) without the command line.
- **DoH/DoT upstream** — optionally you can enable forwarding of all DNS queries
  through DoH/DoT upstreams, replacing the default DNS in your operating system.

## Architecture

Every node has a mesh address in `0200::/8`, derived from its iroh key. The
OS routes that prefix into Autachi VPN's TUN device, so apps reach peers over
plain IPv6:

```
 sending node                                          receiving node
 app → OS → TUN → Autachi VPN ══ QUIC datagrams (iroh) ══▶ Autachi VPN → TUN → OS → app
                    │        direct or via relay         │
                    └ resolver, peer lookup              └ firewall, conntrack
```

Autachi VPN answers DNS for trusted network names itself, picks the peer for each
packet by its destination address and sends it as a QUIC datagram. The
receiver checks the packet against its firewall before it reaches the OS. See
[doc/arch.md](doc/arch.md) for details.

## Installation

The packages contain the `autachi-vpn` command, which also runs the VPN as a
service, and the [desktop app](doc/desktop.md). Updates keep your configuration,
networks and keys.

The packages aren't signed yet, so macOS and Windows warn about an unknown
developer when you open a downloaded one.

### macOS

Needs macOS 11 or newer, on Apple or Intel processors. With
[Homebrew](https://brew.sh):

```bash
brew tap autachi-p2p/tap
brew trust --cask autachi-p2p/tap/autachi-vpn
brew install --cask autachi-p2p/tap/autachi-vpn
```

`brew upgrade` installs new versions. Without Homebrew, open the `.pkg` of the
[latest release](https://github.com/autachi-p2p/autachi-vpn/releases/latest), also
to update. Both start the service.

### Windows

Needs Windows 10 or newer on x86_64. Open the `.msi` of the
[latest release](https://github.com/autachi-p2p/autachi-vpn/releases/latest), also
to update. It starts the service. See [Windows installer](doc/windows.md) for
details.

### Linux

Needs systemd and glibc 2.31 or newer, on x86_64 or aarch64. With
[Homebrew](https://brew.sh), which also suits immutable systems such as Fedora
Silverblue:

```bash
brew tap autachi-p2p/tap
brew trust --cask autachi-p2p/tap/autachi-vpn
brew install --cask autachi-p2p/tap/autachi-vpn
sudo "$(brew --prefix)/bin/autachi-vpn" install
```

The last command starts the service, which uses its own copy of the program in
`/usr/local/bin`. Update that copy after each `brew upgrade`:

```bash
sudo "$(brew --prefix)/bin/autachi-vpn" uninstall
sudo "$(brew --prefix)/bin/autachi-vpn" install
```

Without Homebrew, unpack the `.tar.gz` of the
[latest release](https://github.com/autachi-p2p/autachi-vpn/releases/latest) into
`/usr/local`. To update, run `sudo /usr/local/bin/autachi-vpn uninstall` and then
the same commands:

```bash
sudo tar -C /usr/local -xzf autachi-vpn-VERSION-linux-ARCH.tar.gz
sudo update-mime-database /usr/local/share/mime
sudo update-desktop-database /usr/local/share/applications
sudo /usr/local/bin/autachi-vpn install
```

### Android and iOS

The mobile apps aren't in Google Play and the App Store yet.

## Quick start

The example uses Linux; the config directory table below lists the macOS and
Windows paths.

### 1. Install the daemon and get the node identity

[Install Autachi VPN](#installation), which also starts the service. The daemon
generates the node key on first start. The user who installs it becomes the
operator, so every later command runs without sudo:

```bash
autachi-vpn info
```

If you built the command yourself, start the service with its full path, e.g.
`sudo ~/bin/autachi-vpn install`. On Linux, a binary outside the system
directories is copied to `/usr/local/bin/autachi-vpn` and the service runs that
copy; `uninstall` leaves it in place. To update, run `uninstall` and then
`install` with the new binary.

On Windows, always use the [installer](doc/windows.md) instead of
`autachi-vpn install`.

If the install was not run through `sudo` from a user shell, grant the operator
explicitly once:

```bash
sudo autachi-vpn operator set <user>
```

`autachi-vpn info` prints the EndpointID and overlay IPv6 address. The seed node's
EndpointID is part of the root-signed signing grant, so use it in
`network.yaml`.

The system config directory contains a `config/` folder for the operator's
transport settings and a `state/` folder owned by the daemon. The daemon's
control socket is open to local reads; mutations require root or the configured
operator.

| Platform | Directory |
|------|-------|
| Linux | `/etc/autachi-vpn/` |
| macOS | `/Library/Application Support/autachi-vpn/` |
| Windows | `%ProgramData%\autachi-vpn\` |

`--config DIR` and `AUTACHI_VPN_CONFIG_DIR` override the base directory. The daemon
reads `DIR/config/config.yaml` and writes `DIR/state/`.

### 2. Create the root-signed network

Create `network.yaml` with the network name (its DNS domain plus optional
`@`-separated identifiers), seeds, servers and clients:

```yaml
domain: mymesh.vpn
open: false
n0: true   # use n0's public relays and DNS
seeds:
  - endpoint: <seed-endpoint-id-z32>
    description: Seed server
servers:
  - name: server.mymesh.vpn
    value: <seed-endpoint-id-z32>
clients:
  - endpoint: <client-endpoint-id-z32>
    description: Alice's laptop
```

At least one seed or server is required. Every seed and client needs a description.
Seeds only distribute the servers and clients. To let a seed use exposed
ports or routers, also list it under `servers` or `clients`. `type` defaults to `AAAA` and `ttl` to 60, so
most server entries only need `name` and `value`; both also take a list.

The `domain` field is the full network name. Append `@`-separated identifiers
to run multiple overlapping networks on the same DNS domain, e.g.
`domain: mymesh.vpn@10-dev@team`; see
[Network names and DNS domains](doc/custom-dns.md#network-names-and-dns-domains).

Create the root and signing keys, then import the initial state. The one-step
shortcut is:

```bash
autachi-vpn network create network.yaml
```

By default the root and signing keys are stored in the daemon state
(`<config dir>/state/network/mymesh.vpn/`) and reused by later commands;
back up `root.json`. Keeping the root offline, running the steps individually
and importing existing keys are described in
[Commands](doc/custom-dns.md#commands).

### 3. Publish the initial servers and clients

Sign and import the contents of `network.yaml` (with `network create` this
already happened):

```bash
autachi-vpn network import network.yaml
```

Import only stores the signed state. A running node keeps it in sync
automatically; there is no post-import one-shot sync.

By default the import signs with the signing key in daemon state;
`--signing <file>` uses a signing file from another node instead.

### 4. Configure transport and load packet policy

`config.yaml` only contains endpoint/discovery settings. `autachi-vpn config load`
replaces it and applies the new settings. Unknown keys are ignored with a warning
(never a fatal error), so a newer config doesn't strand an older daemon. Legacy
`firewall` / `routed_networks` / `routes` keys are warned about and ignored;
use the policy commands below.

```bash
autachi-vpn config dump --out ./config.yaml   # empty file: all defaults
vi ./config.yaml
autachi-vpn config load ./config.yaml
```

```yaml
# Optional strict DNS mode: forward every query outside trusted roots to
# these servers, tried in order.
dns_upstreams:
  - "https://dns.quad9.net/dns-query"
  - "https://cloudflare-dns.com/dns-query"
  - "tls://1.1.1.1"
```

If a setting changed, loading restarts the VPN inside the running daemon: the
TUN interface and all peer connections are recreated. Open TCP connections
through the VPN usually stall for a few seconds and then continue. The command
returns once the VPN runs again. If the node can't start with the new settings,
e.g. because a port is taken, it goes back to the old ones, `config.yaml` stays
unchanged and the command fails with the reason. `autachi-vpn config load --empty`
goes back to the defaults.

Firewall and routing rules apply live, without a restart:

```bash
autachi-vpn firewall load ./firewall.yaml
autachi-vpn route load ./routes.yaml
autachi-vpn firewall dump --out ./firewall-current.yaml
autachi-vpn route dump --out ./routes-current.yaml
autachi-vpn firewall load --empty   # clear all exposed ports
```

`-` reads the YAML from stdin, e.g. into a node running in a container
(`podman exec` needs `-i` to pass stdin on):

```bash
podman exec -i autachi-vpn autachi-vpn firewall load - < firewall.yaml
```

`firewall.yaml` keeps the familiar rule shape:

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

`routes.yaml` carries both the router role and client-side routes:

```yaml
routed_networks:
  - "<root-kid-or-network-name>"
routes:
  - router: "router.mymesh.vpn"
    ranges:
      - "2001:db8::/32"
```

Port exposure is per firewall rule, so the same machine can be fully exposed
on one network and only serve one application on another. Exposed ports are
the inbound side only; outbound connections always work and their replies are
tracked. A service bound to loopback needs `/localhost_v4` or
`/localhost_v6` — see
[Exposing Loopback-Only Services](doc/networking.md#exposing-loopback-only-services).

### 5. Service management

Take this device offline without stopping the service, e.g. to save power or to
debug a network problem:

```bash
autachi-vpn pause
autachi-vpn resume
```

It also resumes when the service restarts. The root-only operations are:

```bash
sudo autachi-vpn uninstall          # stop and remove the service
sudo autachi-vpn uninstall --purge  # also delete the system config directory
sudo autachi-vpn serve              # foreground daemon (debugging)
```

To keep the five-second outer-QUIC path/MTU/loss statistics in journald,
reinstall with `sudo autachi-vpn uninstall && sudo autachi-vpn install --connection-stats`.
On Linux the flag adds `AUTACHI_VPN_CONNECTION_STATS=1` to the systemd unit; follow
the output with `journalctl -u autachi-vpn -f | grep 'QUIC stats'`.

For debugging, or where no service manager is available, run Autachi VPN in the
foreground instead. If you edited `config.yaml` in the config directory instead
of using `autachi-vpn config load`, restart the service:

- Linux: `sudo systemctl restart autachi-vpn`
- macOS: `sudo launchctl kickstart -k system/com.autachi.vpn`
- Windows: `sc stop autachi-vpn && sc start autachi-vpn` (elevated prompt)

### 6. Import an invite

Any node of the network exports the client invite (the signed servers
snapshot) with
`autachi-vpn network invite <network> --out network.autachi-vpn`; the new node's
EndpointID must already be listed in the network. A seed or server can also get
a full invite (servers and clients) with `--to <endpoint-id>`, see
[Invites](doc/custom-dns.md#invites).

```bash
autachi-vpn network import ./server.autachi-vpn
autachi-vpn network import ./network.autachi-vpn
```

The first import of a root prints its network name, its DNS domain, the open
flag and validity, and asks for confirmation. `-y` skips the prompt but still
prints the warning.

On a phone, tap the `.autachi-vpn` file, e.g. in an email or a WhatsApp or Signal
chat, and open it with Autachi VPN; on Android, sharing the file or the invite's
text to Autachi VPN works too. **Join network** in the **Networks** section takes it
from the clipboard or a file. The app shows the network's name and DNS domain
and asks before it trusts a new network. Tap a joined network to see its servers,
share its invite or leave it. The overview shows the phone's own EndpointID with a
**Copy** button for adding it to the network.

A seed or server can also export and re-sign editable state; see
[Exporting](doc/custom-dns.md#exporting).

### 7. Connect

On machine A, run any service that listens on IPv6, for example:

```bash
python3 -m http.server --bind :: 8080
```

From machine B, resolve a name from the signed servers snapshot and connect:

```bash
curl -6 "http://server.mymesh.vpn:8080/"
```

Autachi VPN uses IPv6 exclusively, so use `-6`/`ping6`/`nc -6`:

```bash
dig server.mymesh.vpn AAAA
resolvectl query server.mymesh.vpn   # Linux with systemd-resolved
ping6 server.mymesh.vpn
```

A trusted root takes over its full DNS domain: every name below it is
answered by Autachi VPN from the signed snapshot, which [sync](doc/sync.md) keeps
current.

### 8. Show node information

```console
autachi-vpn info
```

`autachi-vpn info` prints the EndpointID and overlay IPv6, followed by the same
trusted-network list as `autachi-vpn network list`.

## More details

- [Architecture](doc/arch.md) — components, packet flow and configuration
  reference.
- [Networking details](doc/networking.md) — overlay addressing, firewall,
  router role (subnet routing), loopback proxy and connection management.
- [Root-signed networks](doc/custom-dns.md) — trust chain, network names,
  `network.yaml`, the `autachi-vpn network` commands and invites.
- [Network sync](doc/sync.md) — how servers and clients snapshots reach every
  node.
- [DNS setup and troubleshooting](doc/dns-setup.md) — split DNS per platform,
  strict mode (`dns_upstreams`), manual Linux setup and cleanup.
- [Desktop app](doc/desktop.md) — how it works, creating networks and building
  the packages.
- [Translations](doc/translations.md) — how to change texts and add languages.
- [Windows installer](doc/windows.md) — building, updates, logs, signing and the
  Microsoft Store.
- [Security model](doc/security.md)
- [Testing limitations](doc/testing-limitations.md)

## Identity and key

The node key is `<config dir>/state/secret.key` (mode 0600). It is generated by
the daemon on first start and defines the EndpointID and all overlay addresses.
`autachi-vpn info` prints the public identity. Keep the key secret and back it up;
deleting it creates a new identity.

Identity reset is deliberate root maintenance: stop the service, remove
`state/secret.key`, and start the service again. There is no `autachi-vpn key`
subcommand.

## Environment variables

- `RUST_LOG` — log filter, e.g. `autachi_vpn=debug`,
  `autachi_vpn::protocol=trace,autachi_vpn=info`. Defaults to `debug` in debug builds and
  `info` in release builds.
- `AUTACHI_VPN_CONFIG_DIR` — default config directory when `--config` is not given.

## Troubleshooting

### "ERROR: Autachi VPN must be run as root"

Only the daemon, install/uninstall and DNS cleanup require root. TUN device
creation needs elevated privileges; the system service already runs as root.
In foreground mode use `sudo`:

```bash
sudo autachi-vpn serve
```

### "Failed to create TUN device"

The daemon needs root (Administrator on Windows) to open a TUN device. On
Linux the kernel also needs `/dev/net/tun`; if it is missing, run
`sudo modprobe tun`. Inside a container, pass the device and the capability
through, e.g. `--device /dev/net/tun --cap-add NET_ADMIN` for Docker.

### Trusted domains do not resolve

See [DNS troubleshooting](doc/dns-setup.md#troubleshooting).

### No connection to a peer

1. Ensure both nodes are members of the same trusted network.
2. Check the logs (`RUST_LOG=autachi_vpn=debug` for release builds).
3. Verify the firewall rule selects the right network and port.
4. Allow UDP in firewalls; QUIC uses UDP.
5. Check that the network's relays (n0 or its custom relay sets) are reachable.
6. For a server behind NAT, configure `forwarded_port` and a router port
   forward.

### Performance issues

- Check whether a direct connection was established instead of a relay
  (`RUST_LOG=autachi_vpn::protocol=debug`).
- The default MTU is 1280 bytes (the IPv6 minimum link MTU) and can be changed
  in `config.yaml`.
- Use `RUST_LOG=autachi_vpn=trace` for very detailed packet logging.

## Development

```bash
cargo test
cargo doc --open --no-deps
```

See [More details](#more-details) for the full documentation.
