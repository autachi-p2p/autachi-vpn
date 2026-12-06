# DNS setup and troubleshooting

PeerLAN answers queries under trusted root domains at the virtual resolver
`200::53`. The address is routed into the TUN and answered in the packet path;
no host-level `:53` socket is bound. Queries outside every trusted root stay on
the system resolver by default.

## Automatic setup

When a root is trusted, the daemon updates the OS DNS configuration:

- **macOS**: `SCDynamicStore` session keys with the root domains as
  supplemental match domains. The configuration disappears when the process
  exits.
- **Linux**: per-link `SetLinkDomains` on the TUN interface via
  systemd-resolved, or a NetworkManager dnsmasq drop-in. `/etc/resolv.conf` is
  never taken over.
- **Windows**: NRPT registry rules for the trusted root domains; removed on
  shutdown or with `peerlan --cleanup-dns`.
- **iOS**: `NEDNSSettings.matchDomains` with the trusted root domains.
- **Android**: VPN DNS is catch-all by platform. Queries outside trusted roots
  are forwarded through the app's loopback `DnsResolver.rawQuery` proxy. If
  that proxy is unavailable, configured `dns_upstreams` or the built-in default
  resolver is used.

Importing or removing a root updates the routed domain set. DNS snapshot
changes do not.

## Strict mode

If `dns_upstreams` is configured, every DNS query is routed into the tunnel and
forwarded to those DoH/DoT/UDP servers in order. This replaces the system
resolver while PeerLAN runs:

```yaml
dns_upstreams:
  - "https://dns.quad9.net/dns-query"
  - "https://cloudflare-dns.com/dns-query"
  - "tls://1.1.1.1"
```

`base_resolver` is an IP-only resolver used to resolve the upstream hostnames.
It defaults to Quad9/Google/Cloudflare.

## Verify

Check the OS configuration:

```bash
# macOS
scutil --dns | grep -A3 peerlan

# Linux (systemd-resolved): the TUN link should show
# "DNS Servers: 200::53" and the trusted domains
resolvectl status

# Windows
Get-DnsClientNrptRule
```

Query the resolver directly:

```bash
dig @200::53 server.mymesh.peerlan AAAA
```

Query through the system resolver:

```bash
dig server.mymesh.peerlan AAAA
resolvectl query server.mymesh.peerlan
```

Check that the root is trusted and its snapshot is usable:

```bash
peerlan network list
peerlan network show <root-key-id-or-network-name>
```

## Manual Linux setup

If neither systemd-resolved nor NetworkManager is in the resolution path,
point your resolver at the TUN link manually. For systemd-resolved:

```bash
sudo resolvectl dns <tun-interface> 200::53
sudo resolvectl domain <tun-interface> '~mymesh.peerlan'
```

For dnsmasq:

```conf
server=/mymesh.peerlan/200::53
```

For unbound:

```conf
forward-zone:
  name: "mymesh.peerlan"
  forward-addr: 200::53
```

PeerLAN never rewrites `/etc/resolv.conf`.

## Cleanup

On macOS and Linux the per-process/per-link configuration normally cleans
itself up. To remove it manually:

```bash
sudo peerlan --cleanup-dns
```

## Troubleshooting

### Trusted domains do not resolve

1. Confirm PeerLAN is running (`sudo systemctl status peerlan` on Linux,
   `sudo launchctl print system/com.ensody.peerlan` on macOS, or the foreground
   output) and the log has no DNS setup errors.
2. Confirm the root is listed by `peerlan network list`; `peerlan network
   show <root-key-id-or-network-name>` reports whether the snapshot is usable.
3. Confirm the OS DNS configuration contains the root domains (see
   [Verify](#verify)).
4. Query the magic resolver directly with `dig @200::53 ...`.
5. Check that the query name is at or below the root's domain.

### A name outside the roots does not resolve

Only trusted root domains are routed to PeerLAN. This is expected unless
`dns_upstreams` (strict mode) is configured.

### A root domain exists but returns SERVFAIL

The root may be trusted but have no usable DNS snapshot yet, or sync or the
mobile refresh failed. Check
`peerlan network show <root-key-id-or-network-name>` and the daemon log.

### An unknown subdomain returns NXDOMAIN

That is the intended negative answer from the current signed snapshot. Desktop
nodes sync continuously; a passive mobile client waits up to five
seconds for a stale-cache refresh when the name is unknown. DNS entries are
only served from signed snapshots; add the record and publish a newer DNS
snapshot, then let sync deliver it or run
`peerlan network refresh <root-key-id-or-network-name>` to check immediately.
