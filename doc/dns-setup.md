# DNS setup and troubleshooting

Autachi VPN answers queries under trusted root domains at the virtual resolver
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
  shutdown or with `autachi-vpn --cleanup-dns`.
- **iOS**: `NEDNSSettings.matchDomains` with the trusted root domains.
- **Android**: VPN DNS is catch-all by platform. Queries outside trusted roots
  are forwarded through the app's loopback `DnsResolver.rawQuery` proxy. If
  that proxy is unavailable, configured `dns_upstreams` or the built-in default
  resolver is used.

Importing or removing a root updates the routed domain set. servers snapshot
changes do not.

## Strict mode

If `dns_upstreams` is configured, every DNS query is routed into the tunnel and
forwarded to those DoH/DoT/UDP servers in order. This replaces the system
resolver while Autachi VPN runs:

```yaml
dns_upstreams:
  - "https://dns.quad9.net/dns-query"
  - "https://cloudflare-dns.com/dns-query"
  - "tls://1.1.1.1"
```

`base_resolver` is an IP-only resolver used to resolve the upstream hostnames.
It defaults to Quad9/Google/Cloudflare.

### Failover

The first upstream in the list is preferred. The next one is asked as soon as
one fails, or in addition when there is no answer within a second; the first
answer wins. An upstream that failed or was overtaken is avoided for 20
seconds (doubling up to about 5 minutes) and used only when the others fail,
too. After that, a client's query re-tests it in the background. An error
response such as SERVFAIL also moves on to the next upstream, but doesn't mark
the server as failing.

An upstream that rejects queries with an HTTP error, e.g. `403` or `429` when
it limits the query rate, is avoided like a failed one, but its connection is
kept and the query isn't retried. The rejection is logged at most once per
minute.

While no upstream is reachable, queries are held and retried for up to 6
seconds, because after a wakeup the first queries arrive before the network is
back. A network change drops all connections and health state and restarts the
held queries at once.

If the outage goes on and at least three different names have failed, only one
query at a time is sent to the upstreams. The others wait for its result and
fail with SERVFAIL if it does. The next attempt follows after 10 seconds. While
an Android phone's screen is off, the pause is 20 seconds at first and doubles
up to about 5 minutes. The limit ends with the first answer, a network change
or when the screen turns on. Cached names are answered all the time.

To save battery on mobile:

- Nothing is sent without a client query: no health checks, no keepalives.
  Connections are closed after 10 seconds without a query.
- A working first upstream is the only one contacted.
- Identical queries share one lookup. A burst of queries shares one connection
  per DoH server, and at most four per DoT server.
- During an outage hardly anything is sent, so a phone in a pocket without
  reception isn't kept awake.
- Looking up an upstream's hostname stops asking further base resolvers after
  2.5 seconds.

The upstream hostnames are resolved once per day, and again when an upstream
fails. If the base resolver doesn't answer, the last known addresses stay in
use.

## Answer size and transport

The resolver answers over UDP only. Each reply is written back into the TUN as
one IPv6/UDP packet, so it is capped at the client's EDNS payload size (512
bytes without EDNS) and at the TUN MTU minus 48 bytes of IPv6/UDP headers
(1232 bytes at the default MTU of 1280). A larger answer keeps the records
that fit and sets the TC bit. With compressed names a record takes about 28
bytes as AAAA and 16 as A, so a 512-byte reply holds about 16 AAAA records
and a 1232-byte one about 42. A/AAAA answers are shuffled first, so repeated
queries see different subsets.

Clients retry a truncated answer over TCP. TCP segments to `200::53` get a
reset, so that retry fails at once; clients that ignore TC use the partial
answer.

DNS over TCP needs a TCP endpoint for `200::53`. Two ways were evaluated:

- **A real socket on a kernel-owned resolver address** (assign `200::53` to
  the TUN and bind exactly `[200::53]:53`). Port 53 must not be bound on any
  other address: hosts often run their own DNS server on `0.0.0.0`/`::`.
  Desktop daemons run as root, so this works there.
  - *Android* (tested on an Android 14 emulator, 2026-12): not possible.
    `ip_unprivileged_port_start` is 1024, so an app UID gets `EACCES` binding
    port 53 (5353 binds fine), and `VpnService.Builder.addDnsServer` cannot
    name another port.
  - *iOS* (XNU, tested on macOS 26 as an unprivileged user): not possible.
    Ports below 1024 can be bound only on the wildcard address; binding a
    specific address such as `200::53` or `::1` gets `EACCES`, and the
    wildcard is ruled out above.
- **A userspace TCP stack** (e.g. smoltcp) in the TUN packet path. Works the
  same on every platform; clients switch to TCP only after a UDP reply with
  the TC bit, so it needs the UDP size limit as well.

Rayfish answers UDP only as well: a reply larger than the MTU becomes an empty
TC=1 reply, and TCP SYNs to its resolver get a reset so clients fail fast.

## Verify

Check the OS configuration:

```bash
# macOS
scutil --dns | grep -A3 autachi-vpn

# Linux (systemd-resolved): the TUN link should show
# "DNS Servers: 200::53" and the trusted domains
resolvectl status

# Windows
Get-DnsClientNrptRule
```

Query the resolver directly:

```bash
dig @200::53 server.mymesh.vpn AAAA
```

Query through the system resolver:

```bash
dig server.mymesh.vpn AAAA
resolvectl query server.mymesh.vpn
```

Check that the root is trusted and its snapshot is usable:

```bash
autachi-vpn network list
autachi-vpn network show <root-key-id-or-network-name>
```

## Manual Linux setup

If neither systemd-resolved nor NetworkManager is in the resolution path,
point your resolver at the TUN link manually. For systemd-resolved:

```bash
sudo resolvectl dns <tun-interface> 200::53
sudo resolvectl domain <tun-interface> '~mymesh.vpn'
```

For dnsmasq:

```conf
server=/mymesh.vpn/200::53
```

For unbound:

```conf
forward-zone:
  name: "mymesh.vpn"
  forward-addr: 200::53
```

Autachi VPN never rewrites `/etc/resolv.conf`.

## Cleanup

On macOS and Linux the per-process/per-link configuration normally cleans
itself up. To remove it manually:

```bash
sudo autachi-vpn --cleanup-dns
```

## Troubleshooting

### Trusted domains do not resolve

1. Confirm Autachi VPN is running (`sudo systemctl status autachi-vpn` on Linux,
   `sudo launchctl print system/com.autachi.vpn` on macOS, or the foreground
   output) and the log has no DNS setup errors.
2. Confirm the root is listed by `autachi-vpn network list`; `autachi-vpn network
   show <root-key-id-or-network-name>` reports whether the snapshot is usable.
3. Confirm the OS DNS configuration contains the root domains (see
   [Verify](#verify)).
4. Query the magic resolver directly with `dig @200::53 ...`.
5. Check that the query name is at or below the root's domain.

### A name outside the roots does not resolve

Only trusted root domains are routed to Autachi VPN. This is expected unless
`dns_upstreams` (strict mode) is configured.

In strict mode, look for `All DNS upstreams failed` in the log. The message
lists why each upstream failed and is logged at most once per minute.

### A root domain exists but returns SERVFAIL

The root may be trusted but have no usable servers snapshot yet, or sync or the
mobile refresh failed. Check
`autachi-vpn network show <root-key-id-or-network-name>` and the daemon log.

### An unknown subdomain returns NXDOMAIN

That is the intended negative answer from the current signed snapshot. Desktop
nodes sync continuously; a passive mobile client waits up to five
seconds for a stale-cache refresh when the name is unknown. DNS records are
only served from signed snapshots; add the record and publish a newer DNS
snapshot, then let sync deliver it or run
`autachi-vpn network refresh <root-key-id-or-network-name>` to check immediately.
