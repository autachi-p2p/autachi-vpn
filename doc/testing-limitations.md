# Testing limitations and requirements

## Single-node checks

The following works with one node:

- TUN device creation, IPv6 address assignment and routing for `0200::/8`.
- Node identity persistence and overlay address derivation.
- Trusted root import, servers snapshot loading and DNS answers for names in
  trusted roots.
- Firewall parsing and loopback proxy binding.
- `autachi-vpn network list` / `show`, `profile` and `network export`.

```bash
sudo autachi-vpn serve
ip -6 addr show <tun-interface>
dig @200::53 server.mymesh.vpn AAAA
```

## Windows

Wine can install, update and uninstall the MSI and start the service, but not
run the node: it fails while listing the network adapters. Even past that point
the installed `wintun.dll` couldn't work, because it loads a Windows kernel
driver, which Wine can't run. Files that the service creates in Wine also don't
belong to SYSTEM or Administrators, which the daemon refuses. Everything from
the TUN device on needs a real Windows machine.

## What requires two nodes

- Actual overlay packet flow between different EndpointIDs.
- Member-based inbound access and firewall port checks.
- Return traffic for outbound-only nodes.
- Router forwarding and accepted route ranges.
- Network sync between nodes (also covered by in-process tests).

Self-addressed overlay packets are dropped (`Loopback detected`): iroh cannot
dial the node itself. To test local services, use loopback or a second node.

## Two-node testing

1. Create a root and signing grant, publish a devices/servers snapshot, and
   import the full network profile on both nodes (or import a client profile on a
   client).
2. Start the service on both machines.
3. List each node under `servers`, or use the derived
   overlay address from `autachi-vpn info`.

On A, run an IPv6 service (`python3 -m http.server --bind :: 8080` will do).
On B:

```bash
dig server.mymesh.vpn AAAA
ping6 server.mymesh.vpn
curl -6 "http://server.mymesh.vpn:8080/"
```

Expected:

- Machine B resolves the name from the signed snapshot.
- Machine B's SYN reaches A; A's firewall allows the configured port for
  the members of B's network.
- Replies flow back over the same or a pooled connection.

**Loading a config** (needs root for the TUN device; checked manually in Linux
containers, not on macOS or Windows)

- After `autachi-vpn config load` with another `mtu`, `forwarded_port`, `relay` or
  `relay_proxy`, the TUN device and the UDP ports match the new config.
- With a `relay.port` that another process uses, the command fails and the old
  config stays active.
- A TCP connection through the VPN continues after a restart on either side.

## Automated tests

- `cargo test -p autachi-vpn --lib` — grants, snapshots, network names, config,
  firewall access union, endpoint mapping, router permissions, DNS/registry
  and sync (real iroh endpoints between in-process nodes).
- `cargo test -p autachi-vpn --test e2e` — real iroh endpoints and protocol
  instances without a TUN device: member/non-member acceptance, open
  networks, port checks, outbound-only return paths and routed traffic.
- `cargo test -p autachi-vpn --test integration` — registry, TUN packet path and key
  persistence.
- `cargo test --workspace` — includes mobile FFI tests (config validation,
  network profile import/export).

DNS problems (NXDOMAIN, SERVFAIL, names that do not resolve) are covered in
[DNS troubleshooting](dns-setup.md#troubleshooting).

## Common scenarios

### "Does basic packet flow work?"

Run two nodes in the same trusted network with a firewall rule that allows one
port, then connect from the other node. Check the logs with
`RUST_LOG=autachi_vpn=debug`.

### "Why does an inbound connection fail?"

Check:

1. The target node has a firewall rule selecting the sender's network and
   destination port.
2. The target has the full state of a closed network (client-only
   nodes only accept servers).
3. The sender is a member, i.e. server or client (or the network is open); being
   a seed is not enough.
4. The target is reachable (it exposes at least one port or is a router).

### "I can't ping my own overlay address"

That is expected. Self-addressed overlay packets are dropped because iroh
cannot connect a node to itself. Use loopback for local services or a second
node for overlay tests.
