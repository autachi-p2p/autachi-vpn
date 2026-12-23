# Hidden relays

Note: PeerLAN and other p2p solutions depend on coordination servers (like
iroh-relay) to find and connect to other peers. For full decentralization
you might want to self-host iroh-relay. But self-hosting on the public Internet
comes with risks, especially in the age of AI-based cyber attacks.

A hidden relay allows self-hosting a relay with significantly reduced attack
surface: PeerLAN itself serves the relay on a single UDP port which never
responds to anyone except the members of your network. So nobody else can use
it or even see that the service exists at all.

Why would you want to self-host a relay at all?
Many iroh projects just use the public n0 iroh-relays + iroh-dns-server which
is totally fine unless you're really paranoid and don't like these downsides:

* Privacy: The public relay learns about all nodes and IP addresses and who connects to whom.
* Availability: If the iroh-dns-server or iroh-relay cluster is unreachable due to a cloud outage or coordinated cyber attack, your VPN stops working and your nodes become unreachable.
* Security: A security issue could make it possible for an iroh-relay or iroh-dns-server instance to attack its clients such that simply connecting to an infected iroh-relay makes you vulnerable. (this is a general problem that affects all software though)

So for increased privacy and reducing the risks of outages and cyber attacks,
you might want to self-host a relay. For simpler decentralization and high
availability, we do that without any iroh-dns-server.

PeerLAN comes with a built-in hidden relay solution. The client side works
automatically on all operating systems. The server side works on Linux, macOS
and Windows and needs no firewall rules apart from letting its UDP port through.
Other iroh-based apps on your devices can use the same relays (see
[Other apps](#other-apps)).

## Setting up a hidden relay

The relay must know who is a member. So it has to run on a node which has
access to the members list, i.e. it's a seed or a DNS-listed server in the
network config.

Note: Open networks have no members list and can't use hidden relays.

1. Enable the relay in the server's `config.yaml` and restart PeerLAN:

   ```yaml
   relay:
     port: 7341        # UDP port
     networks: all     # whose members may use the relay
   ```

   Both settings are required. There is no default port, so scanners can't
   look for relays on a well-known port. Pick your own port.
   `networks` may be `all` or one network name or root key ID, or a list of networks.

2. Make the UDP port reachable from the Internet: allow it in the server's
   firewall and, behind a home router, forward it to the server. In a
   Docker/podman container, use host networking. Otherwise the relay may see
   the container network's address instead of the client's, which breaks hole
   punching.

3. Print the relay's public key (created on first use, stored in
   `state/relay.key`):

   ```sh
   peerlan relay-key
   ```

4. Add the relay to the `network.yaml`:

   ```yaml
   n0: false
   relay_sets:
     - hidden_relays:
         - host: home1.dyndns.example:7341
           key: <output of peerlan relay-key>
         - host: ["203.0.113.5:443", "[2001:db8::5]:443"]
           key: <another relay's key>
       data_over_relay: true
   ```

   For a new network, continue with `peerlan network create network.yaml`. In an
   existing network, the root key has to sign the new relays:

   ```sh
   peerlan network key generate signing network.yaml
   peerlan network import network.yaml
   ```

`host` is one or several public DNS names or IP addresses of the same relay,
each with its port.
They must not be names within your PeerLAN network, because the relay is needed
to reach the network in the first place.

A relay is reachable for new members without any other relay: their invite
contains the relay's address and key.

## How it works

Example: Alice's laptop connects to the server `nas`, which is behind another
router. The relay runs on `203.0.113.5`. All packets below go over the normal
Internet, not through the VPN:

```
laptop 198.51.100.7:40000  ->  relay 203.0.113.5:7341   handshake (3 packets)
relay  203.0.113.5:7341    ->  laptop 198.51.100.7:40000 answer: session ID (2 packets)
laptop                     ->  relay                    ping
relay                      ->  laptop                   you are 198.51.100.7:40000
laptop                     ->  relay                    for nas: QUIC packet
relay                      ->  nas                      from laptop: QUIC packet
...
laptop 198.51.100.7:40000 <->  nas 192.0.2.9:50000      direct connection (hole punching)
```

`nas` holds a session with the relay the whole time, so it can be reached.
The laptop only opens one when it wants to connect to somebody. Both learn their
public IP address and port from the relay and tell each other through it, so
hole punching works without any other service. With `data_over_relay: true`
the relay also forwards the data if no direct connection is possible.

### Handshake

The client's handshake is one message split into three UDP packets of at most
1200 bytes:

- `timestamp` (milliseconds, unencrypted): the relay rejects handshakes older
  or newer than 2 minutes, so the client's clock must be roughly correct.
- A key encapsulation to the relay's public key: composite ML-KEM-1024 + ECDH
  P-384 following draft-ietf-lamps-pq-composite-kem (`MLKEM1024-P384`,
  SHA3-256 combiner).
- Encrypted with ChaCha20-Poly1305 under the resulting shared secret: the
  member's EndpointID, a temporary public key of the same kind (new for every
  handshake), and the member's Ed25519 signature over the relay's ID, the
  timestamp, the encapsulation and the temporary key. The EndpointID is never
  visible on the wire.
- Each packet carries a 16-byte MAC keyed with a hash of the relay's public
  key. Anyone could send junk with a current timestamp; without the MAC the
  relay would have to decrypt it, and the junk would use up the rate limits so
  that members couldn't connect.

The relay checks, cheapest first: the MAC, a rate limit per sender, reassembly,
the timestamp, replay, a global rate limit, decryption, whether the endpoint is
a member, and the signature. If any check fails, the relay stays silent.

Only then does it create a second secret and encapsulate it to the temporary
key. Its answer (two packets, smaller than the handshake) contains this
encapsulation and a random session ID, encrypted under both secrets. The
session's keys are derived from both secrets as well. The client and the relay
forget the temporary key and the second secret once the session exists, so
recorded sessions stay unreadable even if the relay's key is stolen later
(forward secrecy).

The timestamp is used for replay protection.

Rate limits: 45 packets per sender within any 10 s window (an IPv4 address or
an IPv6 /64), and 200 decryptions within any second for all senders together.
The relay remembers at most 10,000 senders at a time and ignores further ones
until older entries expire (after 10 to 20 s). Because the MAC is checked
first, junk from someone who doesn't know the relay's public key doesn't count.

Replay protection: each handshake's encapsulation is new, and its hash is the
handshake's ID. The relay remembers every accepted ID until its timestamp is
older than 2 minutes, so a recorded handshake is rejected, whichever IP address
sends it.

### Session

All further packets belong to the session and are encrypted with
ChaCha20-Poly1305, with one key per direction and derived from the handshake's
two secrets:

```
session ID (8 bytes) | counter (8 bytes) | encrypted frame | auth tag (16 bytes)
```

The counter is the nonce and rejects repeated packets. Packets with an unknown
session ID or a wrong auth tag are silently dropped. The content is the QUIC
packet of the two peers, which is end-to-end encrypted: the relay can't read it.

- The relay only forwards packets between members of the same network, and
  apps on their devices (see [Other apps](#other-apps)).
- If the client's IP address changes, its next packet moves the session to the
  new address, without a new handshake.
- A session ends when the relay receives a members list without the member, and
  60 s after the client's last packet.

## Other apps

Other iroh-based apps on a member's device can use the network's hidden relays
without being a member themselves. PeerLAN is their proxy: the app sends its
packets to PeerLAN on localhost, and PeerLAN forwards them through its own
session with the relay. The app never learns the relay's key or address.

1. Enable the proxy in PeerLAN's `config.yaml` and restart PeerLAN:

   ```yaml
   relay_proxy:
     port: 7342        # UDP port on 127.0.0.1
   ```

   The proxy is off by default and there is no default port. It only listens on
   `127.0.0.1`, so other devices can't reach it. If the port is already in use,
   PeerLAN logs an error and runs without the proxy.

2. Tell the app the proxy's address and the network's name, e.g.
   `127.0.0.1:7342/mymesh.peerlan`. The app has to support this with the
   `iroh-utils` crate (see its `proxied_relay` example).

In a container, the app needs host networking to reach the proxy.

Example: an app with the endpoint ID E on Alice's laptop talks to another app
with the endpoint ID F through relay R:

```
app     -> PeerLAN  relays of mymesh.peerlan?
PeerLAN -> app      R
app     -> PeerLAN  register E with R
PeerLAN -> app      first sign this code C
app     -> PeerLAN  register E with R, signature of R and C
PeerLAN -> relay    register E, signature
relay   -> PeerLAN  registered
PeerLAN -> app      registered
app     -> PeerLAN  for F: QUIC packet
PeerLAN -> relay    from E, for F: QUIC packet
```

The signature proves that the app owns E. The code belongs to PeerLAN's current
session with the relay, so the signature is useless in any other session.
PeerLAN checks the signature too, before it passes it on: the relay's answer
only names E, so otherwise another local program could send a forged signature
for E just when the real app registers, and receive E's packets as well. The
app repeats its registration every 15 seconds. If PeerLAN has a new session by
then, it answers with the new code and the app signs again.

The app also asks PeerLAN for the device's public IP address, so that hole
punching works. Direct connections between apps bypass PeerLAN completely.

A QUIC packet that goes through the proxy can have up to 1355 bytes. With all
headers it then fills the usual 1500 bytes of an Internet packet between PeerLAN
and the relay.

## What a hidden relay doesn't protect against

- **Observers on the path.** Whoever controls a network between a client and
  the relay (public Wi-Fi, ISP) sees UDP packets in both directions and can
  conclude that something is running there. They can't see what it is, who the
  members are or who talks to whom, and the relay won't respond to the
  observer's own packets.
- **Denial of service.** Someone who knows the relay's public key, such as a
  former member, can use up the rate limits and this way keep members from
  starting new sessions. So can someone who recorded a handshake, by resending
  its packets with forged IP addresses. Neither gets a session, and existing
  sessions continue to work.
- **Local apps.** If the [proxy](#other-apps) is enabled, every app and user on
  the device can use the relays through it. While PeerLAN isn't running, another
  local program could take the port and pretend to be the proxy. It would see
  who the apps talk to and could block their packets, but not read them, because
  the QUIC packets are end-to-end encrypted.
- **Theft of the relay's secret key.** The thief can decrypt recorded
  handshakes and learn which members connected when, but not the sessions,
  so not who talked to whom. With the key, the thief can also pretend to be the
  relay towards members. If the key is stolen, delete `state/relay.key`,
  restart and publish the new public key.
- **Networks that block UDP.** There's no fallback to TCP yet.

The signature uses the member's Ed25519 endpoint key; it will move to iroh's
composite post-quantum keys once iroh adopts them. The encryption is
post-quantum already and uses its own key, so recorded handshakes don't reveal
who connected, even to future quantum computers.
