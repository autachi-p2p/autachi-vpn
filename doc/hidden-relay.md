# Hidden relays

Autachi VPN and other p2p solutions depend on coordination servers (like
iroh-relay) to find and connect to other peers. For full decentralization
you might want to self-host iroh-relay. But self-hosting on the public Internet
comes with risks, especially in the age of AI-based cyber attacks.

A hidden relay allows self-hosting a relay with significantly reduced attack
surface: Autachi VPN itself serves the relay on a single UDP port which never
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

Autachi VPN comes with a built-in hidden relay solution. The client side works
automatically on all operating systems. The server side works on Linux, macOS
and Windows and needs no firewall rules apart from letting its UDP port through.
Other iroh-based apps on your devices can use the same relays (see
[Other apps](#other-apps)).

## Setting up a hidden relay

The relay must know who is a member (server or client; seeds count too, so that
everybody can sync with them). So it has to run on a node which has
access to the devices list, i.e. it's a seed or a server in the
network config.

Note: Open networks ignore the devices list and can't use hidden relays.

1. Enable the relay in the server's `config.yaml` (`autachi-vpn config dump`, edit,
   `autachi-vpn config load`):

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
   autachi-vpn relay-key
   ```

4. Add the relay to the `network.yaml`:

   ```yaml
   n0: false
   relay_sets:
     - hidden_relays:
         - host: home1.dyndns.example:7341
           key: <output of autachi-vpn relay-key>
         - host: ["203.0.113.5:443", "[2001:db8::5]:443"]
           key: <another relay's key>
       data_over_relay: true
   ```

   For a new network, continue with `autachi-vpn network create network.yaml`. In an
   existing network, the root key has to sign the new relays:

   ```sh
   autachi-vpn network key generate signing network.yaml
   autachi-vpn network import network.yaml
   ```

`host` is one or several public DNS names or IP addresses of the same relay,
each with its port.
They must not be names within your Autachi VPN network, because the relay is needed
to reach the network in the first place.

A relay is reachable for new members without any other relay: their network profile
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

- A key encapsulation to the relay's public key: composite ML-KEM-1024 + ECDH
  P-384 following draft-ietf-lamps-pq-composite-kem (`MLKEM1024-P384`,
  SHA3-256 combiner).
- Encrypted with ChaCha20-Poly1305 under the resulting shared secret: the
  member's EndpointID, the current time in milliseconds, a temporary public
  key of the same kind (new for every handshake), and the member's Ed25519
  signature over the relay's ID, the time, the encapsulation and the temporary
  key. Neither the EndpointID nor the exact time is visible on the wire, so an
  observer can't recognize a device by the offset of its clock either.
- Each packet carries a 16-byte MAC. Without it the relay would have to decrypt
  junk, and the junk would use up the rate limits so that members couldn't
  connect. Its key is a hash of the relay's public key and the current
  2-minute period, and each packet names its period modulo 4. The relay accepts
  the period before, at and after its own. So clocks may differ by about 2
  minutes, and a recorded packet stops working after 2 to 6 minutes: a packet
  sent at 10:01:30 belongs to the period from 10:00, and from 10:04 on no relay
  accepts it.

The relay checks, cheapest first: the MAC, while it is busy a cookie (see
below), a rate limit per sender, reassembly, replay, a global rate limit,
decryption, the time (±2 minutes), whether the endpoint is a member, and the
signature. If any check fails, the relay stays silent, apart from cookie
replies. A client with a clock that is off by more than about 2 minutes can't
connect, and doesn't learn why.

Only then does it create a second secret and encapsulate it to the temporary
key. Its answer (two packets, smaller than the handshake) contains this
encapsulation and a random session ID, encrypted under both secrets. The
session's keys are derived from both secrets as well. The client and the relay
forget the temporary key and the second secret once the session exists, so
recorded sessions stay unreadable even if the relay's key is stolen later
(forward secrecy).

Rate limits: 45 packets per sender within any 10 s window (an IPv4 address or
an IPv6 /64), 450 for each IPv6 /48 together, and 200 decryptions within any
second for all senders together. Without the /48 limit, an attacker with one
/48, which hosting providers often hand out, would have 65,536 /64s with 45
packets each. With it, the whole /48 gets as much as ten senders. Some mobile
carriers put many customers into one /48, but an attacker among them would
still have to use up 150 handshakes per 10 seconds.
Because the MAC is checked first, junk from someone who doesn't know the
relay's public key doesn't count.

The relay remembers at most 10,000 senders, 10,000 /48s and 4,096 incomplete
handshakes, at most 3 of them per sender and 30 per /48. When a table is full, a random entry makes room.
Refusing new entries would let an attacker with many addresses lock everybody
out by keeping the tables full. Pushing out the oldest entry would let them
push out a member's handshake reliably by sending fast enough. With a random
entry, a member's handshake survives as long as the attacker's do on average:
at 100,000 attacker packets per second about 40 ms, while its three packets
usually arrive within a millisecond.

Cookies: an attacker who knows the relay's public key can send handshakes
with forged sender addresses, which no per-sender limit stops. So while the
relay is busy, it first asks every sender to prove its address:

```
member -> relay   handshake (3 packets)
relay  -> member  cookie for your address and port (41 bytes, only to packet 0)
member -> relay   the same 3 packets, each with a MAC made with the cookie
```

The cookie is a hash of a secret and the sender's address and port. The
secret changes every 2 minutes, and the previous one stays valid, so the relay
stores nothing per sender. Without a valid cookie, the relay neither stores
nor decrypts a packet while it is busy. Forged addresses never see their
cookie, so their handshakes cost the relay one hash each, and recorded
handshakes are useless too. The relay counts as busy while it uses at least
half of its 200 decryptions per second or a table is at least half full, and
for 10 seconds after. Members then need one more round trip.

The cookie reply is much smaller than the packet it answers, so forged
addresses can't use the relay to amplify traffic, and the relay sends at most
2,000 of them per second (about 80 KB/s). Anyone who knows the relay's public
key or recorded a packet in the last few minutes gets an answer while the
relay is busy, which reveals that it's a hidden relay; an observer who saw
the traffic knows that anyway.

Replay protection: each handshake's encapsulation is new, and its hash is the
handshake's ID. The relay remembers every accepted ID for 6 minutes, until its
MAC is too old anyway, so a recorded handshake is rejected, whichever IP
address sends it.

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
- A session ends when the relay learns that the member was removed from the network, and
  60 s after the client's last packet.

## Other apps

Other iroh-based apps on a member's device can use the network's hidden relays
without being a member themselves. Autachi VPN is their proxy: the app sends its
packets to Autachi VPN on localhost, and Autachi VPN forwards them through its own
session with the relay. The app never learns the relay's key or address.

1. Enable the proxy in Autachi VPN's `config.yaml` (`autachi-vpn config dump`, edit,
   `autachi-vpn config load`):

   ```yaml
   relay_proxy:
     port: 7342        # UDP port on 127.0.0.1
   ```

   The proxy is off by default and there is no default port. It only listens on
   `127.0.0.1`, so other devices can't reach it. If the port is already in use,
   Autachi VPN logs an error and runs without the proxy.

2. Tell the app the proxy's address and the network's name, e.g.
   `127.0.0.1:7342/mymesh.vpn`. The app has to support this with the
   `iroh-utils` crate (see its `proxied_relay` example).

In a container, the app needs host networking to reach the proxy.

Example: an app with the endpoint ID E on Alice's laptop talks to another app
with the endpoint ID F through relay R:

```
app     -> VPN      relays of mymesh.vpn?
VPN     -> app      R
app     -> VPN      register E with R
VPN     -> app      first sign this code C
app     -> VPN      register E with R, signature of R and C
VPN     -> relay    register E, signature
relay   -> VPN      registered
VPN     -> app      registered
app     -> VPN      for F: QUIC packet
VPN     -> relay    from E, for F: QUIC packet
```

The signature proves that the app owns E. The code belongs to Autachi VPN's current
session with the relay, so the signature is useless in any other session.
Autachi VPN checks the signature too, before it passes it on: the relay's answer
only names E, so otherwise another local program could send a forged signature
for E just when the real app registers, and receive E's packets as well. The
app repeats its registration every 15 seconds. If Autachi VPN has a new session by
then, it answers with the new code and the app signs again.

The app also asks Autachi VPN for the device's public IP address, so that hole
punching works. Direct connections between apps bypass Autachi VPN completely.

A QUIC packet that goes through the proxy can have up to 1355 bytes. With all
headers it then fills the usual 1500 bytes of an Internet packet between Autachi VPN
and the relay.

## What a hidden relay doesn't protect against

- **Observers on the path.** Whoever controls a network between a client and
  the relay (public Wi-Fi, ISP) sees UDP packets in both directions and can
  conclude that something is running there. They can't see what it is, who the
  members are or who talks to whom, and the relay won't respond to the
  observer's own packets.
- **Denial of service.** Someone who knows the relay's public key, such as a
  former member, and controls many real addresses (not forged ones, which the
  [cookies](#handshake) stop) can send handshakes that use up the 200
  decryptions per second, so that members' new sessions only get through by
  chance. Each IPv6 /48 counts as at most ten senders, so this needs many
  networks, e.g. a botnet. Changing the relay's key after removing members
  stops former members. Nobody gets a session this way, and existing sessions
  continue to work.
- **Local apps.** If the [proxy](#other-apps) is enabled, every app and user on
  the device can use the relays through it. While Autachi VPN isn't running, another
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
