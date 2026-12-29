//! The sessions of a hidden relay: who may send what to whom.  Pure logic
//! without sockets: packets go in, packets to send come out.

use crate::networks::Fingerprint;
use iroh::EndpointId;
use iroh_utils::hidden_relay::RelayId;
use iroh_utils::hidden_relay::session::{
    HiddenRelayClientFrame, HiddenRelayServerFrame, HiddenRelaySessionCrypto, HiddenRelaySessionId,
    HiddenRelaySessionSecret, HiddenRelaySide, MAX_DATA, verify_registration,
};
use std::collections::HashMap;
use std::net::{IpAddr, SocketAddr};
use std::time::{Duration, Instant};

/// Clients ping at least every 15 seconds, and apps register again just as
/// often.
const IDLE_TIMEOUT: Duration = Duration::from_secs(60);
/// Sessions per member.  A member usually has one, but may start a few at
/// once from different addresses.  Beyond that, the least recently used one
/// ends.
const MAX_MEMBER_SESSIONS: usize = 16;
/// Apps per session.  Beyond that, the least recently active one is dropped.
const MAX_SESSION_APPS: usize = 64;
const MAX_SESSIONS: usize = 65_536;

/// Where a client's packets come from and go to.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Route {
    pub client: SocketAddr,
    /// Our IP address that the client uses.  A server can have several, and
    /// the client's firewall only lets answers from this one through.
    pub local: Option<IpAddr>,
}

pub type Outgoing = (Vec<u8>, Route);

/// The closed networks that currently list an endpoint. The relay treats
/// seeds like members, so that every member can sync with them.
pub type Memberships<'a> = dyn Fn(EndpointId) -> Vec<Fingerprint> + 'a;

struct Session {
    crypto: HiddenRelaySessionCrypto,
    /// The member who started the session.  Its packets are only forwarded to
    /// sessions of members of the same networks.
    member: EndpointId,
    networks: Vec<Fingerprint>,
    route: Route,
    last_used: Instant,
    /// Apps on the member's device that use the session (see
    /// [`iroh_utils::hidden_relay::proxy`]), with when they last registered or
    /// sent.
    apps: HashMap<[u8; 32], Instant>,
}

pub struct Sessions {
    relay: RelayId,
    sessions: HashMap<HiddenRelaySessionId, Session>,
    /// The session through which an endpoint (a member or an app) is reached:
    /// the one it used last.
    by_endpoint: HashMap<[u8; 32], HiddenRelaySessionId>,
    by_member: HashMap<EndpointId, Vec<HiddenRelaySessionId>>,
}

impl Sessions {
    pub fn new(relay: RelayId) -> Self {
        Self {
            relay,
            sessions: HashMap::new(),
            by_endpoint: HashMap::new(),
            by_member: HashMap::new(),
        }
    }

    pub fn contains(&self, id: &HiddenRelaySessionId) -> bool {
        self.sessions.contains_key(id)
    }

    pub fn len(&self) -> usize {
        self.sessions.len()
    }

    /// Adds the session that a member started with a handshake.
    pub fn add_member(
        &mut self,
        member: EndpointId,
        networks: Vec<Fingerprint>,
        secret: HiddenRelaySessionSecret,
        route: Route,
        now: Instant,
    ) -> Option<HiddenRelaySessionId> {
        let mine = self.by_member.get(&member).map_or(&[][..], Vec::as_slice);
        if mine.len() >= MAX_MEMBER_SESSIONS {
            let oldest = mine
                .iter()
                .min_by_key(|id| self.sessions.get(id).map(|s| s.last_used));
            if let Some(oldest) = oldest.copied() {
                self.remove(&oldest);
            }
        }
        if self.sessions.len() >= MAX_SESSIONS {
            return None;
        }
        let id = HiddenRelaySessionId::random();
        let session = Session {
            crypto: HiddenRelaySessionCrypto::new(id, &secret, HiddenRelaySide::Relay),
            member,
            networks,
            route,
            last_used: now,
            apps: HashMap::new(),
        };
        self.sessions.insert(id, session);
        self.by_member.entry(member).or_default().push(id);
        self.by_endpoint.insert(*member.as_bytes(), id);
        Some(id)
    }

    fn remove(&mut self, id: &HiddenRelaySessionId) {
        let Some(session) = self.sessions.remove(id) else {
            return;
        };
        let member = *session.member.as_bytes();
        for endpoint in session.apps.keys().chain([&member]) {
            self.forget_endpoint(endpoint, id);
        }
        if let Some(ids) = self.by_member.get_mut(&session.member) {
            ids.retain(|known| known != id);
            if ids.is_empty() {
                self.by_member.remove(&session.member);
            }
        }
    }

    /// Forgets that `endpoint` is reached through the session `id`.
    fn forget_endpoint(&mut self, endpoint: &[u8; 32], id: &HiddenRelaySessionId) {
        if self.by_endpoint.get(endpoint) == Some(id) {
            self.by_endpoint.remove(endpoint);
        }
    }

    /// Ends unused sessions and those of former members, and forgets apps that
    /// stopped registering.
    pub fn refresh(&mut self, memberships: &Memberships<'_>, now: Instant) {
        let mut ended = Vec::new();
        let mut gone_apps = Vec::new();
        for (member, ids) in &self.by_member {
            let networks = memberships(*member);
            for id in ids {
                let Some(session) = self.sessions.get_mut(id) else {
                    continue;
                };
                if networks.is_empty() || now.duration_since(session.last_used) >= IDLE_TIMEOUT {
                    ended.push(*id);
                    continue;
                }
                session.networks.clone_from(&networks);
                session.apps.retain(|app, last_seen| {
                    let active = now.duration_since(*last_seen) < IDLE_TIMEOUT;
                    if !active {
                        gone_apps.push((*app, *id));
                    }
                    active
                });
            }
        }
        for (app, id) in gone_apps {
            self.forget_endpoint(&app, &id);
        }
        for id in ended {
            self.remove(&id);
        }
    }

    /// Handles a packet of an existing session.  Returns the packet to send in
    /// response: an answer, or the forwarded datagram.
    pub fn receive(&mut self, packet: &mut [u8], from: Route, now: Instant) -> Option<Outgoing> {
        let id = HiddenRelaySessionId::of_packet(packet)?;
        let session = self.sessions.get_mut(&id)?;
        let opened = session.crypto.open(packet)?;
        let newest = opened.newest;
        let frame = HiddenRelayClientFrame::parse(opened.frame)?;
        session.last_used = now;
        let only_asks = matches!(
            frame,
            HiddenRelayClientFrame::Ping {
                use_address: false,
                ..
            }
        );
        // The client may have changed its network or address.  An old packet
        // that was delayed on the way says nothing about the current one.
        if newest && !only_asks {
            session.route = from;
            self.by_endpoint.insert(*session.member.as_bytes(), id);
        }
        match frame {
            HiddenRelayClientFrame::Data { to, data } => {
                let sender = *session.member.as_bytes();
                self.forward(&id, &sender, to, data)
            }
            HiddenRelayClientFrame::ProxiedData {
                from: sender,
                to,
                data,
            } => {
                *session.apps.get_mut(sender)? = now;
                if newest {
                    self.by_endpoint.insert(*sender, id);
                }
                self.forward(&id, sender, to, data)
            }
            HiddenRelayClientFrame::Ping { id, .. } => {
                let address = from.client;
                let pong = HiddenRelayServerFrame::Pong { id, address };
                Some((session.crypto.seal_relay(&pong), from))
            }
            HiddenRelayClientFrame::Register {
                endpoint,
                signature,
            } => {
                let code = session.crypto.registration_code();
                if endpoint == session.member
                    || !verify_registration(endpoint, &self.relay, &code, &signature)
                {
                    return None;
                }
                let bytes = *endpoint.as_bytes();
                if session.apps.len() >= MAX_SESSION_APPS && !session.apps.contains_key(&bytes) {
                    let oldest = session.apps.iter().min_by_key(|(_, seen)| **seen);
                    if let Some(oldest) = oldest.map(|(app, _)| *app) {
                        session.apps.remove(&oldest);
                        if self.by_endpoint.get(&oldest) == Some(&id) {
                            self.by_endpoint.remove(&oldest);
                        }
                    }
                }
                session.apps.insert(bytes, now);
                self.by_endpoint.insert(bytes, id);
                let confirmation = HiddenRelayServerFrame::Registered { endpoint };
                Some((session.crypto.seal_relay(&confirmation), from))
            }
        }
    }

    /// Forwards a datagram from `sender` in the session `source` to the
    /// session through which `to` is reached, if both share a network.
    fn forward(
        &mut self,
        source: &HiddenRelaySessionId,
        sender: &[u8; 32],
        to: &[u8; 32],
        data: &[u8],
    ) -> Option<Outgoing> {
        if data.len() > MAX_DATA {
            return None;
        }
        let target_id = *self.by_endpoint.get(to)?;
        // Both may be the same session: an app talking to another app on the
        // same device.
        let networks = &self.sessions.get(source)?.networks;
        let target = self.sessions.get(&target_id)?;
        if !networks.iter().any(|n| target.networks.contains(n)) {
            return None;
        }
        let target = self.sessions.get_mut(&target_id)?;
        let packet = if to == target.member.as_bytes() {
            let frame = HiddenRelayServerFrame::Data { from: sender, data };
            target.crypto.seal_relay(&frame)
        } else {
            let frame = HiddenRelayServerFrame::ProxiedData {
                from: sender,
                to,
                data,
            };
            target.crypto.seal_relay(&frame)
        };
        Some((packet, target.route))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use iroh::SecretKey;
    use iroh_utils::hidden_relay::session::{HiddenRelayRegistrationCode, sign_registration};

    const RELAY: RelayId = RelayId([1; 16]);

    struct Client {
        key: SecretKey,
        crypto: HiddenRelaySessionCrypto,
        route: Route,
    }

    impl Client {
        fn send(
            &mut self,
            sessions: &mut Sessions,
            frame: &HiddenRelayClientFrame<'_>,
            now: Instant,
        ) -> Option<Outgoing> {
            let mut packet = self.crypto.seal_client(frame);
            sessions.receive(&mut packet, self.route, now)
        }

        /// The decrypted content of a packet sent to this client.
        fn open(&mut self, outgoing: Option<Outgoing>) -> Vec<u8> {
            let (mut packet, route) = outgoing.expect("a packet");
            assert_eq!(route, self.route);
            self.crypto.open(&mut packet).unwrap().frame.to_vec()
        }

        /// Registers an app with the key `app` on this client's device, with
        /// a signature of `code`.
        fn register_with(
            &mut self,
            sessions: &mut Sessions,
            app: &SecretKey,
            code: &HiddenRelayRegistrationCode,
            now: Instant,
        ) -> bool {
            let frame = HiddenRelayClientFrame::Register {
                endpoint: app.public(),
                signature: sign_registration(app, &RELAY, code),
            };
            let Some(answer) = self.send(sessions, &frame, now) else {
                return false;
            };
            let answer = self.open(Some(answer));
            let confirmation = HiddenRelayServerFrame::Registered {
                endpoint: app.public(),
            };
            assert_eq!(HiddenRelayServerFrame::parse(&answer), Some(confirmation));
            true
        }

        /// Registers an app with the key `app` on this client's device.
        fn register(&mut self, sessions: &mut Sessions, app: &SecretKey, now: Instant) -> bool {
            let code = self.crypto.registration_code();
            self.register_with(sessions, app, &code, now)
        }
    }

    fn route(port: u16) -> Route {
        Route {
            client: ([192, 0, 2, 1], port).into(),
            local: None,
        }
    }

    fn network(n: u8) -> Fingerprint {
        Fingerprint::from_hex(&format!("{n:02x}").repeat(32)).unwrap()
    }

    fn member(sessions: &mut Sessions, networks: &[u8], port: u16, now: Instant) -> Client {
        member_with_key(sessions, SecretKey::generate(), networks, port, now)
    }

    fn member_with_key(
        sessions: &mut Sessions,
        key: SecretKey,
        networks: &[u8],
        port: u16,
        now: Instant,
    ) -> Client {
        let secret = HiddenRelaySessionSecret::random();
        let networks = networks.iter().copied().map(network).collect();
        let route = route(port);
        let id = sessions
            .add_member(key.public(), networks, secret.clone(), route, now)
            .unwrap();
        Client {
            key,
            crypto: HiddenRelaySessionCrypto::new(id, &secret, HiddenRelaySide::Client),
            route,
        }
    }

    #[test]
    fn only_members_of_the_same_network_reach_each_other() {
        let now = Instant::now();
        let mut sessions = Sessions::new(RELAY);
        let mut a = member(&mut sessions, &[1, 2], 1, now);
        let mut b = member(&mut sessions, &[2], 2, now);
        let c = member(&mut sessions, &[3], 3, now);
        let data = b"hello";

        let to = *b.key.public().as_bytes();
        let sent = a.send(
            &mut sessions,
            &HiddenRelayClientFrame::Data { to: &to, data },
            now,
        );
        let received = b.open(sent);
        let from = a.key.public();
        assert_eq!(
            HiddenRelayServerFrame::parse(&received),
            Some(HiddenRelayServerFrame::Data {
                from: from.as_bytes(),
                data
            })
        );

        let to = *c.key.public().as_bytes();
        let sent = a.send(
            &mut sessions,
            &HiddenRelayClientFrame::Data { to: &to, data },
            now,
        );
        assert!(sent.is_none(), "no common network");

        // Not a crash.
        let to = *a.key.public().as_bytes();
        let sent = a.send(
            &mut sessions,
            &HiddenRelayClientFrame::Data { to: &to, data },
            now,
        );
        a.open(sent);
    }

    #[test]
    fn former_members_lose_their_sessions() {
        let now = Instant::now();
        let mut sessions = Sessions::new(RELAY);
        let mut a = member(&mut sessions, &[1], 1, now);
        let b = member(&mut sessions, &[1], 2, now);
        let removed = a.key.public();
        let memberships = |endpoint| {
            if endpoint == removed {
                vec![]
            } else {
                vec![network(1)]
            }
        };
        sessions.refresh(&memberships, now);
        assert_eq!(sessions.len(), 1);
        let ping = HiddenRelayClientFrame::Ping {
            id: 1,
            use_address: true,
        };
        assert!(a.send(&mut sessions, &ping, now).is_none());
        assert!(sessions.contains(&b.crypto.id()));
        sessions.refresh(&memberships, now + IDLE_TIMEOUT);
        assert_eq!(sessions.len(), 0, "unused sessions end");
        assert!(sessions.by_endpoint.is_empty() && sessions.by_member.is_empty());
    }

    #[test]
    fn packets_follow_the_client_to_its_new_address() {
        let now = Instant::now();
        let mut sessions = Sessions::new(RELAY);
        let mut a = member(&mut sessions, &[1], 1, now);
        let mut b = member(&mut sessions, &[1], 2, now);
        let to = *b.key.public().as_bytes();
        let mut delivered_to = |sessions: &mut Sessions| {
            let data = HiddenRelayClientFrame::Data {
                to: &to,
                data: b"x",
            };
            a.send(sessions, &data, now).unwrap().1
        };

        // A question about another address doesn't move the session.
        let mut ping = |sessions: &mut Sessions, port, use_address| {
            b.route = route(port);
            let pong = b.send(
                sessions,
                &HiddenRelayClientFrame::Ping { id: 1, use_address },
                now,
            );
            let pong = b.open(pong);
            let address = route(port).client;
            assert_eq!(
                HiddenRelayServerFrame::parse(&pong),
                Some(HiddenRelayServerFrame::Pong { id: 1, address })
            );
        };
        ping(&mut sessions, 3, false);
        assert_eq!(delivered_to(&mut sessions), route(2));
        ping(&mut sessions, 4, true);
        assert_eq!(delivered_to(&mut sessions), route(4));

        // Of two sessions of the same endpoint, the last used one counts.
        let key = b.key.clone();
        member_with_key(&mut sessions, key, &[1], 5, now);
        assert_eq!(delivered_to(&mut sessions), route(5));
        let ping = HiddenRelayClientFrame::Ping {
            id: 2,
            use_address: true,
        };
        b.send(&mut sessions, &ping, now).unwrap();
        assert_eq!(delivered_to(&mut sessions), route(4));
    }

    #[test]
    fn apps_need_a_fresh_signature_for_their_endpoint_id() {
        let now = Instant::now();
        let mut sessions = Sessions::new(RELAY);
        let mut owner = member(&mut sessions, &[1], 1, now);
        let mut peer = member(&mut sessions, &[1], 2, now);
        let app = SecretKey::generate();
        let to = *peer.key.public().as_bytes();
        let from = *app.public().as_bytes();
        let data = HiddenRelayClientFrame::ProxiedData {
            from: &from,
            to: &to,
            data: b"x",
        };
        assert!(
            owner.send(&mut sessions, &data, now).is_none(),
            "unknown app"
        );

        // The app can't claim to be somebody else, and a signature for
        // another session is worthless.
        let code = owner.crypto.registration_code();
        let stolen = HiddenRelayClientFrame::Register {
            endpoint: peer.key.public(),
            signature: sign_registration(&app, &RELAY, &code),
        };
        assert!(owner.send(&mut sessions, &stolen, now).is_none());
        let other_session = peer.crypto.registration_code();
        assert!(!owner.register_with(&mut sessions, &app, &other_session, now));
        assert!(!peer.register_with(&mut sessions, &app, &code, now));
        assert!(owner.register(&mut sessions, &app, now));

        let sent = owner.send(&mut sessions, &data, now);
        let received = peer.open(sent);
        assert_eq!(
            HiddenRelayServerFrame::parse(&received),
            Some(HiddenRelayServerFrame::Data {
                from: &from,
                data: b"x"
            })
        );
        // The answer reaches the app through its owner's session.
        let reply = HiddenRelayClientFrame::Data {
            to: &from,
            data: b"y",
        };
        let received = owner.open(peer.send(&mut sessions, &reply, now));
        assert_eq!(
            HiddenRelayServerFrame::parse(&received),
            Some(HiddenRelayServerFrame::ProxiedData {
                from: &to,
                to: &from,
                data: b"y"
            })
        );

        // Apps that stop registering are forgotten; the session stays while
        // its member pings.
        let later = now + IDLE_TIMEOUT;
        let ping = HiddenRelayClientFrame::Ping {
            id: 1,
            use_address: true,
        };
        owner.send(&mut sessions, &ping, later);
        sessions.refresh(&|_| vec![network(1)], later);
        assert!(sessions.contains(&owner.crypto.id()));
        assert!(peer.send(&mut sessions, &reply, later).is_none());
    }

    #[test]
    fn apps_end_together_with_the_membership_of_their_device() {
        let now = Instant::now();
        let mut sessions = Sessions::new(RELAY);
        let mut owner = member(&mut sessions, &[1], 1, now);
        let mut peer = member(&mut sessions, &[1], 2, now);
        let app = SecretKey::generate();
        assert!(owner.register(&mut sessions, &app, now));
        let removed = owner.key.public();
        let memberships = |endpoint| {
            if endpoint == removed {
                vec![]
            } else {
                vec![network(1)]
            }
        };
        sessions.refresh(&memberships, now);
        let to = *app.public().as_bytes();
        let data = HiddenRelayClientFrame::Data {
            to: &to,
            data: b"x",
        };
        assert!(peer.send(&mut sessions, &data, now).is_none());
        assert_eq!(sessions.by_endpoint.len(), 1);
    }

    #[test]
    fn a_member_has_a_limited_number_of_sessions() {
        let now = Instant::now();
        let mut sessions = Sessions::new(RELAY);
        let key = SecretKey::generate();
        let first = member_with_key(&mut sessions, key.clone(), &[1], 1, now);
        for i in 0..MAX_MEMBER_SESSIONS as u64 {
            let later = now + Duration::from_millis(i + 1);
            member_with_key(&mut sessions, key.clone(), &[1], 2, later);
        }
        assert_eq!(sessions.len(), MAX_MEMBER_SESSIONS);
        assert!(!sessions.contains(&first.crypto.id()));
    }
}
