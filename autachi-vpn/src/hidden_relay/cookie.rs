//! The relay's cookies: proof that a client receives packets at its address.
//!
//! A cookie is a hash of a secret and the client's address and port, so the
//! relay stores nothing per client.  The secret changes every 2 minutes, and
//! cookies of the previous secret stay valid, so a cookie works for 2 to 4
//! minutes.  See [`iroh_utils::hidden_relay::handshake`] for the exchange.

use iroh_utils::hidden_relay::handshake::HiddenRelayCookie;
use sha3::{Digest, Sha3_256};
use std::net::{IpAddr, SocketAddr};
use std::time::{Duration, Instant};

const ROTATION: Duration = Duration::from_secs(120);

pub struct Cookies {
    current: [u8; 32],
    previous: [u8; 32],
    rotated_at: Instant,
}

impl Cookies {
    pub fn new(now: Instant) -> Self {
        Self {
            current: rand::random(),
            previous: rand::random(),
            rotated_at: now,
        }
    }

    /// The cookie for `client`.
    pub fn cookie(&mut self, client: SocketAddr, now: Instant) -> HiddenRelayCookie {
        self.rotate(now);
        cookie(&self.current, client)
    }

    /// Whether a packet from `client` carries a valid cookie, given
    /// `has_cookie`, which checks the packet's cookie MAC.
    pub fn is_valid(
        &mut self,
        client: SocketAddr,
        now: Instant,
        has_cookie: impl Fn(&HiddenRelayCookie) -> bool,
    ) -> bool {
        self.rotate(now);
        [&self.current, &self.previous]
            .into_iter()
            .any(|secret| has_cookie(&cookie(secret, client)))
    }

    fn rotate(&mut self, now: Instant) {
        let elapsed = now.saturating_duration_since(self.rotated_at);
        if elapsed < ROTATION {
            return;
        }
        // After a long pause, the current secret is too old to stay valid.
        self.previous = if elapsed < 2 * ROTATION {
            self.current
        } else {
            rand::random()
        };
        self.current = rand::random();
        self.rotated_at = now;
    }
}

fn cookie(secret: &[u8; 32], client: SocketAddr) -> HiddenRelayCookie {
    let mut hasher = Sha3_256::new();
    hasher.update(secret);
    match client.ip() {
        IpAddr::V4(ip) => hasher.update(ip.octets()),
        IpAddr::V6(ip) => hasher.update(ip.octets()),
    }
    hasher.update(client.port().to_be_bytes());
    let hash: [u8; 32] = hasher.finalize().into();
    HiddenRelayCookie(hash[..16].try_into().expect("fixed length"))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn cookies_last_two_to_four_minutes() {
        let start = Instant::now();
        let minute = Duration::from_secs(60);
        let client: SocketAddr = "192.0.2.1:4000".parse().unwrap();
        // (when the cookie is checked, valid)
        let cases = [
            ("right away", Duration::ZERO, true),
            ("after the first rotation", 3 * minute, true),
            ("after the second rotation", 5 * minute, false),
        ];
        for (name, after, valid) in cases {
            let mut cookies = Cookies::new(start);
            let given = cookies.cookie(client, start);
            // Rotations happen when the relay next looks at the secrets.
            cookies.cookie(client, start + 3 * minute);
            let is_valid = cookies.is_valid(client, start + after, |c| *c == given);
            assert_eq!(is_valid, valid, "{name}");
        }

        let mut cookies = Cookies::new(start);
        let given = cookies.cookie(client, start);
        let other_port: SocketAddr = "192.0.2.1:4001".parse().unwrap();
        assert!(!cookies.is_valid(other_port, start, |c| *c == given));
        assert!(
            !cookies.is_valid(client, start + 5 * minute, |c| *c == given),
            "a long pause"
        );
    }
}
