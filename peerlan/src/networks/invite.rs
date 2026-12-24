//! Network invites: a servers snapshot (the client invite) plus, in an
//! invite for a seed or server, the clients snapshot.

use super::{ClientsJws, RootGrant, ServersJws};
use anyhow::{Context, Result, bail};

/// A verified invite.
#[derive(Debug, Clone)]
pub struct Invite {
    pub servers: ServersJws,
    pub clients: Option<ClientsJws>,
}

impl Invite {
    /// Splits invite text into its servers line and optional clients line, or
    /// `None` when the text is not shaped like an invite (one or two JWS
    /// lines).
    pub fn split(text: &str) -> Option<(&str, Option<&str>)> {
        let mut lines = text.lines().map(str::trim).filter(|line| !line.is_empty());
        let servers = lines.next()?;
        let clients = lines.next();
        let is_jws = |line: &str| line.starts_with("eyJ");
        (lines.next().is_none() && is_jws(servers) && clients.is_none_or(is_jws))
            .then_some((servers, clients))
    }

    /// Parses invite text (see [`Self::split`]).
    pub fn parse(text: &str) -> Result<Self> {
        let (servers, clients) = Self::split(text)
            .context("invite must contain a servers JWS and optionally a clients JWS")?;
        Self::from_parts(servers, clients)
    }

    /// Verifies both snapshots against the root and each other.
    pub fn from_parts(servers: &str, clients: Option<&str>) -> Result<Self> {
        let servers = ServersJws::parse_embedded(servers)?;
        let root = &servers.signing.root;
        if !root.is_valid_now() {
            bail!("root grant is not currently valid");
        }
        let clients = clients
            .map(|jws| ClientsJws::parse_and_verify(jws, root))
            .transpose()?;
        if let Some(clients) = &clients
            && !clients.signing.is_same(&servers.signing)
        {
            bail!("clients and servers snapshots do not share the same signing grant");
        }
        Ok(Self { servers, clients })
    }

    pub fn root(&self) -> &RootGrant {
        &self.servers.signing.root
    }

    /// Whether this is a client invite, i.e. without the clients list.
    pub fn is_client_invite(&self) -> bool {
        self.clients.is_none()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn split_accepts_one_or_two_jws_lines() {
        let tests = [
            ("eyJa\n", Some(("eyJa", None))),
            ("\n eyJa \n\neyJb\n", Some(("eyJa", Some("eyJb")))),
            ("eyJa\neyJb\neyJc\n", None),
            ("domain: example\n", None),
            ("eyJa\nseeds: []\n", None),
            ("", None),
        ];
        for (text, expected) in tests {
            assert_eq!(Invite::split(text), expected, "splitting {text:?}");
        }
    }
}
