//! Network invites: a DNS entries snapshot plus, for seeds and DNS-listed
//! servers, the members snapshot. The same pair is returned when joining
//! through a trusted node.

use super::{EntriesJws, FetchedNetwork, MembersJws, NetworkSelector, RootGrant};
use anyhow::{Context, Result, bail};
use iroh::EndpointId;

/// A verified invite or join response.
#[derive(Debug, Clone)]
pub struct Invite {
    pub entries: EntriesJws,
    pub members: Option<MembersJws>,
}

impl Invite {
    /// Splits invite text into its DNS line and optional members line, or
    /// `None` when the text is not shaped like an invite (one or two JWS
    /// lines).
    pub fn split(text: &str) -> Option<(&str, Option<&str>)> {
        let mut lines = text.lines().map(str::trim).filter(|line| !line.is_empty());
        let dns = lines.next()?;
        let members = lines.next();
        let is_jws = |line: &str| line.starts_with("eyJ");
        (lines.next().is_none() && is_jws(dns) && members.is_none_or(is_jws))
            .then_some((dns, members))
    }

    /// Parses invite text (see [`Self::split`]).
    pub fn parse(text: &str) -> Result<Self> {
        let (dns, members) = Self::split(text)
            .context("invite must contain a DNS JWS and optionally a members JWS")?;
        Self::from_parts(dns, members)
    }

    /// Verifies both snapshots against the root and each other.
    pub fn from_parts(dns: &str, members: Option<&str>) -> Result<Self> {
        let entries = EntriesJws::parse_embedded(dns)?;
        let root = &entries.signing.root;
        if !root.is_valid_now() {
            bail!("root grant is not currently valid");
        }
        let members = members
            .map(|jws| MembersJws::parse_and_verify(jws, root))
            .transpose()?;
        if let Some(members) = &members
            && !members.signing.is_same(&entries.signing)
        {
            bail!("members and DNS snapshots do not share the same signing grant");
        }
        Ok(Self { entries, members })
    }

    /// Verifies the network `via` returned for `selector`. `local` only
    /// improves the error message when `via` returned nothing.
    pub fn from_fetched(
        fetched: FetchedNetwork,
        selector: &NetworkSelector,
        via: EndpointId,
        local: Option<EndpointId>,
    ) -> Result<Self> {
        let dns = fetched.dns.with_context(|| {
            let local = local.map_or_else(|| "<unknown>".into(), |id| id.to_z32());
            format!(
                "endpoint {} returned no network data for {selector}. Check that the network \
                 exists there and that your EndpointID {local} is a member and listed in DNS or \
                 as a seed.",
                via.to_z32()
            )
        })?;
        let invite = Self::from_parts(&dns, fetched.members.as_deref())?;
        if !selector.matches(invite.root()) {
            bail!(
                "endpoint {} returned data for {}, not the requested network",
                via.to_z32(),
                selector
            );
        }
        Ok(invite)
    }

    pub fn root(&self) -> &RootGrant {
        &self.entries.signing.root
    }

    /// Whether this invite only carries DNS (an ordinary member's invite).
    pub fn is_dns_only(&self) -> bool {
        self.members.is_none()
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
