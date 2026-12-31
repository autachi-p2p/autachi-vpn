//! Network profiles: a servers snapshot (the client profile) plus, in a
//! profile for a seed or server, the devices snapshot.

use super::{DevicesJws, RootGrant, ServersJws};
use anyhow::{Context, Result, bail};

/// A verified network profile.
#[derive(Debug, Clone)]
pub struct NetworkProfile {
    pub servers: ServersJws,
    pub devices: Option<DevicesJws>,
}

impl NetworkProfile {
    /// Splits a profile's text into its servers line and optional devices line, or
    /// `None` when the text is not shaped like a network profile (one or two JWS
    /// lines).
    pub fn split(text: &str) -> Option<(&str, Option<&str>)> {
        let mut lines = text.lines().map(str::trim).filter(|line| !line.is_empty());
        let servers = lines.next()?;
        let devices = lines.next();
        let is_jws = |line: &str| line.starts_with("eyJ");
        (lines.next().is_none() && is_jws(servers) && devices.is_none_or(is_jws))
            .then_some((servers, devices))
    }

    /// Parses a profile's text (see [`Self::split`]).
    pub fn parse(text: &str) -> Result<Self> {
        let (servers, devices) = Self::split(text)
            .context("network profile must contain a servers JWS and optionally a devices JWS")?;
        Self::from_parts(servers, devices)
    }

    /// Verifies both snapshots against the root and each other.
    pub fn from_parts(servers: &str, devices: Option<&str>) -> Result<Self> {
        let servers = ServersJws::parse_embedded(servers)?;
        let root = &servers.signing.root;
        if !root.is_valid_now() {
            bail!("root grant is not currently valid");
        }
        let devices = devices
            .map(|jws| DevicesJws::parse_and_verify(jws, root))
            .transpose()?;
        if let Some(devices) = &devices
            && !devices.signing.is_same(&servers.signing)
        {
            bail!("devices and servers snapshots do not share the same signing grant");
        }
        Ok(Self { servers, devices })
    }

    pub fn root(&self) -> &RootGrant {
        &self.servers.signing.root
    }

    /// Whether this is a client profile, i.e. without the devices list.
    pub fn is_client_profile(&self) -> bool {
        self.devices.is_none()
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
            assert_eq!(NetworkProfile::split(text), expected, "splitting {text:?}");
        }
    }
}
