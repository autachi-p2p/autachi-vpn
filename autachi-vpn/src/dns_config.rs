//! OS-level DNS configuration for trusted root domains.
//!
//! Routes DNS queries for trusted root domains to Autachi VPN's local DNS server.
//! With the `dns_upstreams` config (full proxy), *all* DNS queries are routed
//! and the magic resolver forwards everything else to the configured DoH/DoT
//! upstreams (strict-mode DNS). The configuration is applied per
//! process / per interface so it disappears automatically when Autachi VPN exits or
//! its TUN interface is removed:
//!
//! - macOS: SCDynamicStore with session keys — configd removes the DNS
//!   settings when the owning process exits.
//! - Linux: per-link DNS on the TUN interface via systemd-resolved (D-Bus or
//!   resolvectl) or NetworkManager — the manager reverts the link
//!   configuration when the interface is removed. `/etc/resolv.conf` is never
//!   taken over.
//! - Windows: NRPT registry policy (removed on shutdown / `--cleanup-dns`).
//!
//! On all platforms the resolver is [`crate::dns::MAGIC_DNS_IPV6`]: a virtual
//! address in Autachi VPN's own `0200::/8` that is routed into the TUN and answered in
//! the packet path, so no host-level `:53` socket is bound.

use anyhow::Result;

/// Apply OS-level DNS configuration so trusted root-domain queries reach
/// Autachi VPN's DNS server.
///
/// All platforms route DNS queries to the virtual resolver
/// [`crate::dns::MAGIC_DNS_IPV6`], which is answered in the TUN packet path.
/// With `full_proxy` (the `dns_upstreams` config) *every* query is routed to
/// the resolver, which then forwards other queries to the configured DoH/DoT
/// upstreams (strict-mode DNS); without it only the configured `domains` are
/// routed and everything else keeps using the normal system resolvers.
/// Idempotent. On macOS and Linux the configuration cleans itself up when the
/// process exits or the TUN interface is removed, so re-applying on every
/// start is safe and repairs anything a previous run left behind.
///
/// `tun_name` is the TUN interface name; Linux per-link DNS is bound to it.
pub async fn setup_dns(tun_name: Option<&str>, catch_all: bool, domains: &[String]) -> Result<()> {
    // Only Linux binds the settings to the interface.
    let _ = tun_name;
    #[cfg(target_os = "macos")]
    return macos::apply(catch_all, domains);
    #[cfg(target_os = "linux")]
    return linux::apply(tun_name, catch_all, domains).await;
    #[cfg(target_os = "windows")]
    return windows::apply(catch_all, domains);
    #[cfg(not(any(target_os = "macos", target_os = "linux", target_os = "windows")))]
    {
        let _ = (catch_all, domains);
        tracing::warn!("Automatic DNS setup not available on this platform");
        Ok(())
    }
}

/// Remove OS-level DNS configuration for trusted root domains.
///
/// Best-effort: on macOS and Linux the configuration already cleans itself up
/// on process exit / TUN removal; this makes it immediate.
pub async fn cleanup_dns(tun_name: Option<&str>) -> Result<()> {
    let _ = tun_name;
    #[cfg(target_os = "macos")]
    return macos::remove();
    #[cfg(target_os = "linux")]
    return linux::revert(tun_name).await;
    #[cfg(target_os = "windows")]
    return windows::remove();
    #[cfg(not(any(target_os = "macos", target_os = "linux", target_os = "windows")))]
    Ok(())
}

// ── macOS: SCDynamicStore session keys ─────────────────────────

#[cfg(target_os = "macos")]
mod macos {
    use crate::dns::MAGIC_DNS_IPV6;
    use anyhow::{Context, Result};
    use core_foundation::{
        array::CFArray,
        base::{CFType, TCFType},
        dictionary::CFDictionary,
        number::CFNumber,
        string::CFString,
    };
    use std::sync::{Mutex, OnceLock};
    use system_configuration::dynamic_store::{SCDynamicStore, SCDynamicStoreBuilder};
    use system_configuration::sys::schema_definitions::{
        kSCPropNetDNSSearchOrder, kSCPropNetDNSServerAddresses,
        kSCPropNetDNSSupplementalMatchDomains,
    };
    use tracing::info;

    /// The SCDynamicStore key holding our DNS settings. The `autachi-vpn` service
    /// segment makes it easy to spot in `scutil --dns`.
    const SC_DNS_KEY: &str = "State:/Network/Service/autachi-vpn/DNS";

    struct SendSyncStore(SCDynamicStore);

    // SCDynamicStore talks to configd over Mach IPC. The set/remove calls are
    // thread-safe when no callback is registered (our case).
    unsafe impl Send for SendSyncStore {}
    unsafe impl Sync for SendSyncStore {}

    static STORE: OnceLock<Mutex<SendSyncStore>> = OnceLock::new();

    fn init_store() -> Result<&'static Mutex<SendSyncStore>> {
        if let Some(store) = STORE.get() {
            return Ok(store);
        }
        let store = SCDynamicStoreBuilder::new("autachi-vpn")
            .session_keys(true) // configd drops our keys when this process exits
            .build()
            .context("failed to create SCDynamicStore session")?;
        let _ = STORE.set(Mutex::new(SendSyncStore(store)));
        Ok(STORE.get().unwrap())
    }

    /// The DNS dictionary written to [`SC_DNS_KEY`].
    ///
    /// Only trusted root domains by default; with `full_proxy` every query is
    /// routed (the resolver then forwards queries outside trusted roots to the
    /// configured DoH/DoT upstreams).
    fn dns_dict(full_proxy: bool, domains: &[String]) -> CFDictionary<CFString, CFType> {
        let server_key = unsafe { CFString::wrap_under_get_rule(kSCPropNetDNSServerAddresses) };
        let server_val = CFArray::from_CFTypes(&[CFString::new(&MAGIC_DNS_IPV6.to_string())]);

        if full_proxy {
            // A catch-all resolver: configd only registers a resolver when
            // `SupplementalMatchDomains` is present — an array containing the
            // empty string matches *every* query, making this the default
            // resolver (the same pattern Tailscale uses for its global DNS).
            // `SearchOrder` keeps it ahead of mDNS and other supplemental
            // resolvers.
            let match_key =
                unsafe { CFString::wrap_under_get_rule(kSCPropNetDNSSupplementalMatchDomains) };
            let match_val = CFArray::from_CFTypes(&[CFString::new("")]);
            let order_key = unsafe { CFString::wrap_under_get_rule(kSCPropNetDNSSearchOrder) };
            let order_val = CFNumber::from(100000i32);
            CFDictionary::from_CFType_pairs(&[
                (server_key, server_val.as_CFType()),
                (match_key, match_val.as_CFType()),
                (order_key, order_val.as_CFType()),
            ])
        } else {
            // Only trusted root domains reach our resolver; everything else keeps
            // using the normal system resolvers.
            let match_key =
                unsafe { CFString::wrap_under_get_rule(kSCPropNetDNSSupplementalMatchDomains) };
            let match_domains: Vec<CFString> =
                domains.iter().map(|domain| CFString::new(domain)).collect();
            let match_val = CFArray::from_CFTypes(&match_domains);
            CFDictionary::from_CFType_pairs(&[
                (server_key, server_val.as_CFType()),
                (match_key, match_val.as_CFType()),
            ])
        }
    }

    /// Route DNS queries to the magic resolver address ([`MAGIC_DNS_IPV6`]),
    /// which is answered in the TUN packet path.  Only trusted root domains by
    /// default; with `full_proxy` every query is routed (the resolver then
    /// forwards queries outside trusted roots to the configured DoH/DoT upstreams).
    pub fn apply(full_proxy: bool, domains: &[String]) -> Result<()> {
        let store = init_store()?;
        let store = store.lock().unwrap();

        let typed_dict = dns_dict(full_proxy, domains);
        let dict = unsafe { CFDictionary::wrap_under_get_rule(typed_dict.as_concrete_TypeRef()) };

        anyhow::ensure!(
            store.0.set(SC_DNS_KEY, dict),
            "SCDynamicStoreSetValue failed for {SC_DNS_KEY}"
        );
        if full_proxy {
            info!("configured macOS catch-all DNS (full proxy) via SCDynamicStore");
        } else {
            info!(
                "configured macOS DNS for {} domain(s) via SCDynamicStore",
                domains.len()
            );
        }
        Ok(())
    }

    /// Remove our DNS settings. Normally unnecessary: session keys are dropped
    /// by configd when this process exits.
    pub fn remove() -> Result<()> {
        if let Some(store) = STORE.get() {
            let store = store.lock().unwrap();
            store.0.remove(SC_DNS_KEY);
        }
        info!("removed macOS DNS configuration");
        Ok(())
    }
    #[cfg(test)]
    mod tests {
        use super::*;
        use core_foundation::array::CFArray;
        use core_foundation::base::CFType;
        use core_foundation::string::CFStringRef;
        use std::os::raw::c_void;

        /// The values of `ServerAddresses` / `SupplementalMatchDomains` as
        /// strings, so the tests can assert on the routed domains.
        fn string_array_values(
            dict: &CFDictionary<CFString, CFType>,
            key: &CFString,
        ) -> Vec<String> {
            let value: CFType = dict.find(key).unwrap().clone();
            let arr: CFArray<*const c_void> = value.downcast().unwrap();
            arr.iter()
                .map(|p| {
                    let s = unsafe { CFString::wrap_under_get_rule(*p as CFStringRef) };
                    s.to_string()
                })
                .collect()
        }

        /// The catch-all (full proxy) dict must route *every* query to the
        /// magic resolver.  configd only registers a resolver when
        /// `SupplementalMatchDomains` is present; an array containing the empty
        /// string is what makes it a default (catch-all) resolver — see
        /// Tailscale's macOS DNS manager.
        #[test]
        fn full_proxy_dict_is_catch_all() {
            let dict = dns_dict(true, &[]);
            let server_key = unsafe { CFString::wrap_under_get_rule(kSCPropNetDNSServerAddresses) };
            let match_key =
                unsafe { CFString::wrap_under_get_rule(kSCPropNetDNSSupplementalMatchDomains) };
            assert_eq!(
                string_array_values(&dict, &server_key),
                vec![MAGIC_DNS_IPV6.to_string()],
                "full proxy must point at the magic resolver"
            );
            assert_eq!(
                string_array_values(&dict, &match_key),
                vec!["".to_string()],
                "an empty match domain makes the resolver catch-all"
            );
        }

        /// The split-DNS dict must route only trusted root domains to the magic
        /// resolver, leaving everything else on the system resolvers.
        #[test]
        fn split_dns_dict_matches_configured_domains() {
            let dict = dns_dict(false, &["vpn".into(), "example.com".into()]);
            let server_key = unsafe { CFString::wrap_under_get_rule(kSCPropNetDNSServerAddresses) };
            let match_key =
                unsafe { CFString::wrap_under_get_rule(kSCPropNetDNSSupplementalMatchDomains) };
            assert_eq!(
                string_array_values(&dict, &server_key),
                vec![MAGIC_DNS_IPV6.to_string()],
                "split DNS must point at the magic resolver"
            );
            assert_eq!(
                string_array_values(&dict, &match_key),
                vec!["vpn".to_string(), "example.com".to_string()],
                "split DNS must match the configured domains"
            );
        }
    }
}

// ── Linux: per-link DNS (systemd-resolved / NetworkManager) ────

#[cfg(target_os = "linux")]
mod linux {
    use crate::dns::MAGIC_DNS_IPV6;
    use anyhow::{Context, Result};
    use std::net::Ipv4Addr;
    use std::path::Path;
    use tracing::{debug, info};
    use zbus::Connection;
    use zbus::Variant;

    /// The stub listeners systemd-resolved binds. A `nameserver` line naming
    /// one of these means glibc queries reach resolved.
    const RESOLVED_STUB_IPS: [Ipv4Addr; 2] =
        [Ipv4Addr::new(127, 0, 0, 53), Ipv4Addr::new(127, 0, 0, 54)];

    /// The NetworkManager dnsmasq drop-in forwarding trusted root domains to Autachi VPN's server.
    const NM_DNSMASQ_DROPIN: &str = "/etc/NetworkManager/dnsmasq.d/autachi-vpn.conf";

    /// Resolve the interface index for a TUN interface name.
    fn ifindex(tun_name: &str) -> Option<u32> {
        use std::ffi::CString;
        let cname = CString::new(tun_name).ok()?;
        let idx = unsafe { libc::if_nametoindex(cname.as_ptr()) };
        if idx == 0 { None } else { Some(idx) }
    }

    /// Extract IPv4 `nameserver` entries from resolv.conf contents.
    pub(crate) fn parse_resolv_nameservers(contents: &str) -> Vec<Ipv4Addr> {
        contents
            .lines()
            .filter_map(|l| {
                let mut f = l.split_whitespace();
                (f.next()? == "nameserver").then(|| f.next())?
            })
            .filter_map(|s| s.parse::<Ipv4Addr>().ok())
            .collect()
    }

    /// True iff resolv.conf contents point at a systemd-resolved stub listener.
    pub(crate) fn resolv_conf_points_at_resolved(contents: &str) -> bool {
        parse_resolv_nameservers(contents)
            .iter()
            .any(|ip| RESOLVED_STUB_IPS.contains(ip))
    }

    /// True iff nsswitch.conf routes `hosts:` lookups through the `resolve`
    /// module (glibc then calls resolved over D-Bus without reading resolv.conf).
    pub(crate) fn nsswitch_uses_resolve(contents: &str) -> bool {
        contents
            .lines()
            .map(|l| l.split('#').next().unwrap_or("").trim())
            .filter_map(|l| l.strip_prefix("hosts:"))
            .any(|l| l.split_whitespace().any(|m| m == "resolve"))
    }

    /// Whether name resolution on this host actually reaches systemd-resolved.
    ///
    /// Resolved running is not the same as resolved being consulted: cloud
    /// images ship it enabled while keeping a static `/etc/resolv.conf` full of
    /// upstream servers. There glibc talks to the upstreams directly and the
    /// per-link DNS we register is dead on arrival.
    fn resolved_is_in_resolution_path() -> bool {
        let resolv = std::fs::read_to_string("/etc/resolv.conf").unwrap_or_default();
        if resolv_conf_points_at_resolved(&resolv) {
            return true;
        }
        std::fs::read_to_string("/etc/nsswitch.conf")
            .map(|c| nsswitch_uses_resolve(&c))
            .unwrap_or(false)
    }

    /// Apply per-link DNS on the TUN interface.  Only trusted root domains by
    /// default; with `full_proxy` every query is routed to the magic resolver
    /// (which then forwards queries outside trusted roots to the configured DoH/DoT
    /// upstreams).
    pub async fn apply(tun_name: Option<&str>, full_proxy: bool, domains: &[String]) -> Result<()> {
        let Some(tun_name) = tun_name else {
            anyhow::bail!("no TUN interface name available for DNS configuration");
        };

        if resolved_is_in_resolution_path() {
            if let Some(ifindex) = ifindex(tun_name) {
                // The interface was just created; retry briefly so resolved has
                // time to discover it.
                for attempt in 0..5 {
                    match resolved_dbus_apply(ifindex, full_proxy, domains).await {
                        Ok(()) => return Ok(()),
                        Err(e) => {
                            debug!(
                                error = %e, attempt,
                                "systemd-resolved D-Bus configuration failed; retrying"
                            );
                            tokio::time::sleep(std::time::Duration::from_millis(200)).await;
                        }
                    }
                }
            }
            if resolved_cli_apply(tun_name, full_proxy, domains)
                .await
                .is_ok()
            {
                return Ok(());
            }
        } else {
            debug!("systemd-resolved is not in this host's resolution path");
        }

        if networkmanager_apply(full_proxy, domains).await.is_ok() {
            return Ok(());
        }

        anyhow::bail!(
            "no supported DNS backend configured (trusted names will not resolve system-wide)"
        );
    }

    /// Revert per-link DNS on the TUN interface. Best-effort: the managers
    /// already revert the configuration when the interface is removed.
    pub async fn revert(tun_name: Option<&str>) -> Result<()> {
        if let Some(tun_name) = tun_name {
            if let Some(ifindex) = ifindex(tun_name) {
                let _ = resolved_dbus_revert(ifindex).await;
            }
            let _ = resolved_cli_revert(tun_name).await;
        }
        let _ = networkmanager_revert().await;
        Ok(())
    }

    // ── systemd-resolved via D-Bus ────────────────────────────

    async fn resolved_dbus_apply(ifindex: u32, full_proxy: bool, domains: &[String]) -> Result<()> {
        let conn = Connection::system().await.context("system D-Bus")?;
        // Make sure resolved is actually on the bus.
        conn.call_method(
            Some("org.freedesktop.resolve1"),
            "/org/freedesktop/resolve1",
            Some("org.freedesktop.DBus.Peer"),
            "Ping",
            &(),
        )
        .await
        .context("systemd-resolved not reachable on D-Bus")?;

        // The magic resolver address resolved queries for this link. The
        // address is routed into the TUN and answered in the packet path.
        // AF_INET6 = 10.
        let dns_addrs: Vec<(i32, Vec<u8>)> = vec![(10i32, MAGIC_DNS_IPV6.octets().to_vec())];
        conn.call_method(
            Some("org.freedesktop.resolve1"),
            "/org/freedesktop/resolve1",
            Some("org.freedesktop.resolve1.Manager"),
            "SetLinkDNS",
            &(ifindex as i32, &dns_addrs),
        )
        .await
        .context("SetLinkDNS failed")?;

        // Routing-only domains: trusted root domains are sent to this link's
        // DNS, or (full proxy) the root routing domain routes every query here.
        let routing_domains: Vec<(&str, bool)> = if full_proxy {
            vec![(".", true)]
        } else {
            domains
                .iter()
                .map(|domain| (domain.as_str(), true))
                .collect()
        };
        conn.call_method(
            Some("org.freedesktop.resolve1"),
            "/org/freedesktop/resolve1",
            Some("org.freedesktop.resolve1.Manager"),
            "SetLinkDomains",
            &(ifindex as i32, &routing_domains),
        )
        .await
        .context("SetLinkDomains failed")?;

        if full_proxy {
            info!("configured systemd-resolved (D-Bus) catch-all DNS (full proxy)");
        } else {
            info!(
                "configured systemd-resolved (D-Bus) for {} domain(s)",
                domains.len()
            );
        }
        Ok(())
    }

    async fn resolved_dbus_revert(ifindex: u32) -> Result<()> {
        let conn = Connection::system().await.context("system D-Bus")?;
        conn.call_method(
            Some("org.freedesktop.resolve1"),
            "/org/freedesktop/resolve1",
            Some("org.freedesktop.resolve1.Manager"),
            "RevertLink",
            &(ifindex as i32,),
        )
        .await
        .context("RevertLink failed")?;
        Ok(())
    }

    // ── systemd-resolved via resolvectl (CLI fallback) ─────────

    async fn resolved_cli_apply(
        tun_name: &str,
        full_proxy: bool,
        domains: &[String],
    ) -> Result<()> {
        let magic = MAGIC_DNS_IPV6.to_string();
        crate::command::run_async("resolvectl", &["dns", tun_name, &magic]).await?;

        // Routing-only domains: `~domain` routes that domain to this link's
        // DNS; `~.` (full proxy) routes every query here.
        let mut args = vec!["domain".to_string(), tun_name.to_string()];
        if full_proxy {
            args.push("~.".to_string());
        } else {
            args.extend(domains.iter().map(|domain| format!("~{domain}")));
        }
        let args: Vec<&str> = args.iter().map(String::as_str).collect();
        crate::command::run_async("resolvectl", &args).await?;

        if full_proxy {
            info!("configured systemd-resolved (resolvectl) catch-all DNS (full proxy)");
        } else {
            info!(
                "configured systemd-resolved (resolvectl) for {} domain(s)",
                domains.len()
            );
        }
        Ok(())
    }

    async fn resolved_cli_revert(tun_name: &str) -> Result<()> {
        let _ = crate::command::run_async("resolvectl", &["revert", tun_name]).await;
        Ok(())
    }

    // ── NetworkManager (dnsmasq split-DNS) ─────────────────────

    /// Whether NetworkManager's DNS mode supports per-domain split-DNS.
    /// `"dnsmasq"` routes specific domains to specific resolvers (what we
    /// need); `"systemd-resolved"` is handled by the resolved backends above.
    async fn networkmanager_mode() -> Option<String> {
        let conn = Connection::system().await.ok()?;
        let reply = conn
            .call_method(
                Some("org.freedesktop.NetworkManager"),
                "/org/freedesktop/NetworkManager/DnsManager",
                Some("org.freedesktop.DBus.Properties"),
                "Get",
                &("org.freedesktop.NetworkManager.DnsManager", "Mode"),
            )
            .await
            .ok()?;
        let body = reply.body();
        let mode = body.deserialize::<Variant>().ok()?;
        mode.downcast_ref::<String>().ok()
    }

    /// The dnsmasq `server=` line forwarding to Autachi VPN's DNS server.
    ///
    /// The magic resolver address `[200::53]` is routed into the TUN and
    /// answered in the packet path, exactly like the resolved backends.  With
    /// `full_proxy` the line has no domain prefix, so dnsmasq forwards *every*
    /// query; otherwise only the configured trusted domains match.
    pub(crate) fn nm_dnsmasq_config(full_proxy: bool, domains: &[String]) -> String {
        if full_proxy {
            format!("server=[{MAGIC_DNS_IPV6}]\n")
        } else {
            domains
                .iter()
                .map(|domain| format!("server=/{domain}/[{MAGIC_DNS_IPV6}]\n"))
                .collect()
        }
    }

    /// Forward DNS queries to Autachi VPN's DNS server through NetworkManager's
    /// dnsmasq. This is the only split-DNS mechanism NM's dnsmasq mode offers;
    /// the drop-in is removed again on shutdown. systemd-networkd hosts are
    /// covered by the systemd-resolved backends above (networkd defers DNS to
    /// resolved).
    async fn networkmanager_apply(full_proxy: bool, domains: &[String]) -> Result<()> {
        let mode = networkmanager_mode().await;
        match mode.as_deref() {
            Some("dnsmasq") => {}
            Some("systemd-resolved") => {
                anyhow::bail!("NetworkManager delegates DNS to systemd-resolved");
            }
            Some(other) => {
                anyhow::bail!("NetworkManager DNS mode {other:?} does not support split-DNS");
            }
            None => anyhow::bail!("NetworkManager not reachable on D-Bus"),
        }

        std::fs::create_dir_all("/etc/NetworkManager/dnsmasq.d")
            .context("failed to create /etc/NetworkManager/dnsmasq.d")?;
        std::fs::write(NM_DNSMASQ_DROPIN, nm_dnsmasq_config(full_proxy, domains))
            .context("failed to write NetworkManager dnsmasq config")?;
        let _ = crate::command::run("nmcli", &["general", "reload"]);

        if full_proxy {
            info!("configured NetworkManager (dnsmasq) catch-all DNS (full proxy)");
        } else {
            info!(
                "configured NetworkManager (dnsmasq) for {} domain(s)",
                domains.len()
            );
        }
        Ok(())
    }

    async fn networkmanager_revert() -> Result<()> {
        let path = Path::new(NM_DNSMASQ_DROPIN);
        if path.exists() {
            std::fs::remove_file(path).context("failed to remove NetworkManager dnsmasq config")?;
            let _ = crate::command::run("nmcli", &["general", "reload"]);
        }
        Ok(())
    }
}

// ── Windows: NRPT registry policy ──────────────────────────────

#[cfg(target_os = "windows")]
mod windows {
    use crate::dns::MAGIC_DNS_IPV6;
    use anyhow::{Context, Result};
    use std::process::Command;
    use tracing::info;

    const NRPT_BASE: &str =
        r"HKLM\Software\Policies\Microsoft\Windows NT\DNSClient\DnsPolicyConfig";

    fn rule_key(index: usize) -> String {
        format!(r"{NRPT_BASE}\autachi-vpn-{index}")
    }

    /// Create one NRPT rule per trusted domain, or a single catch-all rule in
    /// full-proxy mode.
    pub fn apply(full_proxy: bool, domains: &[String]) -> Result<()> {
        remove()?;
        let nameserver = MAGIC_DNS_IPV6.to_string();
        if full_proxy {
            write_rule(&rule_key(0), "autachi-vpn", ".", &nameserver)?;
            info!("configured Windows NRPT catch-all rule (full proxy)");
        } else {
            for (index, domain) in domains.iter().enumerate() {
                let namespace = format!(".{domain}");
                write_rule(&rule_key(index), domain, &namespace, &nameserver)?;
            }
            info!("configured Windows NRPT for {} domain(s)", domains.len());
        }
        Ok(())
    }

    fn write_rule(key: &str, name: &str, namespace: &str, nameserver: &str) -> Result<()> {
        let entries = [
            ("Name", name),
            ("Namespace", namespace),
            ("NameServers", nameserver),
        ];
        for (value_name, data) in entries {
            crate::command::run(
                "reg",
                &[
                    "add", key, "/v", value_name, "/t", "REG_SZ", "/d", data, "/f",
                ],
            )
            .context("failed to write NRPT value (are you admin?)")?;
        }
        Ok(())
    }

    /// Remove all NRPT rules created by Autachi VPN.
    pub fn remove() -> Result<()> {
        let output = match Command::new("reg").args(["query", NRPT_BASE]).output() {
            Ok(output) if output.status.success() => output,
            _ => return Ok(()),
        };
        let text = String::from_utf8_lossy(&output.stdout);
        for line in text.lines().map(str::trim) {
            if !line.contains(r"\DnsPolicyConfig\autachi-vpn") {
                continue;
            }
            crate::command::run("reg", &["delete", line, "/f"])
                .context("failed to delete NRPT rule (are you admin?)")?;
        }
        info!("removed Windows NRPT rules");
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    #[cfg(target_os = "linux")]
    use super::*;
    #[cfg(target_os = "linux")]
    use std::net::Ipv4Addr;

    #[cfg(target_os = "linux")]
    #[test]
    fn parse_resolv_nameservers_extracts_ipv4() {
        let c = "# Generated by NetworkManager\nnameserver 127.0.0.53\nnameserver 192.168.1.1\n";
        let ips = linux::parse_resolv_nameservers(c);
        assert_eq!(
            ips,
            vec![
                "127.0.0.53".parse::<Ipv4Addr>().unwrap(),
                "192.168.1.1".parse::<Ipv4Addr>().unwrap()
            ]
        );
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn parse_resolv_nameservers_accepts_tabs_and_runs_of_spaces() {
        // A generator that emits a tab, or aligns its columns, must not read as
        // "this host has no DNS servers".
        let c = "nameserver\t127.0.0.53\nnameserver   8.8.8.8\n";
        let ips = linux::parse_resolv_nameservers(c);
        assert_eq!(
            ips,
            vec![
                "127.0.0.53".parse::<Ipv4Addr>().unwrap(),
                "8.8.8.8".parse::<Ipv4Addr>().unwrap()
            ]
        );
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn stub_resolv_conf_counts_as_reaching_resolved() {
        assert!(linux::resolv_conf_points_at_resolved(
            "nameserver 127.0.0.53\noptions edns0\n"
        ));
        assert!(linux::resolv_conf_points_at_resolved(
            "nameserver 127.0.0.54\n"
        ));
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn foreign_resolv_conf_does_not_count_as_reaching_resolved() {
        let c = "nameserver 108.61.10.10\nnameserver 9.9.9.9\n";
        assert!(!linux::resolv_conf_points_at_resolved(c));
        assert!(!linux::nsswitch_uses_resolve("hosts:          files dns\n"));
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn nsswitch_resolve_module_counts_as_reaching_resolved() {
        assert!(linux::nsswitch_uses_resolve(
            "passwd: files\nhosts: mymachines resolve [!UNAVAIL=return] files dns\n"
        ));
        // A commented-out line is not configuration.
        assert!(!linux::nsswitch_uses_resolve("# hosts: resolve files\n"));
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn nm_dnsmasq_config_forwards_only_configured_domains_by_default() {
        let out = linux::nm_dnsmasq_config(
            false,
            &["vpn.example.com".to_string(), "acme.vpn".to_string()],
        );
        assert!(out.contains("server=/vpn.example.com/[200::53]"));
        assert!(out.contains("server=/acme.vpn/[200::53]"));
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn nm_dnsmasq_config_full_proxy_forwards_everything() {
        let out = linux::nm_dnsmasq_config(true, &[]);
        assert_eq!(out, "server=[200::53]\n");
    }
}
