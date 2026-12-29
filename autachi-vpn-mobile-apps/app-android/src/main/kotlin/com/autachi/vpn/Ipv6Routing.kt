package com.autachi.vpn

import android.net.ConnectivityManager
import android.net.IpPrefix
import android.net.LinkProperties
import android.net.NetworkCapabilities
import java.net.InetAddress
import java.net.InetSocketAddress
import java.net.StandardProtocolFamily
import java.nio.channels.DatagramChannel

/**
 * The destination Android's `AI_ADDRCONFIG` probes to decide whether IPv6 is
 * available: Bionic opens a UDP socket and connects it to `2000::`, treating
 * the family as usable only when the route lookup succeeds.
 *
 * While the underlying network cannot reach it, the app adds a `2000::/128`
 * host route to the VPN.  It deliberately does not cover real global IPv6
 * destinations: they keep failing immediately with "no route" instead of being
 * blackholed in the tunnel, so apps fall back to IPv4 without a connection
 * timeout.
 */
internal const val IPV6_FALLBACK_ROUTE = "2000::"

/** Prefix length of the [IPV6_FALLBACK_ROUTE] host route. */
internal const val IPV6_FALLBACK_PREFIX_LENGTH = 128

internal val IPV6_ADDRCONFIG_PROBE: InetAddress = InetAddress.getByName(IPV6_FALLBACK_ROUTE)

/**
 * The link properties of the primary network under the VPN.
 *
 * [ConnectivityManager.activeNetwork] is the network the Autachi VPN process uses by
 * default.  The process is excluded from its own VPN, so this is the underlying
 * primary network (the one apps resolve and route through), not a secondary
 * interface that merely happens to have an IPv6 route.  Returns `null` while
 * the active network is the VPN itself or is still switching.
 */
internal fun ConnectivityManager.primaryLinkProperties(): LinkProperties? {
    val network = activeNetwork ?: return null
    if (getNetworkCapabilities(network)
            ?.hasTransport(NetworkCapabilities.TRANSPORT_VPN) == true
    ) {
        return null
    }
    return getLinkProperties(network)
}

/**
 * Whether the network under the VPN can currently route the `AI_ADDRCONFIG`
 * probe.
 *
 * This performs the same local route lookup as Bionic: a UDP `connect` never
 * sends a packet, it only asks the kernel for a route and source address.  The
 * Autachi VPN process is excluded from its own VPN, so the lookup uses the underlying
 * network and always reflects the current network rather than cached
 * `LinkProperties`.
 *
 * The OS route lookup may pick a secondary interface with IPv6 even when the
 * primary network is IPv4-only, so this alone is not enough to decide whether
 * apps will query AAAA; it is combined with
 * [primaryLinkProperties]'s routes.
 */
internal fun hasIpv6RouteToProbe(): Boolean = runCatching {
    DatagramChannel.open(StandardProtocolFamily.INET6).use { channel ->
        channel.connect(InetSocketAddress(IPV6_ADDRCONFIG_PROBE, 9))
        true
    }
}.getOrDefault(false)

/**
 * Whether [this] network has a route that can reach the `AI_ADDRCONFIG` probe
 * (and thus global IPv6).  Used by the change monitor to notice late IPv6
 * provisioning.
 */
internal fun LinkProperties.hasIpv6RouteToGlobalUnicast(): Boolean =
    routes.any { it.destination.contains(IPV6_ADDRCONFIG_PROBE) }

/**
 * Whether a configured router range already provides the route that makes
 * Android's IPv6 probe succeed.  Such ranges must stay installed regardless of
 * the underlying network's IPv6 state: they are the router feature, not our
 * temporary fallback.
 */
internal fun RoutedRange.coversIpv6Probe(): Boolean =
    runCatching {
        IpPrefix(InetAddress.getByName(address), prefixLength)
            .contains(IPV6_ADDRCONFIG_PROBE)
    }.getOrDefault(false)
