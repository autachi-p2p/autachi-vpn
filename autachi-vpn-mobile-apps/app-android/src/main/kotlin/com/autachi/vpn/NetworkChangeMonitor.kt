package com.autachi.vpn

import android.content.Context
import android.net.ConnectivityManager
import android.net.LinkProperties
import android.net.Network
import android.net.NetworkCapabilities
import android.net.NetworkRequest
import android.util.Log
import java.util.concurrent.atomic.AtomicBoolean

/**
 * Detects default-network changes (WiFi ↔ cellular, ...) by comparing the
 * network's *real state*: the default-route interface, the IPv4/IPv6 addresses
 * assigned on the non-Autachi VPN networks and whether those networks can route
 * global IPv6.
 *
 * Callback-driven only (no periodic poll): the callbacks sample the
 * [LinkProperties] of the active and all non-VPN networks and report a change
 * only when the default route, the assigned addresses, the IPv6 reachability
 * or the set of underlying networks actually differs from the last sample.
 * That comparison is idempotent, so a burst of callbacks for one switch yields
 * exactly one report.
 *
 * The extra non-VPN callback is important while the VPN is up: the default
 * callback can keep reporting the VPN even though this process is excluded
 * from it, so it may never see the underlying network switch on its own.
 */
class NetworkChangeMonitor(
    context: Context,
    private val onNetworkChange: () -> Unit,
) {
    private val cm = context.applicationContext
        .getSystemService(Context.CONNECTIVITY_SERVICE) as ConnectivityManager
    private val registered = AtomicBoolean(false)

    private val lock = Any()

    /** The last seen network state; `null` until the first sample. */
    private var lastState: NetworkState? = null

    /** Latest link properties of every non-VPN network. */
    private val underlying = LinkedHashMap<Network, LinkProperties>()

    private val defaultCallback = object : ConnectivityManager.NetworkCallback() {
        override fun onAvailable(network: Network) = checkForChange()
        override fun onLost(network: Network) {
            forget(network)
            checkForChange()
        }

        override fun onLinkPropertiesChanged(
            network: Network,
            linkProperties: LinkProperties,
        ) = checkForChange()
    }

    // Matches only non-VPN networks, so it still sees the underlying network
    // when the default callback is pinned to the VPN.
    private val underlyingCallback = object : ConnectivityManager.NetworkCallback() {
        override fun onAvailable(network: Network) = checkForChange()

        override fun onLost(network: Network) {
            forget(network)
            checkForChange()
        }

        override fun onLinkPropertiesChanged(
            network: Network,
            linkProperties: LinkProperties,
        ) {
            remember(network, linkProperties)
            checkForChange()
        }
    }

    fun start() {
        if (registered.compareAndSet(false, true)) {
            cm.registerDefaultNetworkCallback(defaultCallback)
            cm.registerNetworkCallback(UNDERLYING_REQUEST, underlyingCallback)
            checkForChange() // capture the initial state without reporting
            Log.i(TAG, "watching default network changes")
        }
    }

    fun stop() {
        if (registered.compareAndSet(true, false)) {
            cm.unregisterNetworkCallback(defaultCallback)
            cm.unregisterNetworkCallback(underlyingCallback)
            synchronized(lock) { underlying.clear() }
            Log.i(TAG, "stopped watching default network changes")
        }
    }

    private fun remember(network: Network, linkProperties: LinkProperties) {
        synchronized(lock) { underlying[network] = linkProperties }
    }

    private fun forget(network: Network) {
        synchronized(lock) { underlying.remove(network) }
    }

    private fun checkForChange() {
        val state = currentNetworkState() ?: return
        val changed = synchronized(lock) {
            val changed = lastState != null && state != lastState
            lastState = state
            changed
        }
        if (changed) {
            Log.i(TAG, "network changed: $state")
            onNetworkChange()
        }
    }

    private fun currentNetworkState(): NetworkState? {
        val active = cm.activeNetwork
        val activeLinkProperties = active
            ?.takeIf { !cm.isVpnNetwork(it) }
            ?.let { cm.getLinkProperties(it) }

        val mapped = synchronized(lock) {
            underlying.entries.map { it.key to it.value }
        }
        val all = buildList {
            if (active != null && activeLinkProperties != null) {
                add(active.toString() to activeLinkProperties)
            }
            // The active network is already covered above; adding its mapped
            // duplicate would make the initial state change once the
            // non-VPN callback delivers its first link properties.
            addAll(
                mapped
                    .filter { (network, _) -> network != active }
                    .map { (network, linkProperties) -> network.toString() to linkProperties },
            )
        }
        if (all.isEmpty()) return null

        // The active network is authoritative; with a VPN as the default
        // network the first underlying network is the best available sample.
        val chosen = all.first().second
        return NetworkState(
            defaultRouteInterface = chosen.routes.firstOrNull { it.isDefaultRoute }?.`interface`,
            addresses = all
                .flatMap { (_, lp) -> lp.linkAddresses.mapNotNull { it.address.hostAddress } }
                .toSet(),
            hasGlobalIpv6Route = chosen.hasIpv6RouteToGlobalUnicast(),
            networks = all.map { it.first }.sorted(),
        )
    }

    companion object {
        private const val TAG = "VpnNetChange"

        private val UNDERLYING_REQUEST: NetworkRequest =
            NetworkRequest.Builder()
                .addCapability(NetworkCapabilities.NET_CAPABILITY_NOT_VPN)
                .build()
    }
}

private fun ConnectivityManager.isVpnNetwork(network: Network): Boolean =
    getNetworkCapabilities(network)
        ?.hasTransport(NetworkCapabilities.TRANSPORT_VPN) == true

/** The default-route interface, the IPv4/IPv6 addresses, global-IPv6
 * reachability and network set of the active/underlying networks — the signals
 * that change when the network actually switches or finishes IPv6
 * provisioning. */
private data class NetworkState(
    val defaultRouteInterface: String?,
    val addresses: Set<String>,
    val hasGlobalIpv6Route: Boolean,
    val networks: List<String>,
) {
    override fun toString(): String =
        "$defaultRouteInterface $addresses globalIpv6=$hasGlobalIpv6Route networks=$networks"
}
