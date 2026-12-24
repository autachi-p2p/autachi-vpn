package com.ensody.peerlan

import kotlinx.coroutines.flow.SharedFlow
import kotlinx.coroutines.flow.StateFlow
import kotlin.concurrent.Volatile

/**
 * Whether the device's Private DNS (DoT) is off, opportunistic (Automatic) or
 * strict (a fixed server is configured).
 */
public enum class PrivateDnsMode {
    Off,
    Opportunistic,
    Strict,
}

/** The device's Private DNS (DoT) configuration. */
public data class PrivateDnsInfo(
    public val mode: PrivateDnsMode,
    /** The configured DoT server hostname, or null when unset. */
    public val hostname: String?,
)

/** Live connection stats: established connections and in-progress dials. */
public data class ConnectionStats(
    public val active: Int,
    public val dialing: Int,
)

/** Receives live connection stats changes pushed by the core. */
public fun interface ConnectionStatsListener {
    public fun onStats(stats: ConnectionStats)
}

/**
 * Platform VPN service for the PeerLAN core.
 *
 * The shared UI only knows this interface: how the tunnel comes up (Android:
 * VPN consent + [VpnTunnelService] + the TUN fd from `VpnService.Builder`) is
 * entirely a platform concern.  The implementation publishes the tunnel state
 * via [isRunning] and reports failures as events via [errors] (errors are
 * consumed, so they are not state).
 */
public interface VpnController {
    /** Whether the tunnel is currently up. */
    public val isRunning: StateFlow<Boolean>

    /**
     * Whether the system is bringing the tunnel up or will retry by itself
     * (iOS Connect On Demand).  [stop] ends that, too.
     */
    public val isStarting: StateFlow<Boolean>

    /** One-time failure events (e.g. VPN slot taken, consent denied). */
    public val errors: SharedFlow<String>

    /** The saved endpoint/discovery config (YAML), for display/editing. */
    public val endpointConfig: StateFlow<String>

    /** The saved firewall document (YAML), for display/editing. */
    public val firewallConfig: StateFlow<String>

    /** The saved routing document (YAML), for display/editing. */
    public val routesConfig: StateFlow<String>

    /** This node's stable z32 EndpointID. */
    public fun nodeId(): String

    /** The trusted root domains currently served by this node. */
    public fun dnsEntries(): List<String>

    /** All joined networks. */
    public suspend fun listNetworks(): List<NetworkInfo>

    /** Verify an invite without importing it and tell what it would join. */
    public suspend fun inspectInvite(invite: String): InviteInfo

    /** Import a one- or two-line invite and return the joined network. */
    public suspend fun importInvite(invite: String): NetworkInfo

    /**
     * Refresh a network from its seeds/servers.  Requires a running tunnel
     * because the sync connection uses the node's endpoint.
     */
    public suspend fun refreshNetwork(root: String): NetworkRefreshResult

    /** Remove a joined network. */
    public suspend fun removeNetwork(root: String)

    /**
     * The device's Private DNS (DoT) configuration.  A `stateOnDemand`
     * StateFlow: while collected it is updated by a platform callback
     * (Android `ConnectivityManager`), and accessing `.value` without
     * collection synchronously fetches the current value, so no callback is
     * ever registered when nobody is watching.
     */
    public val privateDns: StateFlow<PrivateDnsInfo>

    /**
     * Live connection stats (established + in-progress dials), pushed by the
     * core on every change.  A `stateOnDemand` StateFlow: the core listener is
     * registered only while collected, and accessing `.value` without
     * collection synchronously fetches a snapshot, so no listener is ever
     * registered when nobody is watching.
     */
    public val connectionStats: StateFlow<ConnectionStats>

    /** Bring the tunnel up (may show the system VPN consent dialog). */
    public suspend fun start()

    /** Tear the tunnel down. */
    public suspend fun stop()

    /** Persist the three documents; restarts the tunnel when it is running or starting. */
    public suspend fun saveConfig(
        endpointConfig: String,
        firewallConfig: String,
        routesConfig: String,
    )
}

/**
 * Process-wide holder for the platform [VpnController].  The app module
 * registers its implementation at startup; the shared UI resolves it here.
 */
public object VpnControllerProvider {
    @Volatile
    private var service: VpnController? = null

    public fun register(service: VpnController) {
        this.service = service
    }

    // Named `obtain` (not `get`) because Swift export maps the object's
    // singleton accessor to `<name>_get` in C, which would collide with a
    // method of the same name.
    public fun obtain(): VpnController =
        checkNotNull(service) { "VpnController not registered" }
}
