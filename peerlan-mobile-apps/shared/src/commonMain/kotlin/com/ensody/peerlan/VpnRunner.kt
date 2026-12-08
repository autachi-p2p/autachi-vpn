package com.ensody.peerlan

/**
 * Thrown when starting the PeerLAN core fails (invalid config, TUN fd problem,
 * endpoint bind failure, ...).
 */
public class VpnStartException(message: String) : Exception(message)

/**
 * An IPv6 range the VPN must route into the tunnel (an accepted router range).
 * The platform VPN API turns each entry into a route
 * (`VpnService.Builder.addRoute` / `NEIPv6Route`).
 */
public data class RoutedRange(
    /** The prefix as a plain IPv6 string (e.g. `"2001:db8::"`). */
    public val address: String,
    /** The prefix length (e.g. 32). */
    public val prefixLength: Int,
)

/**
 * Controls the platform's PeerLAN core (Rust).
 *
 * A single runner exists per process (it owns the tokio runtime behind the
 * FFI).  The config is handed to [start] as a plain YAML string, so the UI
 * layer is free to model and serialize whatever config representation it wants
 * on top; nothing about the config format leaks into the Kotlin API.
 *
 * The platform binding (Android: UniFFI over JNA; iOS: the PacketTunnelProvider
 * extension via the UniFFI Swift bindings) lives in the app module; this
 * interface is the contract the shared UI code uses.
 */
public interface VpnRunner {
    /**
     * Build the node around the given TUN fd and run it in the background.
     *
     * @param endpointConfigYaml discovery, relays, DNS upstreams, MTU and port settings.
     * @param firewallYaml the firewall document.
     * @param routesYaml the routing document.
     * @param tunFd the OS-created tunnel descriptor, detached and owned by the
     *   core from here on.
     * @throws VpnStartException when a document is invalid or startup fails.
     */
    public suspend fun start(
        endpointConfigYaml: String,
        firewallYaml: String,
        routesYaml: String,
        tunFd: Int,
    )

    /**
     * Stop the node: the tunnel fd is closed and relay sessions are shut
     * down.  No-op when not running.
     */
    public suspend fun stop()

    /**
     * Point the in-tunnel resolver at upstream DNS servers so queries outside trusted roots
     * queries are forwarded instead of refused.  The Android app passes a
     * loopback `DnsResolver.rawQuery` proxy so the device's Private DNS
     * (DoT/DoH) is honored.  May be called before, during and after [start].
     */
    public fun setDnsUpstreams(servers: List<String>)

    /** This node's stable z32 EndpointID. */
    public fun nodeId(): String

    /**
     * Snapshot of live connection stats (established connections and
     * in-progress dials).  Zeros when the node is not running.
     */
    public fun connectionStats(): ConnectionStats

    /**
     * Register (or clear) the live connection stats listener.  The core
     * pushes an update on every stats change while a listener is set, so the
     * app doesn't need to poll.  Pass null to unregister.
     */
    public fun setConnectionStatsListener(listener: ConnectionStatsListener?)

    /**
     * Notify the core that the underlying network may have changed (e.g. a
     * WiFi↔cellular switch).  Mobile OSes cannot detect this in native code,
     * so the platform connectivity monitor calls this; iroh invalidates stale
     * paths and re-collects local addresses.  No-op when not running; cheap
     * and safe when nothing actually changed.
     */
    public fun networkChange()

    /**
     * Notify the core that the device may have woken up (e.g. the screen
     * turned on).  Recovers — closing zombie connections and re-establishing
     * relay sessions — only when a sleep was actually detected (a wall-clock
     * gap of more than 10s since the last trigger), so harmless events
     * (notification glances) don't churn sessions.  No-op when not running.
     */
    public fun wakeupCheck()

    /**
     * Replace the running node's TUN descriptor after the platform VPN
     * interface was re-established (Android seamless handover, e.g. when the
     * IPv6 fallback route is added or removed).  The core takes ownership of
     * [tunFd], which is closed even when no node is running.
     */
    public fun replaceTunFd(tunFd: Int)

    /** This node's derived `0200::/8` IPv6 address (the VPN must bind it). */
    public fun nodeIpv6(): String

    /** The MTU the VPN interface must use for [endpointConfigYaml]. */
    public fun tunMtu(endpointConfigYaml: String): Int

    /**
     * The accepted router ranges from `routesYaml` — the routes the VPN must
     * add so the kernel hands packets for those ranges to peerlan.  Throws
     * [VpnStartException] when the document is invalid.
     */
    public fun routedRanges(routesYaml: String): List<RoutedRange>

    /** The trusted root domains currently served by this node. */
    public fun dnsEntries(): List<String>

    /** All joined networks. */
    public suspend fun listNetworks(): List<NetworkInfo>

    /** Import a one- or two-line invite and return the joined network. */
    public suspend fun importInvite(invite: String): NetworkInfo

    /** Join a network through a trusted node (the tunnel must be running). */
    public suspend fun joinNetwork(selector: String, via: String): NetworkInfo

    /** Refresh a network from its seeds/servers (the tunnel must be running). */
    public suspend fun refreshNetwork(root: String): NetworkRefreshResult

    /** Remove a joined network. */
    public suspend fun removeNetwork(root: String)

    /** Whether the node task is currently running. */
    public val isRunning: Boolean
}
