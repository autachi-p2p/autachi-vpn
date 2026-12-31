package com.autachi.vpn

import android.content.Context
import com.ensody.reactivestate.dispatchers
import kotlinx.coroutines.runBlocking
import kotlinx.coroutines.withContext
import uniffi.autachi_vpn_mobile.Node
import uniffi.autachi_vpn_mobile.VpnException

/**
 * Android [VpnRunner] backed by the UniFFI-generated [Node] (JNA).
 *
 * The UniFFI calls block on the Rust tokio runtime, so [start] and [stop] hop
 * to the IO dispatcher first; the cheap getters run synchronously.
 */
class VpnRunnerImpl(configDir: String, storageKey: ByteArray) : VpnRunner {
    private val node: Node = Node(configDir, storageKey)

    override suspend fun start(tunFd: Int) {
        withContext(dispatchers.io) {
            try {
                node.start(tunFd)
            } catch (e: VpnException) {
                throw VpnStartException(e.message ?: e.toString())
            }
        }
    }

    override suspend fun stop() {
        withContext(dispatchers.io) { node.stop() }
    }

    override fun setDnsUpstreams(servers: List<String>) {
        node.setDnsUpstreams(servers)
    }

    override fun nodeId(): String = node.nodeId()

    override fun connectionStats(): ConnectionStats = node.connectionStats().toCommon()

    override fun setConnectionStatsListener(listener: ConnectionStatsListener?) {
        node.setConnectionStatsListener(
            listener?.let { l ->
                object : uniffi.autachi_vpn_mobile.ConnectionStatsListener {
                    override fun onStats(stats: uniffi.autachi_vpn_mobile.ConnectionStats) {
                        l.onStats(stats.toCommon())
                    }
                }
            },
        )
    }

    override fun networkChange() {
        // Blocks on the Rust tokio runtime (block_on inside the FFI); callers
        // must not invoke this on the main thread.
        node.networkChange()
    }

    override fun screenChanged(on: Boolean) {
        // Blocks on the Rust tokio runtime (block_on inside the FFI); callers
        // must not invoke this on the main thread.
        node.screenChanged(on)
    }

    override fun replaceTunFd(tunFd: Int) {
        // Blocks on the Rust tokio runtime (block_on inside the FFI); callers
        // must not invoke this on the main thread.
        node.replaceTunFd(tunFd)
    }

    override fun nodeIpv6(): String = node.nodeIpv6()

    override fun tunnelSettings(): TunnelSettings = node.tunnelSettings().let {
        TunnelSettings(
            mtu = it.mtu.toInt(),
            hasDnsUpstreams = it.hasDnsUpstreams,
            routedRanges = it.routedRanges.map { range -> range.toCommon() },
        )
    }

    override suspend fun settingsRequest(request: String): String =
        withContext(dispatchers.io) { node.settingsRequest(request) }

    override suspend fun listNetworks(): List<NetworkInfo> = withContext(dispatchers.io) {
        try {
            node.dnsList().map { it.toCommon() }
        } catch (e: VpnException) {
            throw e.toNetworkException()
        }
    }

    override suspend fun inspectProfile(profile: String): NetworkProfileInfo = withContext(dispatchers.io) {
        try {
            node.dnsInspectProfile(profile).let {
                NetworkProfileInfo(root = it.root, name = it.name, domain = it.domain, trusted = it.trusted)
            }
        } catch (e: VpnException) {
            throw e.toNetworkException()
        }
    }

    override suspend fun importProfile(profile: String): NetworkInfo = withContext(dispatchers.io) {
        try {
            node.dnsImportBundle(profile, null).toCommon()
        } catch (e: VpnException) {
            throw e.toNetworkException()
        }
    }

    override suspend fun exportProfile(root: String): String = withContext(dispatchers.io) {
        try {
            node.dnsExportProfile(root, null)
        } catch (e: VpnException) {
            throw e.toNetworkException()
        }
    }

    override suspend fun refreshNetwork(root: String): NetworkRefreshResult =
        withContext(dispatchers.io) {
            try {
                node.dnsRefresh(root).toCommon()
            } catch (e: VpnException) {
                throw e.toNetworkException()
            }
        }

    override suspend fun removeNetwork(root: String): Unit = withContext(dispatchers.io) {
        try {
            node.dnsRemove(root)
        } catch (e: VpnException) {
            throw e.toNetworkException()
        }
    }

    override val isRunning: Boolean get() = node.isRunning()
}

private fun uniffi.autachi_vpn_mobile.ConnectionStats.toCommon(): ConnectionStats =
    ConnectionStats(active = active.toInt(), dialing = dialing.toInt())

private fun uniffi.autachi_vpn_mobile.RoutedRange.toCommon(): RoutedRange =
    RoutedRange(address = address, prefixLength = prefixLength.toInt())

private fun uniffi.autachi_vpn_mobile.DnsZoneInfo.toCommon(): NetworkInfo =
    NetworkInfo(
        root = root,
        domain = domain,
        validNow = validNow,
        validUntil = validUntil,
        signingValidUntil = signingValidUntil,
        open = open,
        servers = servers,
        serverWithoutPorts = serverWithoutPorts,
    )

private fun uniffi.autachi_vpn_mobile.NetworkSyncResult.toCommon(): NetworkRefreshResult =
    NetworkRefreshResult(
        attempted = attempted.toInt(),
        succeeded = succeeded.toInt(),
        version = version,
        errors = errors,
    )

private fun VpnException.toNetworkException(): VpnNetworkException =
    VpnNetworkException(message ?: toString())

/**
 * Process-wide holder for the single [VpnRunner].  The VPN service and the
 * (future) UI talk to the same instance so start/stop stay coherent; the node
 * owns a tokio runtime, so we build exactly one per process.  Throws if the
 * saved data can't be decrypted.
 */
object VpnRunnerHolder {
    @Volatile
    private var runner: VpnRunner? = null

    fun get(context: Context): VpnRunner {
        val existing = runner
        if (existing != null) return existing
        return synchronized(this) {
            runner ?: create(context.applicationContext).also { runner = it }
        }
    }

    private fun create(context: Context): VpnRunner {
        val runner = VpnRunnerImpl(context.filesDir.path, StorageKey.loadOrCreate(context))
        VpnPrefs.plainDocuments(context)?.let { documents ->
            runBlocking { runner.importSettings(documents) }
            VpnPrefs.removePlainDocuments(context)
        }
        return runner
    }
}
