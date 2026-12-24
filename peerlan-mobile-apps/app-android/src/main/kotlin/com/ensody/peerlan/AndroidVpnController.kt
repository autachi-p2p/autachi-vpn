package com.ensody.peerlan

import android.content.Context
import android.content.Intent
import android.net.ConnectivityManager
import android.net.LinkProperties
import android.net.Network
import android.net.VpnService
import android.util.Log
import com.ensody.reactivestate.stateOnDemand
import kotlinx.coroutines.channels.awaitClose
import kotlinx.coroutines.flow.MutableSharedFlow
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.SharedFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asSharedFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.flow.callbackFlow

/**
 * Android [VpnController]: drives [VpnTunnelService] (consent, start, stop) and
 * publishes the tunnel state for the ViewModel.
 */
object AndroidVpnController : VpnController {
    private const val TAG = "VpnController"

    private val _isRunning = MutableStateFlow(false)
    override val isRunning: StateFlow<Boolean> = _isRunning.asStateFlow()

    // Android doesn't retry by itself; a failed start is final.
    override val isStarting: StateFlow<Boolean> = MutableStateFlow(false)

    private val _errors = MutableSharedFlow<String>(extraBufferCapacity = 16)
    override val errors: SharedFlow<String> = _errors.asSharedFlow()

    private val _endpointConfig = MutableStateFlow("")
    override val endpointConfig: StateFlow<String> = _endpointConfig.asStateFlow()
    private val _firewallConfig = MutableStateFlow("")
    override val firewallConfig: StateFlow<String> = _firewallConfig.asStateFlow()
    private val _routesConfig = MutableStateFlow("")
    override val routesConfig: StateFlow<String> = _routesConfig.asStateFlow()

    private var appContext: Context? = null

    /** Set by [MainActivity] so [start] can show the system consent dialog. */
    @Volatile
    var consentLauncher: ((Intent) -> Unit)? = null

    fun init(context: Context) {
        appContext = context.applicationContext
        _endpointConfig.value = VpnPrefs.endpointConfig(context)
        _firewallConfig.value = VpnPrefs.firewallConfig(context)
        _routesConfig.value = VpnPrefs.routesConfig(context)
    }

    override fun nodeId(): String {
        val context = appContext ?: return ""
        return runCatching { VpnRunnerHolder.get(context).nodeId() }.getOrDefault("")
    }

    override fun dnsEntries(): List<String> {
        val context = appContext ?: return emptyList()
        return runCatching { VpnRunnerHolder.get(context).dnsEntries() }
            .onFailure { reportError(it.message ?: it.toString()) }
            .getOrDefault(emptyList())
    }

    override suspend fun listNetworks(): List<NetworkInfo> {
        val context = appContext ?: return emptyList()
        return VpnRunnerHolder.get(context).listNetworks()
    }

    override suspend fun inspectInvite(invite: String): InviteInfo {
        val context = appContext ?: throw VpnNetworkException("app context unavailable")
        return VpnRunnerHolder.get(context).inspectInvite(invite)
    }

    override suspend fun importInvite(invite: String): NetworkInfo {
        val context = appContext ?: throw VpnNetworkException("app context unavailable")
        return VpnRunnerHolder.get(context).importInvite(invite)
    }

    override suspend fun refreshNetwork(root: String): NetworkRefreshResult {
        val context = appContext ?: throw VpnNetworkException("app context unavailable")
        return VpnRunnerHolder.get(context).refreshNetwork(root)
    }

    override suspend fun removeNetwork(root: String) {
        val context = appContext ?: throw VpnNetworkException("app context unavailable")
        VpnRunnerHolder.get(context).removeNetwork(root)
    }

    /**
     * The device's Private DNS (DoT) configuration.  While collected, a
     * `ConnectivityManager` callback observes link-property changes; on
     * `.value` access without collection the getter reads it synchronously.
     * Nothing runs when nobody is watching.
     */
    override val privateDns: StateFlow<PrivateDnsInfo> = callbackFlow {
        val context = appContext ?: run { close(); return@callbackFlow }
        val cm = context.getSystemService(ConnectivityManager::class.java)
            ?: run { trySend(PrivateDnsInfo(PrivateDnsMode.Off, null)); close(); return@callbackFlow }
        trySend(readPrivateDns(cm))
        val callback = object : ConnectivityManager.NetworkCallback() {
            override fun onLinkPropertiesChanged(network: Network, linkProperties: LinkProperties) {
                trySend(readPrivateDns(cm))
            }
        }
        cm.registerDefaultNetworkCallback(callback)
        awaitClose { cm.unregisterNetworkCallback(callback) }
    }.stateOnDemand { readPrivateDns(currentConnectivityManager()) }

    /**
     * Live connection stats, pushed by the core on every change while
     * collected (the listener is unregistered in `awaitClose`); on `.value`
     * access without collection the getter fetches a one-shot snapshot.
     */
    override val connectionStats: StateFlow<ConnectionStats> = callbackFlow {
        val context = appContext ?: run { close(); return@callbackFlow }
        val runner = VpnRunnerHolder.get(context)
        val listener = ConnectionStatsListener { stats -> trySend(stats) }
        runner.setConnectionStatsListener(listener)
        trySend(runner.connectionStats())
        awaitClose { runner.setConnectionStatsListener(null) }
    }.stateOnDemand { connectionStatsSnapshot() }

    private fun currentConnectivityManager(): ConnectivityManager? =
        appContext?.getSystemService(ConnectivityManager::class.java)

    private fun connectionStatsSnapshot(): ConnectionStats {
        val context = appContext ?: return ConnectionStats(0, 0)
        return VpnRunnerHolder.get(context).connectionStats()
    }

    private fun readPrivateDns(cm: ConnectivityManager?): PrivateDnsInfo {
        cm ?: return PrivateDnsInfo(PrivateDnsMode.Off, null)
        var hostname: String? = null
        var active = false
        for (network in cm.allNetworks) {
            val lp = cm.getLinkProperties(network) ?: continue
            lp.privateDnsServerName?.let { hostname = it }
            if (lp.isPrivateDnsActive) active = true
        }
        val mode = when {
            // A fixed server is configured: strict mode.
            hostname != null -> PrivateDnsMode.Strict

            active -> PrivateDnsMode.Opportunistic

            else -> PrivateDnsMode.Off
        }
        return PrivateDnsInfo(mode, hostname)
    }

    override suspend fun start() {
        val context = appContext ?: return
        val prepared = VpnService.prepare(context)
        if (prepared == null) {
            startVpn()
        } else {
            consentLauncher?.invoke(prepared)
                ?: Log.w(TAG, "no consent launcher registered; cannot show VPN consent")
        }
    }

    override suspend fun stop() {
        val context = appContext ?: return
        context.startService(
            Intent(context, VpnTunnelService::class.java).apply { action = VpnTunnelService.ACTION_STOP },
        )
    }

    override suspend fun saveConfig(
        endpointConfig: String,
        firewallConfig: String,
        routesConfig: String,
    ) {
        val context = appContext ?: return
        VpnPrefs.setConfig(context, endpointConfig, firewallConfig, routesConfig)
        _endpointConfig.value = endpointConfig
        _firewallConfig.value = firewallConfig
        _routesConfig.value = routesConfig
        if (_isRunning.value) {
            // Restart the tunnel so the new config takes effect. Both intents
            // run on the service's single-thread executor, so the teardown
            // completes before the new tunnel comes up.
            context.startService(
                Intent(context, VpnTunnelService::class.java).apply { action = VpnTunnelService.ACTION_STOP },
            )
            startVpn()
        }
    }

    /** Called by the consent result and by [start] when consent is not needed. */
    fun startVpn() {
        val context = appContext ?: return
        context.startForegroundService(Intent(context, VpnTunnelService::class.java))
    }

    /** Called by [VpnTunnelService] to publish tunnel state. */
    fun setRunning(running: Boolean) {
        _isRunning.value = running
    }

    /** Called by [VpnTunnelService] / [MainActivity] to report a one-time failure. */
    fun reportError(message: String) {
        Log.e(TAG, message)
        _errors.tryEmit(message)
    }
}
