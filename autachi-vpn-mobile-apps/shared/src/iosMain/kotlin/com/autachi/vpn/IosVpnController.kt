package com.autachi.vpn

import com.autachi.vpn.resources.Res
import com.autachi.vpn.resources.start_to_refresh
import com.autachi.vpn.resources.vpn_failed
import com.autachi.vpn.resources.vpn_no_answer
import com.autachi.vpn.resources.vpn_not_saved
import com.ensody.reactivestate.stateOnDemand
import kotlin.coroutines.resume
import kotlin.coroutines.resumeWithException
import kotlinx.cinterop.ByteVar
import kotlinx.cinterop.CPointer
import kotlinx.cinterop.ObjCObjectVar
import kotlinx.cinterop.alloc
import kotlinx.cinterop.memScoped
import kotlinx.cinterop.ptr
import kotlinx.cinterop.value
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.TimeoutCancellationException
import kotlinx.coroutines.delay
import kotlinx.coroutines.flow.MutableSharedFlow
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.SharedFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asSharedFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.flow.flow
import kotlinx.coroutines.launch
import kotlinx.coroutines.suspendCancellableCoroutine
import kotlinx.coroutines.withContext
import kotlinx.coroutines.withTimeout
import org.jetbrains.compose.resources.getString
import platform.Foundation.NSData
import platform.Foundation.NSError
import platform.Foundation.NSFileManager
import platform.Foundation.NSNotificationCenter
import platform.Foundation.NSOperationQueue
import platform.NetworkExtension.NEOnDemandRuleConnect
import platform.NetworkExtension.NETunnelProviderManager
import platform.NetworkExtension.NETunnelProviderProtocol
import platform.NetworkExtension.NETunnelProviderSession
import platform.NetworkExtension.NEVPNConfigurationChangeNotification
import platform.NetworkExtension.NEVPNStatusConnected
import platform.NetworkExtension.NEVPNStatusConnecting
import platform.NetworkExtension.NEVPNStatusDidChangeNotification
import platform.NetworkExtension.NEVPNStatusReasserting

/**
 * The App Group shared by the app and the `PacketTunnelProvider` extension, so
 * both see the same node identity, config and tunnel state.  Must match the
 * entitlements in `app-ios`.
 */
internal const val APP_GROUP = "group.com.autachi.vpn"

/** The extension's bundle id (the app's bundle id + `.PacketTunnel`). */
private const val PROVIDER_BUNDLE_ID = "com.autachi.vpn.PacketTunnel"

/** `NEPacketTunnelProvider` requires a server address; Autachi VPN does not use it. */
private const val SERVER_ADDRESS = "Autachi VPN"

/**
 * How long the app waits for a provider-message response.  Imports may sync
 * every seed (up to 10s each), so this is deliberately generous.
 */
private const val IMPORT_TIMEOUT_MILLIS = 120_000L

/** How often the overview asks the extension for the connection stats. */
private const val STATS_INTERVAL_MILLIS = 2_000L

/** The dir in the App Group's container where the node identity + peers cache live. */
internal fun vpnConfigDir(appGroup: String): String? =
    NSFileManager.defaultManager
        .containerURLForSecurityApplicationGroupIdentifier(appGroup)
        ?.path
        ?.let { "$it/vpn" }

/**
 * iOS [VpnController]: drives the system VPN through `NETunnelProviderManager`
 * and publishes the tunnel state for the ViewModel.
 *
 * Unlike Android, the tunnel does not run in this process: the system runs
 * the `PacketTunnelProvider` extension, which owns the TUN fd and drives the
 * Rust core via the UniFFI Swift bindings.  This object only loads/saves the
 * VPN configuration, starts/stops the tunnel and mirrors its status via the
 * `NEVPNStatusDidChange` notification.  The node identity and DNS entries are
 * read from the Rust core through the `vpnBridge` cinterop (the app links
 * `libautachi_vpn_mobile` for those two lookups only).
 */
internal object IosVpnController : VpnController {
    private val scope = CoroutineScope(SupervisorJob() + Dispatchers.Main)

    private val _isRunning = MutableStateFlow(false)
    override val isRunning: StateFlow<Boolean> = _isRunning.asStateFlow()
    private val _isStarting = MutableStateFlow(false)
    override val isStarting: StateFlow<Boolean> = _isStarting.asStateFlow()

    private val _errors = MutableSharedFlow<String>(extraBufferCapacity = 16)
    override val errors: SharedFlow<String> = _errors.asSharedFlow()

    /** The VPN manager we last touched. */
    private var currentManager: NETunnelProviderManager? = null

    private fun configDir(): String? = vpnConfigDir(APP_GROUP)

    init {
        // Mirror the system VPN state: the tunnel may have been started by a
        // previous app session, and status changes arrive via this
        // notification whenever the app is running.
        NSNotificationCenter.defaultCenter.addObserverForName(
            name = NEVPNStatusDidChangeNotification,
            `object` = null,
            queue = NSOperationQueue.mainQueue,
        ) { _ ->
            scope.launch { refreshStatus() }
        }
        // Connect On Demand can also be switched in the iOS Settings.
        NSNotificationCenter.defaultCenter.addObserverForName(
            name = NEVPNConfigurationChangeNotification,
            `object` = null,
            queue = NSOperationQueue.mainQueue,
        ) { _ ->
            scope.launch {
                currentManager = loadAllManagers().firstOrNull()
                refreshStatus()
            }
        }
        scope.launch { refreshStatus() }
    }

    /** Reads the tunnel state from the loaded manager into [isRunning] and [isStarting]. */
    private suspend fun refreshStatus() {
        val manager = currentManager ?: loadAllManagers().firstOrNull()
        currentManager = manager
        val status = (manager?.connection as? NETunnelProviderSession)?.status
        val running = status == NEVPNStatusConnected
        // Between two attempts of Connect On Demand the status is disconnected.
        val retrying = manager != null && manager.enabled && manager.onDemandEnabled
        _isRunning.value = running
        _isStarting.value = !running &&
            (retrying || status == NEVPNStatusConnecting || status == NEVPNStatusReasserting)
    }

    override fun nodeId(): String {
        val dir = configDir() ?: return ""
        return withOptionalBridgeString(vpnBridge.vpn_bridge_node_id(dir)) { it } ?: ""
    }

    override suspend fun listNetworks(): List<NetworkInfo> {
        val response = if (isTunnelConnected()) {
            providerRequest(networkRequest("list"))
        } else {
            bridgeRequest { dir -> vpnBridge.vpn_bridge_dns_list(dir) }
        }
        return response.networkList()
    }

    // Only reads the trusted networks, so the bridge works while the tunnel runs.
    override suspend fun inspectProfile(profile: String): NetworkProfileInfo =
        bridgeRequest { dir -> vpnBridge.vpn_bridge_dns_inspect_profile(dir, profile) }
            .profileInfo()

    // Only reads, too.
    override suspend fun exportProfile(root: String): String =
        bridgeRequest { dir -> vpnBridge.vpn_bridge_dns_export_profile(dir, root) }
            .exportedProfile()

    override suspend fun importProfile(profile: String): NetworkInfo {
        val response = if (isTunnelConnected()) {
            providerRequest(networkRequest("import", profile = profile))
        } else {
            bridgeRequest { dir -> vpnBridge.vpn_bridge_dns_import(dir, profile) }
        }
        return response.network()
    }

    override suspend fun refreshNetwork(root: String): NetworkRefreshResult {
        if (!isTunnelConnected()) {
            throw VpnNetworkException(getString(Res.string.start_to_refresh))
        }
        val response = providerRequest(networkRequest("refresh", root = root))
        return response.networkSync()
    }

    override suspend fun removeNetwork(root: String) {
        if (isTunnelConnected()) {
            providerRequest(networkRequest("remove", root = root))
        } else {
            bridgeRequest { dir -> vpnBridge.vpn_bridge_dns_remove(dir, root) }
        }
    }

    /** Whether the extension's node can currently serve a network request. */
    private fun isTunnelConnected(): Boolean =
        (currentManager?.connection as? NETunnelProviderSession)?.status == NEVPNStatusConnected

    /**
     * Sends one JSON request to the running extension and parses its JSON
     * response.  The extension owns the live node, so management operations
     * must go through it while the tunnel is up.
     */
    private suspend fun providerRequest(request: String): NetworkResponse {
        val noAnswer = getString(Res.string.vpn_no_answer)
        val session = currentManager?.connection as? NETunnelProviderSession
            ?: throw VpnNetworkException(noAnswer)
        val response = withTimeout(IMPORT_TIMEOUT_MILLIS) {
            suspendCancellableCoroutine<NSData?> { cont ->
                try {
                    val sent = session.sendProviderMessage(
                        messageData = request.toNSData(),
                        returnError = null,
                        responseHandler = { data -> if (cont.isActive) cont.resume(data) },
                    )
                    if (!sent && cont.isActive) {
                        cont.resumeWithException(
                            VpnNetworkException(noAnswer),
                        )
                    }
                } catch (t: Throwable) {
                    if (cont.isActive) cont.resumeWithException(t)
                }
            }
        } ?: throw VpnNetworkException(noAnswer)
        return parseNetworkResponse(response.toUtf8String())
    }

    /** Runs a bridge call on a background thread and parses its JSON response. */
    private suspend fun bridgeRequest(call: (String) -> CPointer<ByteVar>?): NetworkResponse {
        val dir = configDir() ?: throw VpnNetworkException("App Group container unavailable")
        val text = withContext(Dispatchers.Default) {
            withBridgeString(call(dir)) { it }
        }
        return parseNetworkResponse(text)
    }

    // Private DNS is an Android concept; iOS always reports off.
    override val privateDns: StateFlow<PrivateDnsInfo> =
        MutableStateFlow(PrivateDnsInfo(PrivateDnsMode.Off, null))

    // The core runs in the tunnel extension, which can't push changes to the app.
    override val connectionStats: StateFlow<ConnectionStats> = flow {
        while (true) {
            emit(readConnectionStats())
            delay(STATS_INTERVAL_MILLIS)
        }
    }.stateOnDemand { ConnectionStats(active = 0, dialing = 0) }

    private suspend fun readConnectionStats(): ConnectionStats {
        val stats = try {
            if (isTunnelConnected()) providerRequest(networkRequest("stats")).stats else null
        } catch (e: TimeoutCancellationException) {
            null
        } catch (e: VpnNetworkException) {
            // The tunnel just stopped.
            null
        }
        return stats ?: ConnectionStats(active = 0, dialing = 0)
    }

    override suspend fun start() = withContext(Dispatchers.Main) {
        try {
            // Loaded again for the same reason as in [stop].
            val manager = loadAllManagers().firstOrNull() ?: NETunnelProviderManager()
            currentManager = manager
            manager.protocolConfiguration = newProtocol()
            manager.localizedDescription = "Autachi VPN"
            manager.enabled = true
            // iOS apps can't start at boot. With this rule, iOS itself brings
            // the tunnel up after a reboot or an unexpected stop.
            manager.onDemandRules = listOf(NEOnDemandRuleConnect())
            manager.onDemandEnabled = true
            if (!saveManager(manager)) {
                // E.g. the user didn't allow it. Drop the unsaved changes.
                currentManager = null
                refreshStatus()
                return@withContext
            }
            // A new configuration can't be started before it's loaded again.
            loadManager(manager)
            currentManager = manager
            startTunnel(manager)
        } catch (t: Throwable) {
            reportError(t.message ?: t.toString())
        }
    }

    override suspend fun stop() = withContext(Dispatchers.Main) {
        // Loaded again because the user may have changed it in the iOS Settings,
        // and iOS refuses to save an outdated configuration.
        val manager = loadAllManagers().firstOrNull() ?: return@withContext
        currentManager = manager
        // Otherwise iOS would reconnect right away.
        manager.onDemandEnabled = false
        saveManager(manager)
        (manager.connection as? NETunnelProviderSession)?.stopVPNTunnel()
    }

    override suspend fun settingsRequest(request: String): String {
        val dir = configDir() ?: throw VpnNetworkException("App Group container unavailable")
        return withContext(Dispatchers.Default) {
            withBridgeString(vpnBridge.vpn_bridge_settings_request(dir, request)) { it }
        }
    }

    override suspend fun restart() = withContext(Dispatchers.Main) {
        if (_isRunning.value || _isStarting.value) {
            // Restart the tunnel so the new config takes effect; the
            // extension loads it on each start.
            stop()
            start()
        }
    }

    /** A fresh tunnel protocol. The extension loads the settings from the core's files. */
    private fun newProtocol() = NETunnelProviderProtocol().apply {
        providerBundleIdentifier = PROVIDER_BUNDLE_ID
        serverAddress = SERVER_ADDRESS
        disconnectOnSleep = false
    }

    private suspend fun loadAllManagers(): List<NETunnelProviderManager> =
        suspendCancellableCoroutine { cont ->
            NETunnelProviderManager.loadAllFromPreferencesWithCompletionHandler { managers, _ ->
                cont.resume(managers?.filterIsInstance<NETunnelProviderManager>() ?: emptyList())
            }
        }

    private suspend fun loadManager(manager: NETunnelProviderManager) {
        val error = suspendCancellableCoroutine { cont ->
            manager.loadFromPreferencesWithCompletionHandler { cont.resume(it) }
        }
        if (error != null) {
            throw VpnStartException(startFailure(error))
        }
    }

    /** Returns whether saving succeeded; failures are already reported. */
    private suspend fun saveManager(manager: NETunnelProviderManager): Boolean {
        val error = suspendCancellableCoroutine { cont ->
            manager.saveToPreferencesWithCompletionHandler { cont.resume(it) }
        }
        if (error != null) {
            reportError(getString(Res.string.vpn_not_saved, error.localizedDescription))
        }
        return error == null
    }

    private suspend fun startTunnel(manager: NETunnelProviderManager) {
        val session = manager.connection as? NETunnelProviderSession
        if (session == null) {
            reportError(getString(Res.string.vpn_failed))
            return
        }
        // The synchronous variant only validates the request; the tunnel comes
        // up asynchronously and its state arrives via the status notification.
        val failure = memScoped {
            val error = alloc<ObjCObjectVar<NSError?>>()
            if (session.startVPNTunnelWithOptions(null, andReturnError = error.ptr)) {
                return
            }
            error.value
        }
        reportError(startFailure(failure))
    }

    private suspend fun startFailure(error: NSError?): String =
        listOfNotNull(getString(Res.string.vpn_failed), error?.localizedDescription)
            .joinToString(": ")

    private fun reportError(message: String) {
        _errors.tryEmit(message)
    }
}
