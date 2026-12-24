package com.ensody.peerlan

import kotlinx.cinterop.ByteVar
import kotlinx.cinterop.CPointer
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.flow.MutableSharedFlow
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.SharedFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asSharedFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.launch
import kotlinx.coroutines.suspendCancellableCoroutine
import kotlinx.coroutines.withContext
import kotlinx.coroutines.withTimeout
import platform.Foundation.NSData
import platform.Foundation.NSFileManager
import platform.Foundation.NSNotificationCenter
import platform.Foundation.NSOperationQueue
import platform.Foundation.NSUserDefaults
import platform.NetworkExtension.NEOnDemandRuleConnect
import platform.NetworkExtension.NETunnelProviderManager
import platform.NetworkExtension.NETunnelProviderProtocol
import platform.NetworkExtension.NETunnelProviderSession
import platform.NetworkExtension.NEVPNConfigurationChangeNotification
import platform.NetworkExtension.NEVPNConnection
import platform.NetworkExtension.NEVPNStatusConnected
import platform.NetworkExtension.NEVPNStatusConnecting
import platform.NetworkExtension.NEVPNStatusDidChangeNotification
import platform.NetworkExtension.NEVPNStatusReasserting
import kotlin.coroutines.resume
import kotlin.coroutines.resumeWithException

/**
 * The App Group shared by the app and the `PacketTunnelProvider` extension, so
 * both see the same node identity, config and tunnel state.  Must match the
 * entitlements in `app-ios`.
 */
private const val APP_GROUP = "group.com.ensody.peerlan"

/** The extension's bundle id (the app's bundle id + `.PacketTunnel`). */
private const val PROVIDER_BUNDLE_ID = "com.ensody.peerlan.PacketTunnel"

/** `NEPacketTunnelProvider` requires a server address; peerlan does not use it. */
private const val SERVER_ADDRESS = "peerlan"

/**
 * How long the app waits for a provider-message response.  Imports may sync
 * every seed (up to 10s each), so this is deliberately generous.
 */
private const val IMPORT_TIMEOUT_MILLIS = 120_000L

private object VpnPrefs {
    private const val KEY_ENDPOINT_CONFIG = "endpoint_config_yaml"
    private const val KEY_FIREWALL_CONFIG = "firewall_yaml"
    private const val KEY_ROUTES_CONFIG = "routes_yaml"

    private val defaults: NSUserDefaults = NSUserDefaults(suiteName = APP_GROUP)

    // The initial editors are empty; the core's defaults apply.
    const val DEFAULT_CONFIG = ""

    fun endpointConfig(): String =
        defaults.stringForKey(KEY_ENDPOINT_CONFIG) ?: DEFAULT_CONFIG

    fun firewallConfig(): String =
        defaults.stringForKey(KEY_FIREWALL_CONFIG) ?: DEFAULT_CONFIG

    fun routesConfig(): String =
        defaults.stringForKey(KEY_ROUTES_CONFIG) ?: DEFAULT_CONFIG

    fun setConfig(endpointConfig: String, firewallConfig: String, routesConfig: String) {
        defaults.setObject(endpointConfig, forKey = KEY_ENDPOINT_CONFIG)
        defaults.setObject(firewallConfig, forKey = KEY_FIREWALL_CONFIG)
        defaults.setObject(routesConfig, forKey = KEY_ROUTES_CONFIG)
    }
}

/**
 * iOS [VpnController]: drives the system VPN through `NETunnelProviderManager`
 * and publishes the tunnel state for the ViewModel.
 *
 * Unlike Android, the tunnel does not run in this process: the system runs
 * the `PacketTunnelProvider` extension, which owns the TUN fd and drives the
 * Rust core via the UniFFI Swift bindings.  This object only loads/saves the
 * VPN configuration, starts/stops the tunnel and mirrors its status via the
 * `NEVPNStatusDidChange` notification.  The node identity and DNS entries are
 * read from the Rust core through the `peerlanBridge` cinterop (the app links
 * `libpeerlan_mobile` for those two lookups only).
 */
internal object IosVpnController : VpnController {
    private val scope = CoroutineScope(SupervisorJob() + Dispatchers.Main)

    private val _isRunning = MutableStateFlow(false)
    override val isRunning: StateFlow<Boolean> = _isRunning.asStateFlow()
    private val _isStarting = MutableStateFlow(false)
    override val isStarting: StateFlow<Boolean> = _isStarting.asStateFlow()

    private val _errors = MutableSharedFlow<String>(extraBufferCapacity = 16)
    override val errors: SharedFlow<String> = _errors.asSharedFlow()

    private val _endpointConfig = MutableStateFlow("")
    override val endpointConfig: StateFlow<String> = _endpointConfig.asStateFlow()
    private val _firewallConfig = MutableStateFlow("")
    override val firewallConfig: StateFlow<String> = _firewallConfig.asStateFlow()
    private val _routesConfig = MutableStateFlow("")
    override val routesConfig: StateFlow<String> = _routesConfig.asStateFlow()

    /** The VPN manager we last touched; used to filter status notifications. */
    private var currentManager: NETunnelProviderManager? = null

    /** The app group container dir where the node identity + peers cache live. */
    private fun configDir(): String? =
        NSFileManager.defaultManager
            .containerURLForSecurityApplicationGroupIdentifier(APP_GROUP)
            ?.path
            ?.let { "$it/vpn" }

    init {
        _endpointConfig.value = VpnPrefs.endpointConfig()
        _firewallConfig.value = VpnPrefs.firewallConfig()
        _routesConfig.value = VpnPrefs.routesConfig()
        // Mirror the system VPN state: the tunnel may have been started by a
        // previous app session, and status changes arrive via this
        // notification whenever the app is running.
        NSNotificationCenter.defaultCenter.addObserverForName(
            name = NEVPNStatusDidChangeNotification,
            `object` = null,
            queue = NSOperationQueue.mainQueue,
        ) { note ->
            val connection = note?.`object` as? NEVPNConnection
            if (connection == null || connection == currentManager?.connection) {
                scope.launch { refreshStatus() }
            }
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
        return withOptionalBridgeString(peerlanBridge.vpn_bridge_node_id(dir)) { it } ?: ""
    }

    override fun dnsEntries(): List<String> {
        val dir = configDir() ?: return emptyList()
        return withOptionalBridgeString(
            peerlanBridge.vpn_bridge_dns_entries(dir),
        ) { it }
            ?.split('\n')
            ?.filter { it.isNotBlank() }
            ?: emptyList()
    }

    override suspend fun listNetworks(): List<NetworkInfo> {
        val response = if (isTunnelConnected()) {
            providerRequest(networkRequest("list"))
        } else {
            bridgeRequest { dir -> peerlanBridge.vpn_bridge_dns_list(dir) }
        }
        return response.networkList()
    }

    // Only reads the trusted networks, so the bridge works while the tunnel runs.
    override suspend fun inspectInvite(invite: String): InviteInfo =
        bridgeRequest { dir -> peerlanBridge.vpn_bridge_dns_inspect_invite(dir, invite) }
            .inviteInfo()

    override suspend fun importInvite(invite: String): NetworkInfo {
        val response = if (isTunnelConnected()) {
            providerRequest(networkRequest("import", invite = invite))
        } else {
            bridgeRequest { dir -> peerlanBridge.vpn_bridge_dns_import(dir, invite) }
        }
        return response.network()
    }

    override suspend fun refreshNetwork(root: String): NetworkRefreshResult {
        if (!isTunnelConnected()) {
            throw VpnNetworkException("start the tunnel to refresh networks")
        }
        val response = providerRequest(networkRequest("refresh", root = root))
        return response.networkSync()
    }

    override suspend fun removeNetwork(root: String) {
        if (isTunnelConnected()) {
            providerRequest(networkRequest("remove", root = root))
        } else {
            bridgeRequest { dir -> peerlanBridge.vpn_bridge_dns_remove(dir, root) }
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
        val session = currentManager?.connection as? NETunnelProviderSession
            ?: throw VpnNetworkException("VPN session unavailable")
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
                            VpnNetworkException("could not reach the tunnel"),
                        )
                    }
                } catch (t: Throwable) {
                    if (cont.isActive) cont.resumeWithException(t)
                }
            }
        } ?: throw VpnNetworkException("the tunnel returned no response")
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

    // The core runs in the tunnel extension process, which the app cannot
    // query for live stats (no IPC yet), so the UI shows zeros.
    override val connectionStats: StateFlow<ConnectionStats> =
        MutableStateFlow(ConnectionStats(active = 0, dialing = 0))

    override suspend fun start() = withContext(Dispatchers.Main) {
        try {
            val manager = currentManager ?: loadAllManagers().firstOrNull()
                ?: NETunnelProviderManager()
            currentManager = manager
            manager.protocolConfiguration = newProtocol(
                _endpointConfig.value,
                _firewallConfig.value,
                _routesConfig.value,
            )
            manager.localizedDescription = "PeerLAN"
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

    override suspend fun saveConfig(
        endpointConfig: String,
        firewallConfig: String,
        routesConfig: String,
    ) = withContext(Dispatchers.Main) {
        VpnPrefs.setConfig(endpointConfig, firewallConfig, routesConfig)
        _endpointConfig.value = endpointConfig
        _firewallConfig.value = firewallConfig
        _routesConfig.value = routesConfig
        if (_isRunning.value || _isStarting.value) {
            // Restart the tunnel so the new config takes effect; the
            // extension reads the config from the providerConfiguration on
            // each start.
            stop()
            start()
        }
    }

    /** A fresh tunnel protocol carrying the three documents for the extension. */
    private fun newProtocol(
        endpointConfig: String,
        firewallConfig: String,
        routesConfig: String,
    ) = NETunnelProviderProtocol().apply {
        providerBundleIdentifier = PROVIDER_BUNDLE_ID
        serverAddress = SERVER_ADDRESS
        providerConfiguration = mapOf(
            "endpoint_config" to endpointConfig,
            "firewall" to firewallConfig,
            "routes" to routesConfig,
        )
        disconnectOnSleep = false
    }

    private suspend fun loadAllManagers(): List<NETunnelProviderManager> =
        suspendCancellableCoroutine { cont ->
            NETunnelProviderManager.loadAllFromPreferencesWithCompletionHandler { managers, _ ->
                cont.resume(managers?.filterIsInstance<NETunnelProviderManager>() ?: emptyList())
            }
        }

    /** Returns whether saving succeeded; failures are already reported. */
    private suspend fun saveManager(manager: NETunnelProviderManager): Boolean =
        suspendCancellableCoroutine { cont ->
            manager.saveToPreferencesWithCompletionHandler { error ->
                if (error != null) {
                    reportError("VPN configuration could not be saved: $error")
                }
                cont.resume(error == null)
            }
        }

    private suspend fun startTunnel(manager: NETunnelProviderManager) {
        val session = manager.connection as? NETunnelProviderSession
        if (session == null) {
            reportError("No NETunnelProviderSession available")
            return
        }
        // The synchronous variant only validates the request; the tunnel comes
        // up asynchronously and its state arrives via the status notification.
        if (!session.startVPNTunnelWithOptions(null, andReturnError = null)) {
            reportError("VPN start failed")
        }
    }

    private fun reportError(message: String) {
        _errors.tryEmit(message)
    }
}
