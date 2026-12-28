package com.ensody.peerlan

import android.app.Notification
import android.app.NotificationChannel
import android.app.NotificationManager
import android.app.PendingIntent
import android.content.BroadcastReceiver
import android.content.Context
import android.content.Intent
import android.content.IntentFilter
import android.content.pm.PackageManager
import android.content.pm.ServiceInfo
import android.net.ConnectivityManager
import android.net.VpnService
import android.os.Build
import android.os.ParcelFileDescriptor
import android.os.PowerManager
import android.provider.Settings
import android.util.Log
import androidx.core.content.edit
import com.ensody.peerlan.app.android.R
import kotlinx.coroutines.runBlocking
import java.util.concurrent.ExecutorService
import java.util.concurrent.Executors

/**
 * Foreground [VpnService] that captures the phone's DNS and mesh traffic and
 * hands the tunnel fd to the Rust core via [VpnRunner.start].
 *
 * The tunnel is a split tunnel: only `0200::/8` (mesh traffic + the magic DNS
 * resolver) is routed into it.  Every system DNS query goes to the magic
 * resolver address, so the core answers trusted root domains itself and forwards
 * everything else to the loopback [DnsProxy] (which honors the device's
 * Private DNS).
 *
 * While the underlying network has no route to global IPv6, the tunnel also
 * carries a host route to `2000::`.  Android's `AI_ADDRCONFIG` only asks for
 * AAAA records when a route to that address exists; without it, trusted names
 * would resolve to an empty A response and their AAAA records would never be
 * requested.  The route is removed again (via a seamless VPN handover) as soon
 * as the underlying network can reach `2000::`.
 *
 * Starting/stopping is driven by [MainActivity] after the system consent
 * dialog ([VpnService.prepare]); there is deliberately no app UI yet.
 */
class VpnTunnelService : VpnService() {

    @Volatile
    private var tunnel: ParcelFileDescriptor? = null

    // Loopback DNS proxy forwarding foreign lookups through
    // DnsResolver.rawQuery (honors Private DNS / DoT). Null on API < 29 or if
    // it failed to start.
    private var dnsProxy: DnsProxy? = null

    // Reports WiFi↔cellular switches to the core (iroh can't detect them on
    // Android); null while the tunnel is down.
    private var networkMonitor: NetworkChangeMonitor? = null

    // Reports to the core whether the screen is on, so it recovers stale
    // connections after a sleep and saves battery while the phone isn't used;
    // null while the tunnel is down.
    private var screenReceiver: BroadcastReceiver? = null

    // Whether the established tunnel currently carries the temporary 2000::
    // host route (only while the underlying network has no global IPv6).
    private var ipv6FallbackRouteActive = false

    override fun onStartCommand(intent: Intent?, flags: Int, startId: Int): Int {
        if (intent == null) {
            // A genuinely null intent means the system restarted us after
            // killing the process, or started us for always-on VPN. Restore
            // from the persisted intent, or honor always-on.
            if (VpnPrefs.isEnabled(applicationContext) || isAlwaysOnVpn()) {
                startTunnel(startId)
            } else {
                stopSelf()
                return START_NOT_STICKY
            }
            return START_STICKY
        }

        when (intent.action) {
            ACTION_STOP -> {
                VpnPrefs.setEnabled(applicationContext, false)
                nodeExecutor.execute {
                    try {
                        stopTunnel()
                    } catch (t: Throwable) {
                        Log.e(TAG, "stop task crashed", t)
                    }
                    stopSelf(startId)
                }
                return START_NOT_STICKY
            }

            else -> startTunnel(startId)
        }
        return START_STICKY
    }

    private fun startTunnel(startId: Int) {
        // startForeground must be called promptly so the foreground-service
        // deadline is met; only the blocking node work goes to the executor.
        startForegroundNotification()
        nodeExecutor.execute {
            try {
                startTunnelBlocking()
            } catch (t: Throwable) {
                Log.e(TAG, "startTunnelBlocking crashed", t)
            }
        }
    }

    private fun startTunnelBlocking() {
        if (tunnel != null) return
        VpnPrefs.setEnabled(applicationContext, true)

        val runner = VpnRunnerHolder.get(applicationContext)

        // The node's derived 0200::/8 address; fall back to a placeholder if the
        // identity could not be read, so the tunnel still establishes.
        val nodeV6 = runner.nodeIpv6().ifBlank { "0200::1" }

        // The accepted router ranges: the OS must hand packets for these to
        // the tunnel so the core can forward them to the router peer.  A
        // config that fails to parse cannot start the node anyway, so a
        // failure here just leaves the routes out.
        val routedRanges = runCatching {
            runner.routedRanges(VpnPrefs.routesConfig(applicationContext))
        }.getOrDefault(emptyList())

        // When the config declares DoH/DoT upstream servers, the core resolves
        // every query itself (strict-mode DNS): no loopback proxy is launched
        // and none is pointed at the resolver.  Otherwise the resolver is
        // pointed at a loopback rawQuery proxy before the tunnel captures all
        // DNS, so foreign lookups keep working while the VPN is up; the
        // loopback proxy forwards through the platform resolver, so Private
        // DNS (DoT/DoH) is honored.
        val hasConfigDnsUpstreams = VpnPrefs.endpointConfig(applicationContext)
            .lineSequence()
            .any { it.trimStart().startsWith("dns_upstreams:") }
        if (hasConfigDnsUpstreams) {
            Log.i(TAG, "config declares DNS upstreams; skipping loopback DNS proxy")
        } else {
            try {
                val proxy = DnsProxy.start(applicationContext)
                dnsProxy = proxy
                runner.setDnsUpstreams(listOf("127.0.0.1:${proxy.port}"))
                Log.i(TAG, "DNS upstream set to rawQuery proxy 127.0.0.1:${proxy.port}")
            } catch (t: Throwable) {
                Log.e(TAG, "could not start DNS proxy; only trusted domains will resolve", t)
            }
        }

        val includeIpv6Fallback = needsIpv6Fallback(routedRanges)
        val pfd = try {
            establishTunnel(nodeV6, tunMtu(runner), routedRanges, includeIpv6Fallback)
        } catch (t: Throwable) {
            Log.e(TAG, "VpnService.Builder chain or establish() threw", t)
            null
        }
        if (pfd == null) {
            handleBringUpFailure("establish() returned null or Builder threw (VPN slot unavailable?)")
            return
        }
        tunnel = pfd
        ipv6FallbackRouteActive = includeIpv6Fallback

        // detachFd() transfers ownership of the tunnel fd to the Rust side,
        // which closes it on stop(); our ParcelFileDescriptor no longer owns an
        // fd, so tunnel?.close() on stop is a harmless no-op.
        try {
            runBlocking {
                runner.start(
                    VpnPrefs.endpointConfig(applicationContext),
                    VpnPrefs.firewallConfig(applicationContext),
                    VpnPrefs.routesConfig(applicationContext),
                    pfd.detachFd(),
                )
            }
            Log.i(TAG, "VpnRunner.start succeeded")
            AndroidVpnController.setRunning(true)

            // On a default-network switch (WiFi↔cellular) the core recovers in
            // place: the relay pool re-establishes its sessions and iroh
            // invalidates stale paths / re-collects local addresses.  The same
            // event also adds/removes the temporary IPv6 route (late IPv6
            // provisioning fires `onLinkPropertiesChanged`).
            networkMonitor = NetworkChangeMonitor(applicationContext) {
                nodeExecutor.execute {
                    try {
                        runner.networkChange()
                    } catch (t: Throwable) {
                        Log.w(TAG, "networkChange() failed", t)
                    }
                    try {
                        refreshIpv6FallbackRoute(runner)
                    } catch (t: Throwable) {
                        Log.w(TAG, "IPv6 fallback route update failed", t)
                    }
                }
            }
            networkMonitor?.start()
            // Reconcile with the monitor's first sample: the network may have
            // changed between the initial route decision and the VPN coming up.
            refreshIpv6FallbackRoute(runner)
            registerScreenReceiver(runner)
        } catch (t: Throwable) {
            Log.e(TAG, "VpnRunner.start failed", t)
            handleBringUpFailure("VpnRunner.start() threw")
        }
    }

    /** Builds (and establishes) the VPN interface with the current route set. */
    private fun tunMtu(runner: VpnRunner): Int =
        runner.tunMtu(VpnPrefs.endpointConfig(applicationContext))

    private fun establishTunnel(
        nodeV6: String,
        mtu: Int,
        routedRanges: List<RoutedRange>,
        includeIpv6Fallback: Boolean,
    ): ParcelFileDescriptor? {
        val builder = Builder()
            .setSession("PeerLAN")
            .addAddress(nodeV6, 128)
            .addRoute("0200::", 8)
            .addDnsServer("0200::53")
            // Without any IPv4 address/route/DNS server the VPN is IPv6-only,
            // which makes Android block all IPv4 traffic (it adds an
            // unreachable 0.0.0.0/0 to the VPN). Allow the IPv4 family so it
            // falls through to the underlying network instead.
            .allowFamily(android.system.OsConstants.AF_INET)
            .setMtu(mtu)
        for (range in routedRanges) {
            builder.addRoute(range.address, range.prefixLength)
        }
        if (includeIpv6Fallback) {
            builder.addRoute(IPV6_FALLBACK_ROUTE, IPV6_FALLBACK_PREFIX_LENGTH)
        }
        // Exclude PeerLAN itself from its own tunnel. Its sockets (the iroh
        // mesh underlay, the DnsResolver.rawQuery proxy) then use the real
        // underlying network directly, so DNS forwarding can't loop back
        // through the TUN and Private DNS keeps working.
        try {
            builder.addDisallowedApplication(packageName)
        } catch (_: PackageManager.NameNotFoundException) {
            Log.w(TAG, "could not exclude self from VPN: $packageName")
        }
        return builder.establish()
    }

    /**
     * Whether the tunnel needs the temporary `2000::` host route for Android's
     * `AI_ADDRCONFIG` probe.
     *
     * Configured router ranges that already cover `2000::` provide the route
     * themselves and are never treated as the fallback, so they stay installed
     * when the underlying network gains IPv6.
     *
     * Both the primary network's routes and the live route lookup must confirm
     * IPv6. The lookup alone can be satisfied by a secondary interface (e.g.
     * cellular with IPv6 while IPv4-only WiFi is primary), and the primary
     * `LinkProperties` can briefly lag behind a switch.
     */
    private fun needsIpv6Fallback(routedRanges: List<RoutedRange>): Boolean {
        if (routedRanges.any { it.coversIpv6Probe() }) return false
        val primary = getSystemService(ConnectivityManager::class.java)
            ?.primaryLinkProperties()
        if (primary == null) return !hasIpv6RouteToProbe()
        return !primary.hasIpv6RouteToGlobalUnicast() || !hasIpv6RouteToProbe()
    }

    /**
     * Adds or removes the temporary IPv6 fallback route after a network change.
     *
     * Android cannot change a VPN's routes in place, so the interface is
     * re-established (the system supports the seamless handover: the new
     * interface wins and the old descriptor drains).  The fresh fd is handed to
     * the running node, which keeps its connections and state.
     */
    private fun refreshIpv6FallbackRoute(runner: VpnRunner) {
        // A queued network callback can run after the tunnel was stopped.
        if (tunnel == null) return
        val routedRanges = runCatching {
            runner.routedRanges(VpnPrefs.routesConfig(applicationContext))
        }.getOrDefault(emptyList())
        val needed = needsIpv6Fallback(routedRanges)
        if (needed == ipv6FallbackRouteActive) return

        val nodeV6 = runner.nodeIpv6().ifBlank { "0200::1" }
        val pfd = try {
            establishTunnel(nodeV6, tunMtu(runner), routedRanges, needed)
        } catch (t: Throwable) {
            Log.e(TAG, "could not re-establish the VPN for the IPv6 route change", t)
            null
        }
        if (pfd == null) {
            Log.e(TAG, "VPN re-establish for the IPv6 route change returned null")
            return
        }

        // establish() already deactivated the old interface.  If the node
        // cannot take the new fd, the tunnel is dead and must be brought down
        // instead of silently dropping all traffic.
        val fd = pfd.detachFd()
        try {
            runner.replaceTunFd(fd)
            ipv6FallbackRouteActive = needed
            if (needed) {
                Log.i(TAG, "added IPv6 fallback route $IPV6_FALLBACK_ROUTE/$IPV6_FALLBACK_PREFIX_LENGTH")
            } else {
                Log.i(TAG, "removed IPv6 fallback route; underlying network has global IPv6")
            }
        } catch (t: Throwable) {
            Log.e(TAG, "could not hand the re-established TUN fd to the node", t)
            // The old interface is already gone, so the node cannot keep
            // running; tear it down instead of leaving it on a dead fd.
            stopTunnel()
            handleBringUpFailure("could not replace the TUN fd after an IPv6 route change")
        }
    }

    /**
     * Reports the screen state to the core, now and on every change.
     *
     * A screen-on is the most reliable "device woke up" signal: it fires on
     * every interactive wakeup, including when Doze exits.  The core then
     * closes its connections only if the phone really slept for more than
     * 10s, so notification glances that briefly turn the screen on don't
     * churn sessions.
     */
    private fun registerScreenReceiver(runner: VpnRunner) {
        if (screenReceiver != null) return
        val receiver = object : BroadcastReceiver() {
            override fun onReceive(context: Context, intent: Intent) {
                val on = intent.action == Intent.ACTION_SCREEN_ON
                // The FFI call blocks briefly on the core runtime; keep it
                // off the broadcast thread.
                nodeExecutor.execute {
                    reportScreen(runner, on)
                    if (!on) return@execute
                    try {
                        // Network callbacks can be missed while the device
                        // sleeps; re-check the route after a wakeup.
                        refreshIpv6FallbackRoute(runner)
                    } catch (t: Throwable) {
                        Log.w(TAG, "IPv6 fallback route update failed", t)
                    }
                }
            }
        }
        registerReceiver(
            receiver,
            IntentFilter(Intent.ACTION_SCREEN_ON).apply { addAction(Intent.ACTION_SCREEN_OFF) },
            Context.RECEIVER_NOT_EXPORTED,
        )
        screenReceiver = receiver
        // Always-on VPN starts the service while the screen may be off.
        reportScreen(runner, on = getSystemService(PowerManager::class.java).isInteractive)
    }

    private fun reportScreen(runner: VpnRunner, on: Boolean) {
        try {
            runner.screenChanged(on)
        } catch (t: Throwable) {
            Log.w(TAG, "screenChanged() failed", t)
        }
    }

    private fun unregisterScreenReceiver() {
        val receiver = screenReceiver ?: return
        screenReceiver = null
        try {
            unregisterReceiver(receiver)
        } catch (_: IllegalArgumentException) {
            // It wasn't registered.
        }
    }

    /** Whether the system always-on VPN feature is enabled for this app. */
    private fun isAlwaysOnVpn(): Boolean =
        Settings.Secure.getString(contentResolver, "always_on_vpn_app") == packageName

    /** Common recovery for every way tunnel bring-up can fail. */
    private fun handleBringUpFailure(reason: String) {
        tunnel = null
        ipv6FallbackRouteActive = false
        AndroidVpnController.setRunning(false)
        AndroidVpnController.reportError(reason)
        networkMonitor?.stop()
        networkMonitor = null
        unregisterScreenReceiver()
        try {
            dnsProxy?.stop()
        } catch (t: Throwable) {
            Log.w(TAG, "dnsProxy.stop() failed during bring-up failure recovery", t)
        }
        dnsProxy = null
        VpnPrefs.setEnabled(applicationContext, false)
        Log.e(TAG, "$reason; not bringing up the tunnel")
        stopSelf()
    }

    /**
     * Bring the tunnel down: stop the node (which closes the TUN fd, so the
     * interface goes away), tear down the DNS proxy.
     */
    private fun stopTunnel() {
        try {
            runBlocking { VpnRunnerHolder.get(applicationContext).stop() }
            Log.i(TAG, "VpnRunner.stop succeeded")
        } catch (t: Throwable) {
            Log.w(TAG, "VpnRunner.stop failed (may not have been up)", t)
        }
        AndroidVpnController.setRunning(false)
        try {
            // Detached to Rust via detachFd(), so this is a no-op; the fd is only
            // closed when the Rust side drops the TUN device.
            tunnel?.close()
        } catch (t: Throwable) {
            Log.w(TAG, "closing tunnel fd failed", t)
        }
        tunnel = null
        ipv6FallbackRouteActive = false
        networkMonitor?.stop()
        networkMonitor = null
        unregisterScreenReceiver()
        try {
            dnsProxy?.stop()
        } catch (t: Throwable) {
            Log.w(TAG, "dnsProxy.stop() failed", t)
        }
        dnsProxy = null
    }

    override fun onRevoke() {
        Log.i(TAG, "onRevoke: VPN revoked by the system")
        VpnPrefs.setEnabled(applicationContext, false)
        nodeExecutor.execute {
            try {
                stopTunnel()
            } catch (t: Throwable) {
                Log.e(TAG, "onRevoke task crashed", t)
            }
            stopSelf()
        }
    }

    override fun onDestroy() {
        Log.i(TAG, "onDestroy")
        nodeExecutor.execute {
            try {
                stopTunnel()
            } catch (t: Throwable) {
                Log.e(TAG, "onDestroy teardown task crashed", t)
            }
        }
        super.onDestroy()
    }

    private fun startForegroundNotification() {
        val nm = getSystemService(NotificationManager::class.java)
        val channel = NotificationChannel(
            CHANNEL_ID,
            "PeerLAN VPN",
            NotificationManager.IMPORTANCE_LOW,
        ).apply { description = "PeerLAN tunnel status" }
        nm.createNotificationChannel(channel)

        val openIntent = PendingIntent.getActivity(
            this,
            0,
            Intent(this, MainActivity::class.java),
            PendingIntent.FLAG_IMMUTABLE,
        )

        val notification = Notification.Builder(this, CHANNEL_ID)
            .setContentTitle("PeerLAN")
            .setContentText("Tunnel active")
            .setSmallIcon(R.drawable.ic_shield)
            .setOngoing(true)
            .setContentIntent(openIntent)
            .build()

        // Use the manifest-declared foreground service type (specialUse).
        startForeground(NOTIF_ID, notification, ServiceInfo.FOREGROUND_SERVICE_TYPE_MANIFEST)
    }

    companion object {
        private const val TAG = "VpnTunnel"
        private const val CHANNEL_ID = "vpn_tunnel"
        private const val NOTIF_ID = 1

        const val ACTION_STOP = "com.ensody.vpn.STOP"

        // Serializes bring-up and teardown so they can never interleave.
        // Process-wide, not per-instance: Android can destroy this service and
        // create a fresh instance while the old instance's queued teardown is
        // still running. Never shut down (see onDestroy). Neither task may run
        // on the main thread: both block on FFI calls into the Rust core.
        private val nodeExecutor: ExecutorService = Executors.newSingleThreadExecutor()
    }
}

/** Persisted tunnel intent + config, so a system restart can restore them. */
object VpnPrefs {
    private const val PREFS_NAME = "vpn_node"
    private const val KEY_ENABLED = "enabled"
    private const val KEY_ENDPOINT_CONFIG = "endpoint_config_yaml"
    private const val KEY_FIREWALL_CONFIG = "firewall_yaml"
    private const val KEY_ROUTES_CONFIG = "routes_yaml"

    // The initial editors are empty; the core's defaults apply and the user
    // edits each document in the app.
    const val DEFAULT_CONFIG = ""

    fun isEnabled(context: android.content.Context): Boolean =
        context.applicationContext
            .getSharedPreferences(PREFS_NAME, android.content.Context.MODE_PRIVATE)
            .getBoolean(KEY_ENABLED, false)

    fun setEnabled(context: android.content.Context, value: Boolean) {
        context.applicationContext
            .getSharedPreferences(PREFS_NAME, android.content.Context.MODE_PRIVATE)
            .edit { putBoolean(KEY_ENABLED, value) }
    }

    fun endpointConfig(context: android.content.Context): String = read(context, KEY_ENDPOINT_CONFIG)

    fun firewallConfig(context: android.content.Context): String = read(context, KEY_FIREWALL_CONFIG)

    fun routesConfig(context: android.content.Context): String = read(context, KEY_ROUTES_CONFIG)

    private fun read(context: android.content.Context, key: String): String =
        context.applicationContext
            .getSharedPreferences(PREFS_NAME, android.content.Context.MODE_PRIVATE)
            .getString(key, DEFAULT_CONFIG)!!

    fun setConfig(
        context: android.content.Context,
        endpointConfig: String,
        firewallConfig: String,
        routesConfig: String,
    ) {
        context.applicationContext
            .getSharedPreferences(PREFS_NAME, android.content.Context.MODE_PRIVATE)
            .edit {
                putString(KEY_ENDPOINT_CONFIG, endpointConfig)
                putString(KEY_FIREWALL_CONFIG, firewallConfig)
                putString(KEY_ROUTES_CONFIG, routesConfig)
            }
    }
}
