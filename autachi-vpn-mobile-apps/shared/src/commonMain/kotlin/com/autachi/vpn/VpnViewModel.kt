package com.autachi.vpn

import com.autachi.vpn.resources.Res
import com.autachi.vpn.resources.enter_dns_server
import com.autachi.vpn.resources.joined
import com.autachi.vpn.resources.left_network
import com.autachi.vpn.resources.not_a_profile
import com.autachi.vpn.resources.refreshed
import com.autachi.vpn.resources.settings_copied
import com.autachi.vpn.resources.settings_pasted
import com.autachi.vpn.resources.settings_saved
import com.ensody.reactivestate.derived
import com.ensody.reactivestate.get
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import org.jetbrains.compose.resources.getString

/**
 * ViewModel for the Autachi VPN tunnel: start/stop, the resulting state and the
 * editable settings.
 *
 * The platform work lives behind [VpnController]; this ViewModel only owns the
 * state the UI renders (running flag, node id, settings, joined networks)
 * and the user actions.  Errors are events, not state: exceptions from the
 * actions are routed through `launch`'s default error handling and async
 * tunnel failures are forwarded the same way, so both end up at the UI's
 * error display.
 */
public class VpnViewModel(
    scope: CoroutineScope,
    private val service: VpnController,
) : BaseViewModel(scope) {
    /** Whether the tunnel is up. */
    public val isRunning: StateFlow<Boolean> = service.isRunning

    /** Whether the tunnel isn't up yet, but the system keeps trying. */
    public val isStarting: StateFlow<Boolean> = service.isStarting

    /** This node's stable identity, for display. */
    public val nodeId: String = service.nodeId()

    /**
     * The device's Private DNS. In strict mode, the names in the trusted
     * networks don't work. Android only watches it while this is collected.
     */
    public val privateDns: StateFlow<PrivateDnsInfo> = service.privateDns

    /** Live connection stats (established connections + in-progress dials). */
    public val connectionStats: StateFlow<ConnectionStats> = service.connectionStats

    /** The settings as last saved; null if they couldn't be read. */
    private val savedSettings = MutableStateFlow<Settings?>(null)

    private val _settings = MutableStateFlow<Settings?>(null)

    /** The settings in the forms, with the user's unsaved changes; null while loading. */
    public val settings: StateFlow<Settings?> = _settings

    private val _loadError = MutableStateFlow<String?>(null)

    /**
     * Why the saved data couldn't be loaded. It's a state and not an error
     * event, because the app can't do anything until this is solved.
     */
    public val loadError: StateFlow<String?> = _loadError

    /** Whether the forms differ from what is saved. */
    public val hasChanges: StateFlow<Boolean> = derived { get(_settings) != get(savedSettings) }

    /** All joined networks. */
    public val networks: MutableStateFlow<List<NetworkInfo>> = MutableStateFlow(emptyList())

    /** Root fingerprints with a network operation in progress. */
    public val busyNetworks: MutableStateFlow<Set<String>> = MutableStateFlow(emptySet())

    /** Whether a network profile import is in progress. */
    public val importing: MutableStateFlow<Boolean> = MutableStateFlow(false)

    private val _message = MutableStateFlow<String?>(null)

    /** One-off success messages for the UI. */
    public val message: StateFlow<String?> = _message

    /** Marks the current [message] as shown. */
    public fun clearMessage() {
        _message.value = null
    }

    init {
        onInit.observe {
            // Forward async tunnel failures (e.g. VPN slot taken) as error
            // events, the same channel `launch` uses for exceptions.
            launch(longRunning = true) {
                service.errors.collect { this@VpnViewModel.onError(VpnStartException(it)) }
            }

            launch {
                try {
                    loadSettings()
                } catch (e: CancellationException) {
                    throw e
                } catch (e: Exception) {
                    _loadError.value = ErrorManager.mapError(e)
                }
            }
        }
    }

    /** Loads the networks, which can change while nobody looks at the app. */
    public fun loadNetworks() {
        launch { reloadNetworks() }
    }

    /** Bring the tunnel up. */
    public fun start() {
        launch { service.start() }
    }

    /** Tear the tunnel down. */
    public fun stop() {
        launch { service.stop() }
    }

    private suspend fun loadSettings() {
        // If this fails, the forms stay empty, so that saving can't replace
        // settings that exist but couldn't be loaded.
        val loaded = service.loadSettings()
        // Saving replaces broken settings with the defaults.
        _settings.value = loaded.settings
        loaded.problem?.let { throw it }
        savedSettings.value = loaded.settings
        _loadError.value = null
    }

    /** The user edited the forms. */
    public fun updateSettings(settings: Settings) {
        _settings.value = settings
    }

    /** Check and persist the settings and (when running) restart the tunnel with them. */
    public fun saveSettings() {
        val settings = _settings.value ?: return
        launch {
            // The core would ignore it and use the normal DNS.
            if (settings.dnsServers.isNotEmpty() && settings.dnsServers.all(String::isBlank)) {
                throw SettingsException(getString(Res.string.enter_dns_server))
            }
            service.saveSettings(settings)
            // The firewall may have changed.
            reloadNetworks()
            service.restart()
            loadSettings()
            _message.value = getString(Res.string.settings_saved)
        }
    }

    /** Discard unsaved changes. */
    public fun revertSettings() {
        launch { loadSettings() }
    }

    /** Put the parts of the settings that [yaml] contains into the forms. */
    public fun pasteSettings(yaml: String) {
        val settings = _settings.value ?: return
        launch {
            _settings.value = service.replaceSettings(settings, yaml)
            _message.value = getString(Res.string.settings_pasted)
        }
    }

    /** Hand the settings in the forms to [copy] as YAML. */
    public fun copySettings(copy: (String) -> Unit) {
        val settings = _settings.value ?: return
        launch {
            copy(service.settingsToYaml(settings))
            _message.value = getString(Res.string.settings_copied)
        }
    }

    private val _profileToConfirm = MutableStateFlow<PendingProfile?>(null)

    /** A network profile for a network this device doesn't trust yet, waiting for the user's OK. */
    public val profileToConfirm: StateFlow<PendingProfile?> = _profileToConfirm

    /**
     * Checks a network profile from the clipboard, a picked file or an opened
     * `.autachi-vpn` attachment.  A network this device already trusts is updated
     * right away; a new one waits in [profileToConfirm], because trusting it
     * hands it a whole DNS domain.
     */
    public fun reviewProfile(profile: String) {
        launch {
            // Any file can end up here; every network profile is a JWS, i.e. starts like this.
            if (!profile.trimStart().startsWith("eyJ")) {
                throw VpnNetworkException(getString(Res.string.not_a_profile))
            }
            val info = service.inspectProfile(profile)
            if (info.trusted) {
                importProfile(profile)
            } else {
                _profileToConfirm.value = PendingProfile(profile, info)
            }
        }
    }

    /** The user trusts the network in [profileToConfirm]: import it. */
    public fun confirmProfile() {
        val pending = _profileToConfirm.value ?: return
        _profileToConfirm.value = null
        importProfile(pending.profile)
    }

    /** The user declined the network in [profileToConfirm]. */
    public fun dismissProfile() {
        _profileToConfirm.value = null
    }

    /** Import a one- or two-line network profile and refresh the network list. */
    private fun importProfile(profile: String) {
        launch {
            if (importing.value) return@launch
            importing.value = true
            try {
                val network = service.importProfile(profile)
                reloadNetworks()
                _message.value = getString(Res.string.joined, network.domain)
            } finally {
                importing.value = false
            }
        }
    }

    /** Hands the network profile that all new devices of [network] can use to [share]. */
    public fun shareProfile(network: NetworkInfo, share: (ProfileFile) -> Unit) {
        launch {
            val name = network.domain.replace('@', '-').replace('.', '-')
            share(ProfileFile("$name.$PROFILE_FILE_EXTENSION", service.exportProfile(network.root)))
        }
    }

    /** Refresh a network from its seeds/servers and update the list. */
    public fun refreshNetwork(root: String) {
        launch {
            if (root in busyNetworks.value) return@launch
            busyNetworks.value = busyNetworks.value + root
            try {
                val result = service.refreshNetwork(root)
                val refreshed = getString(Res.string.refreshed, result.succeeded, result.attempted)
                if (result.succeeded == 0) {
                    throw VpnNetworkException(
                        (listOf(refreshed) + result.errors).joinToString("\n"),
                    )
                }
                reloadNetworks()
                _message.value = refreshed
            } finally {
                busyNetworks.value = busyNetworks.value - root
            }
        }
    }

    /** Remove a joined network and update the list. */
    public fun removeNetwork(root: String) {
        launch {
            if (root in busyNetworks.value) return@launch
            val domain = networks.value.firstOrNull { it.root == root }?.domain ?: root
            busyNetworks.value = busyNetworks.value + root
            try {
                service.removeNetwork(root)
                reloadNetworks()
                _message.value = getString(Res.string.left_network, domain)
            } finally {
                busyNetworks.value = busyNetworks.value - root
            }
        }
    }

    /** Reloads the network list after a change. */
    private suspend fun reloadNetworks() {
        networks.value = service.listNetworks()
    }
}

/** A network profile waiting for the user to trust its network. */
public data class PendingProfile(val profile: String, val info: NetworkProfileInfo)
