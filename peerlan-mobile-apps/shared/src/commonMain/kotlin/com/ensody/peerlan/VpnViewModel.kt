package com.ensody.peerlan

import com.ensody.reactivestate.derived
import com.ensody.reactivestate.dispatchers
import com.ensody.reactivestate.get
import com.ensody.reactivestate.stateOnDemand
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.map

/**
 * ViewModel for the PeerLAN tunnel: start/stop, the resulting state and the
 * editable tunnel config.
 *
 * The platform work lives behind [VpnController]; this ViewModel only owns the
 * state the UI renders (running flag, node id, config draft, joined networks)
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
     * A warning when strict Private DNS would break trusted-domain resolution:
     * with a fixed DoT server, all queries (including trusted domains) go encrypted to that
     * server and never reach PeerLAN's resolver.
     *
     * `stateOnDemand` keeps the platform's private-DNS observation (a
     * callback on Android) active only while this flow is collected; the
     * getter maps the service's current value, so `.value` works even when
     * nobody is collecting.
     */
    public val privateDnsWarning: StateFlow<String?> =
        service.privateDns
            .map { privateDns -> privateDnsWarningFor(privateDns) }
            .stateOnDemand { privateDnsWarningFor(service.privateDns.value) }

    /** Live connection stats (established connections + in-progress dials). */
    public val connectionStats: StateFlow<ConnectionStats> = service.connectionStats

    private fun privateDnsWarningFor(privateDns: PrivateDnsInfo): String? =
        if (privateDns.mode == PrivateDnsMode.Strict) {
            "Private DNS (${privateDns.hostname ?: "fixed server"}) is enabled — " +
                "Trusted domains won't resolve through the tunnel. Use Automatic mode " +
                "or disable Private DNS."
        } else {
            null
        }

    /** The persisted endpoint/discovery config, as last saved. */
    public val savedEndpointConfig: StateFlow<String> = service.endpointConfig

    /** The persisted firewall document, as last saved. */
    public val savedFirewallConfig: StateFlow<String> = service.firewallConfig

    /** The persisted routing document, as last saved. */
    public val savedRoutesConfig: StateFlow<String> = service.routesConfig

    private val _endpointDraft = MutableStateFlow("")
    private val _firewallDraft = MutableStateFlow("")
    private val _routesDraft = MutableStateFlow("")

    /** The endpoint/discovery config currently in the editor. */
    public val endpointDraft: StateFlow<String> = _endpointDraft

    /** The firewall document currently in the editor. */
    public val firewallDraft: StateFlow<String> = _firewallDraft

    /** The routing document currently in the editor. */
    public val routesDraft: StateFlow<String> = _routesDraft

    /** Whether any draft differs from what is saved. */
    public val isDirty: StateFlow<Boolean> = derived {
        get(_endpointDraft) != get(savedEndpointConfig) ||
            get(_firewallDraft) != get(savedFirewallConfig) ||
            get(_routesDraft) != get(savedRoutesConfig)
    }

    /** All joined networks. */
    public val networks: MutableStateFlow<List<NetworkInfo>> = MutableStateFlow(emptyList())

    /** Root fingerprints with a network operation in progress. */
    public val busyNetworks: MutableStateFlow<Set<String>> = MutableStateFlow(emptySet())

    /** Whether an invite import is in progress. */
    public val importing: MutableStateFlow<Boolean> = MutableStateFlow(false)

    private val _message = MutableStateFlow<String?>(null)

    /** One-off success messages for the UI. */
    public val message: StateFlow<String?> = _message

    /** Marks the current [message] as shown. */
    public fun clearMessage() {
        _message.value = null
    }

    init {
        _endpointDraft.value = service.endpointConfig.value
        _firewallDraft.value = service.firewallConfig.value
        _routesDraft.value = service.routesConfig.value
        onInit.observe {
            // Forward async tunnel failures (e.g. VPN slot taken) as error
            // events, the same channel `launch` uses for exceptions.
            launch(longRunning = true) {
                service.errors.collect { this@VpnViewModel.onError(VpnStartException(it)) }
            }

            launch {
                networks.value = service.listNetworks()
            }
        }
    }

    /** Bring the tunnel up. */
    public fun start() {
        launch { service.start() }
    }

    /** Tear the tunnel down. */
    public fun stop() {
        launch { service.stop() }
    }

    /** Update the endpoint/discovery editor. */
    public fun updateEndpointDraft(text: String) {
        _endpointDraft.value = text
    }

    /** Update the firewall editor. */
    public fun updateFirewallDraft(text: String) {
        _firewallDraft.value = text
    }

    /** Update the routing editor. */
    public fun updateRoutesDraft(text: String) {
        _routesDraft.value = text
    }

    /** Persist the drafts and (when running) restart the tunnel with them. */
    public fun save() {
        launch {
            service.saveConfig(
                _endpointDraft.value,
                _firewallDraft.value,
                _routesDraft.value,
            )
        }
    }

    /** Discard unsaved edits and restore the saved documents. */
    public fun cancel() {
        _endpointDraft.value = service.endpointConfig.value
        _firewallDraft.value = service.firewallConfig.value
        _routesDraft.value = service.routesConfig.value
    }

    private val _inviteToConfirm = MutableStateFlow<PendingInvite?>(null)

    /** An invite for a network this device doesn't trust yet, waiting for the user's OK. */
    public val inviteToConfirm: StateFlow<PendingInvite?> = _inviteToConfirm

    /**
     * Checks an invite from the clipboard, a picked file or an opened
     * `.peerlan` attachment.  A network this device already trusts is updated
     * right away; a new one waits in [inviteToConfirm], because trusting it
     * hands it a whole DNS domain.
     */
    public fun reviewInvite(invite: String) {
        launch {
            // Any file can end up here; every invite is a JWS, i.e. starts like this.
            if (!invite.trimStart().startsWith("eyJ")) {
                throw VpnNetworkException("This isn't a PeerLAN invite")
            }
            val info = service.inspectInvite(invite)
            if (info.trusted) {
                importInvite(invite)
            } else {
                _inviteToConfirm.value = PendingInvite(invite, info)
            }
        }
    }

    /** The user trusts the network in [inviteToConfirm]: import it. */
    public fun confirmInvite() {
        val pending = _inviteToConfirm.value ?: return
        _inviteToConfirm.value = null
        importInvite(pending.invite)
    }

    /** The user declined the network in [inviteToConfirm]. */
    public fun dismissInvite() {
        _inviteToConfirm.value = null
    }

    /** Import a one- or two-line invite and refresh the network list. */
    private fun importInvite(invite: String) {
        launch {
            if (importing.value) return@launch
            importing.value = true
            try {
                val network = service.importInvite(invite)
                reloadNetworks()
                _message.value = "Imported ${network.domain}"
            } finally {
                importing.value = false
            }
        }
    }

    /** Refresh a network from its seeds/servers and update the list. */
    public fun refreshNetwork(root: String) {
        launch {
            if (root in busyNetworks.value) return@launch
            val domain = networks.value.firstOrNull { it.root == root }?.domain ?: "network"
            busyNetworks.value = busyNetworks.value + root
            try {
                val result = service.refreshNetwork(root)
                if (result.succeeded == 0) {
                    throw VpnNetworkException(
                        result.errors.firstOrNull() ?: "no seed answered the refresh",
                    )
                }
                reloadNetworks()
                _message.value = "Refreshed $domain"
            } finally {
                busyNetworks.value = busyNetworks.value - root
            }
        }
    }

    /** Remove a joined network and update the list. */
    public fun removeNetwork(root: String) {
        launch {
            if (root in busyNetworks.value) return@launch
            val domain = networks.value.firstOrNull { it.root == root }?.domain ?: "network"
            busyNetworks.value = busyNetworks.value + root
            try {
                service.removeNetwork(root)
                reloadNetworks()
                _message.value = "Removed $domain"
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

/** An invite waiting for the user to trust its network. */
public data class PendingInvite(val invite: String, val info: InviteInfo)
