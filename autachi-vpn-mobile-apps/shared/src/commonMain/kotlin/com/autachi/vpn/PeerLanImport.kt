package com.autachi.vpn

import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow

/** How taking over the data of the PeerLAN app ended. */
public sealed interface PeerLanImportResult {
    public data object Imported : PeerLanImportResult

    public data class Failed(val reason: String) : PeerLanImportResult
}

/**
 * Tells the UI that the platform took over the data of the PeerLAN app, the
 * product's old name. Only the iOS app does this, at startup.
 */
public object PeerLanImport {
    private val _result = MutableStateFlow<PeerLanImportResult?>(null)

    /** The result that the user hasn't seen yet. */
    public val result: StateFlow<PeerLanImportResult?> = _result

    /** Called by the platform after an import. */
    public fun finish(result: PeerLanImportResult) {
        _result.value = result
    }

    /** The user has seen [result]. */
    public fun dismiss() {
        _result.value = null
    }
}
