package com.autachi.vpn

import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow

/**
 * Profiles the user opened from outside the app, e.g. by tapping a `.autachi-vpn`
 * attachment in an email or messenger.  The platform entry points hand the
 * file's text in here; the UI asks before importing it.
 */
public object IncomingProfiles {
    private val _pending = MutableStateFlow<String?>(null)

    /** The latest opened network profile that the UI hasn't taken yet. */
    public val pending: StateFlow<String?> = _pending

    /** Called by the platform with the opened file's text. */
    public fun open(text: String) {
        _pending.value = text
    }

    /** Takes the pending network profile, so it's handled only once. */
    public fun take(): String? = _pending.value.also { _pending.value = null }
}

/** The file extension of network profile files, e.g. `mymesh.autachi-vpn`. */
public const val PROFILE_FILE_EXTENSION: String = "autachi-vpn"
