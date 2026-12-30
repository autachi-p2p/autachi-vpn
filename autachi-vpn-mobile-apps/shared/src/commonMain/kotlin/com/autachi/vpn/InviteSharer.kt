package com.autachi.vpn

import androidx.compose.runtime.Composable

/** An invite as a `.autachi-vpn` file. */
public data class InviteFile(public val name: String, public val text: String)

/** Returns a function that lets the user send an invite with another app. */
@Composable
public expect fun rememberInviteSharer(): (InviteFile) -> Unit
