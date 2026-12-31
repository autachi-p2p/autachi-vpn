package com.autachi.vpn

import androidx.compose.runtime.Composable

/** A network profile as a `.autachi-vpn` file. */
public data class ProfileFile(public val name: String, public val text: String)

/** Returns a function that lets the user send a network profile with another app. */
@Composable
public expect fun rememberProfileSharer(): (ProfileFile) -> Unit
