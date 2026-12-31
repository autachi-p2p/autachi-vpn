package com.autachi.vpn

import kotlinx.serialization.Serializable
import kotlinx.serialization.encodeToString
import kotlinx.serialization.json.Json

/** A joined trusted network. */
@Serializable
public data class NetworkInfo(
    /** The root fingerprint (hex), used to address the network. */
    public val root: String,
    /** The network name: its DNS domain plus an optional `@identifier` suffix. */
    public val domain: String,
    /** Whether the root grant is currently valid. */
    public val validNow: Boolean,
    /** When the root grant expires, if it has an expiry. */
    public val validUntil: String? = null,
    /** When the signing grant expires, if it has an expiry. */
    public val signingValidUntil: String? = null,
    /** Whether anyone may join (open network). */
    public val open: Boolean,
    /** The DNS names of each device that members can connect to. */
    public val servers: List<String>,
    /** Whether this device is a server in the network but opens no ports. */
    public val serverWithoutPorts: Boolean,
)

/** What a network profile would join, shown before the user agrees to trust it. */
@Serializable
public data class NetworkProfileInfo(
    /** The root fingerprint (hex). */
    public val root: String,
    /** The full network name, e.g. `mymesh.vpn@10-dev`. */
    public val name: String,
    /** The DNS domain the network takes over, with all its subdomains. */
    public val domain: String,
    /** Whether this device already trusts the root (the import only updates it). */
    public val trusted: Boolean,
)

/** Result of a manual network refresh. */
@Serializable
public data class NetworkRefreshResult(
    public val attempted: Int,
    public val succeeded: Int,
    public val version: String? = null,
    public val errors: List<String> = emptyList(),
)

/** A failed network operation with a message suitable for the UI. */
public class VpnNetworkException(message: String) : Exception(message)

@Serializable
internal data class NetworkResponse(
    val ok: Boolean,
    val error: String? = null,
    val zones: List<NetworkInfo> = emptyList(),
    val zone: NetworkInfo? = null,
    val sync: NetworkRefreshResult? = null,
    val profile: NetworkProfileInfo? = null,
    val exported: String? = null,
    val stats: ConnectionStats? = null,
)

@Serializable
private data class NetworkRequest(
    val op: String,
    val profile: String? = null,
    val root: String? = null,
)

private val networkJson = Json { ignoreUnknownKeys = true }

internal fun networkRequest(
    op: String,
    profile: String? = null,
    root: String? = null,
): String = networkJson.encodeToString(NetworkRequest(op, profile, root))

internal fun parseNetworkResponse(text: String): NetworkResponse =
    networkJson.decodeFromString(text)

internal fun NetworkResponse.networkList(): List<NetworkInfo> = requireOk().zones

internal fun NetworkResponse.network(): NetworkInfo =
    requireOk().zone ?: throw VpnNetworkException("network response is missing the zone")

internal fun NetworkResponse.profileInfo(): NetworkProfileInfo =
    requireOk().profile ?: throw VpnNetworkException("network response is missing the network profile")

internal fun NetworkResponse.exportedProfile(): String =
    requireOk().exported ?: throw VpnNetworkException("network response is missing the network profile")

internal fun NetworkResponse.networkSync(): NetworkRefreshResult =
    requireOk().sync
        ?: throw VpnNetworkException("network response is missing the sync result")

private fun NetworkResponse.requireOk(): NetworkResponse {
    if (!ok) throw VpnNetworkException(error ?: "network request failed")
    return this
}
