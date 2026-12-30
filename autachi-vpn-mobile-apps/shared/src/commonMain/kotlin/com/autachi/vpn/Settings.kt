package com.autachi.vpn

import kotlinx.serialization.SerialName
import kotlinx.serialization.Serializable
import kotlinx.serialization.encodeToString
import kotlinx.serialization.json.Json
import kotlinx.serialization.json.JsonClassDiscriminator
import kotlin.random.Random

/**
 * The settings as the forms edit them.  Everything the user can type is a
 * string; the core checks it in [writeSettings].  See
 * `autachi-vpn-mobile/src/settings.rs`.
 */
@Serializable
public data class Settings(
    public val firewall: List<FirewallRule>,
    public val dnsServers: List<String>,
    public val baseResolvers: List<String>,
    public val mdns: Boolean,
    public val mtu: String,
    public val forwardedPort: PortForward?,
    public val relay: RelaySettings?,
    public val relayProxyPort: String?,
    public val routerFor: NetworkChoice,
    public val routes: List<RouterEntry>,
)

@Serializable
public data class FirewallRule(
    /** E.g. `443/tcp` (see [PortSpec]) or only `all`. */
    public val ports: List<String>,
    public val networks: NetworkChoice,
)

/** All or some of the joined networks. */
@Serializable
public data class NetworkChoice(
    public val all: Boolean,
    /** The names or root IDs of the chosen networks if it isn't [all]. */
    public val names: List<String> = emptyList(),
)

/** A port that the Internet router forwards to this device. */
@Serializable
public data class PortForward(public val external: String, public val internal: String)

@Serializable
public data class RelaySettings(public val port: String, public val networks: NetworkChoice)

@Serializable
public data class RouterEntry(public val router: String, public val ranges: List<String>)

/** The YAML documents that older versions of the app saved in the preferences. */
@Serializable
public data class SettingsDocuments(
    public val endpoint: String,
    public val firewall: String,
    public val routes: String,
)

/** The settings are invalid, with a message suitable for the UI. */
public class SettingsException(message: String) : Exception(message)

/** The parts of a firewall port such as `8000-9000/tcp/localhost_v4`. */
internal data class PortSpec(val port: String, val protocol: PortProtocol, val target: PortTarget) {
    override fun toString(): String = port.trim() + protocol.suffix + target.suffix

    companion object {
        fun parse(spec: String): PortSpec {
            val target = PortTarget.entries.last { spec.endsWith(it.suffix) }
            val rest = spec.removeSuffix(target.suffix)
            val protocol = PortProtocol.entries.last { rest.endsWith(it.suffix) }
            return PortSpec(rest.removeSuffix(protocol.suffix), protocol, target)
        }
    }
}

// The entry without a suffix has to be the first one in both.

internal enum class PortProtocol(val suffix: String) {
    Both(""),
    Tcp("/tcp"),
    Udp("/udp"),
}

internal enum class PortTarget(val suffix: String) {
    Normal(""),
    LocalhostV4("/localhost_v4"),
    LocalhostV6("/localhost_v6"),
}

/**
 * A port outside of the ranges for well-known and outgoing connections.  Ports
 * that everyone uses would be an obvious target.
 */
internal fun randomPort(): String = Random.nextInt(10_000, 30_000).toString()

@OptIn(kotlinx.serialization.ExperimentalSerializationApi::class)
@Serializable
@JsonClassDiscriminator("op")
private sealed interface SettingsRequest {
    @Serializable
    @SerialName("load")
    data object Load : SettingsRequest

    @Serializable
    @SerialName("save")
    data class Save(val settings: Settings) : SettingsRequest

    @Serializable
    @SerialName("import")
    data class Import(val documents: SettingsDocuments) : SettingsRequest

    @Serializable
    @SerialName("toYaml")
    data class ToYaml(val settings: Settings) : SettingsRequest

    @Serializable
    @SerialName("replace")
    data class Replace(val settings: Settings, val yaml: String) : SettingsRequest

    @Serializable
    @SerialName("relayKey")
    data object RelayKey : SettingsRequest
}

@Serializable
private data class SettingsResponse(
    val settings: Settings? = null,
    val problem: String? = null,
    val yaml: String? = null,
    val relayKey: String? = null,
    val error: String? = null,
)

private val settingsJson = Json { encodeDefaults = true }

/** Gives access to the core's settings, which it saves encrypted. */
public interface SettingsCore {
    /** Lets the core read, check, load or save settings, see [loadSettings]. */
    public suspend fun settingsRequest(request: String): String
}

/** If the saved settings are invalid, [settings] are the defaults and [problem] tells why. */
internal class LoadedSettings(val settings: Settings, val problem: SettingsException?)

internal suspend fun SettingsCore.loadSettings(): LoadedSettings {
    val response = request(SettingsRequest.Load)
    return LoadedSettings(
        settings = checkNotNull(response.settings),
        problem = response.problem?.let(::settingsException),
    )
}

/** Checks and saves the settings. The tunnel uses them from its next start. */
internal suspend fun SettingsCore.saveSettings(settings: Settings) {
    request(SettingsRequest.Save(settings))
}

/** Takes over the settings of an older version, unless there are newer ones. */
public suspend fun SettingsCore.importSettings(documents: SettingsDocuments) {
    request(SettingsRequest.Import(documents))
}

/** Checks the settings and returns them as one YAML document. */
internal suspend fun SettingsCore.settingsToYaml(settings: Settings): String =
    checkNotNull(request(SettingsRequest.ToYaml(settings)).yaml)

private fun settingsException(message: String) =
    SettingsException(message.replaceFirstChar(Char::uppercase))

private suspend fun SettingsCore.request(request: SettingsRequest): SettingsResponse {
    val text = settingsRequest(settingsJson.encodeToString(request))
    val response = settingsJson.decodeFromString<SettingsResponse>(text)
    response.error?.let { throw settingsException(it) }
    return response
}

/** The settings with the parts replaced that [yaml] contains. */
internal suspend fun SettingsCore.replaceSettings(settings: Settings, yaml: String): Settings =
    checkNotNull(request(SettingsRequest.Replace(settings, yaml)).settings)

/** The public key of this device's hidden relay. */
internal suspend fun SettingsCore.relayKey(): String =
    checkNotNull(request(SettingsRequest.RelayKey).relayKey)
