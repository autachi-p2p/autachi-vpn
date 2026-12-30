package com.autachi.vpn

import kotlinx.serialization.SerialName
import kotlinx.serialization.Serializable
import kotlinx.serialization.encodeToString
import kotlinx.serialization.json.Json
import kotlinx.serialization.json.JsonClassDiscriminator
import kotlinx.serialization.json.JsonElement
import kotlin.random.Random

/**
 * The settings as the forms edit them.  Everything the user can type is a
 * string; the core checks it in [writeSettings].  See
 * `autachi-vpn-mobile/src/settings.rs`.
 */
@Serializable
public data class Settings(
    public val dnsServers: List<String>,
    public val baseResolvers: List<String>,
    public val mdns: Boolean,
    public val mtu: String,
    public val relayProxyPort: String?,
    // A phone rarely serves others, so these have no forms, only the YAML.
    public val firewall: JsonElement,
    public val forwardedPort: JsonElement,
    public val relay: JsonElement,
    public val routerFor: JsonElement,
    public val routes: JsonElement,
)

/** The YAML documents that older versions of the app saved in the preferences. */
@Serializable
public data class SettingsDocuments(
    public val endpoint: String,
    public val firewall: String,
    public val routes: String,
)

/** The settings are invalid, with a message suitable for the UI. */
public class SettingsException(message: String) : Exception(message)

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
}

@Serializable
private data class SettingsResponse(
    val settings: Settings? = null,
    val problem: String? = null,
    val yaml: String? = null,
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
