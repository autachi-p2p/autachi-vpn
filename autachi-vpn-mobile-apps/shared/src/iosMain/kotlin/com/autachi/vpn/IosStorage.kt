package com.autachi.vpn

import kotlinx.cinterop.CPointer
import kotlinx.cinterop.ObjCObjectVar
import kotlinx.cinterop.alloc
import kotlinx.cinterop.memScoped
import kotlinx.cinterop.ptr
import kotlinx.cinterop.value
import kotlinx.serialization.json.Json
import platform.Foundation.NSData
import platform.Foundation.NSDataWritingAtomic
import platform.Foundation.NSError
import platform.Foundation.NSFileManager
import platform.Foundation.NSLog
import platform.Foundation.NSURL
import platform.Foundation.NSURLIsExcludedFromBackupKey
import platform.Foundation.NSUserDefaults
import platform.Foundation.dataWithContentsOfFile
import platform.Foundation.writeToFile

private const val SETTINGS_FILE = "settings.json"

private const val KEY_ENDPOINT_CONFIG = "endpoint_config_yaml"
private const val KEY_FIREWALL_CONFIG = "firewall_yaml"
private const val KEY_ROUTES_CONFIG = "routes_yaml"

/**
 * Creates the config dir and keeps it out of backups, see doc/security.md. iOS
 * can only exclude files, so the settings move there from the preferences,
 * where older versions had them. After a failure, the next start tries again.
 */
internal fun prepareStorage() {
    val dir = vpnConfigDir(APP_GROUP) ?: return
    val files = NSFileManager.defaultManager
    try {
        fileOperation { files.createDirectoryAtPath(dir, true, null, it) }
        fileOperation {
            NSURL.fileURLWithPath(dir, isDirectory = true)
                .setResourceValue(true, forKey = NSURLIsExcludedFromBackupKey, error = it)
        }
        if (!files.fileExistsAtPath("$dir/$SETTINGS_FILE")) writeDocuments(readDocuments())
        val defaults = NSUserDefaults(suiteName = APP_GROUP)
        listOf(KEY_ENDPOINT_CONFIG, KEY_FIREWALL_CONFIG, KEY_ROUTES_CONFIG)
            .forEach { defaults.removeObjectForKey(it) }
    } catch (e: StorageException) {
        NSLog("Can't prepare the storage: ${e.message}")
    }
}

/** The saved settings. With an empty document, the core's defaults apply. */
internal fun readDocuments(): SettingsDocuments {
    val json = vpnConfigDir(APP_GROUP)
        ?.let { NSData.dataWithContentsOfFile("$it/$SETTINGS_FILE") }
        ?: return documentsInPreferences(APP_GROUP)
    return Json.decodeFromString(json.toUtf8String())
}

/** Saves the settings in [dir]. */
internal fun writeDocuments(
    documents: SettingsDocuments,
    dir: String? = vpnConfigDir(APP_GROUP),
) {
    val data = Json.encodeToString(documents).toNSData()
    fileOperation {
        data.writeToFile("$dir/$SETTINGS_FILE", options = NSDataWritingAtomic, error = it)
    }
}

/** The settings that PeerLAN and older versions saved in the App Group's preferences. */
internal fun documentsInPreferences(appGroup: String): SettingsDocuments {
    val defaults = NSUserDefaults(suiteName = appGroup)
    return SettingsDocuments(
        endpoint = defaults.stringForKey(KEY_ENDPOINT_CONFIG).orEmpty(),
        firewall = defaults.stringForKey(KEY_FIREWALL_CONFIG).orEmpty(),
        routes = defaults.stringForKey(KEY_ROUTES_CONFIG).orEmpty(),
    )
}

internal class StorageException(message: String) : Exception(message)

/** Throws the `NSError` that [operation] reports by returning false. */
internal fun fileOperation(operation: (CPointer<ObjCObjectVar<NSError?>>) -> Boolean) = memScoped {
    val error = alloc<ObjCObjectVar<NSError?>>()
    if (!operation(error.ptr)) {
        throw StorageException(error.value?.localizedDescription ?: "unknown error")
    }
}
