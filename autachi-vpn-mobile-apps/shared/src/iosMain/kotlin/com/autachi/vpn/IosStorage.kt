package com.autachi.vpn

import kotlinx.cinterop.CPointer
import kotlinx.cinterop.ObjCObjectVar
import kotlinx.cinterop.alloc
import kotlinx.cinterop.memScoped
import kotlinx.cinterop.ptr
import kotlinx.cinterop.value
import kotlinx.coroutines.runBlocking
import platform.Foundation.NSError
import platform.Foundation.NSFileManager
import platform.Foundation.NSLog
import platform.Foundation.NSURL
import platform.Foundation.NSURLIsExcludedFromBackupKey
import platform.Foundation.NSUserDefaults

private const val KEY_ENDPOINT_CONFIG = "endpoint_config_yaml"
private const val KEY_FIREWALL_CONFIG = "firewall_yaml"
private const val KEY_ROUTES_CONFIG = "routes_yaml"
private val DOCUMENT_KEYS = listOf(KEY_ENDPOINT_CONFIG, KEY_FIREWALL_CONFIG, KEY_ROUTES_CONFIG)

/**
 * Creates the config dir and keeps it out of backups, see doc/security.md. The
 * settings move there from the preferences, where older versions had them.
 * After a failure, the next start tries again.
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
        plainDocuments(APP_GROUP)?.let { documents ->
            runBlocking { IosVpnController.storeDocuments(documents) }
            removePlainDocuments()
        }
    } catch (e: StorageException) {
        NSLog("Can't prepare the storage: ${e.message}")
    } catch (e: SettingsException) {
        NSLog("Can't move the settings: ${e.message}")
    }
}

/**
 * The settings that PeerLAN and older versions saved in the App Group's
 * preferences, if they still exist.
 */
private fun plainDocuments(appGroup: String): SettingsDocuments? {
    val defaults = NSUserDefaults(suiteName = appGroup)
    if (DOCUMENT_KEYS.all { defaults.stringForKey(it) == null }) return null
    return SettingsDocuments(
        endpoint = defaults.stringForKey(KEY_ENDPOINT_CONFIG).orEmpty(),
        firewall = defaults.stringForKey(KEY_FIREWALL_CONFIG).orEmpty(),
        routes = defaults.stringForKey(KEY_ROUTES_CONFIG).orEmpty(),
    )
}

private fun removePlainDocuments() {
    val defaults = NSUserDefaults(suiteName = APP_GROUP)
    DOCUMENT_KEYS.forEach { defaults.removeObjectForKey(it) }
}

/** Copies the settings to our preferences, from where [prepareStorage] moves them. */
internal fun copyPlainDocuments(fromAppGroup: String) {
    val documents = plainDocuments(fromAppGroup) ?: return
    val defaults = NSUserDefaults(suiteName = APP_GROUP)
    defaults.setObject(documents.endpoint, forKey = KEY_ENDPOINT_CONFIG)
    defaults.setObject(documents.firewall, forKey = KEY_FIREWALL_CONFIG)
    defaults.setObject(documents.routes, forKey = KEY_ROUTES_CONFIG)
}

internal class StorageException(message: String) : Exception(message)

/** Throws the `NSError` that [operation] reports by returning false. */
internal fun fileOperation(operation: (CPointer<ObjCObjectVar<NSError?>>) -> Boolean) = memScoped {
    val error = alloc<ObjCObjectVar<NSError?>>()
    if (!operation(error.ptr)) {
        throw StorageException(error.value?.localizedDescription ?: "unknown error")
    }
}
