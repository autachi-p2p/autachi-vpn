package com.autachi.vpn

import kotlinx.cinterop.CPointer
import kotlinx.cinterop.ObjCObjectVar
import kotlinx.cinterop.alloc
import kotlinx.cinterop.memScoped
import kotlinx.cinterop.ptr
import kotlinx.cinterop.value
import platform.Foundation.NSError
import platform.Foundation.NSFileManager
import platform.Foundation.NSUserDefaults

/** The App Group of the PeerLAN app. Must match the entitlements in `app-ios`. */
private const val PEERLAN_APP_GROUP = "group.com.ensody.peerlan"

private const val KEY_IMPORTED = "peerlan_imported"

/**
 * Copies the identity, networks and settings of the PeerLAN app into this app,
 * once. Has to run before anything else reads them, because the core creates a
 * new identity if there is none.
 *
 * iOS doesn't let an app change its ID, so this is a separate app. It can read
 * PeerLAN's App Group because both belong to the same developer team.
 */
internal fun importPeerLan() {
    val newDir = vpnConfigDir(APP_GROUP) ?: return
    val oldDir = vpnConfigDir(PEERLAN_APP_GROUP) ?: return
    val files = NSFileManager.defaultManager
    val defaults = NSUserDefaults(suiteName = APP_GROUP)
    // After a failed import, the core has created an identity. It can still be
    // replaced as long as it's in no network.
    val networks = files.contentsOfDirectoryAtPath("$newDir/state/network", error = null)
    if (defaults.boolForKey(KEY_IMPORTED) ||
        !networks.isNullOrEmpty() ||
        !files.fileExistsAtPath("$oldDir/state/secret.key")
    ) {
        return
    }
    val result = try {
        // Copied to another name first, so a crash can't leave half of the files.
        val copy = "$newDir.import"
        files.removeIfExists(copy)
        fileOperation { files.copyItemAtPath(oldDir, toPath = copy, error = it) }
        VpnPrefs(APP_GROUP).documents = VpnPrefs(PEERLAN_APP_GROUP).documents
        files.removeIfExists(newDir)
        fileOperation { files.moveItemAtPath(copy, toPath = newDir, error = it) }
        defaults.setBool(true, forKey = KEY_IMPORTED)
        PeerLanImportResult.Imported
    } catch (e: PeerLanImportException) {
        PeerLanImportResult.Failed(e.message.orEmpty())
    }
    PeerLanImport.finish(result)
}

private class PeerLanImportException(message: String) : Exception(message)

private fun NSFileManager.removeIfExists(path: String) {
    if (fileExistsAtPath(path)) fileOperation { removeItemAtPath(path, error = it) }
}

/** Throws the `NSError` that [operation] reports by returning false. */
private fun fileOperation(operation: (CPointer<ObjCObjectVar<NSError?>>) -> Boolean) = memScoped {
    val error = alloc<ObjCObjectVar<NSError?>>()
    if (!operation(error.ptr)) {
        throw PeerLanImportException(error.value?.localizedDescription ?: "unknown error")
    }
}
