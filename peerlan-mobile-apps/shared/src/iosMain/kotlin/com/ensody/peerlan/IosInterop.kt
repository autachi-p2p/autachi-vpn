package com.ensody.peerlan

import kotlinx.cinterop.ByteVar
import kotlinx.cinterop.CPointer
import kotlinx.cinterop.addressOf
import kotlinx.cinterop.toKString
import kotlinx.cinterop.usePinned
import peerlanBridge.vpn_bridge_free_string
import platform.Foundation.NSData
import platform.Foundation.create
import platform.posix.memcpy

/**
 * Copies a bridge string and frees the native allocation.  Throws when the
 * bridge returned NULL.
 */
internal fun <T> withBridgeString(pointer: CPointer<ByteVar>?, block: (String) -> T): T {
    if (pointer == null) throw VpnNetworkException("bridge call failed")
    try {
        return block(pointer.toKString())
    } finally {
        vpn_bridge_free_string(pointer)
    }
}

/** Like [withBridgeString], but passes through a NULL result. */
internal fun <T> withOptionalBridgeString(
    pointer: CPointer<ByteVar>?,
    block: (String) -> T,
): T? = if (pointer == null) null else withBridgeString(pointer, block)

/** Copies the string's UTF-8 bytes into a Foundation `NSData`. */
internal fun String.toNSData(): NSData {
    val bytes = encodeToByteArray()
    if (bytes.isEmpty()) return NSData()
    return bytes.usePinned { pinned ->
        NSData.create(bytes = pinned.addressOf(0), length = bytes.size.toULong())
    }
}

/** Copies the Foundation `NSData` into a Kotlin byte array. */
internal fun NSData.toByteArray(): ByteArray {
    val size = length.toInt()
    if (size == 0) return ByteArray(0)
    return ByteArray(size).apply {
        usePinned { pinned ->
            memcpy(pinned.addressOf(0), bytes, length)
        }
    }
}

/** Decodes the data as UTF-8 text. */
internal fun NSData.toUtf8String(): String = toByteArray().decodeToString()
