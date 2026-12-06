package com.ensody.peerlan

import androidx.compose.runtime.Composable

/** Read/write access to the platform clipboard. */
public interface ClipboardAccess {
    /** The clipboard's current plain text, or null when it has none. */
    public fun read(): String?

    /** Replace the clipboard with the given plain text. */
    public fun write(text: String)
}

/** The platform clipboard. */
@Composable
public expect fun rememberClipboard(): ClipboardAccess
