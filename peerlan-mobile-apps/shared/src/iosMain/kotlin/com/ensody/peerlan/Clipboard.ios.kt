package com.ensody.peerlan

import androidx.compose.runtime.Composable
import androidx.compose.runtime.remember
import platform.UIKit.UIPasteboard

@Composable
public actual fun rememberClipboard(): ClipboardAccess = remember {
    object : ClipboardAccess {
        override fun read(): String? = UIPasteboard.generalPasteboard.string

        override fun write(text: String) {
            UIPasteboard.generalPasteboard.string = text
        }
    }
}
