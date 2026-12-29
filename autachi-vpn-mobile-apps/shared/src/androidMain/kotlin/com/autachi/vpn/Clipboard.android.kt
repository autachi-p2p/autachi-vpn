package com.autachi.vpn

import android.content.ClipData
import android.content.ClipboardManager
import androidx.compose.runtime.Composable
import androidx.compose.runtime.remember
import androidx.compose.ui.platform.LocalContext

@Composable
public actual fun rememberClipboard(): ClipboardAccess {
    val context = LocalContext.current
    val clipboard = remember(context) {
        context.getSystemService(ClipboardManager::class.java)
    }
    return remember(context, clipboard) {
        object : ClipboardAccess {
            override fun read(): String? {
                val clip = clipboard?.primaryClip ?: return null
                if (clip.itemCount == 0) return null
                return clip.getItemAt(0)?.coerceToText(context)?.toString()
            }

            override fun write(text: String) {
                clipboard?.setPrimaryClip(ClipData.newPlainText("Autachi VPN", text))
            }
        }
    }
}
