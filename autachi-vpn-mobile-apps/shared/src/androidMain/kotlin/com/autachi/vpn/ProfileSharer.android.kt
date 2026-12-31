package com.autachi.vpn

import android.content.ClipData
import android.content.Context
import android.content.Intent
import androidx.compose.runtime.Composable
import androidx.compose.runtime.remember
import androidx.compose.ui.platform.LocalContext
import androidx.core.content.FileProvider

@Composable
public actual fun rememberProfileSharer(): (ProfileFile) -> Unit {
    val context = LocalContext.current
    return remember(context) { { profile -> share(context, profile) } }
}

private fun share(context: Context, profile: ProfileFile) {
    val dir = context.cacheDir.resolve("profiles")
    // The apps that got an earlier profile are done with it.
    dir.deleteRecursively()
    dir.mkdirs()
    val file = dir.resolve(profile.name)
    file.writeText(profile.text)
    val uri = FileProvider.getUriForFile(context, "${context.packageName}.files", file)
    val intent = Intent(Intent.ACTION_SEND)
        .setType("application/octet-stream")
        .putExtra(Intent.EXTRA_STREAM, uri)
        .addFlags(Intent.FLAG_GRANT_READ_URI_PERMISSION)
    // Lets the system's dialog read the file for its preview, too.
    intent.clipData = ClipData.newRawUri(null, uri)
    context.startActivity(Intent.createChooser(intent, null))
}
