package com.autachi.vpn

import android.content.ClipData
import android.content.Context
import android.content.Intent
import androidx.compose.runtime.Composable
import androidx.compose.runtime.remember
import androidx.compose.ui.platform.LocalContext
import androidx.core.content.FileProvider

@Composable
public actual fun rememberInviteSharer(): (InviteFile) -> Unit {
    val context = LocalContext.current
    return remember(context) { { invite -> share(context, invite) } }
}

private fun share(context: Context, invite: InviteFile) {
    val dir = context.cacheDir.resolve("invites")
    // The apps that got an earlier invite are done with it.
    dir.deleteRecursively()
    dir.mkdirs()
    val file = dir.resolve(invite.name)
    file.writeText(invite.text)
    val uri = FileProvider.getUriForFile(context, "${context.packageName}.files", file)
    val intent = Intent(Intent.ACTION_SEND)
        .setType("application/octet-stream")
        .putExtra(Intent.EXTRA_STREAM, uri)
        .addFlags(Intent.FLAG_GRANT_READ_URI_PERMISSION)
    // Lets the system's dialog read the file for its preview, too.
    intent.clipData = ClipData.newRawUri(null, uri)
    context.startActivity(Intent.createChooser(intent, null))
}
