package com.ensody.peerlan

import android.Manifest
import android.content.Intent
import android.content.pm.PackageManager
import android.graphics.Color
import android.net.Uri
import android.os.Build
import android.os.Bundle
import android.view.WindowManager
import androidx.activity.SystemBarStyle
import androidx.activity.compose.setContent
import androidx.activity.enableEdgeToEdge
import androidx.activity.result.contract.ActivityResultContracts
import androidx.appcompat.app.AppCompatActivity
import androidx.lifecycle.lifecycleScope
import com.ensody.peerlan.resources.Res
import com.ensody.peerlan.resources.cant_read_file
import com.ensody.peerlan.resources.vpn_denied
import kotlin.concurrent.thread
import kotlinx.coroutines.launch
import kotlinx.coroutines.runBlocking
import org.jetbrains.compose.resources.getString

class MainActivity : AppCompatActivity() {
    private val statusBarStyle: SystemBarStyle
        get() = SystemBarStyle.auto(
            lightScrim = Color.TRANSPARENT,
            darkScrim = Color.TRANSPARENT,
        )

    private val vpnConsent =
        registerForActivityResult(ActivityResultContracts.StartActivityForResult()) { result ->
            if (result.resultCode == RESULT_OK) {
                AndroidVpnController.startVpn()
            } else {
                lifecycleScope.launch {
                    AndroidVpnController.reportError(getString(Res.string.vpn_denied))
                }
            }
        }

    private val notificationPermission =
        registerForActivityResult(ActivityResultContracts.RequestPermission()) {
            /* granted or not, the foreground service runs either way */
        }

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        enableEdgeToEdge(statusBarStyle)
        window.addFlags(WindowManager.LayoutParams.FLAG_SECURE)
        AndroidVpnController.consentLauncher = { vpnConsent.launch(it) }
        requestNotificationPermissionIfNeeded()
        setContent {
            MainUi()
        }
        if (savedInstanceState == null) {
            handleInvite(intent)
        }
    }

    override fun onNewIntent(intent: Intent) {
        super.onNewIntent(intent)
        handleInvite(intent)
    }

    /**
     * Hands an opened or shared invite (a `.peerlan` file or its text) to the
     * UI, which asks before importing it.
     */
    private fun handleInvite(intent: Intent) {
        val text = intent.getStringExtra(Intent.EXTRA_TEXT)
        val uri = when (intent.action) {
            Intent.ACTION_VIEW -> intent.data
            Intent.ACTION_SEND -> intent.streamUri()
            else -> null
        }
        when {
            uri != null -> thread(name = "read-invite") {
                try {
                    IncomingInvites.open(readInvite(uri))
                } catch (e: Exception) {
                    val cantRead = runBlocking { getString(Res.string.cant_read_file) }
                    AndroidVpnController.reportError("$cantRead: ${e.message}")
                }
            }
            intent.action == Intent.ACTION_SEND && !text.isNullOrBlank() -> IncomingInvites.open(text)
        }
    }

    private fun Intent.streamUri(): Uri? =
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
            getParcelableExtra(Intent.EXTRA_STREAM, Uri::class.java)
        } else {
            @Suppress("DEPRECATION")
            getParcelableExtra(Intent.EXTRA_STREAM)
        }

    /** Reads the invite, refusing files far larger than any invite. */
    private fun readInvite(uri: Uri): String {
        val bytes = contentResolver.openInputStream(uri)?.use { input ->
            input.readNBytesCompat(MAX_INVITE_BYTES + 1)
        } ?: error("no access")
        if (bytes.size > MAX_INVITE_BYTES) error("too large for an invite")
        return bytes.decodeToString()
    }

    private fun java.io.InputStream.readNBytesCompat(limit: Int): ByteArray {
        val out = java.io.ByteArrayOutputStream()
        val buffer = ByteArray(8192)
        while (out.size() < limit) {
            val read = read(buffer, 0, minOf(buffer.size, limit - out.size()))
            if (read < 0) break
            out.write(buffer, 0, read)
        }
        return out.toByteArray()
    }

    override fun onDestroy() {
        AndroidVpnController.consentLauncher = null
        super.onDestroy()
    }

    // The foreground-service notification is only visible on Android 13+ when
    // the user grants the notification permission.
    private fun requestNotificationPermissionIfNeeded() {
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU &&
            checkSelfPermission(Manifest.permission.POST_NOTIFICATIONS) != PackageManager.PERMISSION_GRANTED
        ) {
            notificationPermission.launch(Manifest.permission.POST_NOTIFICATIONS)
        }
    }
}

/** A full invite with many members and relays stays well below this. */
private const val MAX_INVITE_BYTES = 1024 * 1024
