package com.ensody.peerlan

import android.Manifest
import android.content.Intent
import android.content.pm.PackageManager
import android.graphics.Color
import android.os.Build
import android.os.Bundle
import android.view.WindowManager
import androidx.activity.SystemBarStyle
import androidx.activity.compose.setContent
import androidx.activity.enableEdgeToEdge
import androidx.activity.result.contract.ActivityResultContracts
import androidx.appcompat.app.AppCompatActivity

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
                AndroidVpnController.reportError("VPN consent denied")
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
