package com.ensody.peerlan

import android.content.BroadcastReceiver
import android.content.Context
import android.content.Intent

/**
 * Restarts the VPN after a reboot when it was running before (the "enabled"
 * intent is persisted).  A manual stop clears that intent, so the VPN does not
 * come back after a reboot then.  With the system's always-on VPN feature the
 * service is started by the system itself, making this receiver redundant.
 */
class BootReceiver : BroadcastReceiver() {
    override fun onReceive(context: Context, intent: Intent) {
        if (intent.action == Intent.ACTION_BOOT_COMPLETED && VpnPrefs.isEnabled(context)) {
            context.startForegroundService(Intent(context, VpnTunnelService::class.java))
        }
    }
}
