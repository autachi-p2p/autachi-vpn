package com.ensody.peerlan

import androidx.compose.ui.window.ComposeUIViewController
import platform.UIKit.UIViewController

/**
 * The Compose Multiplatform UI as a `UIViewController` for the iOS app.
 *
 * Registers the iOS [VpnController] before the first frame so the shared UI can
 * resolve it.  Called once by the app at startup.
 */
public fun MainViewController(): UIViewController {
    VpnControllerProvider.register(IosVpnController)
    return ComposeUIViewController { MainUi() }
}
