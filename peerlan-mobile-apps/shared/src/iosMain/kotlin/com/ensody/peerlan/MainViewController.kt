package com.ensody.peerlan

import androidx.compose.ui.uikit.OnFocusBehavior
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
    return ComposeUIViewController(
        // MainUi makes room for the keyboard itself (imePadding). By default,
        // the whole view would additionally be moved up.
        configure = { onFocusBehavior = OnFocusBehavior.DoNothing },
    ) {
        MainUi()
    }
}
