package com.autachi.vpn

import androidx.compose.ui.uikit.OnFocusBehavior
import androidx.compose.ui.window.ComposeUIViewController
import platform.Foundation.NSArgumentDomain
import platform.Foundation.NSLocale
import platform.Foundation.NSUserDefaults
import platform.Foundation.preferredLanguages
import platform.UIKit.UIViewController

/**
 * The Compose Multiplatform UI as a `UIViewController` for the iOS app.
 *
 * Registers the iOS [VpnController] before the first frame so the shared UI can
 * resolve it.  Called once by the app at startup.
 */
public fun MainViewController(): UIViewController {
    selectTraditionalChinese()
    importPeerLan()
    prepareStorage()
    VpnControllerProvider.register(IosVpnController)
    return ComposeUIViewController(
        // MainUi makes room for the keyboard itself (imePadding). By default,
        // the whole view would additionally be moved up.
        configure = { onFocusBehavior = OnFocusBehavior.DoNothing },
    ) {
        MainUi()
    }
}

/**
 * Compose chooses the translation by language and region, so `zh-Hant-US` would
 * get Simplified Chinese. Replaces it with `zh-Hant-TW` while the app runs.
 */
private fun selectTraditionalChinese() {
    val language = NSLocale.preferredLanguages.firstOrNull() as? String
    if (language?.startsWith("zh-Hant") != true) return
    val defaults = NSUserDefaults.standardUserDefaults
    val arguments = defaults.volatileDomainForName(NSArgumentDomain)
    defaults.setVolatileDomain(
        arguments + ("AppleLanguages" to listOf("zh-Hant-TW")),
        forName = NSArgumentDomain,
    )
}
