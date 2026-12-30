package com.autachi.vpn

import androidx.compose.runtime.Composable
import androidx.compose.runtime.remember
import androidx.compose.ui.uikit.LocalUIViewController
import platform.CoreGraphics.CGRectGetMidX
import platform.CoreGraphics.CGRectGetMidY
import platform.CoreGraphics.CGRectMake
import platform.Foundation.NSFileManager
import platform.Foundation.NSTemporaryDirectory
import platform.Foundation.NSURL
import platform.Foundation.writeToURL
import platform.UIKit.UIActivityViewController
import platform.UIKit.UIViewController
import platform.UIKit.popoverPresentationController

@Composable
public actual fun rememberInviteSharer(): (InviteFile) -> Unit {
    val controller = LocalUIViewController.current
    return remember(controller) { { invite -> share(controller, invite) } }
}

private fun share(controller: UIViewController, invite: InviteFile) {
    val file = NSURL.fileURLWithPath(NSTemporaryDirectory() + invite.name)
    if (!invite.text.toNSData().writeToURL(file, atomically = true)) {
        throw VpnNetworkException("can't write ${invite.name}")
    }
    val sheet = UIActivityViewController(listOf(file), applicationActivities = null)
    sheet.completionWithItemsHandler = { _, _, _, _ ->
        NSFileManager.defaultManager.removeItemAtURL(file, error = null)
    }
    // An iPad shows the sheet as a popover, which needs a position.
    val view = controller.view
    sheet.popoverPresentationController?.run {
        sourceView = view
        sourceRect = CGRectMake(CGRectGetMidX(view.bounds), CGRectGetMidY(view.bounds), 0.0, 0.0)
        permittedArrowDirections = 0u
    }
    controller.presentViewController(sheet, animated = true, completion = null)
}
