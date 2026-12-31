package com.autachi.vpn

import androidx.compose.runtime.Composable
import androidx.compose.runtime.SideEffect
import androidx.compose.runtime.remember
import androidx.compose.ui.uikit.LocalUIViewController
import platform.Foundation.NSData
import platform.Foundation.NSURL
import platform.Foundation.create
import platform.UIKit.UIDocumentPickerDelegateProtocol
import platform.UIKit.UIDocumentPickerViewController
import platform.UniformTypeIdentifiers.UTTypeData
import platform.UniformTypeIdentifiers.UTTypePlainText
import platform.darwin.NSObject

@Composable
public actual fun rememberProfileFilePicker(
    onError: (Throwable) -> Unit,
    onPicked: (String) -> Unit,
): () -> Unit {
    val controller = LocalUIViewController.current
    val delegate = remember { ProfileDocumentPickerDelegate() }
    SideEffect {
        delegate.onError = onError
        delegate.onPicked = onPicked
    }
    return {
        val picker = UIDocumentPickerViewController(
            forOpeningContentTypes = listOf(UTTypePlainText, UTTypeData),
            asCopy = true,
        )
        picker.delegate = delegate
        controller.presentViewController(picker, animated = true, completion = null)
    }
}

private class ProfileDocumentPickerDelegate : NSObject(), UIDocumentPickerDelegateProtocol {
    var onError: (Throwable) -> Unit = {}
    var onPicked: (String) -> Unit = {}

    override fun documentPicker(
        controller: UIDocumentPickerViewController,
        didPickDocumentsAtURLs: List<*>,
    ) {
        val url = didPickDocumentsAtURLs.firstOrNull() as? NSURL ?: return
        val access = url.startAccessingSecurityScopedResource()
        try {
            val data: NSData = NSData.create(contentsOfURL = url)
                ?: error("no access")
            onPicked(data.toUtf8String())
        } catch (t: Throwable) {
            onError(t)
        } finally {
            if (access) url.stopAccessingSecurityScopedResource()
        }
    }

    override fun documentPickerWasCancelled(controller: UIDocumentPickerViewController) = Unit
}
