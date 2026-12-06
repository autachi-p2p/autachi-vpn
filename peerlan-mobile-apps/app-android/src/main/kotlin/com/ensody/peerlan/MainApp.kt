package com.ensody.peerlan

import android.app.Application

class MainApp : Application() {
    override fun onCreate() {
        super.onCreate()
        // Register the JavaVM + Context with the Rust core before anything
        // builds an iroh endpoint (iroh-dns reads Android's system DNS over
        // JNI).  Idempotent.
        VpnNative.ensureInitialized(this)
        AndroidVpnController.init(this)
        VpnControllerProvider.register(AndroidVpnController)
    }
}
