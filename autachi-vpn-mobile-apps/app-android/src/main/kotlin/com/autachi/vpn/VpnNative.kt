package com.autachi.vpn

import android.content.Context

/**
 * Loads `libautachi_vpn_mobile.so` and registers the app's JavaVM + Context with the
 * Rust core (ndk-context) exactly once per process.
 *
 * iroh-dns reads Android's system DNS servers over JNI through ndk-context;
 * without the init, reading them would panic with "android context
 * was not initialized".  The UniFFI bindings load the library via JNA, which
 * does not register JNI native methods, so we also load it with
 * `System.loadLibrary` here and call the Rust-side init once at startup.
 */
object VpnNative {
    @Volatile
    private var done = false

    init {
        System.loadLibrary("autachi_vpn_mobile")
    }

    /** Rust JNI export: `Java_com_autachi_vpn_VpnNative_nativeInit`. */
    private external fun nativeInit(context: Context)

    @Synchronized
    fun ensureInitialized(context: Context) {
        if (done) return
        nativeInit(context.applicationContext)
        done = true
    }
}
