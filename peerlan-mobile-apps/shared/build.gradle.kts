@file:OptIn(org.jetbrains.kotlin.gradle.ExperimentalKotlinGradlePluginApi::class)

import com.ensody.buildlogic.setupBuildLogic
import org.jetbrains.kotlin.gradle.tasks.KotlinNativeCompile

plugins {
    id("com.ensody.build-logic.androidlib")
    id("com.ensody.build-logic.kmp")
    id("com.ensody.build-logic.compose")
    alias(libs.plugins.kotlin.serialization)
}

// The Swift export bridge (Kotlin 2.4.20) compiles *generated* Kotlin code
// that still trips warnings (kotlinx.coroutines opt-in, redundant elvis).
// Those aren't ours to fix, so relax the strict -Werror only for the
// SwiftExport compilations; everything else stays warnings-as-errors.
tasks.matching { it.name.startsWith("compileSwiftExportMainKotlin") }
    .configureEach {
        (this as KotlinNativeCompile).compilerOptions.allWarningsAsErrors.set(false)
    }

setupBuildLogic {
    kotlin {
        dependencies {
            api(libs.coroutines.core)
            api(libs.reactivestate.compose)
            api(libs.compose.material3)
            api(libs.compose.material3.windowSizeClass)
            api(libs.compose.navigation3.ui)
            api(libs.compose.navigation3.viewmodel)
            api(libs.androidx.lifecycle.runtime.compose)
            api(libs.compose.resources)
            api(libs.compose.tooling)
            api(libs.compose.ui)
            implementation(libs.kotlinx.serialization.json)
        }

        sourceSets.getByName("androidMain").dependencies {
            implementation(libs.androidx.activity.compose)
        }

        // Deprecated in favor of `export { swift { } }`, but with that one
        // Kotlin 2.5.0 generates Swift code for androidx.lifecycle that
        // doesn't compile.
        @Suppress("DEPRECATION")
        swiftExport {
            moduleName = "Shared"

            flattenPackage = "com.ensody.peerlan"
        }

        // C bridge into libpeerlan_mobile for the app process (node identity +
        // DNS entries; the tunnel itself runs in the PacketTunnelProvider
        // extension via the UniFFI Swift bindings).  The symbols are provided
        // by the iOS app target.
        iosArm64 {
            compilations.getByName("main") {
                cinterops.create("peerlanBridge") {
                    packageName("peerlanBridge")
                    header("src/iosMain/cinterop/vpn_bridge.h")
                }
            }
        }
        iosSimulatorArm64 {
            compilations.getByName("main") {
                cinterops.create("peerlanBridge") {
                    packageName("peerlanBridge")
                    header("src/iosMain/cinterop/vpn_bridge.h")
                }
            }
        }
    }
}
