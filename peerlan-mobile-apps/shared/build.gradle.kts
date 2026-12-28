import com.ensody.buildlogic.setupBuildLogic

plugins {
    id("com.ensody.build-logic.androidlib")
    id("com.ensody.build-logic.kmp")
    id("com.ensody.build-logic.compose")
    alias(libs.plugins.kotlin.serialization)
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

        listOf(iosArm64(), iosSimulatorArm64()).forEach { target ->
            // Not Swift export, because that needs iOS 18.
            target.binaries.framework {
                baseName = "Shared"
                isStatic = true
            }
            // C bridge into libpeerlan_mobile for the app process (node
            // identity + DNS entries; the tunnel itself runs in the
            // PacketTunnelProvider extension via the UniFFI Swift bindings).
            // The symbols are provided by the iOS app target.
            target.compilations.getByName("main") {
                cinterops.create("peerlanBridge") {
                    packageName("peerlanBridge")
                    header("src/iosMain/cinterop/vpn_bridge.h")
                }
            }
        }
    }
}

// The desktop app uses the same texts, see doc/translations.md.
compose.resources {
    publicResClass = true
    generateResClass = always
    packageOfResClass = "com.ensody.peerlan.resources"
    customDirectory(
        sourceSetName = "commonMain",
        directoryProvider = provider { layout.projectDirectory.dir("../../translations") },
    )
}
