@file:Suppress("UnstableApiUsage")

package com.ensody.buildlogic

import com.android.build.api.dsl.KotlinMultiplatformAndroidLibraryTarget
import com.vanniktech.maven.publish.MavenPublishBaseExtension
import io.gitlab.arturbosch.detekt.extensions.DetektExtension
import org.gradle.api.Plugin
import org.gradle.api.Project
import org.gradle.api.plugins.JavaPlatformExtension
import org.gradle.api.plugins.catalog.CatalogPluginExtension
import org.gradle.kotlin.dsl.assign
import org.gradle.kotlin.dsl.findByType
import org.gradle.kotlin.dsl.get
import org.gradle.kotlin.dsl.repositories
import org.gradle.plugin.devel.GradlePluginDevelopmentExtension
import org.jetbrains.dokka.gradle.DokkaExtension
import org.jetbrains.kotlin.gradle.dsl.KotlinAndroidExtension
import org.jetbrains.kotlin.gradle.dsl.KotlinBaseExtension
import org.jetbrains.kotlin.gradle.dsl.KotlinJvmExtension
import org.jetbrains.kotlin.gradle.dsl.KotlinMultiplatformExtension

/** Base setup. */
class BaseBuildLogicPlugin : Plugin<Project> {
    override fun apply(target: Project) {}
}

fun Project.initBuildLogic() {
    group = "com.ensody.peerlan"

    initBuildLogicBase {
        setupRepositories()
    }
}

fun Project.setupRepositories() {
    repositories {
        google()
        mavenCentral()
        if (System.getenv("RUNNING_ON_CI") != "true") {
            mavenLocal()
        }
    }
}

fun Project.setupBuildLogic(block: Project.() -> Unit) {
    setupBuildLogicBase {
        setupRepositories()
        if (extensions.findByType<JavaPlatformExtension>() != null) {
            setupPlatformProject()
        }
        if (extensions.findByType<KotlinAndroidExtension>() != null) {
            setupAndroidApp(coreLibraryDesugaring = rootLibs.findLibrary("desugarJdkLibs").get())
        }
        extensions.findByType<KotlinMultiplatformExtension>()?.let {
            if (it.extensions.findByType<KotlinMultiplatformAndroidLibraryTarget>() != null) {
                setupAndroidLib(coreLibraryDesugaring = rootLibs.findLibrary("desugarJdkLibs").get())
            }
            setupKmp {
                iosArm64()
                iosSimulatorArm64()

                compilerOptions {
                    optIn.add("kotlinx.coroutines.ExperimentalCoroutinesApi")
                    optIn.add("kotlinx.coroutines.ExperimentalForInheritanceCoroutinesApi")
                    optIn.add("kotlinx.coroutines.FlowPreview")
                    optIn.add("com.ensody.reactivestate.ExperimentalReactiveStateApi")
                }

                sourceSets["jvmCommonTest"].dependencies {
                    implementation(rootLibs.findLibrary("kotlin-test-junit").get())
                    implementation(rootLibs.findLibrary("junit").get())
                }
            }
            tasks.register("testAll") {
                group = "verification"
                dependsOn(
                    "testAndroidHostTest",
                    "jvmTest",
                    "iosSimulatorArm64Test",
                    "iosX64Test",
                    "macosArm64Test",
                    "mingwX64Test",
                    "linuxX64Test",
                )
            }
        }
        if (extensions.findByType<KotlinBaseExtension>() != null) {
            setupKtLint(rootLibs.findLibrary("ktlint-cli").get())
        }
        if (extensions.findByType<KotlinJvmExtension>() != null) {
            setupKotlinJvm()
        }
        if (extensions.findByType<DetektExtension>() != null) {
            setupDetekt()
        }
        if (extensions.findByType<DokkaExtension>() != null) {
            setupDokka(copyright = "Ensody GmbH")
        }
        if (extensions.findByType<CatalogPluginExtension>() != null) {
            setupVersionCatalog()
        }
        if (extensions.findByType<GradlePluginDevelopmentExtension>() != null) {
            setupGradlePlugin(rootLibs.findVersion("kotlinForGradlePlugins").get().toString())
        }
        block()
    }
}
