import com.ensody.buildlogic.setupBuildLogic
import org.gradle.internal.os.OperatingSystem
import java.io.File
import java.util.Properties

plugins {
    id("com.ensody.build-logic.androidapp")
    id("com.ensody.build-logic.compose")
}

android {
    defaultConfig {
        applicationId = "com.autachi.vpn"
    }
}

setupBuildLogic {
    dependencies {
        implementation(project(":shared"))
        implementation(libs.androidx.activity)
        implementation(libs.androidx.core)
        implementation(libs.androidx.appcompat)
        implementation(libs.androidx.annotation)
        // UniFFI-generated Kotlin bindings use JNA to load libautachi_vpn_mobile.so.
        implementation("net.java.dev.jna:jna:5.19.1@aar")
    }
}

// After setupBuildLogic, which sets a default versionCode.
android {
    defaultConfig {
        // Raise this for every upload to Google Play, even with a new version.
        // The version itself comes from Cargo.toml.
        versionCode = 2
    }
}

// --- Rust / cargo-ndk integration -----------------------------------------
// Builds libautachi_vpn_mobile.so for both ABIs straight into the jniLibs source set so
// the APK packages them. Requires cargo-ndk + the android rust targets on PATH.
//
// The UniFFI bindings (autachi_vpn_mobile.kt) are generated from the Rust metadata
// into build/generated/uniffi/kotlin and added to the main source set below,
// mirroring the iOS build (app-ios/scripts/build-autachi-vpn-mobile.sh).  They are
// regenerated automatically on every build (wired into preBuild below)
// whenever the autachi-vpn-mobile sources change and are never committed: the
// generated Kotlin checks the API checksums at load time, and a stale file
// would fail at runtime with a "UniFFI checksum mismatch" error.

val repoRoot = rootDir.parentFile
val jniLibsDir = layout.projectDirectory.dir("src/main/jniLibs")

// Build the Rust core without `--release` (debug profile) for debugging:
// enables `trace!`/`debug!` logging (autachi-vpn-mobile's default log filter widens
// in debug builds) and keeps symbols.  Set `vpnRustDebug=true` in
// local.properties (machine-local, gitignored — never committed), or pass
// `-PvpnRustDebug=true` on the command line.  Do not ship with this on.
val debugRust = run {
    val localProps = Properties().apply {
        val f = rootProject.file("local.properties")
        if (f.exists()) f.inputStream().use { load(it) }
    }
    (findProperty("vpnRustDebug") as String?)
        ?.toBoolean()
        ?: (localProps.getProperty("vpnRustDebug") ?: "false").toBoolean()
}

/** The cargo executable (absolute path when in ~/.cargo/bin) plus a PATH that
 * includes ~/.cargo/bin, so Android Studio launches (which don't inherit the
 * shell PATH) still find cargo and its subcommands. */
fun cargoOnPath(): Pair<String, String> {
    val cargoBin = File(System.getProperty("user.home"), ".cargo/bin")
    val cargoExe = if (OperatingSystem.current().isWindows) "cargo.exe" else "cargo"
    val cargo = File(cargoBin, cargoExe).let { if (it.exists()) it.absolutePath else cargoExe }
    val sep = File.pathSeparator
    return cargo to "${cargoBin.absolutePath}$sep${System.getenv("PATH") ?: ""}"
}

val cargoNdkBuild = tasks.register<Exec>("cargoNdkBuild") {
    group = "rust"
    description = "Cross-compile autachi-vpn-mobile into src/main/jniLibs for each ABI"
    workingDir = repoRoot

    val (cargo, path) = cargoOnPath()
    val ndkHome = System.getenv("ANDROID_NDK_HOME")
        ?: ndkHomeFromSdk()

    environment("PATH", path)
    environment("ANDROID_NDK_HOME", ndkHome)
    environment("CARGO_NDK_OUTPUT_DIR", jniLibsDir.asFile.absolutePath)

    // Built in release so the shipped .so is stripped and small; with
    // `debugRust` (vpnRustDebug) the debug profile is used instead, which
    // keeps trace!/debug! logs and symbols.
    commandLine(
        listOf(
            cargo, "ndk",
            "-t", "arm64-v8a",
            "-t", "x86_64",
            "-o", jniLibsDir.asFile.absolutePath,
            "build",
        ) + if (debugRust) emptyList() else listOf("--release") +
            listOf("-p", "autachi-vpn-mobile"),
    )

    // autachi-vpn-mobile statically links iroh into libautachi_vpn_mobile.so; cargo-ndk
    // still drops its standalone cdylib artifacts (libiroh*.so, ...) into
    // jniLibs alongside it. Nothing loads those at runtime, so prune
    // everything except our own lib to keep them out of the APK.
    doLast {
        jniLibsDir.asFile.walkBottomUp()
            .filter { it.isFile && it.name.endsWith(".so") && it.name != "libautachi_vpn_mobile.so" }
            .forEach { it.delete() }
    }
}

// The UniFFI bindings are platform-independent: one autachi_vpn_mobile.kt drives any
// ABI's libautachi_vpn_mobile.so. The bindgen reads the metadata from a *host* build
// (fast, no NDK needed) — on macOS that is a .dylib, on Linux a .so, on
// Windows a .dll.  Both tasks always run (`upToDateWhen { false }`): cargo is
// incremental on top, and the alternative — Gradle tracking cargo's whole
// dependency tree (autachi-vpn-mobile → autachi-vpn → iroh-utils) plus the generated output
// — has proven unreliable (stale UP-TO-DATE decisions).  Correctness wins
// over the ~1s this costs per build.

val libExt = when {
    OperatingSystem.current().isMacOsX -> "dylib"
    OperatingSystem.current().isWindows -> "dll"
    else -> "so"
}
val hostLib = File(
    repoRoot,
    if (debugRust) "target/debug/libautachi_vpn_mobile.$libExt"
    else "target/release/libautachi_vpn_mobile.$libExt",
)

// Generated output lives in the build dir (gitignored) and is added to the
// main source set below, so the committed tree stays free of generated files.
val uniffiBindingsDir = layout.buildDirectory.dir("generated/uniffi/kotlin")

val buildVpnMobileHost = tasks.register<Exec>("buildVpnMobileHost") {
    group = "rust"
    description = "Build autachi-vpn-mobile for the host (UniFFI bindgen input)"
    workingDir = repoRoot
    val (cargo, path) = cargoOnPath()
    environment("PATH", path)
    // Release, matching the shipped Android libs; with `debugRust` the debug
    // profile is used instead (symbols + trace!/debug! logs).
    commandLine(
        listOf(cargo, "build") + if (debugRust) emptyList() else listOf("--release") +
            listOf("-p", "autachi-vpn-mobile"),
    )
    outputs.upToDateWhen { false }
}

val generateUniffiBindings = tasks.register<Exec>("generateUniffiBindings") {
    group = "rust"
    description = "Regenerate the UniFFI Kotlin bindings into build/generated/uniffi/kotlin"
    dependsOn(buildVpnMobileHost)
    workingDir = repoRoot
    val (cargo, path) = cargoOnPath()
    environment("PATH", path)

    commandLine(
        cargo, "run", "-q", "-p", "autachi-vpn-mobile", "--bin", "uniffi-bindgen", "--",
        "generate",
        "--library", hostLib.absolutePath,
        "--language", "kotlin",
        "--out-dir", uniffiBindingsDir.get().asFile.absolutePath,
        "--no-format",
    )
    outputs.upToDateWhen { false }
}

// The generated UniFFI Kotlin bindings are part of the main source set.  A
// plain File (not a Provider) is required here: AGP 9 rejects Provider
// instances in the SourceSet API.  The preBuild wiring below guarantees the
// file exists before any Kotlin compiles.
android {
    sourceSets["main"].kotlin.directories.add(uniffiBindingsDir.get().asFile.absolutePath)
}

tasks.named("preBuild").configure {
    dependsOn(cargoNdkBuild)
    // Regenerate the UniFFI bindings before any Kotlin compiles, so the
    // bindings can never drift from the Rust metadata (a stale file fails
    // at runtime with a UniFFI checksum mismatch).
    dependsOn(generateUniffiBindings)
}

/** The newest installed NDK, or throw if none is found. */
fun ndkHomeFromSdk(): String {
    val sdkHome = System.getenv("ANDROID_HOME")
        ?: "${System.getProperty("user.home")}/Library/Android/sdk"
    val ndkDir = File(sdkHome, "ndk")
    val versions = ndkDir.listFiles()?.filter { it.isDirectory }?.map { it.name }?.sorted()
        ?: emptyList()
    require(versions.isNotEmpty()) { "no NDK found under $ndkDir; set ANDROID_NDK_HOME" }
    return File(ndkDir, versions.last()).absolutePath
}
