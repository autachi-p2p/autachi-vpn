#!/usr/bin/env bash
# Builds PeerLanMobile.xcframework (the peerlan-mobile Rust core + UniFFI Swift
# bindings) for iOS.  Idempotent: skips when the xcframework is newer than the
# Rust sources.  Run from any directory; paths are resolved relative to the
# repo root.
set -euo pipefail

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../../.." && pwd)"
APP_IOS="$REPO_ROOT/peerlan-mobile-apps/app-ios"
OUT_DIR="$APP_IOS/Frameworks"
XCFRAMEWORK="$OUT_DIR/PeerLanMobile.xcframework"
BINDINGS_DIR="$APP_IOS/Sources/PeerLanMobile"

# Make cargo work in Xcode build phases:
# - Xcode doesn't inherit the shell's PATH, so ~/.cargo/bin is missing.
# - Xcode's PATH starts with the toolchain's own clang, which has no default
#   SDK, unlike the /usr/bin one. The host build below needs that default.
# - SDKROOT points at the iOS SDK, which is also wrong for the host build.
export PATH="${CARGO_HOME:-$HOME/.cargo}/bin:/usr/bin:$PATH"
unset SDKROOT

# Kotlin/Native's Swift export and the app both target iOS 18+; the Rust core
# also needs a modern deployment target (aws-lc's ___chkstk_darwin is not
# available on the default iOS 10 min).
export IPHONEOS_DEPLOYMENT_TARGET=16.0

# Skip when up to date: the xcframework exists and no Rust source that feeds
# it is newer.
needs_rebuild() {
    [ -d "$XCFRAMEWORK" ] || return 0
    [ -f "$BINDINGS_DIR/peerlan_mobile.swift" ] || return 0
    local newest
    newest="$(find "$REPO_ROOT/peerlan-mobile/src" "$REPO_ROOT/peerlan/src" \
        "$REPO_ROOT/peerlan-mobile/Cargo.toml" "$REPO_ROOT/peerlan/Cargo.toml" \
        -type f -newer "$XCFRAMEWORK/Info.plist" -print -quit 2>/dev/null)"
    [ -n "$newest" ]
}

if ! needs_rebuild; then
    echo "PeerLanMobile.xcframework is up to date"
    exit 0
fi

cd "$REPO_ROOT"
mkdir -p "$OUT_DIR" "$BINDINGS_DIR"

echo "==> Building peerlan-mobile for iOS device + simulator"
# `cargo rustc --crate-type staticlib` overrides the crate-type from
# Cargo.toml, which cannot list staticlib globally (Android needs the cdylib).
cargo rustc -p peerlan-mobile --lib --target aarch64-apple-ios --release \
    --crate-type staticlib
cargo rustc -p peerlan-mobile --lib --target aarch64-apple-ios-sim --release \
    --crate-type staticlib

echo "==> Generating UniFFI Swift bindings"
cargo build --release -p peerlan-mobile # host build, input for library-mode bindgen
rm -rf /tmp/peerlan-uniffi-swift
cargo run -q -p peerlan-mobile --bin uniffi-bindgen -- generate \
    --library target/release/libpeerlan_mobile.dylib \
    --language swift --out-dir /tmp/peerlan-uniffi-swift --no-format

# Scaffold a per-platform framework around the static archive.  The framework
# is named after the UniFFI module (`peerlan_mobileFFI`, what the generated Swift
# bindings import) so Clang's `-F` module lookup finds it.
scaffold_framework() {
    local lib="$1" framework="$2"
    rm -rf "$framework"
    mkdir -p "$framework/Headers" "$framework/Modules"
    cp "$lib" "$framework/peerlan_mobileFFI"
    cp /tmp/peerlan-uniffi-swift/peerlan_mobileFFI.h "$framework/Headers/"
    cat > "$framework/Modules/module.modulemap" <<'EOF'
framework module peerlan_mobileFFI {
    header "peerlan_mobileFFI.h"
    export *
    use "Darwin"
    use "_Builtin_stdbool"
    use "_Builtin_stdint"
}
EOF
    cat > "$framework/Info.plist" <<EOF
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
    <key>CFBundleExecutable</key><string>peerlan_mobileFFI</string>
    <key>CFBundleIdentifier</key><string>com.ensody.peerlan.peerlanMobileFFI</string>
    <key>CFBundleInfoDictionaryVersion</key><string>6.0</string>
    <key>CFBundleName</key><string>peerlan_mobileFFI</string>
    <key>CFBundlePackageType</key><string>FMWK</string>
    <key>CFBundleShortVersionString</key><string>1.0</string>
    <key>CFBundleVersion</key><string>1</string>
</dict>
</plist>
EOF
}

echo "==> Assembling PeerLanMobile.xcframework"
DEVICE_FW="$OUT_DIR/build/ios-arm64/peerlan_mobileFFI.framework"
SIM_FW="$OUT_DIR/build/ios-arm64-simulator/peerlan_mobileFFI.framework"
scaffold_framework "target/aarch64-apple-ios/release/libpeerlan_mobile.a" "$DEVICE_FW"
scaffold_framework "target/aarch64-apple-ios-sim/release/libpeerlan_mobile.a" "$SIM_FW"

rm -rf "$XCFRAMEWORK"
xcodebuild -create-xcframework \
    -framework "$DEVICE_FW" \
    -framework "$SIM_FW" \
    -output "$XCFRAMEWORK"
rm -rf "$OUT_DIR/build"

echo "==> Copying UniFFI Swift bindings"
cp /tmp/peerlan-uniffi-swift/peerlan_mobile.swift "$BINDINGS_DIR/peerlan_mobile.swift"

echo "PeerLanMobile.xcframework built"
