#!/usr/bin/env bash
# Builds AutachiVpnMobile.xcframework (the autachi-vpn-mobile Rust core + UniFFI Swift
# bindings) for iOS.  Idempotent: skips when the xcframework is newer than the
# Rust sources.  Run from any directory; paths are resolved relative to the
# repo root.
set -euo pipefail

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../../.." && pwd)"
APP_IOS="$REPO_ROOT/autachi-vpn-mobile-apps/app-ios"
OUT_DIR="$APP_IOS/Frameworks"
XCFRAMEWORK="$OUT_DIR/AutachiVpnMobile.xcframework"
BINDINGS_DIR="$APP_IOS/Sources/AutachiVpnMobile"

# Xcode sets MARKETING_VERSION. The project has the version it was generated with.
version="$("$REPO_ROOT/scripts/version.sh")"
if [ "${MARKETING_VERSION:-$version}" != "$version" ]; then
    echo "error: the Xcode project has version $MARKETING_VERSION, but Cargo.toml $version: run generate-project.sh" >&2
    exit 1
fi

# Make cargo work in Xcode build phases:
# - Xcode doesn't inherit the shell's PATH, so ~/.cargo/bin is missing.
# - Xcode's PATH starts with the toolchain's own clang, which has no default
#   SDK, unlike the /usr/bin one. The host build below needs that default.
# - SDKROOT points at the iOS SDK, which is also wrong for the host build.
export PATH="${CARGO_HOME:-$HOME/.cargo}/bin:/usr/bin:$PATH"
unset SDKROOT

# The Rust core needs a modern deployment target (aws-lc's ___chkstk_darwin is
# not available on the default iOS 10 min), but not a newer one than the app's
# (see project.yml).
export IPHONEOS_DEPLOYMENT_TARGET=16.0

# Skip when up to date: the xcframework exists and no Rust source that feeds
# it is newer.
needs_rebuild() {
    [ -d "$XCFRAMEWORK" ] || return 0
    [ -f "$BINDINGS_DIR/autachi_vpn_mobile.swift" ] || return 0
    local newest
    newest="$(find "$REPO_ROOT/autachi-vpn-mobile/src" "$REPO_ROOT/autachi-vpn/src" \
        "$REPO_ROOT/autachi-vpn-mobile/Cargo.toml" "$REPO_ROOT/autachi-vpn/Cargo.toml" \
        -type f -newer "$XCFRAMEWORK/Info.plist" -print -quit 2>/dev/null)"
    [ -n "$newest" ]
}

if ! needs_rebuild; then
    echo "AutachiVpnMobile.xcframework is up to date"
    exit 0
fi

cd "$REPO_ROOT"
mkdir -p "$OUT_DIR" "$BINDINGS_DIR"

echo "==> Building autachi-vpn-mobile for iOS device + simulator"
# `cargo rustc --crate-type staticlib` overrides the crate-type from
# Cargo.toml, which cannot list staticlib globally (Android needs the cdylib).
cargo rustc -p autachi-vpn-mobile --lib --target aarch64-apple-ios --release \
    --crate-type staticlib
cargo rustc -p autachi-vpn-mobile --lib --target aarch64-apple-ios-sim --release \
    --crate-type staticlib

echo "==> Generating UniFFI Swift bindings"
cargo build --release -p autachi-vpn-mobile # host build, input for library-mode bindgen
rm -rf /tmp/autachi-vpn-uniffi-swift
cargo run -q -p autachi-vpn-mobile --bin uniffi-bindgen -- generate \
    --library target/release/libautachi_vpn_mobile.dylib \
    --language swift --out-dir /tmp/autachi-vpn-uniffi-swift --no-format

# Scaffold a per-platform framework around the static archive.  The framework
# is named after the UniFFI module (`autachi_vpn_mobileFFI`, what the generated Swift
# bindings import) so Clang's `-F` module lookup finds it.
scaffold_framework() {
    local lib="$1" framework="$2"
    rm -rf "$framework"
    mkdir -p "$framework/Headers" "$framework/Modules"
    cp "$lib" "$framework/autachi_vpn_mobileFFI"
    cp /tmp/autachi-vpn-uniffi-swift/autachi_vpn_mobileFFI.h "$framework/Headers/"
    cat > "$framework/Modules/module.modulemap" <<'EOF'
framework module autachi_vpn_mobileFFI {
    header "autachi_vpn_mobileFFI.h"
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
    <key>CFBundleExecutable</key><string>autachi_vpn_mobileFFI</string>
    <key>CFBundleIdentifier</key><string>com.autachi.vpn.mobileFFI</string>
    <key>CFBundleInfoDictionaryVersion</key><string>6.0</string>
    <key>CFBundleName</key><string>autachi_vpn_mobileFFI</string>
    <key>CFBundlePackageType</key><string>FMWK</string>
    <key>CFBundleShortVersionString</key><string>1.0</string>
    <key>CFBundleVersion</key><string>1</string>
</dict>
</plist>
EOF
}

echo "==> Assembling AutachiVpnMobile.xcframework"
DEVICE_FW="$OUT_DIR/build/ios-arm64/autachi_vpn_mobileFFI.framework"
SIM_FW="$OUT_DIR/build/ios-arm64-simulator/autachi_vpn_mobileFFI.framework"
scaffold_framework "target/aarch64-apple-ios/release/libautachi_vpn_mobile.a" "$DEVICE_FW"
scaffold_framework "target/aarch64-apple-ios-sim/release/libautachi_vpn_mobile.a" "$SIM_FW"

rm -rf "$XCFRAMEWORK"
xcodebuild -create-xcframework \
    -framework "$DEVICE_FW" \
    -framework "$SIM_FW" \
    -output "$XCFRAMEWORK"
rm -rf "$OUT_DIR/build"

echo "==> Copying UniFFI Swift bindings"
cp /tmp/autachi-vpn-uniffi-swift/autachi_vpn_mobile.swift "$BINDINGS_DIR/autachi_vpn_mobile.swift"

echo "AutachiVpnMobile.xcframework built"
