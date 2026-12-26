#!/bin/sh
# Builds the macOS installer for Apple and Intel processors. It contains the
# desktop app and the `peerlan` command, and starts the service.
#
#   scripts/build-macos.sh OUTPUT_DIR
#
# Writes PeerLAN.app and peerlan-VERSION.pkg. The version is the workspace
# version in Cargo.toml.
#
# Without the following, both stay unsigned and macOS only opens them after a
# confirmation in System Settings:
#   APP_IDENTITY        "Developer ID Application: …"
#   INSTALLER_IDENTITY  "Developer ID Installer: …"
#   NOTARY_PROFILE      a profile stored with `xcrun notarytool store-credentials`
#
# Everything is installed owned by root, because the service runs as root: a
# program that a user could replace would give that user root access.
set -eu

mkdir -p "$1"
output=$(cd "$1" && pwd)
cd "$(dirname "$0")/.."
version=$(sed -n '/^\[workspace.package\]/,/^\[profile/s/^version = "\(.*\)"/\1/p' Cargo.toml)
targets="aarch64-apple-darwin x86_64-apple-darwin"
export MACOSX_DEPLOYMENT_TARGET=11.0

staging=$(mktemp -d)
trap 'rm -rf "$staging"' EXIT

# shellcheck disable=SC2086 # one argument per target
rustup target add $targets
for target in $targets; do
  cargo build --release --locked --target "$target" -p peerlan-cli -p peerlan-desktop --bins
done

# Combines the builds of both processors.
# universal PROGRAM OUTPUT
universal() {
  lipo -create -output "$2" \
    "target/aarch64-apple-darwin/release/$1" "target/x86_64-apple-darwin/release/$1"
}

root=$staging/root
app=$root/Applications/PeerLAN.app
mkdir -p "$root/usr/local/bin"
universal peerlan "$root/usr/local/bin/peerlan"
scripts/sign-macos.sh "$root/usr/local/bin/peerlan"
universal peerlan-desktop "$staging/peerlan-desktop"
scripts/bundle-macos-app.sh "$staging/peerlan-desktop" "$app"

# Otherwise the installer would update a copy of the app that was moved
# elsewhere, even one that belongs to a user.
pkgbuild --analyze --root "$root" "$staging/components.plist" >/dev/null
plutil -replace 0.BundleIsRelocatable -bool NO "$staging/components.plist"

pkg=$staging/peerlan-$version.pkg
mkdir "$staging/scripts"
cp installer/macos/postinstall "$staging/scripts/"
set -- --root "$root" --component-plist "$staging/components.plist" \
  --scripts "$staging/scripts" --ownership recommended \
  --min-os-version "$MACOSX_DEPLOYMENT_TARGET" --compression latest \
  --identifier com.ensody.peerlan.pkg --version "$version"
if [ -n "${INSTALLER_IDENTITY:-}" ]; then
  set -- "$@" --sign "$INSTALLER_IDENTITY"
fi
pkgbuild "$@" "$pkg" >/dev/null
if [ -n "${NOTARY_PROFILE:-}" ]; then
  xcrun notarytool submit "$pkg" --keychain-profile "$NOTARY_PROFILE" --wait
  xcrun stapler staple "$pkg"
fi

rm -rf "$output/PeerLAN.app"
cp -R "$app" "$output/"
cp "$pkg" "$output/"
echo "$output/$(basename "$pkg")"
