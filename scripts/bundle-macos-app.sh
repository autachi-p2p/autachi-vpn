#!/bin/sh
# Packs a built desktop app into a macOS app bundle and signs it.
#
#   scripts/bundle-macos-app.sh PROGRAM APP
#
# PROGRAM: e.g. target/release/peerlan-desktop. APP: e.g. dist/PeerLAN.app,
# which gets replaced. For APP_IDENTITY see build-macos.sh.
set -eu

project=$(cd "$(dirname "$0")/.." && pwd)
program=$1
app=$2
version=$(sed -n '/^\[workspace.package\]/,/^\[profile/s/^version = "\(.*\)"/\1/p' "$project/Cargo.toml")

staging=$(mktemp -d)
trap 'rm -rf "$staging"' EXIT

rm -rf "$app"
mkdir -p "$app/Contents/MacOS" "$app/Contents/Resources"
cp "$program" "$app/Contents/MacOS/peerlan-desktop"
sed "s/@VERSION@/$version/" "$project/installer/macos/Info.plist" > "$app/Contents/Info.plist"

icon=$project/peerlan-mobile-apps/app-ios/Sources/Assets.xcassets/AppIcon.appiconset/AppIcon.png
iconset=$staging/PeerLAN.iconset
mkdir "$iconset"
for size in 16 32 128 256 512; do
  sips -z $size $size "$icon" --out "$iconset/icon_${size}x$size.png" >/dev/null
  sips -z $((size * 2)) $((size * 2)) "$icon" --out "$iconset/icon_${size}x$size@2x.png" >/dev/null
done
iconutil -c icns -o "$app/Contents/Resources/PeerLAN.icns" "$iconset"

"$project/scripts/sign-macos.sh" "$app"
