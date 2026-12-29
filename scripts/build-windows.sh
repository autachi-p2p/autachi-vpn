#!/bin/sh
# Builds the Windows (x86_64) command, the desktop app and their installer in a
# container: cargo-zigbuild cross-compiles both programs and wixl packs them
# with Wintun into an MSI (installer/autachi-vpn.wxs).
#
#   scripts/build-windows.sh OUTPUT_DIR
#
# Writes autachi-vpn.exe, autachi-vpn-desktop.exe, wintun.dll with its license and autachi-vpn-VERSION-x64.msi.
# The version is the workspace version in Cargo.toml.
#
# SIGN_COMMAND signs in place: it is called with the path of each program before
# packing and with that of the MSI afterwards, e.g. a script around jsign or
# osslsigncode. Without it all stay unsigned and Windows warns about them.
#
# Like build-linux.sh, this streams the sources into the container and keeps
# build output and crates in the volumes autachi-vpn-target and autachi-vpn-cargo.
set -eu

mkdir -p "$1"
output=$(cd "$1" && pwd)

project=$(cd "$(dirname "$0")/.." && pwd)
root=$(dirname "$project")
runtime=${CONTAINER_RUNTIME:-$(command -v podman >/dev/null 2>&1 && echo podman || echo docker)}
builder=localhost/autachi-vpn-windows-builder:latest
target=x86_64-pc-windows-gnu
version=$(sed -n '/^\[workspace.package\]/,/^\[profile/s/^version = "\(.*\)"/\1/p' "$project/Cargo.toml")
# The official DLL, signed by WireGuard. The tun-rs crate contains it, so it needs
# no separate download. If a tun-rs update brings another version, check the
# signature of the new DLL before changing these.
wintun_version=0.14.1
wintun_sha256=e5da8447dc2c320edc0fc52fa01885c103de8c118481f683643cacc3220dafce
tun_rs=$(sed -n '/^name = "tun-rs"/{n;s/^version = "\(.*\)"/\1/p;}' "$project/Cargo.lock")

"$runtime" build -q -t "$builder" - >/dev/null <<'CONTAINERFILE'
FROM docker.io/library/rust:1-trixie
RUN apt-get update \
 && apt-get install -y --no-install-recommends python3-pip wixl msitools \
 && rm -rf /var/lib/apt/lists/* \
 && pip3 install --break-system-packages --no-cache-dir ziglang cargo-zigbuild \
 && rustup target add x86_64-pc-windows-gnu
CONTAINERFILE

staging=$(mktemp -d)
trap 'rm -rf "$staging"' EXIT

sign() {
  if [ -n "${SIGN_COMMAND:-}" ]; then
    "$SIGN_COMMAND" "$1"
  fi
}

COPYFILE_DISABLE=1 tar -C "$root" --exclude target --exclude .git \
    --exclude autachi-vpn-mobile-apps -cf - autachi-vpn iroh-utils iroh noq net-tools getifs |
  "$runtime" run --rm -i \
    -v autachi-vpn-cargo:/usr/local/cargo/registry \
    -v autachi-vpn-target:/target -e CARGO_TARGET_DIR=/target \
    "$builder" sh -c "
      set -e
      mkdir /src /out && tar -C /src -xf - && cd /src/autachi-vpn
      cargo fetch --locked --target $target >&2
      wintun=\$(echo /usr/local/cargo/registry/src/*/tun-rs-$tun_rs/vendor/wintun-$wintun_version)
      echo \"$wintun_sha256  \$wintun/amd64.dll\" | sha256sum -c - >&2
      cargo zigbuild --release --locked --target $target -p autachi-vpn-cli -p autachi-vpn-desktop --bins >&2
      cp /target/$target/release/autachi-vpn.exe /target/$target/release/autachi-vpn-desktop.exe /out/
      cp \$wintun/amd64.dll /out/wintun.dll
      cp \$wintun/LICENSE.txt /out/wintun-LICENSE.txt
      cp LICENSE /out/LICENSE.txt
      cp NOTICE /out/NOTICE.txt
      cp installer/autachi-vpn.wxs installer/autachi-vpn.ico /out/
      tar -C /out -cf - .
    " > "$staging/files.tar"
mkdir "$staging/files"
tar -C "$staging/files" -xf "$staging/files.tar"
sign "$staging/files/autachi-vpn.exe"
sign "$staging/files/autachi-vpn-desktop.exe"

msi=autachi-vpn-$version-x64.msi
COPYFILE_DISABLE=1 tar -C "$staging/files" -cf - . |
  "$runtime" run --rm -i "$builder" sh -c "
    set -e
    mkdir /msi && cd /msi && tar -xf -
    # wixl reports unsupported elements as GLib criticals and drops them.
    G_DEBUG=fatal-criticals wixl -a x64 -D Version=$version -o /tmp/autachi-vpn.msi autachi-vpn.wxs >&2
    # wixl 0.106 inverts Permanent, so uninstalling would leave PATH changed.
    # In the name, = sets, - removes when uninstalling and * is the system PATH.
    msibuild /tmp/autachi-vpn.msi -q \"UPDATE Environment SET Name = '=-*PATH'\"
    cat /tmp/autachi-vpn.msi
  " > "$staging/$msi"
sign "$staging/$msi"

cp "$staging/files/autachi-vpn.exe" "$staging/files/autachi-vpn-desktop.exe" "$staging/files/wintun.dll" \
  "$staging/files/wintun-LICENSE.txt" "$staging/$msi" "$output/"
echo "$output/$msi"
