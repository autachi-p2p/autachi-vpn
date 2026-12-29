#!/bin/sh
# Builds the Linux package with the `autachi-vpn` command and the desktop app in a
# container.
#
#   scripts/build-linux-desktop.sh ARCH OUTPUT_DIR
#
# ARCH: amd64/x86_64 or arm64/aarch64. Writes autachi-vpn-VERSION-linux-ARCH.tar.gz,
# which is unpacked into /usr/local:
#
#   sudo tar -C /usr/local -xzf autachi-vpn-VERSION-linux-ARCH.tar.gz
#   sudo update-mime-database /usr/local/share/mime
#   sudo update-desktop-database /usr/local/share/applications
#   sudo autachi-vpn install
#
# Unlike the static command (build-linux.sh), the desktop app needs glibc: the
# graphics drivers are shared libraries. It runs on Debian 11 and newer.
set -eu

case "$1" in
  amd64 | x86_64) arch=x86_64 ;;
  arm64 | aarch64) arch=aarch64 ;;
  *) echo "Unknown architecture: $1" >&2; exit 1 ;;
esac
mkdir -p "$2"
output=$(cd "$2" && pwd)

project=$(cd "$(dirname "$0")/.." && pwd)
root=$(dirname "$project")
runtime=${CONTAINER_RUNTIME:-$(command -v podman >/dev/null 2>&1 && echo podman || echo docker)}
builder=localhost/autachi-vpn-linux-desktop-builder:latest
target=$arch-unknown-linux-gnu
version=$(sed -n '/^\[workspace.package\]/,/^\[profile/s/^version = "\(.*\)"/\1/p' "$project/Cargo.toml")
package=autachi-vpn-$version-linux-$arch.tar.gz

"$runtime" build -q -t "$builder" - >/dev/null <<'CONTAINERFILE'
FROM docker.io/library/rust:1-trixie
RUN apt-get update \
 && apt-get install -y --no-install-recommends python3-pip \
 && rm -rf /var/lib/apt/lists/* \
 && pip3 install --break-system-packages --no-cache-dir ziglang cargo-zigbuild \
 && rustup target add x86_64-unknown-linux-musl aarch64-unknown-linux-musl \
      x86_64-unknown-linux-gnu aarch64-unknown-linux-gnu
CONTAINERFILE

tmp=$(mktemp)
trap 'rm -f "$tmp"' EXIT

COPYFILE_DISABLE=1 tar -C "$root" --exclude target --exclude .git \
    --exclude autachi-vpn-mobile-apps -cf - autachi-vpn iroh-utils iroh noq net-tools getifs |
  "$runtime" run --rm -i \
    -v autachi-vpn-cargo:/usr/local/cargo/registry \
    -v autachi-vpn-target:/target -e CARGO_TARGET_DIR=/target \
    "$builder" sh -c "
      set -e
      mkdir /src && tar -C /src -xf - && cd /src/autachi-vpn
      cargo zigbuild --release --locked --target $arch-unknown-linux-musl -p autachi-vpn-cli --bin autachi-vpn >&2
      cargo zigbuild --release --locked --target $target.2.31 -p autachi-vpn-desktop >&2
      install -D /target/$arch-unknown-linux-musl/release/autachi-vpn /out/bin/autachi-vpn
      install -D /target/$target/release/autachi-vpn-desktop /out/bin/autachi-vpn-desktop
      cd installer
      install -Dm 644 linux/com.autachi.vpn.desktop -t /out/share/applications
      install -Dm 644 linux/com.autachi.vpn.xml -t /out/share/mime/packages
      install -Dm 644 autachi-vpn.png /out/share/icons/hicolor/256x256/apps/com.autachi.vpn.png
      install -Dm 644 ../LICENSE ../NOTICE -t /out/share/doc/autachi-vpn
      tar -C /out --owner=0 --group=0 -czf - bin share
    " > "$tmp"
cp "$tmp" "$output/$package"
echo "$output/$package"
