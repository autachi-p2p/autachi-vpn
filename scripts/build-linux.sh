#!/bin/sh
# Builds a static release binary of the `autachi-vpn` command for Linux (musl,
# runs on any distribution, e.g. Alpine) in a container, cross-compiling
# natively with cargo-zigbuild (zig as C compiler and linker) instead of
# under emulation.
#
#   scripts/build-linux.sh ARCH OUTPUT
#
# ARCH: amd64/x86_64 or arm64/aarch64. OUTPUT keeps its modification time
# while the binary doesn't change, so rsync skips it.
#
# The sources (this checkout and its sibling path dependencies iroh-utils,
# iroh, noq, net-tools and getifs) are streamed into the container, so nothing is
# bind-mounted; build output and crates stay in the volumes autachi-vpn-target
# and autachi-vpn-cargo, so rebuilds are incremental.
set -eu

case "$1" in
  amd64 | x86_64) target=x86_64-unknown-linux-musl ;;
  arm64 | aarch64) target=aarch64-unknown-linux-musl ;;
  *) echo "Unknown architecture: $1" >&2; exit 1 ;;
esac
output=$2

root=$(cd "$(dirname "$0")/../.." && pwd)
runtime=${CONTAINER_RUNTIME:-$(command -v podman >/dev/null 2>&1 && echo podman || echo docker)}
builder=localhost/autachi-vpn-builder:latest

"$runtime" build -q -t "$builder" - >/dev/null <<'CONTAINERFILE'
FROM docker.io/library/rust:1-trixie
RUN apt-get update \
 && apt-get install -y --no-install-recommends python3-pip \
 && rm -rf /var/lib/apt/lists/* \
 && pip3 install --break-system-packages --no-cache-dir ziglang cargo-zigbuild \
 && rustup target add x86_64-unknown-linux-musl aarch64-unknown-linux-musl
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
      cargo zigbuild --release --locked --target $target -p autachi-vpn-cli --bin autachi-vpn >&2
      cat /target/$target/release/autachi-vpn
    " > "$tmp"

mkdir -p "$(dirname "$output")"
# Replaced only when it changed, so its modification time stays.
if ! cmp -s "$tmp" "$output"; then
  cp "$tmp" "$output"
  chmod 0755 "$output"
fi
