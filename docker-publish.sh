#!/usr/bin/env bash
#
# Build the Autachi VPN image for linux/amd64 and linux/arm64 and push it to
# ghcr.io/autachi-p2p/autachi-vpn.
#
# Log in beforehand (user or CI): podman login ghcr.io
#
# Usage: ./docker-publish.sh [tag...]        # default tag: latest

set -euo pipefail

cd -- "$(dirname -- "$0")"

IMAGE="ghcr.io/autachi-p2p/autachi-vpn"
PLATFORMS="linux/amd64,linux/arm64"
MANIFEST="localhost/autachi-vpn:publish"

TAGS=("$@")
((${#TAGS[@]} > 0)) || TAGS=(latest)

# Stage the build context: the repository plus its path dependencies, without
# target/, .git/ and mobile app sources.
CTX="$(mktemp -d "${TMPDIR:-/tmp}/autachi-vpn-build.XXXXXXXX")"
trap 'rm -rf "$CTX"' EXIT
COPYFILE_DISABLE=1 tar -C .. --exclude target --exclude .git \
  --exclude autachi-vpn-mobile-apps -cf - autachi-vpn iroh-utils iroh noq net-tools getifs |
  tar -C "$CTX" -xf -
cp Dockerfile "$CTX/Dockerfile"

podman manifest rm "$MANIFEST" >/dev/null 2>&1 || true
(
  cd "$CTX"
  podman build --pull=newer \
    --platform "$PLATFORMS" \
    --manifest "$MANIFEST" \
    --file Dockerfile \
    .
)

for tag in "${TAGS[@]}"; do
  podman manifest push --all "$MANIFEST" "$IMAGE:$tag"
done
