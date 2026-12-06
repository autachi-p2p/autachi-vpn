#!/usr/bin/env bash
#
# Build the peerlan image for linux/amd64 and linux/arm64 and push it to
# ghcr.io/caprimaru/peerlan.
#
# Log in beforehand (user or CI): podman login ghcr.io
#
# Usage: ./docker-publish.sh [tag...]        # default tag: latest

set -euo pipefail

cd -- "$(dirname -- "$0")"

IMAGE="ghcr.io/caprimaru/peerlan"
PLATFORMS="linux/amd64,linux/arm64"
MANIFEST="localhost/peerlan:publish"
IROH_UTILS_DIR="${IROH_UTILS_DIR:-../iroh-utils}"

TAGS=("$@")
((${#TAGS[@]} > 0)) || TAGS=(latest)

[[ -d "$IROH_UTILS_DIR" ]] \
  || { echo "error: iroh-utils not found at $IROH_UTILS_DIR (set IROH_UTILS_DIR)" >&2; exit 1; }

# Stage the build context: the repository plus its iroh-utils path dependency,
# without target/, .git/ and mobile app sources.
CTX="$(mktemp -d "${TMPDIR:-/tmp}/peerlan-build.XXXXXXXX")"
trap 'rm -rf "$CTX"' EXIT
mkdir -p "$CTX/peerlan" "$CTX/iroh-utils"
tar -C . --exclude='./target' --exclude='./.git' --exclude='./peerlan-mobile-apps' \
  -cf - . | tar -C "$CTX/peerlan" -xf -
tar -C "$IROH_UTILS_DIR" --exclude='./target' --exclude='./.git' \
  -cf - . | tar -C "$CTX/iroh-utils" -xf -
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
