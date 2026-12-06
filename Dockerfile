# syntax=docker/dockerfile:1

# peerlan container image (Alpine, statically linked musl binary).
#
# Build context: a directory containing these sibling checkouts:
#
#   Dockerfile
#   peerlan/          this repository
#   iroh-utils/    path dependency of peerlan
#
# `docker-publish.sh` stages such a context automatically.
#
# Runtime requirements (Linux host only):
#   --network host --device /dev/net/tun --cap-add NET_ADMIN
#   -v <config-dir>:/data   (must contain config.yaml; identity is kept there)
#
# Automatic DNS configuration additionally needs the host system D-Bus:
#   -v /run/dbus/system_bus_socket:/run/dbus/system_bus_socket
#   -v /etc/resolv.conf:/etc/resolv.conf:ro
#   -v /etc/nsswitch.conf:/etc/nsswitch.conf:ro
# or configure the host's split DNS once (systemd-resolved:
# DNS=200::53, Domains=~peerlan).

FROM rust:alpine AS build

# rust:alpine already targets *-unknown-linux-musl (static binary) and ships
# gcc + musl-dev, which is all the C/asm in the dependency tree needs.
WORKDIR /src
COPY peerlan peerlan
COPY iroh-utils iroh-utils
WORKDIR /src/peerlan
RUN --mount=type=cache,target=/usr/local/cargo/registry \
    cargo build --locked --release -p peerlan-cli \
 && cp target/release/peerlan /usr/local/bin/peerlan

FROM alpine:latest

LABEL org.opencontainers.image.title="peerlan" \
      org.opencontainers.image.description="Peer-to-peer VPN based on Iroh" \
      org.opencontainers.image.url="https://github.com/caprimaru/peerlan" \
      org.opencontainers.image.source="https://github.com/caprimaru/peerlan" \
      org.opencontainers.image.licenses="Apache-2.0"

# ca-certificates is not strictly required (TLS uses embedded WebPKI roots);
# iproute2 is needed for the `routes:` (router client) config.
RUN apk add --no-cache ca-certificates iproute2

COPY --from=build /usr/local/bin/peerlan /usr/local/bin/peerlan

# PeerLAN must run as root (TUN device creation and DNS configuration).
ENTRYPOINT ["/usr/local/bin/peerlan"]
CMD ["serve", "--config", "/data"]
