# syntax=docker/dockerfile:1

# Autachi VPN container image (Alpine, statically linked musl binary).
#
# Build context: a directory containing these sibling checkouts:
#
#   Dockerfile
#   autachi-vpn/   this repository
#   iroh-utils/, iroh/, noq/, net-tools/, getifs/    its path dependencies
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
# DNS=200::53, Domains=~vpn).

FROM rust:alpine AS build

# rust:alpine already targets *-unknown-linux-musl (static binary) and ships
# gcc + musl-dev, which is all the C/asm in the dependency tree needs.
WORKDIR /src
COPY . .
WORKDIR /src/autachi-vpn
RUN --mount=type=cache,target=/usr/local/cargo/registry \
    cargo build --locked --release -p autachi-vpn-cli \
 && cp target/release/autachi-vpn /usr/local/bin/autachi-vpn

FROM alpine:latest

LABEL org.opencontainers.image.title="autachi-vpn" \
      org.opencontainers.image.description="Peer-to-peer VPN based on Iroh" \
      org.opencontainers.image.url="https://github.com/autachi-p2p/autachi-vpn" \
      org.opencontainers.image.source="https://github.com/autachi-p2p/autachi-vpn" \
      org.opencontainers.image.licenses="Apache-2.0"

# ca-certificates is not strictly required (TLS uses embedded WebPKI roots);
# iproute2 is needed for the `routes:` (router client) config.
RUN apk add --no-cache ca-certificates iproute2

COPY --from=build /usr/local/bin/autachi-vpn /usr/local/bin/autachi-vpn

# Autachi VPN must run as root (TUN device creation and DNS configuration).
ENTRYPOINT ["/usr/local/bin/autachi-vpn"]
CMD ["serve", "--config", "/data"]
