#!/usr/bin/env bash
# Generates AutachiVPN.xcodeproj from project.yml. Run it after changing
# project.yml or the version in Cargo.toml, or adding, moving or removing Swift
# files. Needs xcodegen (`brew install xcodegen`). For your signing team see
# Config/Signing.xcconfig.
set -euo pipefail

cd "$(dirname "$0")"
# xcodegen only adds files that exist, and this generates a Swift file.
scripts/build-autachi-vpn-mobile.sh
AUTACHI_VPN_VERSION=$(../../scripts/version.sh)
export AUTACHI_VPN_VERSION
xcodegen generate
