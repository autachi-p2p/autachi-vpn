#!/usr/bin/env bash
# Prints the version of Autachi VPN: the workspace version in Cargo.toml.
set -euo pipefail

sed -n '/^\[workspace.package\]/,/^\[profile/s/^version = "\(.*\)"/\1/p' "$(dirname "${BASH_SOURCE[0]}")/../Cargo.toml"
