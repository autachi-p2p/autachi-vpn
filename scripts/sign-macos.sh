#!/bin/sh
# Signs a program or app bundle with APP_IDENTITY, see build-macos.sh.
#
#   scripts/sign-macos.sh PATH
set -eu

if [ -n "${APP_IDENTITY:-}" ]; then
  codesign --force --options runtime --timestamp --sign "$APP_IDENTITY" "$1"
else
  # Only makes the program runnable; it says nothing about who built it.
  codesign --force --sign - "$1"
fi
