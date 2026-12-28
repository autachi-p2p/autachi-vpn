#!/bin/sh
# Prints the Homebrew cask that installs the packages of PeerLAN on macOS and
# Linux.
#
#   scripts/homebrew-cask.sh PACKAGE_DIR [BASE_URL]
#
# PACKAGE_DIR contains the output of build-macos.sh and build-linux-desktop.sh.
# The cask supports only the platforms whose package is there. It loads the
# packages from BASE_URL, by default directly from PACKAGE_DIR.
#
# For a release, upload the packages to BASE_URL and put the output into
# Casks/peerlan.rb of a tap, i.e. a Git repository named homebrew-SOMETHING.
#
# macOS gets the .pkg, because the service runs as root: Homebrew's own folders
# belong to a user, who could then replace the program and get root access. On
# Linux, `peerlan install` copies the program to a safe folder for that reason.
set -eu

packages=$(cd "$1" && pwd)
base_url=${2:-file://$packages}
cd "$(dirname "$0")/.."
version=$(sed -n '/^\[workspace.package\]/,/^\[profile/s/^version = "\(.*\)"/\1/p' Cargo.toml)

# source_of PACKAGE INDENT: where the cask gets it, or nothing if there is none.
source_of() {
  [ -f "$packages/$1" ] || return 0
  echo "$2sha256 \"$(shasum -a 256 "$packages/$1" | cut -d ' ' -f 1)\""
  echo
  echo "$2url \"$base_url/$1\""
}

macos=$(source_of "peerlan-$version.pkg" "    ")
linux_arm=$(source_of "peerlan-$version-linux-aarch64.tar.gz" "      ")
linux_intel=$(source_of "peerlan-$version-linux-x86_64.tar.gz" "      ")
if [ -z "$macos$linux_arm$linux_intel" ]; then
  echo "No packages of PeerLAN $version in $packages" >&2
  exit 1
fi

cat <<EOF
cask "peerlan" do
  version "$version"

EOF

if [ -n "$macos" ]; then
  cat <<EOF
  on_macos do
$macos

    depends_on macos: :big_sur

    pkg "peerlan-$version.pkg"

    # The networks and keys in /Library/Application Support/peerlan stay.
    uninstall launchctl: "com.ensody.peerlan",
              quit:      "com.ensody.peerlan.desktop",
              pkgutil:   "com.ensody.peerlan.pkg"
  end
EOF
fi

if [ -n "$linux_arm$linux_intel" ]; then
  echo "  on_linux do"
  if [ -n "$linux_arm" ]; then
    printf '    on_arm do\n%s\n    end\n' "$linux_arm"
  else
    echo "    depends_on arch: :x86_64"
  fi
  if [ -n "$linux_intel" ]; then
    printf '    on_intel do\n%s\n    end\n' "$linux_intel"
  else
    echo "    depends_on arch: :arm64"
  fi
  # `artifact` moves the app to a path that stays the same after an upgrade,
  # unlike the target of the link that `binary` creates. The app starts itself
  # with that path when the user logs in.
  cat <<'EOF'

    binary "bin/peerlan"
    artifact "bin/peerlan-desktop",
             target: "#{HOMEBREW_PREFIX}/bin/peerlan-desktop"
    artifact "share/applications/com.ensody.peerlan.desktop",
             target: "#{Dir.home}/.local/share/applications/com.ensody.peerlan.desktop"
    artifact "share/icons/hicolor/256x256/apps/com.ensody.peerlan.png",
             target: "#{Dir.home}/.local/share/icons/hicolor/256x256/apps/com.ensody.peerlan.png"
    artifact "share/mime/packages/com.ensody.peerlan.xml",
             target: "#{Dir.home}/.local/share/mime/packages/com.ensody.peerlan.xml"

    # Desktops usually don't look for programs in Homebrew's folder.
    preflight_steps do
      inreplace "share/applications/com.ensody.peerlan.desktop",
                "Exec=peerlan-desktop",
                "Exec={{HOMEBREW_PREFIX}}/bin/peerlan-desktop"
    end

    # Lets the desktop open .peerlan files with the app. Not with ~ because a
    # step has a temporary home folder.
    postflight_steps do
      run "/bin/sh",
          args:           ["-c", "update-mime-database mime; update-desktop-database applications"],
          chdir:          "#{Dir.home}/.local/share",
          must_succeed:   false,
          print_stderr:   false,
          writable_paths: ["#{Dir.home}/.local/share/mime", "#{Dir.home}/.local/share/applications"]
    end

    caveats <<~EOS
      The VPN runs as a service. Start it now and update it after each
      `brew upgrade` with:
        sudo #{HOMEBREW_PREFIX}/bin/peerlan install

      Before you uninstall PeerLAN, remove the service with:
        sudo #{HOMEBREW_PREFIX}/bin/peerlan uninstall
    EOS
  end
EOF
fi

cat <<'EOF'

  name "PeerLAN"
  desc "Peer-to-peer VPN"
  homepage "https://github.com/caprimaru/peerlan"
end
EOF
