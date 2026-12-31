#!/bin/sh
# Prints the Homebrew cask that installs the packages of Autachi VPN on macOS and
# Linux.
#
#   scripts/homebrew-cask.sh PACKAGE_DIR [BASE_URL] [VERSION]
#
# PACKAGE_DIR contains the output of build-macos.sh and build-linux-desktop.sh.
# The cask supports only the platforms whose package is there. It loads the
# packages from BASE_URL, by default directly from PACKAGE_DIR. VERSION is by
# default the version of this checkout.
#
# publish-autachi-vpn-brew.sh in the parent folder uses this to publish the cask
# of the latest release.
#
# macOS gets the .pkg, because the service runs as root: Homebrew's own folders
# belong to a user, who could then replace the program and get root access. On
# Linux, `autachi-vpn install` copies the program to a safe folder for that reason.
set -eu

packages=$(cd "$1" && pwd)
base_url=${2:-file://$packages}
cd "$(dirname "$0")/.."
version=${3:-$(scripts/version.sh)}

# source_of PACKAGE INDENT: where the cask gets it, or nothing if there is none.
# The address refers to the version of the cask, as `brew audit` demands.
source_of() {
  [ -f "$packages/$1" ] || return 0
  echo "$2sha256 \"$(shasum -a 256 "$packages/$1" | cut -d ' ' -f 1)\""
  echo
  echo "$2url \"$(echo "$base_url/$1" | sed "s/$(echo "$version" | sed 's/\./\\./g')/#{version}/g")\""
}

macos=$(source_of "autachi-vpn-$version.pkg" "    ")
linux_arm=$(source_of "autachi-vpn-$version-linux-aarch64.tar.gz" "      ")
linux_intel=$(source_of "autachi-vpn-$version-linux-x86_64.tar.gz" "      ")
if [ -z "$macos$linux_arm$linux_intel" ]; then
  echo "No packages of Autachi VPN $version in $packages" >&2
  exit 1
fi

cat <<EOF
cask "autachi-vpn" do
  version "$version"

EOF

if [ -n "$macos" ]; then
  cat <<EOF
  on_macos do
$macos

    pkg "autachi-vpn-#{version}.pkg"

    # The networks and keys in /Library/Application Support/autachi-vpn stay.
    uninstall launchctl: "com.autachi.vpn",
              quit:      "com.autachi.vpn.desktop",
              pkgutil:   "com.autachi.vpn.pkg"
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

    binary "bin/autachi-vpn"
    artifact "bin/autachi-vpn-desktop",
             target: "#{HOMEBREW_PREFIX}/bin/autachi-vpn-desktop"
    artifact "share/applications/com.autachi.vpn.desktop",
             target: "#{Dir.home}/.local/share/applications/com.autachi.vpn.desktop"
    artifact "share/icons/hicolor/256x256/apps/com.autachi.vpn.png",
             target: "#{Dir.home}/.local/share/icons/hicolor/256x256/apps/com.autachi.vpn.png"
    artifact "share/mime/packages/com.autachi.vpn.xml",
             target: "#{Dir.home}/.local/share/mime/packages/com.autachi.vpn.xml"

    # Desktops usually don't look for programs in Homebrew's folder.
    preflight_steps do
      inreplace "share/applications/com.autachi.vpn.desktop",
                "Exec=autachi-vpn-desktop",
                "Exec={{HOMEBREW_PREFIX}}/bin/autachi-vpn-desktop"
    end

    # Lets the desktop open .autachi-vpn files with the app. Not with ~ because a
    # step has a temporary home folder.
    postflight_steps do
      run "/bin/sh",
          args:           ["-c", "update-mime-database mime; update-desktop-database applications"],
          chdir:          "#{Dir.home}/.local/share",
          must_succeed:   false,
          print_stderr:   false,
          writable_paths: ["#{Dir.home}/.local/share/mime", "#{Dir.home}/.local/share/applications"]

      # Uninstalls first because `install` keeps a service that already exists, e.g.
      # one that was installed without Homebrew. Containers often have no systemd.
      run "/bin/sh",
          args:         ["-c", 'test ! -d /run/systemd/system || { "$0" uninstall && "$0" install; }',
                         "{{staged_path}}/bin/autachi-vpn"],
          sudo:         true,
          must_succeed: false
    end

    # Also runs before an upgrade. The networks and keys in /etc/autachi-vpn stay.
    uninstall script: {
      executable: "bin/autachi-vpn",
      args:       ["uninstall"],
      sudo:       true,
    }

    caveats <<~EOS
      The VPN runs as a service. If it didn't start, start it with:
        sudo #{HOMEBREW_PREFIX}/bin/autachi-vpn install
    EOS
  end
EOF
fi

cat <<'EOF'

  name "Autachi VPN"
  desc "Peer-to-peer VPN"
  homepage "https://github.com/autachi-p2p/autachi-vpn"
end
EOF
