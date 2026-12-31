# Windows installer

`scripts/build-windows.sh OUTPUT_DIR` cross-compiles `autachi-vpn.exe` and
`autachi-vpn-desktop.exe` for x86_64 and packs them into `autachi-vpn-VERSION-x64.msi` (`installer/autachi-vpn.wxs`). It only
needs podman or Docker.

## What the installer does

- Installs `autachi-vpn.exe`, `wintun.dll` and the [desktop app](desktop.md) into `%ProgramFiles%\Autachi VPN` and adds
  the folder to the system `PATH`.
- Adds Autachi VPN to the Start menu and opens `.autachi-vpn` network profiles with it.
- Registers and starts the `autachi-vpn` service, which runs `autachi-vpn service` as
  SYSTEM.
- Gives the installing user operator access on the first start, unless someone
  already has it.
- Allows inbound UDP for `autachi-vpn.exe` in the Windows firewall. Services get no
  firewall prompt. Services that peers reach through the overlay still need
  their own rule in the Windows firewall.

`msiexec /i autachi-vpn-VERSION-x64.msi /qn` installs without a window, from an
elevated prompt.

## Updates

Opening a newer MSI replaces the installed version and restarts the service. A
failed update restores the old version, and an older MSI is refused. Increase
the workspace version in `Cargo.toml` for every release: Windows compares the
three version numbers. An MSI with the same version also replaces the installed
one, which helps while developing.

Updating and uninstalling never touch `%ProgramData%\autachi-vpn`, which holds the
node key. Delete it by hand to remove the identity.

There is no automatic update.

## Logs

The service writes daily files to `%ProgramData%\autachi-vpn\logs` and keeps seven.
If it stops with an error, the reason is also in the Windows event log
(Application, source Autachi VPN), and Windows restarts it after one, two and then
every five minutes.

## Wintun

`wintun.dll` creates the network interface. The build uses the official
WireGuard build 0.14.1 for x86_64, which the `tun-rs` crate contains, and stops
if its SHA-256 differs from the one in `scripts/build-windows.sh`.

Its license is separate from Autachi VPN's Apache 2.0 license and doesn't change it:

- The DLL may only be distributed together with software that uses it, and only
  through the functions in `wintun.h`. Autachi VPN does both. Don't offer the DLL
  as a download of its own.
- It must stay unmodified, and its license is installed next to it.
- WireGuard's names must not be used to promote Autachi VPN.

## Signing

Without a signature, Windows warns about an unknown publisher. Set
`SIGN_COMMAND` to a program that signs the file it gets as its argument in
place; the build calls it for both programs and for the MSI. `wintun.dll` is
already signed by WireGuard and must not be modified.

## Microsoft Store

The Store accepts MSI installers, with these
[requirements](https://learn.microsoft.com/en-us/windows/apps/publish/publish-your-app/msi/app-package-requirements):

- The MSI and the programs in it are signed with a certificate from a CA in the
  Microsoft Trusted Root Program.
- We host the MSI at a versioned URL whose content never changes.
- It installs silently and contains everything it needs. Ours does.

[Policy 10.2.4](https://learn.microsoft.com/en-us/windows/apps/publish/store-policies)
is the open question: products generally may not depend on drivers or services
that aren't from Microsoft, and exceptions are decided case by case. Autachi VPN
needs both (its own service and the Wintun driver), so ask Microsoft before
planning on the Store.
