# Desktop app

`autachi-vpn-desktop` manages the running service on macOS, Windows and Linux: pause
and resume, join networks, create and edit networks, invites, keys, firewall,
routes and node settings. It does the same as the `autachi-vpn` command, through the
same control channel, and needs no administrator rights when your user is the
[operator](../README.md#1-install-the-daemon-and-get-the-node-identity).

The VPN itself runs in the service. It works without the app, and quitting the
app doesn't stop it.

## How it works

- **Tray icon** — a small process (about 10 MB) without a UI framework. It
  waits for status changes from the service instead of asking repeatedly, so it
  uses no CPU while nothing happens.
- **Window** — a second process of the same program, written with
  [egui](https://github.com/emilk/egui). Closing the window ends it, which frees
  its memory. The tray sends it messages through stdin.
- **Look** — Material 3 with the same colors as the mobile apps, light or dark
  like your system. `window/material.rs` only styles egui's normal widgets, so
  the forms need no other UI library.
- **One instance** — starting the program again, e.g. by opening a `.autachi-vpn`
  file, tells the running tray to open the window. Linux desktops without tray
  icons (e.g. GNOME without an extension) only get the window.

The app has no state of its own. Only "Show the Autachi VPN icon when I log in" is
stored, in the login items of your system.

## Create a network

*Networks → Create network* asks for the name of the network, which is its DNS
domain, and for the role of this device:

- **Seed** hands out changes of the network. It's the default because a new
  network needs a seed or a server.
- **Client, server or neither** decides whether the device can also use the
  network. Only a server needs a name.

It also asks where to keep the root key:

- **On this device** — convenient, because you can change everything in the app.
  Back it up: without the root key, nobody can ever change the seeds and relays.
- **In a file** — safer when you store the file somewhere else: whoever breaks
  into this device can't take over the network. To change seeds, relays or the
  open setting, add the file under *Keys*, save, and delete the key again.

The root key has a password unless you turn that off. The app asks for it when it
needs the root key: to change seeds, relays or the open setting, and to renew the
signing key. You can set, change or remove the password under *Keys*. See
[Root key password](custom-dns.md#root-key-password).

To add a device, enter its EndpointID under *Servers* or *Clients*, save, and send
it an invite. The invite for *Any member* suits nearly everyone. The form covers
everything in [`network.yaml`](custom-dns.md); *Edit as YAML* shows the same
network as text, e.g. to copy many entries at once.

## Settings

There are forms for the [firewall](networking.md), DNS servers, connections, the
[hidden relay](hidden-relay.md) and routes. *Edit as YAML* shows the same
document as text. Saving a form rewrites the document, so comments that you wrote
into the YAML get lost; saving the text keeps them.

The mobile apps have the same settings under *Settings*. There, *Paste YAML*
replaces settings with the YAML in the clipboard: a text with only `firewall:`
changes the firewall and keeps the rest. *Copy as YAML* copies all of them, e.g.
for another device.

## A stored key can't be used

Two networks can have the same name but different root keys, e.g. when someone
created the network twice. The app then says that the stored key belongs to
another network. Either delete it and add the key file of the network you joined, or
leave that network and create it again; then all members need a new invite.

## Packages

All of them contain the `autachi-vpn` command and the desktop app.

| Platform | Build | Install |
|------|-------|-------|
| macOS 11+ | `scripts/build-macos.sh OUTPUT_DIR` on a Mac | Open the `.pkg` |
| Windows 10+ | `scripts/build-windows.sh OUTPUT_DIR` | [Open the MSI](windows.md) |
| Linux (glibc 2.31+) | `scripts/build-linux-desktop.sh ARCH OUTPUT_DIR` | Unpack into `/usr/local`, see the script |

The macOS and Windows installers also start the service. Opening a newer one
updates everything and keeps your configuration, networks and keys. On Linux, run
`sudo autachi-vpn install` once, and again after each update.

Without signatures, macOS and Windows warn about an unknown developer. The build
scripts describe the variables for signing.

### Homebrew

`scripts/homebrew-cask.sh PACKAGE_DIR` prints a Homebrew cask for macOS and Linux
that installs the packages above. Homebrew only installs casks from a tap, which
can be a folder on your machine:

```bash
tap=$(brew --repository autachi/local)
mkdir -p "$tap/Casks"
scripts/homebrew-cask.sh ../dist > "$tap/Casks/autachi-vpn.rb"
brew install --cask autachi/local/autachi-vpn
```

- **macOS** — the cask runs the `.pkg`, so Homebrew asks for your password.
  `brew uninstall` also removes the service.
- **Linux** — it needs no root and changes nothing in `/usr`, so it also suits
  immutable systems such as Fedora Silverblue. Only the service needs root:
  Homebrew shows the command that starts it. Run that again after each update,
  because the service uses a copy that only root can change.

Your configuration, networks and keys stay in both cases.

#### Publish a release

You need a public web server (or GitHub releases) for the packages and a public
Git repository for the cask, here `homebrew-tap` of the GitHub user `YOURNAME`.

1. Raise the version in `Cargo.toml` and build the packages. Never replace the
   packages of a published version: the checksums in the cask wouldn't match
   anymore, and `brew upgrade` only looks at the version.
2. Upload the `.pkg` and both `.tar.gz` files.
3. Create the cask with their address, commit it and push it:

   ```bash
   scripts/homebrew-cask.sh ../dist https://downloads.example.com/autachi-vpn/0.1.0 \
     > ../homebrew-tap/Casks/autachi-vpn.rb
   ```

Users install it with the following command and get new versions with
`brew upgrade`:

```bash
brew install --cask YOURNAME/tap/autachi-vpn
```

If the repository isn't on GitHub, they first need
`brew tap YOURNAME/tap https://git.example.com/homebrew-tap.git`.

The cask contains the checksums of the packages, so someone who breaks into the
web server can't give users other programs. Someone who can push to the
repository of the cask can. Sign the `.pkg` for a public release, see
`scripts/build-macos.sh`.

## Icon

`autachi-vpn-desktop/src/icon.rs` draws the icon for the tray and the window. After
changing it, write the image files of the installers and the iPhone app with
`cargo run -p autachi-vpn-desktop --example icons`. Android has a copy of the shape in
`ic_shield.xml`.
