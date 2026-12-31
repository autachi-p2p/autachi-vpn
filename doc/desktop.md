# Desktop app

`autachi-vpn-desktop` manages the running service on macOS, Windows and Linux: pause
and resume, join networks, create and edit networks, network profiles, keys, firewall,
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

"Show the Autachi VPN icon when I log in" is stored in the login items of your
system. The app turns it on when it runs for the first time and then leaves it to
you. The empty file `autachi-vpn-desktop/autostart-configured` in your config
directory remembers that; it's the only state of the app. Debug builds never touch
the login items.

## Create a network

*Networks → Create network* asks for the name of the network, which is its DNS
suffix, a label for this device and a password for the root key. This device becomes
a seed and a client: a new network needs a seed or a server, and as a client the
device can use the network right away. You can change that later under *Devices*.

*Advanced options*:

- **Public n0 relays** — on by default. Without them, the network needs its own
  relays.
- **Open network** — everyone with a network profile can join.
- **Save the root key to a file** — safer when you store the file somewhere else:
  whoever breaks into this device can't take over the network. To change seeds,
  relays or the open setting, add the file under *Keys*, save, and delete the key
  again.
- **No password** for the root key.
- **Signing key** — it never expires unless you set how many days it's valid. An
  expiry date limits the damage if someone steals the key, but you have to renew it
  in time under *Keys*.

A root key on this device is convenient, because you can change everything in the
app. Back it up under *Keys*: without the root key, nobody can ever change the seeds
and relays.

The app asks for the password when it needs the root key: to change seeds, relays or
the open setting, and to renew the signing key. You can set, change or remove it under
*Keys*. See [Root key password](custom-dns.md#root-key-password).

## Manage a network

Click a network under *Networks* to see its devices:

- *Add device* needs the EndpointID of the device. Every device is a client unless
  you turn on *Server*. Every device needs a label, and a server at least one DNS
  name, too. The name `@` stands for the network's domain itself.
  *Seed* is under *Advanced options*, where a seed can also be *Only a seed*: then
  it's neither a client nor a server.
- After adding a device, send its user the current *Network profile* (*Save profile* or
  *Copy as text*). All new devices can use the same one. A profile for a certain seed or
  server, which can't reach the others yet, needs the command
  [`autachi-vpn network profile --to`](custom-dns.md).
- *Who can join* and *Relays* need the root key.
- *Other DNS records* are the ones that don't belong to a device, e.g. `CNAME`,
  `MX` and `TXT`. Their names are entered without the network's domain; an empty
  name stands for the domain itself.
- *Network as YAML* shows everything in [`network.yaml`](custom-dns.md) as text, e.g.
  to copy many entries at once.

Without the network's signing key on this device, the page only shows the servers,
the network profile and the keys.

## Settings

The overview shows the [firewall](networking.md) rules, the DNS servers, the
[hidden relay](hidden-relay.md) and routes, each with a button to edit them. The DNS
servers decide who sees which names you look up. Rarely needed settings are under
*Settings*.

A bar at the top of the window warns if this device is a server in a network but
the firewall has no open ports there. The list of networks marks the same
networks. Routers don't need open ports. The phone apps show the same warning.

The ports of a firewall rule are separated by commas and have the same format as in
the YAML, e.g. `443, 8000-9000, 53/udp`.

*Settings → All settings as YAML* shows the documents as text. Some settings, e.g.
the forwarded port, only exist there. Saving a form rewrites its document, so
comments that you wrote into the YAML get lost; saving the text keeps them.

On a phone, the overview only shows the DNS servers, and *Settings* has the few
others that make sense there. Everything else, e.g. firewall rules, needs the YAML: *Paste YAML* replaces settings with the YAML in the clipboard: a text with only `firewall:`
changes the firewall and keeps the rest. *Copy as YAML* copies all of them, e.g.
for another device.

## A stored key can't be used

Two networks can have the same name but different root keys, e.g. when someone
created the network twice. The app then says that the stored key belongs to
another network. Either delete it and add the key file of the network you joined, or
leave that network and create it again; then all members need a new network profile.

## Packages

All of them contain the `autachi-vpn` command and the desktop app.

| Platform | Build | Install |
|------|-------|-------|
| macOS 11+ | `scripts/build-macos.sh OUTPUT_DIR` on a Mac | Open the `.pkg` |
| Windows 10+ | `scripts/build-windows.sh OUTPUT_DIR` | [Open the MSI](windows.md) |
| Linux (glibc 2.31+) | `scripts/build-linux-desktop.sh ARCH OUTPUT_DIR` | Unpack into `/usr/local`, see the script |

The macOS and Windows installers also start the service. Opening a newer one
updates everything and keeps your configuration, networks and keys. On Linux
without Homebrew, run `sudo autachi-vpn install` once. Before each update, run
`sudo autachi-vpn uninstall`, and `install` again after it.

Without signatures, macOS and Windows warn about an unknown developer. The build
scripts describe the variables for signing.

### Homebrew

The cask for macOS and Linux is in the tap
[autachi-p2p/homebrew-tap](https://github.com/autachi-p2p/homebrew-tap). Homebrew
only installs casks from a tap that you trust:

```bash
brew tap autachi-p2p/tap
brew trust --cask autachi-p2p/tap/autachi-vpn
brew install --cask autachi-p2p/tap/autachi-vpn
```

`brew upgrade` installs new versions.

- **macOS** — the cask runs the `.pkg`, so Homebrew asks for your password.
  `brew uninstall` also removes the service.
- **Linux** — it also suits immutable systems such as Fedora Silverblue. Only the
  service needs root, so Homebrew asks for your password. The cask starts it with
  `autachi-vpn install`, replaces it on each update and removes it with
  `brew uninstall`. The service uses a copy in `/usr/local/bin` that only root can
  change; that copy stays after uninstalling.

Your configuration, networks and keys stay in both cases.

#### Publish a release

1. Raise the version in `Cargo.toml` and build the packages. Never replace the
   packages of a published version: the checksums in the cask wouldn't match
   anymore, and `brew upgrade` only looks at the version.
2. Create a [GitHub release](https://github.com/autachi-p2p/autachi-vpn/releases)
   with the tag `v-VERSION`, e.g. `v-0.1.0`, and upload the `.pkg`, both `.tar.gz`
   files and the `.msi`.
3. Run `publish-autachi-vpn-brew.sh` in the parent folder. It creates the cask for
   the latest release with `scripts/homebrew-cask.sh`, commits it to the checkout
   of the tap in `../homebrew-tap` and pushes it. It ignores drafts and
   pre-releases.

The cask contains the checksums of the packages, so someone who breaks into the
release can't give users other programs. Someone who can push to the
repository of the cask can. Sign the `.pkg` for a public release, see
`scripts/build-macos.sh`.

## Icon

`autachi-vpn-desktop/src/icon.rs` draws the icon for the tray and the window. After
changing it, write the image files of the installers and the iPhone app with
`cargo run -p autachi-vpn-desktop --example icons`. Android has a copy of the shape in
`ic_shield.xml`.
