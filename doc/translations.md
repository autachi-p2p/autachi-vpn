# Translations

The desktop and mobile apps speak all 24 official languages of the EU. They use
the language of your system, or English if there is no translation. On Android,
iOS and macOS, the system settings can also choose another language only for
PeerLAN.

The `peerlan` command, the log and the technical details of an error (e.g. "can't
read network.yaml: line 3 …") are always in English.

## Where the texts are

All apps share the files in `translations/`: `values/strings.xml` has the English
texts, `values-de/strings.xml` the German ones and so on.

- **Desktop** — `peerlan-desktop/build.rs` creates one Rust function per text, e.g.
  `texts::save()`. The build fails if a language misses a text or a placeholder.
- **Mobile** — Compose reads the files directly, e.g.
  `stringResource(Res.string.save)`.

## Add or change a text

Change it in all languages and keep each text on one line:

```xml
<string name="members">Members: %1$s</string>
```

- `%1$s` and `%2$s` stand for values and can change places in a translation.
- Write `&amp;`, `&lt;` and `&gt;` for `&`, `<` and `>`. Apostrophes stay as they
  are.
- Write "Members: 3" and not "3 members". Some languages have up to six plural
  forms.
- Keep EndpointID, YAML, DNS and names of commands and files untranslated.

## Add a language

Create `translations/values-xx/strings.xml` with all texts and add the language
wherever a system wants to know it:

- Android: `peerlan-mobile-apps/app-android/src/main/res/xml/locales_config.xml`
- iOS: `CFBundleLocalizations` in `peerlan-mobile-apps/app-ios/project.yml`
- macOS: `CFBundleLocalizations` in `installer/macos/Info.plist`
- Linux: `Comment[xx]` in `installer/linux/com.ensody.peerlan.desktop`

The desktop app brings its own font, Roboto. It has Latin, Greek and Cyrillic
letters. A language with other letters, e.g. Arabic, needs another font.
