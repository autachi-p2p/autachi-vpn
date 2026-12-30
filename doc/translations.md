# Translations

The desktop and mobile apps speak all 24 official languages of the EU and
Bengali, Brazilian Portuguese, Chinese (Simplified and Traditional), Hindi,
Indonesian, Japanese, Korean, Marathi, Russian, Tamil, Telugu, Thai, Turkish,
Ukrainian and Vietnamese. They use the language of your system, or English if
there is no translation. On Android, iOS and macOS, the system settings can also
choose another language only for Autachi VPN.

The `autachi-vpn` command, the log and the technical details of an error (e.g. "can't
read network.yaml: line 3 …") are always in English.

## Where the texts are

All apps share the files in `translations/`: `values/strings.xml` has the English
texts, `values-de/strings.xml` the German ones and so on.

- **Desktop** — `autachi-vpn-desktop/build.rs` creates one Rust function per text, e.g.
  `texts::save()`. The build fails if a language misses a text or a placeholder.
- **Mobile** — Compose reads the files directly, e.g.
  `stringResource(Res.string.save)`.

## Add or change a text

Change it in all languages and keep each text on one line:

```xml
<string name="connected_peers">Connected devices: %1$s</string>
```

- `%1$s` and `%2$s` stand for values and can change places in a translation.
- Write `&amp;`, `&lt;` and `&gt;` for `&`, `<` and `>`. Apostrophes stay as they
  are.
- Write "Connected devices: 3" and not "3 connected devices". Some languages have
  up to six plural forms.
- Keep EndpointID, YAML, DNS and names of commands and files untranslated.

## Add a language

Create `translations/values-xx/strings.xml` with all texts and add the language
wherever a system wants to know it:

- Android: `autachi-vpn-mobile-apps/app-android/src/main/res/xml/locales_config.xml`
- iOS: `CFBundleLocalizations` in `autachi-vpn-mobile-apps/app-ios/project.yml`
- macOS: `CFBundleLocalizations` in `installer/macos/Info.plist`
- Linux: `Comment[xx]` in `installer/linux/com.autachi.vpn.desktop`

For a variant of a language, add the region, e.g. `values-pt-rBR` for Brazilian
Portuguese. Some folders are only links, because Compose looks for the exact
region or language code:

- `values-zh-rHK` and `values-zh-rMO` → `values-zh-rTW`: Hong Kong and Macau also
  use Traditional Chinese.
- `values-in` → `values-id`: Android calls Indonesian `in`.

The desktop app brings its own font, Roboto, with Latin, Greek and Cyrillic
letters. For all others, e.g. Chinese or Hindi, it uses the fonts of the system.
On Linux, a font for the language has to be installed.

The desktop app can't show languages that are written from right to left, e.g.
Arabic or Hebrew: egui doesn't support them yet.
