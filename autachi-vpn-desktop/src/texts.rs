//! The texts of the UI in the user's language, one function for each. They come
//! from the files that the mobile apps use, too, see doc/translations.md.

// Some texts only exist in the mobile apps.
#![allow(dead_code)]

use std::fmt::Display;
use std::sync::LazyLock;

include!(concat!(env!("OUT_DIR"), "/texts.rs"));

/// The index of the user's language in [`LANGUAGES`].
static LANGUAGE: LazyLock<usize> = LazyLock::new(|| best_language(sys_locale::get_locales()));

/// The first language that the user prefers and that exists, or else English.
fn best_language(preferred: impl Iterator<Item = String>) -> usize {
    let mut indexes = preferred.filter_map(|locale| find_language(&locale));
    indexes.next().unwrap_or(0)
}

/// Finds `de` for `de-AT`, or for `de_AT.UTF-8` on Linux, and `pt-rBR` for `pt-BR`.
fn find_language(locale: &str) -> Option<usize> {
    let mut parts = locale.split(['-', '_', '.']);
    let language = parts.next()?.to_lowercase();
    // Chinese can also have a script, e.g. `zh-Hant-US`. Then the region doesn't
    // tell which characters the user reads.
    let regions = parts.take_while(|part| *part != "Hans");
    let regions = regions.map(|part| if part == "Hant" { "TW" } else { part });
    let mut names: Vec<_> = regions.map(|part| format!("{language}-r{part}")).collect();
    names.push(language);
    names
        .iter()
        .find_map(|name| LANGUAGES.iter().position(|known| known == name))
}

fn choose(translations: &[&'static str; LANGUAGES.len()]) -> &'static str {
    translations[*LANGUAGE]
}

/// Replaces `%1$s` with the first value and so on.
fn fill(text: &str, values: &[&dyn Display]) -> String {
    let mut text = text.to_string();
    for (index, value) in values.iter().enumerate() {
        text = text.replace(&format!("%{}$s", index + 1), &value.to_string());
    }
    text
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_first_known_language_is_used() {
        let cases: [(&[&str], &str); 13] = [
            (&["de-AT", "en-US"], "de"),
            (&["de_AT.UTF-8"], "de"),
            (&["tlh", "fr-CA", "de"], "fr"),
            (&["pt-BR"], "pt-rBR"),
            (&["pt-PT"], "pt"),
            (&["zh-Hans-CN"], "zh"),
            (&["zh-Hans-HK"], "zh"),
            (&["zh-Hant-US"], "zh-rTW"),
            (&["zh-TW"], "zh-rTW"),
            (&["zh_HK.UTF-8"], "zh-rHK"),
            (&["id-ID"], "id"),
            (&["C"], "en"),
            (&[], "en"),
        ];
        for (preferred, expected) in cases {
            let locales = preferred.iter().map(ToString::to_string);
            let language = LANGUAGES[best_language(locales)];
            assert_eq!(language, expected, "{preferred:?}");
        }
    }
}
