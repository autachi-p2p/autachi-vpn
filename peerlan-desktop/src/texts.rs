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
    let mut indexes = preferred.filter_map(|locale| {
        // E.g. `de-AT`, or `de_AT.UTF-8` on Linux.
        let language = locale.split(['-', '_', '.']).next()?.to_lowercase();
        LANGUAGES.iter().position(|known| *known == language)
    });
    indexes.next().unwrap_or(0)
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
        let cases: [(&[&str], &str); 5] = [
            (&["de-AT", "en-US"], "de"),
            (&["de_AT.UTF-8"], "de"),
            (&["zh-Hans-CN", "fr-CA", "de"], "fr"),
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
