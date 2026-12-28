//! Turns the texts in `../translations` into Rust functions, see
//! doc/translations.md. The build fails if a translation is incomplete.

use std::fmt::Write;
use std::path::Path;

/// A name and its text.
type Texts = Vec<(String, String)>;

fn main() {
    println!("cargo:rerun-if-changed=../translations");
    let mut languages = vec![("en".to_string(), read("values"))];
    let folders = std::fs::read_dir("../translations").expect("translations exist");
    for folder in folders {
        let folder = folder.expect("a folder").file_name();
        let folder = folder.to_str().expect("a language");
        if let Some(language) = folder.strip_prefix("values-") {
            languages.push((language.into(), read(folder)));
        }
    }
    languages[1..].sort();
    for (language, texts) in &languages[1..] {
        check(language, &languages[0].1, texts);
    }
    let code = generate(&languages);
    let out_dir = std::env::var("OUT_DIR").expect("set by cargo");
    std::fs::write(Path::new(&out_dir).join("texts.rs"), code).expect("can write the code");
}

/// Reads the `<string name="…">…</string>` lines.
fn read(folder: &str) -> Texts {
    let path = format!("../translations/{folder}/strings.xml");
    let xml = std::fs::read_to_string(&path).unwrap_or_else(|e| panic!("{path}: {e}"));
    let lines = xml.lines().map(str::trim);
    lines
        .filter(|line| line.starts_with("<string"))
        .map(|line| {
            let text = line.strip_prefix("<string name=\"");
            let text = text.and_then(|line| line.strip_suffix("</string>"));
            let (name, text) = text
                .and_then(|line| line.split_once("\">"))
                .unwrap_or_else(|| panic!("{path}: expected a text on one line: {line}"));
            let text = text.replace("&lt;", "<").replace("&gt;", ">");
            (name.into(), text.replace("&amp;", "&"))
        })
        .collect()
}

fn check(language: &str, english: &Texts, texts: &Texts) {
    for (name, text) in english {
        let translation = texts.iter().find(|(other, _)| other == name);
        let (_, translation) =
            translation.unwrap_or_else(|| panic!("{language} has no translation of {name}"));
        assert_eq!(
            arguments(translation),
            arguments(text),
            "{language} needs the same placeholders in {name}"
        );
    }
    assert_eq!(
        texts.len(),
        english.len(),
        "{language} has texts that don't exist in English"
    );
}

/// How many placeholders (`%1$s`, `%2$s`, …) the text has.
fn arguments(text: &str) -> usize {
    let mut count = 0;
    while text.contains(&format!("%{}$s", count + 1)) {
        count += 1;
    }
    assert_eq!(text.matches("$s").count(), count, "placeholders in {text}");
    count
}

fn generate(languages: &[(String, Texts)]) -> String {
    let names: Vec<_> = languages.iter().map(|(language, _)| language).collect();
    let mut code = format!("const LANGUAGES: [&str; {}] = {names:?};\n", names.len());
    for (name, english) in &languages[0].1 {
        let translations: Vec<_> = languages
            .iter()
            .flat_map(|(_, texts)| texts.iter().find(|(other, _)| other == name))
            .map(|(_, text)| text)
            .collect();
        let count = arguments(english);
        let mut parameters = String::new();
        let mut values = String::new();
        for index in 1..=count {
            write!(parameters, "value{index}: impl Display, ").expect("fits");
            write!(values, "&value{index}, ").expect("fits");
        }
        let (result, body) = if count == 0 {
            ("&'static str", format!("choose(&{translations:?})"))
        } else {
            let body = format!("fill(choose(&{translations:?}), &[{values}])");
            ("String", body)
        };
        writeln!(code, "/// {english}").expect("fits");
        writeln!(code, "pub fn {name}({parameters}) -> {result} {{ {body} }}").expect("fits");
    }
    code
}
