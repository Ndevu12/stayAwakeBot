//! Writes one JSON object: the code points each of Python's character rules holds for, in inclusive
//! ranges, each range of decimal digits with the value of its first code point.

use serde_json::{Value as Json, json};

use saw_model::python_text::characters;

fn ranges(rule: impl Fn(char) -> Option<u32>) -> Json {
    let mut found: Vec<(u32, u32, u32)> = Vec::new();
    for ch in (0..0x11_0000).filter_map(char::from_u32) {
        let Some(value) = rule(ch) else { continue };
        let code = u32::from(ch);
        match found.last_mut() {
            Some((first, last, start)) if *last + 1 == code && *start + (code - *first) == value => *last = code,
            _ => found.push((code, code, value)),
        }
    }
    Json::Array(found.into_iter().map(|(first, last, value)| json!([first, last, value])).collect())
}

fn holds(rule: fn(char) -> bool) -> Json {
    ranges(|ch| rule(ch).then_some(0))
}

fn lowered() -> Json {
    let lowered = (0..0x11_0000).filter_map(char::from_u32).filter(|ch| characters::lowercase(*ch) != *ch);
    Json::Array(lowered.map(|ch| json!([u32::from(ch), u32::from(characters::lowercase(ch))])).collect())
}

fn folds() -> Json {
    let folds = (0..0x11_0000).filter_map(char::from_u32).filter(|ch| !characters::other_cases(*ch).is_empty());
    Json::Array(folds.map(|ch| json!([u32::from(ch), characters::other_cases(ch).iter().map(|other| u32::from(*other)).collect::<Vec<_>>()])).collect())
}

fn main() {
    let answers = json!({
        "space": holds(characters::is_space),
        "alnum": holds(characters::is_alnum),
        "word": holds(characters::is_word),
        "printable": holds(characters::is_printable),
        "line_boundary": holds(characters::is_line_boundary),
        "decimal": ranges(characters::decimal_value),
        "isdecimal": holds(characters::is_decimal),
        "cased": holds(characters::is_cased),
        "lower": lowered(),
        "fold": folds(),
    });
    println!("{answers}");
}
