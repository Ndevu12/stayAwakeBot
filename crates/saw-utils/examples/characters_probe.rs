//! Writes one JSON object: the code points each of Python's character rules holds for, in inclusive
//! ranges, each range of decimal digits with the value of its first code point, and what each
//! character folds to, lowers to, is written as in capitals and is capitalised to.

use serde_json::{Value as Json, json};

use saw_utils::characters;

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

fn casefolds() -> Json {
    let changed = (0..0x11_0000).filter_map(char::from_u32).filter(|ch| characters::casefold(&ch.to_string()) != ch.to_string());
    Json::Array(changed.map(|ch| json!([u32::from(ch), characters::casefold(&ch.to_string()).chars().map(u32::from).collect::<Vec<_>>()])).collect())
}

fn capitals() -> Json {
    let changed = (0..0x11_0000).filter_map(char::from_u32).filter(|ch| characters::upper(&ch.to_string()) != ch.to_string());
    Json::Array(changed.map(|ch| json!([u32::from(ch), characters::upper(&ch.to_string()).chars().map(u32::from).collect::<Vec<_>>()])).collect())
}

fn capitalized() -> Json {
    let changed = (0..0x11_0000).filter_map(char::from_u32).filter(|ch| characters::capitalize(&ch.to_string()) != ch.to_string());
    Json::Array(changed.map(|ch| json!([u32::from(ch), characters::capitalize(&ch.to_string()).chars().map(u32::from).collect::<Vec<_>>()])).collect())
}

fn lowered_texts() -> Json {
    let changed = (0..0x11_0000).filter_map(char::from_u32).filter(|ch| characters::lowercase_text(&ch.to_string()) != ch.to_string());
    Json::Array(changed.map(|ch| json!([u32::from(ch), characters::lowercase_text(&ch.to_string()).chars().map(u32::from).collect::<Vec<_>>()])).collect())
}

fn sigma_skips(ch: char) -> bool {
    characters::lowercase_text(&format!("A{ch}\u{3a3}")).ends_with('\u{3c2}') && !sigma_follows_cased(ch)
}

fn sigma_follows_cased(ch: char) -> bool {
    characters::lowercase_text(&format!("{ch}\u{3a3}")).ends_with('\u{3c2}')
}

fn starts_a_name(ch: char) -> bool {
    characters::is_identifier(&ch.to_string())
}

fn continues_a_name(ch: char) -> bool {
    characters::is_identifier(&format!("a{ch}"))
}

fn main() {
    let answers = json!({
        "space": holds(characters::is_space),
        "alnum": holds(characters::is_alnum),
        "alpha": holds(characters::is_alpha),
        "word": holds(characters::is_word),
        "printable": holds(characters::is_printable),
        "line_boundary": holds(characters::is_line_boundary),
        "decimal": ranges(characters::decimal_value),
        "isdecimal": holds(characters::is_decimal),
        "cased": holds(characters::is_cased),
        "capitalized": capitalized(),
        "lower": lowered(),
        "fold": folds(),
        "digit": holds(characters::is_digit),
        "identifier_start": holds(starts_a_name),
        "identifier_continue": holds(continues_a_name),
        "casefold": casefolds(),
        "lowered_text": lowered_texts(),
        "case_ignorable": holds(sigma_skips),
        "final_sigma_cased": holds(sigma_follows_cased),
        "upper": capitals(),
        "control_or_line_separator": holds(characters::is_control_or_line_separator),
        "name_mark": holds(characters::is_name_mark),
    });
    println!("{answers}");
}
