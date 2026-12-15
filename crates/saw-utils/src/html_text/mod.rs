//! Turns HTML character references in text into the characters they stand for, exactly as Python's
//! `html.unescape` does: HTML5 named references with or without their `;`, the longest known name
//! at the front of an unknown one, and numeric references with HTML's replacements.

mod data;

use self::data::references;

const NAME_MOST: usize = 32;
const NAME_ENDS: [char; 7] = ['\t', '\n', '\u{c}', ' ', '<', '&', '#'];
const REPLACEMENT: char = '\u{fffd}';
const LAST_CODE_POINT: u64 = 0x10_FFFF;

/// Read a run of digits at the front of some characters. Takes them and the radix. Returns how many
/// digits there are and their value, held at one past the last code point when larger.
fn digits(chars: &[char], radix: u32) -> (usize, u64) {
    let mut value: u64 = 0;
    let mut count = 0;
    for ch in chars {
        let Some(digit) = ch.is_ascii().then(|| ch.to_digit(radix)).flatten() else { break };
        value = (value * u64::from(radix) + u64::from(digit)).min(LAST_CODE_POINT + 1);
        count += 1;
    }
    (count, value)
}

/// Give the text a numeric reference stands for. Takes its code point. Returns the text.
fn numeric_text(number: u64) -> String {
    let found = references();
    let Ok(code) = u32::try_from(number) else { return REPLACEMENT.to_string() };
    if let Some(replaced) = found.replaced.get(&code) {
        return replaced.to_string();
    }
    if (0xD800..=0xDFFF).contains(&code) || number > LAST_CODE_POINT {
        return REPLACEMENT.to_string();
    }
    if found.dropped.contains(&code) {
        return String::new();
    }
    char::from_u32(code).map(String::from).unwrap_or_default()
}

/// Give the text a named reference stands for: the whole name, else the longest known name of two
/// or more characters at its front followed by the rest. Takes the name. Returns the text, or the
/// reference itself for no known name.
fn named_text(name: &[char]) -> String {
    let found = references();
    let whole: String = name.iter().collect();
    if let Some(value) = found.named.get(whole.as_str()) {
        return value.clone();
    }
    for length in (2..name.len()).rev() {
        let front: String = name[..length].iter().collect();
        if let Some(value) = found.named.get(front.as_str()) {
            return format!("{value}{}", name[length..].iter().collect::<String>());
        }
    }
    format!("&{whole}")
}

/// Measure the reference after a `&`. Takes the characters after it. Returns how many characters
/// the reference takes and the text it stands for, or None where no reference starts.
fn reference(after: &[char]) -> Option<(usize, String)> {
    let with_end = |length: usize| length + usize::from(after.get(length) == Some(&';'));
    if after.first() == Some(&'#') {
        let (count, number) = digits(&after[1..], 10);
        if count > 0 {
            return Some((with_end(1 + count), numeric_text(number)));
        }
        if matches!(after.get(1), Some('x' | 'X')) {
            let (count, number) = digits(&after[2..], 16);
            if count > 0 {
                return Some((with_end(2 + count), numeric_text(number)));
            }
        }
        return None;
    }
    let length = after.iter().take(NAME_MOST).take_while(|ch| !NAME_ENDS.contains(ch) && **ch != ';').count();
    if length == 0 {
        return None;
    }
    let taken = with_end(length);
    Some((taken, named_text(&after[..taken])))
}

/// Turn every character reference in some text into what it stands for. Takes the text. Returns it.
pub fn unescape(text: &str) -> String {
    if !text.contains('&') {
        return text.to_string();
    }
    let chars: Vec<char> = text.chars().collect();
    let mut out = String::with_capacity(text.len());
    let mut at = 0;
    while at < chars.len() {
        if chars[at] == '&'
            && let Some((taken, value)) = reference(&chars[at + 1..])
        {
            out.push_str(&value);
            at += 1 + taken;
            continue;
        }
        out.push(chars[at]);
        at += 1;
    }
    out
}
