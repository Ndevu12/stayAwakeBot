//! Reads backslash escapes in text as Python reads `text.encode("latin-1", "backslashreplace")
//! .decode("unicode_escape")`.

use super::character_names::named;

/// Why escaped text does not decode.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum EscapeError {
    /// A backslash ends the text.
    TrailingBackslash,
    /// A `\x`, `\u` or `\U` escape has too few hex digits.
    Truncated,
    /// A `\u` or `\U` escape names a surrogate or a value past the last code point.
    PastLastCodePoint,
    /// A `\N{…}` escape is malformed or holds no name, alias or derived name of a character.
    NamedCharacter,
}

/// Write a character past Latin-1 in the escape form `backslashreplace` gives it. Takes the character
/// and the text to write into. Returns nothing.
fn push_escaped(ch: char, units: &mut Vec<char>) {
    let code = u32::from(ch);
    let written = if code <= 0xffff { format!("\\u{code:04x}") } else { format!("\\U{code:08x}") };
    units.extend(written.chars());
}

/// Read a fixed count of hex digits. Takes the characters, the position of the first and the
/// count. Returns the value, or None when a digit is missing.
fn hex_value(units: &[char], at: usize, count: usize) -> Option<u32> {
    let digits = units.get(at..at + count)?;
    digits.iter().try_fold(0u32, |value, ch| Some(value * 16 + ch.to_digit(16)?))
}

/// Decode backslash escapes. Takes the text. Returns the decoded text, or why it does not decode.
pub fn decode(text: &str) -> Result<String, EscapeError> {
    let mut units = Vec::with_capacity(text.len());
    for ch in text.chars() {
        if u32::from(ch) <= 0xff { units.push(ch) } else { push_escaped(ch, &mut units) }
    }
    let mut decoded = String::with_capacity(units.len());
    let mut at = 0;
    while at < units.len() {
        let ch = units[at];
        at += 1;
        if ch != '\\' {
            decoded.push(ch);
            continue;
        }
        let Some(&next) = units.get(at) else { return Err(EscapeError::TrailingBackslash) };
        at += 1;
        let simple = match next {
            '\n' => Some(None),
            '\\' | '\'' | '"' => Some(Some(next)),
            'b' => Some(Some('\u{8}')),
            'f' => Some(Some('\u{c}')),
            't' => Some(Some('\t')),
            'n' => Some(Some('\n')),
            'r' => Some(Some('\r')),
            'v' => Some(Some('\u{b}')),
            'a' => Some(Some('\u{7}')),
            _ => None,
        };
        if let Some(written) = simple {
            decoded.extend(written);
            continue;
        }
        match next {
            '0'..='7' => {
                let mut value = next.to_digit(8).unwrap_or(0);
                for _ in 0..2 {
                    let Some(digit) = units.get(at).and_then(|ch| ch.to_digit(8)) else { break };
                    value = value * 8 + digit;
                    at += 1;
                }
                decoded.extend(char::from_u32(value));
            }
            'x' | 'u' | 'U' => {
                let count = match next {
                    'x' => 2,
                    'u' => 4,
                    _ => 8,
                };
                let value = hex_value(&units, at, count).ok_or(EscapeError::Truncated)?;
                at += count;
                decoded.push(char::from_u32(value).ok_or(EscapeError::PastLastCodePoint)?);
            }
            'N' => {
                let close = units.get(at).filter(|open| **open == '{').and_then(|_| units[at..].iter().position(|ch| *ch == '}'));
                let Some(close) = close.map(|offset| at + offset) else { return Err(EscapeError::NamedCharacter) };
                let name: String = units[at + 1..close].iter().collect();
                decoded.push(named(&name).ok_or(EscapeError::NamedCharacter)?);
                at = close + 1;
            }
            other => {
                decoded.push('\\');
                decoded.push(other);
            }
        }
    }
    Ok(decoded)
}
