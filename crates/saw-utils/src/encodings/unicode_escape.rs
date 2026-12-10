//! Reads backslash escapes in text as Python reads `text.encode("latin-1", "backslashreplace")
//! .decode("unicode_escape")`.

use super::character_names::named;
use super::surrogate_text::{SurrogateStr, SurrogateText, SurrogateTextBuilder};

/// Why escaped text does not decode.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum EscapeError {
    /// A backslash ends the text.
    TrailingBackslash,
    /// A `\x`, `\u` or `\U` escape has too few hex digits.
    Truncated,
    /// A `\U` escape names a value past the last code point.
    PastLastCodePoint,
    /// A `\N{…}` escape is malformed or holds no name, alias or derived name of a character.
    NamedCharacter,
}

/// Write a code point past Latin-1, a lone surrogate too, in the escape form `backslashreplace` gives
/// it. Takes the code point and the text to write into. Returns nothing.
fn push_escaped(code: u32, units: &mut Vec<char>) {
    let written = if code <= 0xffff { format!("\\u{code:04x}") } else { format!("\\U{code:08x}") };
    units.extend(written.chars());
}

/// Read a fixed count of hex digits. Takes the characters, the position of the first and the
/// count. Returns the value, or None when a digit is missing.
fn hex_value(units: &[char], at: usize, count: usize) -> Option<u32> {
    let digits = units.get(at..at + count)?;
    digits.iter().try_fold(0u32, |value, ch| Some(value * 16 + ch.to_digit(16)?))
}

/// Decode backslash escapes, a `\u` or `\U` escape of a surrogate giving a lone surrogate. Takes the
/// text, which may hold lone surrogates. Returns the decoded text, or why it does not decode.
pub fn decode<'t>(text: impl Into<SurrogateStr<'t>>) -> Result<SurrogateText, EscapeError> {
    decode_view(text.into())
}

/// Decode the backslash escapes of borrowed text. Takes the text. Returns the decoded text, or why it
/// does not decode.
fn decode_view(text: SurrogateStr<'_>) -> Result<SurrogateText, EscapeError> {
    let mut units = Vec::with_capacity(text.as_str().map_or(0, str::len));
    for point in text.points() {
        match char::from_u32(point).filter(|_| point <= 0xff) {
            Some(latin) => units.push(latin),
            None => push_escaped(point, &mut units),
        }
    }
    let mut decoded = SurrogateTextBuilder::with_capacity(units.len());
    let mut at = 0;
    while at < units.len() {
        let ch = units[at];
        at += 1;
        if ch != '\\' {
            decoded.push_char(ch);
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
            written.into_iter().for_each(|ch| decoded.push_char(ch));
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
                decoded.push_code_point(value);
            }
            'x' | 'u' | 'U' => {
                let count = match next {
                    'x' => 2,
                    'u' => 4,
                    _ => 8,
                };
                let value = hex_value(&units, at, count).ok_or(EscapeError::Truncated)?;
                at += count;
                if value > 0x10_ffff {
                    return Err(EscapeError::PastLastCodePoint);
                }
                decoded.push_code_point(value);
            }
            'N' => {
                let close = units.get(at).filter(|open| **open == '{').and_then(|_| units[at..].iter().position(|ch| *ch == '}'));
                let Some(close) = close.map(|offset| at + offset) else { return Err(EscapeError::NamedCharacter) };
                let name: String = units[at + 1..close].iter().collect();
                decoded.push_char(named(&name).ok_or(EscapeError::NamedCharacter)?);
                at = close + 1;
            }
            other => {
                decoded.push_char('\\');
                decoded.push_char(other);
            }
        }
    }
    Ok(decoded.finish())
}
