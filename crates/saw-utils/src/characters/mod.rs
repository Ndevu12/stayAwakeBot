//! Python's rules for characters, and the text rules built on them, as Python 3 answers them for
//! `str`, read from the data file written from Python's own tables.

mod case;
mod ignorable;
mod normalization;
mod table;

pub use case::{ascii_lowercase, capitalize, casefold, is_ascii_cased, is_cased, lowercase, lowercase_text, other_cases, upper};
pub use ignorable::is_default_ignorable;
pub use normalization::{composed_text, decomposed_text};

use table::tables;

use crate::encodings::surrogate_text::SurrogateStr;

/// Tell whether a character is white space, as `str.isspace` answers. Takes the character. Returns
/// the answer.
pub fn is_space(ch: char) -> bool {
    if ch.is_ascii() {
        return matches!(ch, '\t'..='\r' | '\x1c'..='\x1f' | ' ');
    }
    tables().space.holds(u32::from(ch))
}

/// Tell whether a character is a letter or a number, as `str.isalnum` answers. Takes the character.
/// Returns the answer.
pub fn is_alnum(ch: char) -> bool {
    if ch.is_ascii() {
        return ch.is_ascii_alphanumeric();
    }
    tables().alnum.holds(u32::from(ch))
}

/// Tell whether a character is a letter, as `str.isalpha` answers. Takes the character. Returns the
/// answer.
pub fn is_alpha(ch: char) -> bool {
    if ch.is_ascii() {
        return ch.is_ascii_alphabetic();
    }
    tables().alpha.holds(u32::from(ch))
}

/// Tell whether a character is a word character: a letter, a number or an underscore. Takes the
/// character. Returns the answer.
pub fn is_word(ch: char) -> bool {
    ch == '_' || is_alnum(ch)
}

/// Return the value of a decimal digit, as `unicodedata.decimal` gives it. Takes the character.
/// Returns the value, or None when the character is not a decimal digit.
pub fn decimal_value(ch: char) -> Option<u32> {
    if ch.is_ascii() {
        return ch.to_digit(10);
    }
    tables().decimal.value_at(u32::from(ch))
}

/// Tell whether a character is a decimal digit, as `str.isdecimal` answers. Takes the character.
/// Returns the answer.
pub fn is_decimal(ch: char) -> bool {
    decimal_value(ch).is_some()
}

/// Tell whether a character is a digit, as `str.isdigit` answers. Takes the character. Returns the
/// answer.
pub fn is_digit(ch: char) -> bool {
    if ch.is_ascii() {
        return ch.is_ascii_digit();
    }
    tables().digit.holds(u32::from(ch))
}

/// Tell whether text is a name Python accepts, as `str.isidentifier` answers. Takes the text, which
/// may hold lone surrogates. Returns the answer, false for empty text or a lone surrogate.
pub fn is_identifier<'t>(text: impl Into<SurrogateStr<'t>>) -> bool {
    is_identifier_view(text.into())
}

/// Tell whether borrowed text is a Python identifier. Takes the text. Returns the answer.
fn is_identifier_view(text: SurrogateStr<'_>) -> bool {
    let mut points = text.points();
    points.next().is_some_and(|first| tables().identifier_start.holds(first)) && points.all(|point| tables().identifier_continue.holds(point))
}

/// Tell whether a code point holds a character rule, a lone surrogate holding none, as Python's
/// `isspace`, `isdigit` and `isalnum` answer for it. Takes the code point and the rule. Returns the
/// answer.
#[inline]
pub fn point_holds(point: u32, rule: fn(char) -> bool) -> bool {
    char::from_u32(point).is_some_and(rule)
}

/// Tell whether a character is printable, as `str.isprintable` answers. Takes the character. Returns
/// the answer.
pub fn is_printable(ch: char) -> bool {
    if ch.is_ascii() {
        return (' '..='~').contains(&ch);
    }
    tables().printable.holds(u32::from(ch))
}

/// Tell whether a character is a control character in Unicode's wide sense or ends a line or a
/// paragraph: one `unicodedata.category` puts in a category starting with C (control, format,
/// private use, unassigned) or in Zl or Zp. Takes the character. Returns the answer.
pub fn is_control_or_line_separator(ch: char) -> bool {
    tables().control_or_line_separator.holds(u32::from(ch))
}

/// Tell whether `unicodedata.category` puts a character in a category starting with C: control,
/// format, private use or unassigned.
pub fn is_other_category(ch: char) -> bool {
    is_control_or_line_separator(ch) && !matches!(ch, '\u{2028}' | '\u{2029}')
}

/// Tell whether a character is a mark or a connector punctuation, one `unicodedata.category` puts
/// in Mn, Mc or Pc, so it can go on a name. Takes the character. Returns the answer.
pub fn is_name_mark(ch: char) -> bool {
    tables().name_mark.holds(u32::from(ch))
}

/// Tell whether a character ends a line, as `str.splitlines` splits. Takes the character. Returns
/// the answer.
pub fn is_line_boundary(ch: char) -> bool {
    tables().line_boundary.holds(u32::from(ch))
}

/// Cut text to its first characters, the whole text when it is shorter.
pub fn first_characters(text: &str, count: usize) -> &str {
    text.char_indices().nth(count).map_or(text, |(at, _)| &text[..at])
}

/// Tell whether a character goes in a name: an ASCII letter, digit, underscore or dollar.
pub fn is_ascii_name_char(ch: char) -> bool {
    ch.is_ascii_alphanumeric() || ch == '_' || ch == '$'
}
