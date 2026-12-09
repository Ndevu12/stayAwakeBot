//! Reads an escape as Python's parser reads it, outside a bracketed class and inside one.

use super::reader::Reader;
use super::{Anchor, Category, ClassItem, Node, State};
use crate::patterns::PatternError;

fn invalid(what: String) -> PatternError {
    PatternError::Invalid(what)
}

/// Read the literal a fixed escape stands for. Takes the escaped character. Returns the code point,
/// or None when the escape is not one of them.
fn fixed(letter: char) -> Option<u32> {
    Some(match letter {
        'a' => 7,
        'b' => 8,
        'f' => 12,
        'n' => 10,
        'r' => 13,
        't' => 9,
        'v' => 11,
        '\\' => 92,
        _ => return None,
    })
}

/// Read the class an escape names. Takes the escaped character. Returns the class, or None.
fn category(letter: char) -> Option<Category> {
    Some(match letter {
        'd' => Category::Digit,
        'D' => Category::NotDigit,
        's' => Category::Space,
        'S' => Category::NotSpace,
        'w' => Category::Word,
        'W' => Category::NotWord,
        _ => return None,
    })
}

/// Read a code point a hexadecimal escape spells. Takes the reader and the escaped letter. Returns
/// the code point, None when the letter starts no such escape, or why the escape is refused.
fn hexadecimal(reader: &mut Reader, letter: char) -> Result<Option<u32>, PatternError> {
    let digits = match letter {
        'x' => 2,
        'u' => 4,
        'U' => 8,
        'N' => return Err(PatternError::Unsupported("a character named by \\N".to_string())),
        _ => return Ok(None),
    };
    let spelled = reader.take_while(digits, |ch| ch.is_ascii_hexdigit());
    if spelled.len() != digits {
        return Err(invalid(format!("incomplete escape \\{letter}{spelled}")));
    }
    let code = u32::from_str_radix(&spelled, 16).map_err(|error| invalid(error.to_string()))?;
    if code > 0x10_FFFF {
        return Err(invalid(format!("bad escape \\{letter}{spelled}")));
    }
    plain(code).map(Some)
}

/// Accept a literal code point. Takes the code point. Returns it, or why a surrogate is refused.
pub(super) fn plain(code: u32) -> Result<u32, PatternError> {
    if (0xD800..0xE000).contains(&code) {
        return Err(PatternError::Unsupported("a surrogate code point".to_string()));
    }
    Ok(code)
}

/// Read the last octal digits of an escape. Takes the reader and the digits already read. Returns
/// the code point, or why it is out of range.
fn octal(reader: &mut Reader, mut digits: String, most: usize) -> Result<u32, PatternError> {
    digits.push_str(&reader.take_while(most, |ch| ('0'..='7').contains(&ch)));
    let code = u32::from_str_radix(&digits, 8).map_err(|error| invalid(error.to_string()))?;
    if code > 0o377 {
        return Err(invalid(format!("octal escape value \\{digits} outside of range 0-0o377")));
    }
    Ok(code)
}

/// Read an escape outside a class. Takes the reader, the parser's state and the escaped character.
/// Returns its node, or why it is refused.
pub(super) fn escape(reader: &mut Reader, state: &State, letter: char) -> Result<Node, PatternError> {
    let anchor = match letter {
        'A' => Some(Anchor::BeginningOfText),
        'b' => Some(Anchor::Boundary),
        'B' => Some(Anchor::NonBoundary),
        'Z' => Some(Anchor::EndOfText),
        'z' => return Err(PatternError::Unsupported("\\z, which Python before 3.14 refuses".to_string())),
        _ => None,
    };
    if let Some(anchor) = anchor {
        return Ok(Node::At(anchor));
    }
    if let Some(category) = category(letter) {
        return Ok(Node::Class(vec![ClassItem::Category(category)]));
    }
    if let Some(code) = fixed(letter) {
        return Ok(Node::Literal(code));
    }
    if let Some(code) = hexadecimal(reader, letter)? {
        return Ok(Node::Literal(code));
    }
    if letter == '0' {
        return Ok(Node::Literal(octal(reader, "0".to_string(), 2)?));
    }
    if letter.is_ascii_digit() {
        let mut digits = letter.to_string();
        if reader.next_is("0123456789") {
            digits.push_str(&reader.take_while(1, |ch| ch.is_ascii_digit()));
            let first_two_octal = digits.chars().all(|ch| ('0'..='7').contains(&ch));
            if first_two_octal && reader.next_is("01234567") {
                return Ok(Node::Literal(octal(reader, digits, 1)?));
            }
        }
        let group: usize = digits.parse().map_err(|_| invalid(format!("invalid group reference {digits}")))?;
        return backreference(state, group);
    }
    if letter.is_ascii_alphabetic() {
        return Err(invalid(format!("bad escape \\{letter}")));
    }
    Ok(Node::Literal(plain(u32::from(letter))?))
}

/// Refer back to a group. Takes the parser's state and the group number. Returns the node, or why
/// the reference is refused.
pub(super) fn backreference(state: &State, group: usize) -> Result<Node, PatternError> {
    if group >= state.closed.len() {
        return Err(invalid(format!("invalid group reference {group}")));
    }
    if !state.is_closed(group) {
        return Err(invalid("cannot refer to an open group".to_string()));
    }
    if state.in_lookbehind {
        return Err(PatternError::Unsupported("a group reference inside a look-behind".to_string()));
    }
    Ok(Node::Backreference(group))
}

/// Read an escape inside a class. Takes the reader and the escaped character. Returns its member,
/// or why it is refused.
pub(super) fn class_escape(reader: &mut Reader, letter: char) -> Result<ClassItem, PatternError> {
    if let Some(code) = fixed(letter) {
        return Ok(ClassItem::Literal(code));
    }
    if let Some(category) = category(letter) {
        return Ok(ClassItem::Category(category));
    }
    if let Some(code) = hexadecimal(reader, letter)? {
        return Ok(ClassItem::Literal(code));
    }
    if ('0'..='7').contains(&letter) {
        return Ok(ClassItem::Literal(octal(reader, letter.to_string(), 2)?));
    }
    if letter.is_ascii_alphanumeric() {
        return Err(invalid(format!("bad escape \\{letter}")));
    }
    Ok(ClassItem::Literal(plain(u32::from(letter))?))
}
