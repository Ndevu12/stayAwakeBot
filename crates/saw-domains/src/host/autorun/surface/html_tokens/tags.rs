//! Measures the parts of a tag the way Python's `html.parser` patterns `locatetagend`,
//! `tagfind_tolerant` and `attrfind_tolerant` match them, by plain scanning.

use saw_utils::characters::lowercase_text;

/// Tell whether a byte is one of the spaces a tag separates its parts with.
fn is_tag_space(byte: u8) -> bool {
    matches!(byte, b'\t' | b'\n' | b'\r' | b'\x0c' | b' ')
}

/// Tell whether a byte may start an attribute name or continue a tag name.
fn is_name_byte(byte: u8) -> bool {
    !is_tag_space(byte) && byte != b'/' && byte != b'>'
}

/// Tell whether a byte may continue an attribute name.
fn is_attribute_name_byte(byte: u8) -> bool {
    is_name_byte(byte) && byte != b'='
}

fn skip_while(bytes: &[u8], mut at: usize, keep: impl Fn(u8) -> bool) -> usize {
    while at < bytes.len() && keep(bytes[at]) {
        at += 1;
    }
    at
}

/// Match a quoted or bare attribute value at a place. Returns where it ends, or None.
fn value_text(bytes: &[u8], at: usize) -> Option<usize> {
    match bytes.get(at) {
        Some(&quote @ (b'\'' | b'"')) => bytes[at + 1..].iter().position(|&byte| byte == quote).map(|found| at + 1 + found + 1),
        _ => Some(skip_while(bytes, at, |byte| byte != b'>' && !is_tag_space(byte))),
    }
}

/// Match the value indicator and value after an attribute name, giving back one space before an
/// unclosed quote the way the pattern backtracks. Returns where it ends, or None.
fn value_indicator(bytes: &[u8], at: usize) -> Option<usize> {
    let equals = skip_while(bytes, at, is_tag_space);
    if bytes.get(equals) != Some(&b'=') {
        return None;
    }
    let spaced = equals + 1;
    let value_at = skip_while(bytes, spaced, is_tag_space);
    value_text(bytes, value_at).or_else(|| (value_at > spaced).then_some(value_at - 1))
}

/// Match an attribute name and its optional value at a place, where the byte before must be a
/// quote, a space or a slash. Returns where they end, or None.
fn attribute(bytes: &[u8], at: usize) -> Option<usize> {
    let after_separator = at > 0 && matches!(bytes[at - 1], b'\'' | b'"' | b'/') || at > 0 && is_tag_space(bytes[at - 1]);
    if !after_separator || !bytes.get(at).is_some_and(|&byte| is_name_byte(byte)) {
        return None;
    }
    let name_end = skip_while(bytes, at + 1, is_attribute_name_byte);
    Some(value_indicator(bytes, name_end).unwrap_or(name_end))
}

/// Find where a tag that opens at a letter ends, as `locatetagend` does. Takes the text and the
/// place of the letter. Returns the end, just past a `>` when the tag is closed.
pub fn tag_end(text: &str, at: usize) -> usize {
    let bytes = text.as_bytes();
    let separators = |byte: u8| is_tag_space(byte) || byte == b'/';
    let mut place = skip_while(bytes, skip_while(bytes, at + 1, is_name_byte), separators);
    while let Some(end) = attribute(bytes, place) {
        place = skip_while(bytes, end, separators);
    }
    if bytes.get(place) == Some(&b'>') { place + 1 } else { place }
}

/// Skip spaces and slashes not followed by `>`, matching the tail of `tagfind_tolerant`.
fn skip_soft_separators(bytes: &[u8], mut at: usize) -> usize {
    while let Some(&byte) = bytes.get(at) {
        if is_tag_space(byte) || byte == b'/' && bytes.get(at + 1) != Some(&b'>') {
            at += 1;
        } else {
            break;
        }
    }
    at
}

/// Read a tag's name, lowered, and the place after it, as `tagfind_tolerant` does. Takes the text
/// and the place of its first letter. Returns both.
pub fn tag_name(text: &str, at: usize) -> (String, usize) {
    let bytes = text.as_bytes();
    let name_end = skip_while(bytes, at + 1, is_name_byte);
    (lowercase_text(&text[at..name_end]), skip_soft_separators(bytes, name_end))
}

/// Find where one attribute and the separators after it end, as `attrfind_tolerant` does. Takes
/// the text and the place. Returns the end, or None.
pub fn attribute_end(text: &str, at: usize) -> Option<usize> {
    let bytes = text.as_bytes();
    attribute(bytes, at).map(|end| skip_soft_separators(bytes, end))
}
