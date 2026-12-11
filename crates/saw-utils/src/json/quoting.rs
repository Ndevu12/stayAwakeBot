//! Writes JSON strings as main's JSON library does.

/// Quote text into a JSON string. Takes the text and whether to escape every character past ASCII.
/// Returns the quoted string.
pub fn quoted(text: &str, ascii_only: bool) -> String {
    let mut written = String::from('"');
    for ch in text.chars() {
        push_escaped(&mut written, ch, ascii_only);
    }
    written.push('"');
    written
}

/// Quote code points into a JSON string as main's JSON library writes a string. Takes the code
/// points, which may hold lone surrogates, and whether to escape every character past ASCII, as it
/// does by default. Returns the quoted string, each lone surrogate written `\uXXXX`.
pub fn quoted_code_points(points: &[u32], ascii_only: bool) -> String {
    let mut written = String::from('"');
    for &point in points {
        match char::from_u32(point) {
            Some(ch) => push_escaped(&mut written, ch, ascii_only),
            None => written.push_str(&format!("\\u{point:04x}")),
        }
    }
    written.push('"');
    written
}

/// Escape one character into a JSON string being written. Takes the string, the character and
/// whether to escape every character past ASCII.
pub fn push_escaped(written: &mut String, ch: char, ascii_only: bool) {
    match ch {
        '"' => written.push_str("\\\""),
        '\\' => written.push_str("\\\\"),
        '\n' => written.push_str("\\n"),
        '\r' => written.push_str("\\r"),
        '\t' => written.push_str("\\t"),
        '\x08' => written.push_str("\\b"),
        '\x0c' => written.push_str("\\f"),
        ch if (ch as u32) < 0x20 => written.push_str(&format!("\\u{:04x}", ch as u32)),
        ch if ascii_only && !(' '..='~').contains(&ch) => {
            let mut units = [0u16; 2];
            for unit in ch.encode_utf16(&mut units) {
                written.push_str(&format!("\\u{unit:04x}"));
            }
        }
        ch => written.push(ch),
    }
}
