//! Writes and reads JSON values as main's JSON library does.

use saw_model::data_value::Value;

/// Quote text into a JSON string. Takes the text and whether to escape every character past ASCII.
/// Returns the quoted string.
pub fn quoted(text: &str, ascii_only: bool) -> String {
    let mut written = String::from('"');
    for ch in text.chars() {
        match ch {
            '"' => written.push_str("\\\""),
            '\\' => written.push_str("\\\\"),
            '\n' => written.push_str("\\n"),
            '\r' => written.push_str("\\r"),
            '\t' => written.push_str("\\t"),
            '\x08' => written.push_str("\\b"),
            '\x0c' => written.push_str("\\f"),
            ch if (ch as u32) < 0x20 => written.push_str(&format!("\\u{:04x}", ch as u32)),
            ch if ascii_only && !ch.is_ascii() => {
                let mut units = [0u16; 2];
                for unit in ch.encode_utf16(&mut units) {
                    written.push_str(&format!("\\u{unit:04x}"));
                }
            }
            ch => written.push(ch),
        }
    }
    written.push('"');
    written
}

/// Read a JSON document. Takes its text. Returns the value, or None when the text is not JSON.
pub fn parse(text: &str) -> Option<Value> {
    serde_json::from_str(text).ok()
}
