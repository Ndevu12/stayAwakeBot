//! Reads the bytes of a Windows configuration file as text, the way main does.

/// Decode Windows file bytes: a UTF-16 or UTF-8 byte-order mark is honoured, UTF-16 without a mark
/// is recognised by a zero second byte, and anything else is read as UTF-8, each bad sequence
/// replaced. Takes the bytes. Returns the text.
pub fn windows_text(raw: &[u8]) -> String {
    if let Some(rest) = raw.strip_prefix(&[0xff, 0xfe]) {
        return utf16(rest, u16::from_le_bytes);
    }
    if let Some(rest) = raw.strip_prefix(&[0xfe, 0xff]) {
        return utf16(rest, u16::from_be_bytes);
    }
    if let Some(rest) = raw.strip_prefix(&[0xef, 0xbb, 0xbf]) {
        return String::from_utf8_lossy(rest).into_owned();
    }
    if raw.len() > 1 && raw[1] == 0 {
        return utf16(raw, u16::from_le_bytes);
    }
    String::from_utf8_lossy(raw).into_owned()
}

fn utf16(raw: &[u8], unit: fn([u8; 2]) -> u16) -> String {
    let units: Vec<u16> = raw.as_chunks::<2>().0.iter().map(|pair| unit(*pair)).collect();
    let mut text = String::from_utf16_lossy(&units);
    if raw.len() % 2 == 1 {
        text.push('\u{fffd}');
    }
    text
}

/// Trim whitespace from both ends as Python's `str.strip()` does. Takes the text. Returns it.
pub fn stripped(text: &str) -> &str {
    text.trim_matches(saw_utils::characters::is_space)
}
