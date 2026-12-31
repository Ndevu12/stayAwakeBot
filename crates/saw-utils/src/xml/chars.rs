//! The characters XML 1.0 allows in a document, in a name and at the start of a name.

/// Tell whether a byte is XML white space.
pub(super) fn is_space_byte(byte: u8) -> bool {
    matches!(byte, b' ' | b'\t' | b'\n' | b'\r')
}

/// Tell whether an ASCII byte may start a name.
pub(super) fn is_name_start_byte(byte: u8) -> bool {
    matches!(byte, b'A'..=b'Z' | b'a'..=b'z' | b':' | b'_')
}

/// Tell whether an ASCII byte may follow the start of a name.
pub(super) fn is_name_byte(byte: u8) -> bool {
    matches!(byte, b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b':' | b'_' | b'-' | b'.')
}

/// Tell whether a byte, read on its own, may appear in a document.
fn is_document_byte(byte: u8) -> bool {
    byte > 0x20 || is_space_byte(byte)
}

/// Tell whether a character may start a name.
pub(super) fn is_name_start(ch: char) -> bool {
    if ch as u32 <= 128 {
        return is_name_start_byte(ch as u8);
    }
    matches!(ch as u32,
        0xC0..=0xD6 | 0xD8..=0xF6 | 0xF8..=0x2FF | 0x370..=0x37D | 0x37F..=0x1FFF | 0x200C..=0x200D
        | 0x2070..=0x218F | 0x2C00..=0x2FEF | 0x3001..=0xD7FF | 0xF900..=0xFDCF | 0xFDF0..=0xFFFD
        | 0x10000..=0xEFFFF)
}

/// Tell whether a character may follow the start of a name.
pub(super) fn is_name_char(ch: char) -> bool {
    if ch as u32 <= 128 {
        return is_name_byte(ch as u8);
    }
    matches!(ch as u32,
        0xB7 | 0xC0..=0xD6 | 0xD8..=0xF6 | 0xF8..=0x2FF | 0x300..=0x36F | 0x370..=0x37D
        | 0x37F..=0x1FFF | 0x200C..=0x200D | 0x203F..=0x2040 | 0x2070..=0x218F | 0x2C00..=0x2FEF
        | 0x3001..=0xD7FF | 0xF900..=0xFDCF | 0xFDF0..=0xFFFD | 0x10000..=0xEFFFF)
}

/// Tell whether a character may appear in a document.
pub(super) fn is_document_char(ch: char) -> bool {
    if (ch as u32) < 0x20 {
        return is_space_byte(ch as u8);
    }
    !matches!(ch as u32, 0xFFFF | 0xFFFE)
}

/// Tell whether every character of a text may appear in a document.
pub(super) fn is_document_text(text: &str) -> bool {
    let plain_ascii = text.bytes().fold(true, |ok, byte| ok & (byte.is_ascii() & is_document_byte(byte)));
    plain_ascii || text.chars().all(is_document_char)
}

/// Tell whether a name starts with a character a name may start with.
pub(super) fn starts_as_name(name: &str) -> bool {
    name.chars().next().is_some_and(is_name_start)
}
