//! Detects and decodes an XML or binary property list as main's `plistlib` does, then reads it with
//! the shared plist readers, refusing a file that is not a well-formed plist.

use saw_utils::data_value::Value;
use saw_utils::plist::{is_binary_plist, read_binary_plist, read_xml_plist};

const XML_STARTS: [&[u8]; 2] = [b"<?xml", b"<plist"];

/// Tell whether bytes start like an XML plist, byte-order mark and all, as `plistlib` detects one.
/// Takes the bytes. Returns the answer.
fn starts_as_xml(raw: &[u8]) -> bool {
    if XML_STARTS.iter().any(|start| raw.starts_with(start)) {
        return true;
    }
    let widened = |start: &[u8], big_endian: bool| -> Vec<u8> {
        start.iter().flat_map(|byte| if big_endian { [0, *byte] } else { [*byte, 0] }).collect()
    };
    XML_STARTS.iter().any(|start| {
        raw.strip_prefix(b"\xef\xbb\xbf".as_slice()).is_some_and(|rest| rest.starts_with(start))
            || raw.strip_prefix(b"\xfe\xff".as_slice()).is_some_and(|rest| rest.starts_with(&widened(start, true)))
            || raw.strip_prefix(b"\xff\xfe".as_slice()).is_some_and(|rest| rest.starts_with(&widened(start, false)))
    })
}

/// Decode an XML plist's bytes strictly: UTF-16 after its byte-order mark, else UTF-8. Takes the
/// bytes. Returns the text, or None when a byte is not valid.
fn strict_text(raw: &[u8]) -> Option<String> {
    let utf16 = |rest: &[u8], big_endian: bool| {
        let units: Vec<u16> = rest.chunks(2).map(|pair| if big_endian { u16::from_be_bytes([pair[0], *pair.get(1).unwrap_or(&0)]) } else { u16::from_le_bytes([pair[0], *pair.get(1).unwrap_or(&0)]) }).collect();
        String::from_utf16(&units).ok()
    };
    if let Some(rest) = raw.strip_prefix(b"\xfe\xff".as_slice()) {
        return utf16(rest, true);
    }
    if let Some(rest) = raw.strip_prefix(b"\xff\xfe".as_slice()) {
        return utf16(rest, false);
    }
    std::str::from_utf8(raw.strip_prefix(b"\xef\xbb\xbf".as_slice()).unwrap_or(raw)).ok().map(str::to_string)
}

/// Read a property list strictly. Takes its bytes. Returns its top value, or None for anything but a
/// well-formed XML or binary plist.
pub fn strict_plist(raw: &[u8]) -> Option<Value> {
    if is_binary_plist(raw) {
        return read_binary_plist(raw).ok();
    }
    if !starts_as_xml(raw) {
        return None;
    }
    read_xml_plist(&strict_text(raw)?).ok()
}
