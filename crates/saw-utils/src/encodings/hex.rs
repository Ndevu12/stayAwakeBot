//! Writes bytes as lower-case hex and reads a code point written in hex.

/// Write bytes in lower-case hex, two digits a byte.
pub fn lower_hex(bytes: &[u8]) -> String {
    bytes.iter().map(|byte| format!("{byte:02x}")).collect()
}

/// Read a code point written in hex, or why the field holds none.
pub(crate) fn hex_code_point(field: &str) -> Result<u32, String> {
    u32::from_str_radix(field, 16).ok().filter(|code| *code < 0x11_0000).ok_or_else(|| format!("a bad code point {field:?}"))
}
