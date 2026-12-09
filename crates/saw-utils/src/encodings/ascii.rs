//! Writes why text is not ASCII, as Python's ASCII encoder writes it.

/// Find the first characters past ASCII. Takes the text. Returns the text of the
/// UnicodeEncodeError Python raises, or None when the text is ASCII.
pub fn encode_error_text(code_points: &[u32]) -> Option<String> {
    let start = code_points.iter().position(|point| *point >= 128)?;
    let end = code_points[start..].iter().position(|point| *point < 128).map_or(code_points.len(), |offset| start + offset);
    let reason = "ordinal not in range(128)";
    if end - start > 1 {
        return Some(format!("'ascii' codec can't encode characters in position {start}-{}: {reason}", end - 1));
    }
    let point = code_points[start];
    let written = match point {
        0..=0xff => format!("\\x{point:02x}"),
        0x100..=0xffff => format!("\\u{point:04x}"),
        _ => format!("\\U{point:08x}"),
    };
    Some(format!("'ascii' codec can't encode character '{written}' in position {start}: {reason}"))
}
