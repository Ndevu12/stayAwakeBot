//! Reads a full git object id from text a person wrote.

/// Read a full git object id: 40 hex digits for SHA-1 or 64 for SHA-256, in either case. Takes
/// the text. Returns the id in lower case, or None when the text is not a full id.
pub fn full_object_id(text: &str) -> Option<String> {
    let full = matches!(text.len(), 40 | 64) && text.chars().all(|ch| ch.is_ascii_hexdigit());
    full.then(|| text.to_ascii_lowercase())
}
