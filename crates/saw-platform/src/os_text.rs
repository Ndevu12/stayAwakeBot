//! Reads a string the operating system holds, like an environment variable, into the text Python
//! holds for it, and writes such text back into that string.

use std::ffi::{OsStr, OsString};

use saw_utils::encodings::surrogate_text::SurrogateText;

/// Read a string the operating system holds into the text Python holds for it. Takes the string.
/// Returns its bytes decoded from UTF-8, each other byte kept in a lone surrogate.
#[cfg(unix)]
pub fn os_text(value: &OsStr) -> SurrogateText {
    use std::os::unix::ffi::OsStrExt;
    saw_utils::encodings::surrogate_escape::decoded(value.as_bytes())
}

/// Write text Python holds for an operating system string back as that string. Takes the text.
/// Returns the string, or none for text holding a lone surrogate that stands for no byte.
#[cfg(unix)]
pub fn os_string_of_text(text: &SurrogateText) -> Option<OsString> {
    use std::os::unix::ffi::OsStringExt;
    saw_utils::encodings::surrogate_escape::encoded(text).map(OsString::from_vec)
}

/// Read a string the operating system holds into the text Python holds for it. Takes the string.
/// Returns its wide characters, each unpaired surrogate kept unchanged.
#[cfg(windows)]
pub fn os_text(value: &OsStr) -> SurrogateText {
    use std::os::windows::ffi::OsStrExt;
    let points = char::decode_utf16(value.encode_wide())
        .map(|unit| unit.map_or_else(|lone| u32::from(lone.unpaired_surrogate()), u32::from))
        .collect();
    SurrogateText::from_code_points(points)
}

/// Write text Python holds for an operating system string back as that string. Takes the text.
/// Returns the string, its wide characters with each lone surrogate kept unchanged.
#[cfg(windows)]
pub fn os_string_of_text(text: &SurrogateText) -> Option<OsString> {
    use std::os::windows::ffi::OsStringExt;
    let mut units = Vec::new();
    for point in text.code_points() {
        match char::from_u32(point) {
            Some(character) => units.extend_from_slice(character.encode_utf16(&mut [0; 2])),
            None => units.push(u16::try_from(point).ok()?),
        }
    }
    Some(OsString::from_wide(&units))
}

/// Write text in nul-ended UTF-16 units.
#[cfg(windows)]
pub(crate) fn wide_nul_ended(text: &str) -> Vec<u16> {
    text.encode_utf16().chain(std::iter::once(0)).collect()
}

/// Read a path's stored bytes as path text, lone surrogates kept.
pub fn text_of_bytes(bytes: &[u8]) -> SurrogateText {
    os_text(crate::files::path_of_bytes_lossy(bytes).as_os_str())
}

/// Write path text back into its stored bytes.
pub fn bytes_of_text(text: &SurrogateText) -> Vec<u8> {
    os_string_of_text(text).map_or_else(|| text.with_surrogates_replaced().into_bytes(), |found| found.as_encoded_bytes().to_vec())
}
