//! Spells a variable's name the way Python's `os.environ` keys it on this system.

use std::ffi::{OsStr, OsString};

/// Spell a variable's name the way `os.environ` keys it. Takes the name. Returns it unchanged.
#[cfg(not(windows))]
pub fn environment_key(name: &OsStr) -> OsString {
    name.to_os_string()
}

/// Spell a variable's name the way `os.environ` keys it. Takes the name. Returns it in upper case,
/// each unpaired surrogate kept unchanged.
#[cfg(windows)]
pub fn environment_key(name: &OsStr) -> OsString {
    use saw_utils::encodings::surrogate_text::SurrogateText;

    use crate::os_text::{os_string_of_text, os_text};
    let mut points = Vec::new();
    for point in os_text(name).code_points() {
        match char::from_u32(point) {
            Some(character) => points.extend(character.to_uppercase().map(u32::from)),
            None => points.push(point),
        }
    }
    os_string_of_text(&SurrogateText::from_code_points(points)).unwrap_or_else(|| name.to_os_string())
}
