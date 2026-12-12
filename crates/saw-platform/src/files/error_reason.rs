//! Says why an operating-system error happened, in the system's own words.

use std::io;

/// Say why an operating-system error happened, in the system's words without the error's number.
/// Takes the error. Returns the text, the whole error for one the system did not raise.
pub fn error_reason(error: &io::Error) -> String {
    let shown = error.to_string();
    match error.raw_os_error() {
        Some(number) => shown.strip_suffix(&format!(" (os error {number})")).unwrap_or(&shown).to_string(),
        None => shown,
    }
}
