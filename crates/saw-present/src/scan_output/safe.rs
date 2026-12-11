//! Untrusted text made safe for one surface, as main's `textsafe` makes it.

use saw_utils::encodings::surrogate_text::SurrogateText;
use saw_utils::safe_text::{PLAIN_LIMIT, plain};

/// The most characters of one untrusted field a line shows.
pub const FIELD_LIMIT: usize = PLAIN_LIMIT;

/// Make text safe for a plain-text line. Takes the text and the most characters to keep. Returns it.
pub fn plain_text(text: &str, limit: usize) -> String {
    plain(&SurrogateText::from(text), limit)
}

/// Show untrusted text as a quoted span on a terminal line. Takes the text and the most characters
/// to keep. Returns it between backticks.
pub fn quoted(text: &SurrogateText, limit: usize) -> String {
    format!("`{}`", plain(text, limit))
}
