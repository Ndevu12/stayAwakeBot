//! Untrusted text made safe for the scan report's lines, through saw-utils' `safe_text`.

use saw_utils::encodings::surrogate_text::SurrogateText;
use saw_utils::safe_text::{PLAIN_LIMIT, code, plain};

/// The most characters of one untrusted field a line shows.
pub const FIELD_LIMIT: usize = PLAIN_LIMIT;

/// Make text safe for a plain-text line. Takes the text and the most characters to keep. Returns it.
pub fn plain_text(text: &str, limit: usize) -> String {
    plain(&SurrogateText::from(text), limit)
}

/// Show a link in Markdown: a clean http or https URL bare, so it stays clickable; anything else as
/// inline code. Takes the text. Returns it.
pub fn markdown_link(text: &str) -> String {
    let url_safe = |ch: char| ch.is_ascii_alphanumeric() || "-._~:/?#@!$&'*+,;=%".contains(ch);
    let clean = (text.starts_with("https://") || text.starts_with("http://")) && text.chars().count() <= FIELD_LIMIT && text.chars().all(url_safe);
    if clean { text.to_string() } else { code(&SurrogateText::from(text), FIELD_LIMIT) }
}
