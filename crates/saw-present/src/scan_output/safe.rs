//! Untrusted text made safe for one surface, as main's `textsafe` makes it.

use saw_utils::characters::is_control_or_line_separator;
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

/// Make text safe inside a Markdown code span. Takes the text and the most characters to keep.
/// Returns it with each control character, line or paragraph separator and lone surrogate written as
/// a space and each backtick as `ʼ`, cut to the limit.
pub fn sanitized(text: &SurrogateText, limit: usize) -> String {
    text.code_points()
        .into_iter()
        .map(|point| match char::from_u32(point) {
            Some('`') => 'ʼ',
            Some(ch) if !is_control_or_line_separator(ch) => ch,
            _ => ' ',
        })
        .take(limit)
        .collect()
}

/// Show untrusted text as Markdown inline code. Takes the text and the most characters to keep.
/// Returns it in a code span.
pub fn code(text: &SurrogateText, limit: usize) -> String {
    format!("`{}`", sanitized(text, limit))
}

/// Show untrusted text as Markdown inline code in a table cell, where `|` would end the cell.
/// Takes the text. Returns it.
pub fn table_cell(text: &str) -> String {
    code(&SurrogateText::from(text), FIELD_LIMIT).replace('|', "\\|")
}

/// Show a link in Markdown: a clean http or https URL bare, so it stays clickable; anything else as
/// inline code. Takes the text. Returns it.
pub fn markdown_link(text: &str) -> String {
    let url_safe = |ch: char| ch.is_ascii_alphanumeric() || "-._~:/?#@!$&'*+,;=%".contains(ch);
    let clean = (text.starts_with("https://") || text.starts_with("http://")) && text.chars().count() <= FIELD_LIMIT && text.chars().all(url_safe);
    if clean { text.to_string() } else { code(&SurrogateText::from(text), FIELD_LIMIT) }
}
