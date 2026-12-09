//! Splits text into lines at every line boundary main splits at.

use saw_model::python_text::characters::is_line_boundary;

/// Split text into lines. Takes the text. Returns the lines without their endings, a carriage
/// return and line feed counted as one ending, and no empty line after a final ending.
pub fn split_lines(text: &str) -> Vec<&str> {
    let mut lines = Vec::new();
    let mut start = 0;
    let mut chars = text.char_indices().peekable();
    while let Some((at, ch)) = chars.next() {
        if !is_line_boundary(ch) {
            continue;
        }
        lines.push(&text[start..at]);
        start = at + ch.len_utf8();
        if ch == '\r' && chars.peek().map(|(_, next)| *next) == Some('\n') {
            chars.next();
            start += 1;
        }
    }
    if start < text.len() {
        lines.push(&text[start..]);
    }
    lines
}
