//! Reads a program's output as text the way main's text-mode reads do: decoded with every line
//! ending made a newline, split into lines and words as Python's `str` splits them.

use crate::characters::{is_line_boundary, is_space};

/// Decode a program's output as main reads text from a program: UTF-8 with each bad byte sequence
/// written as U+FFFD, and each `\r\n` and lone `\r` made a `\n`. Takes the bytes. Returns the text.
pub fn decoded_text(bytes: &[u8]) -> String {
    let text = String::from_utf8_lossy(bytes);
    if !text.contains('\r') {
        return text.into_owned();
    }
    text.replace("\r\n", "\n").replace('\r', "\n")
}

/// Split text into lines, as `str.splitlines` does. Takes the text. Returns the lines without their
/// endings, a carriage return and line feed counted as one ending, and no empty line after a final
/// ending.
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

/// Split text into lines at the boundaries `split_lines` uses, each line keeping its ending.
pub fn split_lines_keeping_ends(text: &str) -> Vec<&str> {
    let mut lines = Vec::new();
    let mut start = 0;
    let mut chars = text.char_indices().peekable();
    while let Some((at, ch)) = chars.next() {
        if !is_line_boundary(ch) {
            continue;
        }
        let mut end = at + ch.len_utf8();
        if ch == '\r' && chars.peek().map(|(_, next)| *next) == Some('\n') {
            chars.next();
            end += 1;
        }
        lines.push(&text[start..end]);
        start = end;
    }
    if start < text.len() {
        lines.push(&text[start..]);
    }
    lines
}

/// Split text at runs of white space, as `str.split()` does. Takes the text. Returns the words.
pub fn words(text: &str) -> Vec<&str> {
    text.split(is_space).filter(|word| !word.is_empty()).collect()
}

/// Trim white space from both ends of text, as `str.strip()` does. Takes the text. Returns it
/// trimmed.
pub fn stripped(text: &str) -> &str {
    text.trim_matches(is_space)
}
