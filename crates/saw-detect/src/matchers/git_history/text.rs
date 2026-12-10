//! Writes and reads text the way main's git history reading does: git's output decoded with every
//! line ending made a newline, a list written as Python writes it.

use saw_utils::text_forms::quoted_text;

/// Decode git's output as main reads text from git: UTF-8 with each bad byte sequence written as
/// U+FFFD, and each `\r\n` and lone `\r` made a `\n`. Takes the bytes. Returns the text.
pub fn decoded_text(bytes: &[u8]) -> String {
    let text = String::from_utf8_lossy(bytes);
    if !text.contains('\r') {
        return text.into_owned();
    }
    text.replace("\r\n", "\n").replace('\r', "\n")
}

/// Write a list of texts as Python's `repr` writes a list. Takes the texts. Returns the written
/// list.
pub fn listed(texts: &[String]) -> String {
    format!("[{}]", texts.iter().map(|text| quoted_text(text)).collect::<Vec<_>>().join(", "))
}
