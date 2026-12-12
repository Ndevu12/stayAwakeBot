//! Writes and reads text the way main's git history reading does: git's output decoded with every
//! line ending made a newline, a list written as Python writes it.

pub use saw_utils::program_text::decoded_text;
use saw_utils::text_forms::quoted_text;

/// Write a list of texts as Python's `repr` writes a list. Takes the texts. Returns the written
/// list.
pub fn listed(texts: &[String]) -> String {
    format!("[{}]", texts.iter().map(|text| quoted_text(text)).collect::<Vec<_>>().join(", "))
}
