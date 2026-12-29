//! Writes a path in the form git compares two spellings of it.

use crate::characters::{casefold, composed_text, decomposed_text};

/// Write a path in the form git compares. Takes the path and whether letter case folds. Returns the
/// Unicode composed form, case-folded when it folds.
pub fn composed_path(path: &str, folds: bool) -> String {
    let composed = composed_text(path);
    if folds { casefold(&composed) } else { composed }
}

/// Write a text in its Unicode decomposed form.
pub fn decomposed(text: &str) -> String {
    decomposed_text(text)
}
