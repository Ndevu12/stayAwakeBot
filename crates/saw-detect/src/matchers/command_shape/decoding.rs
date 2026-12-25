//! Writes out each `$'…'` string of a command line as bash reads it, lone surrogates kept in place.

use std::sync::LazyLock;

use saw_utils::encodings::surrogate_text::{SurrogateStr, SurrogateText};
use saw_utils::encodings::unicode_escape::decode;
use saw_utils::patterns::{Pattern, PatternError};
use saw_utils::shell_words::quote;

use super::compiled;

static ANSI_C: LazyLock<Result<Pattern, PatternError>> = LazyLock::new(|| Pattern::new(r"\$'((?:[^'\\]|\\.){0,4096})'"));

/// Write out each `$'…'` string of a command line, quoted for the shell, leaving one that does not
/// decode as written. Takes the text. Returns the new text, or why a search stopped.
pub fn ansi_c_decoded(text: SurrogateStr<'_>) -> Result<SurrogateText, PatternError> {
    compiled(&ANSI_C)?.replace_all_text(text, &mut |found| match decode(found.group(1).unwrap_or(SurrogateStr::Text(""))) {
        Ok(decoded) => quote(decoded.view()),
        Err(_) => found.as_text().to_text(),
    })
}
