//! Reads the whole numbers and the text of versions as main's Python reads them.

use std::borrow::Cow;
use std::sync::LazyLock;

use saw_utils::characters::is_space;
use saw_utils::encodings::surrogate_text::SurrogateText;
use saw_utils::numbers::{UnboundedInt, int_from_text};
use saw_utils::patterns::{Pattern, PatternError};

use crate::dependencies::advisories::raised::Raised;

use super::VersionError;

/// Read a whole number as Python's `int` reads text. Takes the text. Returns the number, or the
/// ValueError Python raises.
pub(super) fn whole_number(text: &str) -> Result<UnboundedInt, VersionError> {
    int_from_text(text, 10).map_err(|error| VersionError::Raised(Raised::new("ValueError", error.message(text))))
}

/// Read a version as text, each lone surrogate written as U+FFFD, which no version rule reads as a
/// digit, a letter or a space. Takes the version. Returns the text, borrowed when it holds none.
pub(super) fn replaced(version: &SurrogateText) -> Cow<'_, str> {
    match version.as_str() {
        Some(text) => Cow::Borrowed(text),
        None => Cow::Owned(version.with_surrogates_replaced()),
    }
}

/// Strip white space from both ends of text, as `str.strip` does. Takes the text. Returns it stripped.
pub(super) fn stripped(text: &str) -> &str {
    text.trim_matches(is_space)
}

static DIGITS_OR_LETTERS: LazyLock<Result<Pattern, PatternError>> = LazyLock::new(|| Pattern::new(r"\d+|[a-zA-Z]+"));

/// Find each run of digits or of ASCII letters, as `re.findall(r"\d+|[a-zA-Z]+", text)` finds them.
/// Takes the text. Returns the runs in order, or why the search stopped.
pub(super) fn digit_and_letter_runs(text: &str) -> Result<Vec<&str>, PatternError> {
    let pattern = DIGITS_OR_LETTERS.as_ref().map_err(Clone::clone)?;
    Ok(pattern.find_all(text)?.iter().map(|found| &text[found.start()..found.end()]).collect())
}

/// Tell whether text is all digits, as `str.isdigit` answers. Takes the text. Returns the answer,
/// false for empty text.
pub(super) fn all_digits(text: &str) -> bool {
    !text.is_empty() && text.chars().all(saw_utils::characters::is_digit)
}
