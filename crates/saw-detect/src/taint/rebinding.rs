//! Tells whether a name between a binding and its use still means that binding: not declared again,
//! not taken as a parameter, and inside a block that has not closed.

use std::sync::LazyLock;

use saw_utils::characters::{is_alnum, is_space};
use saw_utils::patterns::{Pattern, PatternError};

use super::text_places::before_chars;
use saw_utils::patterns::{Compiled, compiled};

static PARAMS_THEN_BODY: Compiled = LazyLock::new(|| Pattern::new(r"\(([^)\n]{0,120})\)\s*(?:=>|\{)"));
/// The words that open a condition, whose parentheses bind nothing.
const CONTROL_HEADS: [&str; 5] = ["if", "for", "while", "switch", "with"];

/// Give the identifier a text ends with, past trailing white space. Takes the text. Returns the
/// identifier, empty when there is none.
pub(crate) fn trailing_identifier(text: &str) -> &str {
    let end = text.trim_end_matches(is_space).len();
    let start = text[..end].trim_end_matches(|ch: char| is_alnum(ch) || ch == '_' || ch == '$').len();
    &text[start..end]
}

/// Tell whether a name is declared again, or taken as a parameter of a function, method, catch or
/// arrow, in a stretch of source. Takes the stretch and the name, escaped. Returns the answer, or
/// why a pattern failed.
pub(crate) fn name_rebound(gap: &str, escaped_name: &str) -> Result<bool, PatternError> {
    if Pattern::new(&[r"(?:const|let|var)\s+", escaped_name, r"\b"].concat())?.is_match(gap)? {
        return Ok(true);
    }
    let named = Pattern::new(&[r"(?<![.\w$])", escaped_name, r"\b"].concat())?;
    for parameters in compiled(&PARAMS_THEN_BODY)?.matches_from(gap, 0) {
        let parameters = parameters?;
        let head = &gap[before_chars(gap, parameters.start(), 40)..parameters.start()];
        if CONTROL_HEADS.contains(&trailing_identifier(head)) {
            continue;
        }
        if named.is_match(parameters.group(1).unwrap_or_default())? {
            return Ok(true);
        }
    }
    Pattern::new(&[r"(?<![.\w$])", escaped_name, r"\s*=>"].concat())?.is_match(gap)
}

/// Tell whether a block closes in a stretch of source: its braces go below the depth it started at.
/// Takes the stretch. Returns the answer.
pub(crate) fn scope_closed(gap: &str) -> bool {
    let mut depth = 0i64;
    for ch in gap.chars() {
        if ch == '{' {
            depth += 1;
        } else if ch == '}' {
            depth -= 1;
            if depth < 0 {
                return true;
            }
        }
    }
    false
}
