//! Rewrites a pattern written in Python's `re` syntax into the `regex` crate's syntax.

use super::PatternError;

mod classes;
mod elements;
mod escapes;
mod lookaround;
mod whole_pattern;

/// A pattern rewritten into the `regex` crate's syntax.
pub(super) struct Rewritten {
    pub pattern: String,
    pub past_the_start: Option<String>,
    pub span_group: Option<&'static str>,
}

#[derive(Clone, Copy)]
struct Flags {
    multiline: bool,
    ignore_case: bool,
}

struct Rewriter<'p> {
    chars: Vec<char>,
    at: usize,
    source: &'p str,
    flags: Vec<Flags>,
}

/// Rewrite a Python pattern. Takes the pattern and whether it ignores case. Returns the rewritten
/// pattern, or why it cannot be rewritten.
pub(super) fn rewrite(source: &str, ignore_case: bool) -> Result<Rewritten, PatternError> {
    let mut rewriter = Rewriter { chars: source.chars().collect(), at: 0, source, flags: vec![Flags { multiline: false, ignore_case }] };
    rewriter.pattern()
}

impl Rewriter<'_> {
    fn unsupported(&self, what: &str) -> PatternError {
        PatternError::Unsupported(format!("{what} in {:?}", self.source))
    }

    fn invalid(&self, what: &str) -> PatternError {
        PatternError::Invalid(format!("{what} at position {} in {:?}", self.at, self.source))
    }

    fn peek(&self) -> Option<char> {
        self.chars.get(self.at).copied()
    }

    fn starts_with(&self, text: &str) -> bool {
        text.chars().enumerate().all(|(i, ch)| self.chars.get(self.at + i) == Some(&ch))
    }

    fn multiline(&self) -> bool {
        self.flags.last().is_some_and(|flags| flags.multiline)
    }

    fn ignore_case(&self) -> bool {
        self.flags.last().is_some_and(|flags| flags.ignore_case)
    }
}
