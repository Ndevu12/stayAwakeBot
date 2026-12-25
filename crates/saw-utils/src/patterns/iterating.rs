//! Walks the matches of a pattern one at a time, and writes a text as a pattern that matches it
//! literally.

use super::matching::{self, Anchoring};
use super::{Found, Pattern, PatternError, budget_for};

/// The matches of a pattern in a text from a position on, found one at a time as
/// `Pattern.finditer` finds them, so a caller that stops early does not search the rest.
pub struct Matches<'p, 't> {
    pattern: &'p Pattern,
    text: &'t str,
    from: usize,
    must_advance: bool,
    finished: bool,
}

impl<'t> Iterator for Matches<'_, 't> {
    type Item = Result<Found<'t>, PatternError>;

    fn next(&mut self) -> Option<Self::Item> {
        if self.finished || self.from > self.text.len() {
            return None;
        }
        if !self.text.is_char_boundary(self.from) {
            self.finished = true;
            return Some(Err(PatternError::Invalid(format!("position {} is inside a character", self.from))));
        }
        let searched = matching::run(&self.pattern.program, self.text.as_bytes(), self.from, Anchoring::Search, self.must_advance, budget_for(self.text.len()));
        match searched {
            Ok((Some(span), _)) => {
                self.must_advance = span.0 == span.1;
                self.from = span.1;
                Some(Ok(self.pattern.found(self.text, span)))
            }
            Ok((None, _)) => {
                self.finished = true;
                None
            }
            Err(stop) => {
                self.finished = true;
                Some(Err(self.pattern.stopped(stop)))
            }
        }
    }
}

impl Pattern {
    /// Walk the matches in a text that start at or after a position, the text before it still seen
    /// by look-behinds and anchors, as `Pattern.finditer(text, pos)` walks them. Takes the text and
    /// the byte position. Returns the matches, each found only when asked for.
    pub fn matches_from<'p, 't>(&'p self, text: &'t str, from: usize) -> Matches<'p, 't> {
        Matches { pattern: self, text, from, must_advance: false, finished: false }
    }
}

/// Write a text as a pattern that matches it literally, as Python's `re.escape` writes it. Takes
/// the text. Returns the pattern.
pub fn escape(text: &str) -> String {
    let mut escaped = String::with_capacity(text.len());
    for ch in text.chars() {
        if "()[]{}?*+-|^$\\.&~# \t\n\r\u{b}\u{c}".contains(ch) {
            escaped.push('\\');
        }
        escaped.push(ch);
    }
    escaped
}
