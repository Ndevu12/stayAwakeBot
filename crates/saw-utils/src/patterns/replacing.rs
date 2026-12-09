//! Replaces matches and matches whole texts, as Python's `re` does.

use super::{Anchor, Found, Pattern, PatternError, step_budget};

impl Pattern {
    /// Replace every match in a text, as `Pattern.sub` replaces them. Takes the text and what each
    /// match becomes. Returns the new text, or why a search stopped.
    pub fn replace_all(&self, text: &str, with: &mut dyn FnMut(&Found<'_>) -> String) -> Result<String, PatternError> {
        let mut replaced = String::with_capacity(text.len());
        let mut kept_from = 0;
        for found in self.find_all(text)? {
            replaced.push_str(&text[kept_from..found.start()]);
            replaced.push_str(&with(&found));
            kept_from = found.end();
        }
        replaced.push_str(&text[kept_from..]);
        Ok(replaced)
    }

    /// Tell whether the pattern matches a whole text, as `Pattern.fullmatch` does. Takes the text.
    /// Returns the answer, or why the attempt stopped.
    pub fn is_full_match(&self, text: &str) -> Result<bool, PatternError> {
        Ok(self.run(text, 0, Anchor::FullMatch, step_budget(text))?.found.is_some())
    }

    /// Tell whether the pattern matches at the start of a text, as `Pattern.match` does. Takes the
    /// text. Returns the answer, or why the attempt stopped.
    pub fn is_match_at_start(&self, text: &str) -> Result<bool, PatternError> {
        Ok(self.match_at(text, 0)?.is_some())
    }
}
