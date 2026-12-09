//! What a search finds: the span of a match and of each group.

/// One match of a pattern: where it starts and ends, in bytes of the text, and its groups.
#[derive(Debug, Clone)]
pub struct Found<'t> {
    pub(super) text: &'t str,
    pub(super) start: usize,
    pub(super) end: usize,
    pub(super) groups: Vec<Option<(usize, usize)>>,
}

/// One match in text held as code points: where it and each numbered group start and end, in code
/// points.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FoundPoints {
    pub start: usize,
    pub end: usize,
    pub groups: Vec<Option<(usize, usize)>>,
}

/// The answer of a search and the steps it took.
#[derive(Debug, Clone)]
pub struct Searched<'t> {
    pub found: Option<Found<'t>>,
    pub steps: u64,
}

impl Found<'_> {
    /// Return where the match starts. Returns the byte offset.
    pub fn start(&self) -> usize {
        self.start
    }

    /// Return where the match ends. Returns the byte offset.
    pub fn end(&self) -> usize {
        self.end
    }

    /// Return the matched text. Returns it.
    pub fn as_str(&self) -> &str {
        &self.text[self.start..self.end]
    }

    /// Return the text a numbered group matched. Takes the group number, counted from 1. Returns
    /// the text, or None when the group did not take part.
    pub fn group(&self, number: usize) -> Option<&str> {
        self.group_span(number).map(|(start, end)| &self.text[start..end])
    }

    /// Return where a numbered group matched. Takes the group number, counted from 1. Returns its
    /// byte span, or None when the group did not take part.
    pub fn group_span(&self, number: usize) -> Option<(usize, usize)> {
        self.groups.get(number.checked_sub(1)?).copied().flatten()
    }
}
