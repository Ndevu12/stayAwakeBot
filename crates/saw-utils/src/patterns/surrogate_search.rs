//! Searches text as Python holds it, lone surrogates included, as Python's `re` searches a `str`:
//! Rust text directly, code points in the generalized UTF-8 the matcher reads.

use crate::encodings::surrogate_text::{SurrogateStr, SurrogateText, SurrogateTextBuilder};

use super::matching::Span;
use super::{Anchor, Pattern, PatternError, budget_for, encoded};

/// One match in text as Python holds it: where it and each numbered group start and end, in bytes of
/// Rust text or in code points.
#[derive(Debug, Clone)]
pub struct FoundText<'t> {
    text: SurrogateStr<'t>,
    start: usize,
    end: usize,
    groups: Vec<Option<(usize, usize)>>,
}

impl<'t> FoundText<'t> {
    /// Return the matched text. Returns it.
    pub fn as_text(&self) -> SurrogateStr<'t> {
        cut(self.text, (self.start, self.end))
    }

    /// Return the text a numbered group matched. Takes the group number, counted from 1. Returns the
    /// text, or None when the group did not take part.
    pub fn group(&self, number: usize) -> Option<SurrogateStr<'t>> {
        Some(cut(self.text, self.groups.get(number.checked_sub(1)?).copied().flatten()?))
    }
}

/// Text ready for the matcher: its bytes, and for code points the code point each byte offset falls at.
struct Prepared<'t> {
    bytes: std::borrow::Cow<'t, [u8]>,
    point_at: Option<Vec<usize>>,
}

impl Prepared<'_> {
    /// Ready text for the matcher. Takes it. Returns it ready, or the error for a code point past U+10FFFF.
    fn of(text: SurrogateStr<'_>) -> Result<Prepared<'_>, PatternError> {
        let SurrogateStr::CodePoints(points) = text else {
            return Ok(Prepared { bytes: std::borrow::Cow::Borrowed(text.as_str().unwrap_or_default().as_bytes()), point_at: None });
        };
        let bytes = encoded(points)?;
        let mut point_at = Vec::with_capacity(bytes.len() + 1);
        for (index, point) in points.iter().enumerate() {
            point_at.extend(std::iter::repeat_n(index, char::from_u32(*point).map_or(3, char::len_utf8)));
        }
        point_at.push(points.len());
        Ok(Prepared { bytes: std::borrow::Cow::Owned(bytes), point_at: Some(point_at) })
    }

    /// Give a match its spans in the text's own units. Takes the text and the span in bytes. Returns the match.
    fn found<'t>(&self, text: SurrogateStr<'t>, (start, end, groups): Span) -> FoundText<'t> {
        let at = |byte: usize| self.point_at.as_ref().map_or(byte, |point_at| point_at[byte]);
        FoundText { text, start: at(start), end: at(end), groups: groups.into_iter().map(|group| group.map(|(start, end)| (at(start), at(end)))).collect() }
    }
}

impl Pattern {
    /// Run one search or match over text as Python holds it. Takes the text and how the attempt is
    /// anchored. Returns the match or None, or why the attempt stopped.
    fn run_text<'t>(&self, text: SurrogateStr<'t>, anchor: Anchor) -> Result<Option<FoundText<'t>>, PatternError> {
        let prepared = Prepared::of(text)?;
        let (span, _) = self.run_bytes(&prepared.bytes, 0, anchor, budget_for(prepared.bytes.len()))?;
        Ok(span.map(|span| prepared.found(text, span)))
    }

    /// Tell whether the pattern matches anywhere in text as Python holds it. Takes the text. Returns
    /// the answer, or why the search stopped.
    pub fn is_match_text(&self, text: SurrogateStr<'_>) -> Result<bool, PatternError> {
        Ok(self.run_text(text, Anchor::Search)?.is_some())
    }

    /// Tell whether the pattern matches the whole of text as Python holds it, as `Pattern.fullmatch`
    /// does. Takes the text. Returns the answer, or why the attempt stopped.
    pub fn is_full_match_text(&self, text: SurrogateStr<'_>) -> Result<bool, PatternError> {
        Ok(self.run_text(text, Anchor::FullMatch)?.is_some())
    }

    /// Match at the start of text as Python holds it, as `Pattern.match` does. Takes the text. Returns
    /// the match or None, or why the attempt stopped.
    pub fn match_at_start_text<'t>(&self, text: SurrogateStr<'t>) -> Result<Option<FoundText<'t>>, PatternError> {
        self.run_text(text, Anchor::Match)
    }

    /// List every match in text as Python holds it, as `Pattern.finditer` finds them. Takes the text.
    /// Returns the matches, or why a search stopped.
    pub fn find_all_text<'t>(&self, text: SurrogateStr<'t>) -> Result<Vec<FoundText<'t>>, PatternError> {
        let prepared = Prepared::of(text)?;
        Ok(self.spans_all(&prepared.bytes)?.into_iter().map(|span| prepared.found(text, span)).collect())
    }

    /// Replace every match in text as Python holds it, as `Pattern.sub` replaces them. Takes the text
    /// and what each match becomes. Returns the new text, or why a search stopped.
    pub fn replace_all_text(&self, text: SurrogateStr<'_>, with: &mut dyn FnMut(&FoundText<'_>) -> SurrogateText) -> Result<SurrogateText, PatternError> {
        let mut replaced = SurrogateTextBuilder::with_capacity(text.as_str().map_or(0, str::len));
        let mut kept_from = 0;
        for found in self.find_all_text(text)? {
            replaced.push_view(cut(text, (kept_from, found.start)));
            replaced.push_view(with(&found).view());
            kept_from = found.end;
        }
        replaced.push_view(cut(text, (kept_from, text_end(text))));
        Ok(replaced.finish())
    }
}

/// Cut a span out of text as Python holds it. Takes the text and the span, in bytes of Rust text or
/// in code points. Returns the text in it.
fn cut(text: SurrogateStr<'_>, (start, end): (usize, usize)) -> SurrogateStr<'_> {
    match text {
        SurrogateStr::Text(text) => SurrogateStr::Text(&text[start..end]),
        SurrogateStr::CodePoints(points) => SurrogateStr::CodePoints(&points[start..end]),
    }
}

/// Give the end of text as Python holds it. Takes the text. Returns it, in bytes of Rust text or in
/// code points.
fn text_end(text: SurrogateStr<'_>) -> usize {
    match text {
        SurrogateStr::Text(text) => text.len(),
        SurrogateStr::CodePoints(points) => points.len(),
    }
}
