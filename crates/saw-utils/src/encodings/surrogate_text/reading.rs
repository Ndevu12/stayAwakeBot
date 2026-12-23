//! Reads borrowed text as Python reads a `str`: finds and splits at characters, compares its start
//! and end, and changes its case, each lone surrogate a code point that matches only itself.

use super::{SurrogateStr, SurrogateText, SurrogateTextBuilder};
use crate::characters::casefold;

impl<'t> SurrogateStr<'t> {
    /// Cut out a part. Takes where it starts and ends, in bytes of Rust text or in code points.
    /// Returns the part.
    fn part(self, start: usize, end: usize) -> SurrogateStr<'t> {
        match self {
            SurrogateStr::Text(text) => SurrogateStr::Text(&text[start..end]),
            SurrogateStr::CodePoints(points) => SurrogateStr::CodePoints(&points[start..end]),
        }
    }

    /// Give the end of the text. Returns it, in bytes of Rust text or in code points.
    fn end(self) -> usize {
        match self {
            SurrogateStr::Text(text) => text.len(),
            SurrogateStr::CodePoints(points) => points.len(),
        }
    }

    /// Find where each code point that a test picks starts and ends. Takes the test. Returns the
    /// spans, in bytes of Rust text or in code points.
    fn spans_where(self, picks: impl Fn(u32) -> bool) -> Vec<(usize, usize)> {
        match self {
            SurrogateStr::Text(text) => text.char_indices().filter(|(_, ch)| picks(u32::from(*ch))).map(|(at, ch)| (at, at + ch.len_utf8())).collect(),
            SurrogateStr::CodePoints(points) => points.iter().enumerate().filter(|(_, point)| picks(**point)).map(|(at, _)| (at, at + 1)).collect(),
        }
    }

    /// Split at the first copy of a character. Takes it. Returns the parts before and after it, or None.
    pub fn split_once(self, separator: char) -> Option<(SurrogateStr<'t>, SurrogateStr<'t>)> {
        let (start, end) = *self.spans_where(|point| point == u32::from(separator)).first()?;
        Some((self.part(0, start), self.part(end, self.end())))
    }

    /// Split at the first copy of a piece of text, as `str.find` finds it. Takes the piece. Returns the
    /// parts before and after it, or None.
    pub fn split_once_text(self, separator: &str) -> Option<(SurrogateStr<'t>, SurrogateStr<'t>)> {
        let wanted: Vec<u32> = separator.chars().map(u32::from).collect();
        let (start, end) = match self {
            SurrogateStr::Text(text) => text.find(separator).map(|at| (at, at + separator.len()))?,
            SurrogateStr::CodePoints(_) if wanted.is_empty() => (0, 0),
            SurrogateStr::CodePoints(points) => points.windows(wanted.len()).position(|window| window == wanted).map(|at| (at, at + wanted.len()))?,
        };
        Some((self.part(0, start), self.part(end, self.end())))
    }

    /// Split at the last copy of a character. Takes it. Returns the parts before and after it, or None.
    pub fn rsplit_once(self, separator: char) -> Option<(SurrogateStr<'t>, SurrogateStr<'t>)> {
        let (start, end) = *self.spans_where(|point| point == u32::from(separator)).last()?;
        Some((self.part(0, start), self.part(end, self.end())))
    }

    /// Give what follows the last copy of a character. Takes it. Returns that part, the whole text when
    /// the character is absent.
    pub fn after_last(self, separator: char) -> SurrogateStr<'t> {
        self.rsplit_once(separator).map_or(self, |(_, after)| after)
    }

    /// Split at every code point a test picks, as `str.split` splits at a character. Takes the test.
    /// Returns the parts, empty ones included.
    pub fn split_where(self, picks: impl Fn(u32) -> bool) -> Vec<SurrogateStr<'t>> {
        let mut parts = Vec::new();
        let mut from = 0;
        for (start, end) in self.spans_where(picks) {
            parts.push(self.part(from, start));
            from = end;
        }
        parts.push(self.part(from, self.end()));
        parts
    }

    /// Drop the code points a test picks from both ends. Takes the test. Returns what is left.
    pub fn trim_where(self, drops: impl Fn(u32) -> bool) -> SurrogateStr<'t> {
        let kept: Vec<(usize, usize)> = self.spans_where(|point| !drops(point));
        match (kept.first(), kept.last()) {
            (Some((start, _)), Some((_, end))) => self.part(*start, *end),
            _ => self.part(0, 0),
        }
    }

    /// Tell whether the text starts with other text. Takes the other text. Returns the answer.
    pub fn starts_with<'p>(self, prefix: impl Into<SurrogateStr<'p>>) -> bool {
        let prefix = prefix.into();
        if let (SurrogateStr::Text(text), SurrogateStr::Text(start)) = (self, prefix) {
            return text.starts_with(start);
        }
        let mut own = self.points();
        prefix.points().all(|point| own.next() == Some(point))
    }

    /// Tell whether the text ends with Rust text. Takes the Rust text. Returns the answer.
    pub fn ends_with(self, suffix: &str) -> bool {
        match self {
            SurrogateStr::Text(text) => text.ends_with(suffix),
            SurrogateStr::CodePoints(points) => points.ends_with(&suffix.chars().map(u32::from).collect::<Vec<u32>>()),
        }
    }

    /// Drop Rust text from the start. Takes the Rust text. Returns what follows it, or None when the
    /// text does not start with it.
    pub fn strip_prefix(self, prefix: &str) -> Option<SurrogateStr<'t>> {
        let length = match self {
            SurrogateStr::Text(_) => prefix.len(),
            SurrogateStr::CodePoints(_) => prefix.chars().count(),
        };
        self.starts_with(prefix).then(|| self.part(length, self.end()))
    }

    /// Tell whether a character appears. Takes it. Returns the answer.
    pub fn contains(self, wanted: char) -> bool {
        self.points().any(|point| point == u32::from(wanted))
    }

    /// Lower the case of each run between lone surrogates with Rust's `to_lowercase`. Returns the text.
    pub fn lowercase(self) -> SurrogateText {
        self.map_runs(str::to_lowercase)
    }

    /// Fold the case of each run between lone surrogates by the rules of `str.casefold`. Returns the
    /// text.
    pub fn casefold(self) -> SurrogateText {
        self.map_runs(casefold)
    }

    /// Replace every copy of a character. Takes the character and what each copy becomes. Returns the
    /// new text.
    pub fn replace(self, replaced: char, with: &str) -> SurrogateText {
        self.map_runs(|run| run.replace(replaced, with))
    }

    /// Replace every copy of a piece of text, lone surrogates in it included.
    pub fn replace_text(self, replaced: SurrogateStr<'_>, with: &str) -> SurrogateText {
        if let (SurrogateStr::Text(text), SurrogateStr::Text(replaced)) = (self, replaced) {
            return SurrogateText::from(text.replace(replaced, with));
        }
        let (points, wanted) = (self.points().collect::<Vec<u32>>(), replaced.points().collect::<Vec<u32>>());
        let mut built = SurrogateTextBuilder::with_capacity(points.len());
        let mut at = 0;
        while at < points.len() {
            if !wanted.is_empty() && points[at..].starts_with(&wanted) {
                built.push_str(with);
                at += wanted.len();
            } else {
                built.push_code_point(points[at]);
                at += 1;
            }
        }
        built.finish()
    }
}

/// Join texts with a separator. Takes the texts and the separator. Returns the joined text.
pub fn joined<'p>(parts: impl IntoIterator<Item = SurrogateStr<'p>>, separator: &str) -> SurrogateText {
    let mut built = SurrogateTextBuilder::default();
    for (at, part) in parts.into_iter().enumerate() {
        if at > 0 {
            built.push_str(separator);
        }
        built.push_view(part);
    }
    built.finish()
}
