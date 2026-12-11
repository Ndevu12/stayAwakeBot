//! Borrows text as Python holds it, and walks its code points.

use super::{SurrogateText, SurrogateTextBuilder};

/// Text as Python holds it, borrowed: Rust text, or code points that may hold a lone surrogate.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SurrogateStr<'t> {
    Text(&'t str),
    CodePoints(&'t [u32]),
}

/// The code points of borrowed text, in order.
pub enum Points<'t> {
    Text(std::str::Chars<'t>),
    CodePoints(std::iter::Copied<std::slice::Iter<'t, u32>>),
}

impl Iterator for Points<'_> {
    type Item = u32;

    #[inline]
    fn next(&mut self) -> Option<u32> {
        match self {
            Points::Text(chars) => chars.next().map(u32::from),
            Points::CodePoints(points) => points.next(),
        }
    }
}

impl<'t> From<&'t str> for SurrogateStr<'t> {
    fn from(text: &'t str) -> SurrogateStr<'t> {
        SurrogateStr::Text(text)
    }
}

impl<'t> From<&'t String> for SurrogateStr<'t> {
    fn from(text: &'t String) -> SurrogateStr<'t> {
        SurrogateStr::Text(text)
    }
}

impl<'t> From<&'t SurrogateText> for SurrogateStr<'t> {
    fn from(text: &'t SurrogateText) -> SurrogateStr<'t> {
        text.view()
    }
}

impl<'t> SurrogateStr<'t> {
    /// Walk the code points. Returns them in order.
    #[inline]
    pub fn points(self) -> Points<'t> {
        match self {
            SurrogateStr::Text(text) => Points::Text(text.chars()),
            SurrogateStr::CodePoints(points) => Points::CodePoints(points.iter().copied()),
        }
    }

    /// Return the text when it is borrowed Rust text. Returns it, or None for borrowed code points.
    pub fn as_str(self) -> Option<&'t str> {
        match self {
            SurrogateStr::Text(text) => Some(text),
            SurrogateStr::CodePoints(_) => None,
        }
    }

    /// Tell whether the text is empty. Returns the answer.
    pub fn is_empty(self) -> bool {
        match self {
            SurrogateStr::Text(text) => text.is_empty(),
            SurrogateStr::CodePoints(points) => points.is_empty(),
        }
    }

    /// Count the code points. Returns the count.
    pub fn point_count(self) -> usize {
        match self {
            SurrogateStr::Text(text) => text.chars().count(),
            SurrogateStr::CodePoints(points) => points.len(),
        }
    }

    /// Tell whether the text holds a lone surrogate. Returns the answer.
    pub fn has_surrogate(self) -> bool {
        self.points().any(|point| char::from_u32(point).is_none())
    }

    /// Tell whether the text is the same as Rust text. Takes the Rust text. Returns the answer.
    pub fn is(self, text: &str) -> bool {
        match self {
            SurrogateStr::Text(own) => own == text,
            SurrogateStr::CodePoints(points) => points.iter().copied().eq(text.chars().map(u32::from)),
        }
    }

    /// Tell whether the text is one of a list of Rust texts. Takes the list. Returns the answer.
    pub fn is_one_of(self, texts: &[&str]) -> bool {
        texts.iter().any(|text| self.is(text))
    }

    /// Copy the text, as Rust text when it holds no lone surrogate. Returns the copy.
    pub fn to_text(self) -> SurrogateText {
        match self {
            SurrogateStr::Text(text) => SurrogateText::Text(text.to_string()),
            SurrogateStr::CodePoints(points) => SurrogateText::from_code_points(points.to_vec()),
        }
    }

    /// Change each run of Rust text between lone surrogates, and keep each lone surrogate. Takes the
    /// change. Returns the new text.
    pub fn map_runs(self, change: impl Fn(&str) -> String) -> SurrogateText {
        let SurrogateStr::CodePoints(points) = self else { return SurrogateText::Text(change(self.as_str().unwrap_or_default())) };
        let mut built = SurrogateTextBuilder::with_capacity(points.len());
        let mut run = String::new();
        for point in points {
            match char::from_u32(*point) {
                Some(ch) => run.push(ch),
                None => {
                    built.push_str(&change(&std::mem::take(&mut run)));
                    built.push_code_point(*point);
                }
            }
        }
        built.push_str(&change(&run));
        built.finish()
    }
}
