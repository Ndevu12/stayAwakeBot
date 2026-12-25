//! Builds text a piece at a time, kept as Rust text until a lone surrogate arrives.

use super::{SurrogateStr, SurrogateText};

/// Text built a piece at a time, kept as Rust text until a lone surrogate arrives.
#[derive(Default)]
pub struct SurrogateTextBuilder {
    text: String,
    code_points: Option<Vec<u32>>,
}

impl SurrogateTextBuilder {
    /// Start text with room for a length. Takes the length in bytes of Rust text. Returns the builder.
    pub fn with_capacity(length: usize) -> SurrogateTextBuilder {
        SurrogateTextBuilder { text: String::with_capacity(length), code_points: None }
    }

    /// Add text to the end. Takes it.
    #[inline]
    pub fn push_str(&mut self, piece: &str) {
        match &mut self.code_points {
            Some(points) => points.extend(piece.chars().map(u32::from)),
            None => self.text.push_str(piece),
        }
    }

    /// Add borrowed text, lone surrogates and all, to the end. Takes it.
    #[inline]
    pub fn push_view(&mut self, piece: SurrogateStr<'_>) {
        match piece {
            SurrogateStr::Text(text) => self.push_str(text),
            SurrogateStr::CodePoints(points) => points.iter().for_each(|point| self.push_code_point(*point)),
        }
    }

    /// Add a character to the end. Takes it.
    #[inline]
    pub fn push_char(&mut self, ch: char) {
        match &mut self.code_points {
            Some(points) => points.push(u32::from(ch)),
            None => self.text.push(ch),
        }
    }

    /// Add a code point to the end. Takes it, which may be a lone surrogate.
    #[inline]
    pub fn push_code_point(&mut self, code: u32) {
        if let (None, Some(ch)) = (&self.code_points, char::from_u32(code)) {
            self.text.push(ch);
            return;
        }
        let points = self.code_points.get_or_insert_with(|| self.text.chars().map(u32::from).collect());
        points.push(code);
    }

    /// Tell whether nothing was added. Returns the answer.
    pub fn is_empty(&self) -> bool {
        self.code_points.as_ref().map_or(self.text.is_empty(), Vec::is_empty)
    }

    /// Finish the text. Returns it.
    pub fn finish(self) -> SurrogateText {
        match self.code_points {
            Some(points) => SurrogateText::CodePoints(points),
            None => SurrogateText::Text(self.text),
        }
    }
}
