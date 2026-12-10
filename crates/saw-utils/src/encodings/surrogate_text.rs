//! Text as Python holds it, which an escape can give a lone surrogate Rust text cannot hold.

/// Text as Python holds it.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub enum SurrogateText {
    Text(String),
    CodePoints(Vec<u32>),
}

impl SurrogateText {
    /// Return the text when Rust text can hold it. Returns it, or None when it holds a lone surrogate.
    pub fn as_str(&self) -> Option<&str> {
        match self {
            SurrogateText::Text(text) => Some(text),
            SurrogateText::CodePoints(_) => None,
        }
    }

    /// Return the code points of the text. Returns them.
    pub fn code_points(&self) -> Vec<u32> {
        match self {
            SurrogateText::Text(text) => text.chars().map(u32::from).collect(),
            SurrogateText::CodePoints(points) => points.clone(),
        }
    }

    /// Tell whether the text holds a lone surrogate, which Rust text cannot hold. Returns the
    /// answer.
    pub fn holds_lone_surrogate(&self) -> bool {
        match self {
            SurrogateText::Text(_) => false,
            SurrogateText::CodePoints(points) => points.iter().any(|point| char::from_u32(*point).is_none()),
        }
    }

    /// Build text from code points. Takes them, which may hold lone surrogates. Returns the text,
    /// held as Rust text when it holds none.
    pub fn of_code_points(points: &[u32]) -> SurrogateText {
        let mut built = SurrogateTextBuilder::default();
        points.iter().for_each(|point| built.push_code_point(*point));
        built.finish()
    }

    /// Join texts end to end. Takes them. Returns the text, each lone surrogate kept.
    pub fn joined(pieces: &[&SurrogateText]) -> SurrogateText {
        let mut built = SurrogateTextBuilder::default();
        pieces.iter().for_each(|piece| built.push_text(piece));
        built.finish()
    }

    /// Return the text with each lone surrogate written as U+FFFD. Returns it, one character for
    /// each code point.
    pub fn with_surrogates_replaced(&self) -> String {
        match self {
            SurrogateText::Text(text) => text.clone(),
            SurrogateText::CodePoints(points) => points.iter().map(|point| char::from_u32(*point).unwrap_or('\u{FFFD}')).collect(),
        }
    }
}

impl From<&str> for SurrogateText {
    fn from(text: &str) -> Self {
        SurrogateText::Text(text.to_string())
    }
}

/// Write code points as Rust text, each lone surrogate as U+FFFD. Takes the code points. Returns the
/// text.
pub fn replacing_surrogates(points: &[u32]) -> String {
    points.iter().map(|point| char::from_u32(*point).unwrap_or('\u{FFFD}')).collect()
}

/// Text built a piece at a time, kept as Rust text until a lone surrogate arrives.
#[derive(Default)]
pub struct SurrogateTextBuilder {
    text: String,
    code_points: Option<Vec<u32>>,
}

impl SurrogateTextBuilder {
    /// Add text to the end. Takes it.
    pub fn push_str(&mut self, piece: &str) {
        match &mut self.code_points {
            Some(points) => points.extend(piece.chars().map(u32::from)),
            None => self.text.push_str(piece),
        }
    }

    /// Add text to the end. Takes it, which may hold lone surrogates.
    pub fn push_text(&mut self, piece: &SurrogateText) {
        match piece {
            SurrogateText::Text(text) => self.push_str(text),
            SurrogateText::CodePoints(points) => points.iter().for_each(|point| self.push_code_point(*point)),
        }
    }

    /// Add a code point to the end. Takes it, which may be a lone surrogate.
    pub fn push_code_point(&mut self, code: u32) {
        if let (None, Some(ch)) = (&self.code_points, char::from_u32(code)) {
            self.text.push(ch);
            return;
        }
        let points = self.code_points.get_or_insert_with(|| self.text.chars().map(u32::from).collect());
        points.push(code);
    }

    /// Finish the text. Returns it.
    pub fn finish(self) -> SurrogateText {
        match self.code_points {
            Some(points) => SurrogateText::CodePoints(points),
            None => SurrogateText::Text(self.text),
        }
    }
}
