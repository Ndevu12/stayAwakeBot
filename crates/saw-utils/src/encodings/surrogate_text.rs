//! Text as Python holds it, which an escape can give a lone surrogate Rust text cannot hold.

/// Text as Python holds it.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub enum SurrogateText {
    Text(String),
    CodePoints(Vec<u32>),
}

impl SurrogateText {
    /// Encode the text as UTF-8 with Python's `surrogateescape` error handler, each lone surrogate
    /// from U+DC80 to U+DCFF giving the one byte its low eight bits hold. Returns the bytes, or None
    /// for text holding any other lone surrogate.
    pub fn to_bytes_escaping_surrogates(&self) -> Option<Vec<u8>> {
        let points = match self {
            SurrogateText::Text(text) => return Some(text.as_bytes().to_vec()),
            SurrogateText::CodePoints(points) => points,
        };
        let mut bytes = Vec::with_capacity(points.len());
        for &point in points {
            match char::from_u32(point) {
                Some(ch) => bytes.extend_from_slice(ch.encode_utf8(&mut [0; 4]).as_bytes()),
                None if (0xdc80..=0xdcff).contains(&point) => bytes.push((point - 0xdc00) as u8),
                None => return None,
            }
        }
        Some(bytes)
    }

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

    /// Return the text with each lone surrogate written as U+FFFD. Returns it, one character for
    /// each code point.
    pub fn with_surrogates_replaced(&self) -> String {
        match self {
            SurrogateText::Text(text) => text.clone(),
            SurrogateText::CodePoints(points) => points.iter().map(|point| char::from_u32(*point).unwrap_or('\u{FFFD}')).collect(),
        }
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
