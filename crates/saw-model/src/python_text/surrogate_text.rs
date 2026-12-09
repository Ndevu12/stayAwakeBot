//! Text as Python holds it, which an escape can give a lone surrogate Rust text cannot hold.

/// Text as Python holds it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PythonText {
    Text(String),
    CodePoints(Vec<u32>),
}

impl PythonText {
    /// Return the text when Rust text can hold it. Returns it, or None when it holds a lone surrogate.
    pub fn as_str(&self) -> Option<&str> {
        match self {
            PythonText::Text(text) => Some(text),
            PythonText::CodePoints(_) => None,
        }
    }

    /// Return the code points of the text. Returns them.
    pub fn code_points(&self) -> Vec<u32> {
        match self {
            PythonText::Text(text) => text.chars().map(u32::from).collect(),
            PythonText::CodePoints(points) => points.clone(),
        }
    }
}

/// Text built a piece at a time, kept as Rust text until a lone surrogate arrives.
#[derive(Default)]
pub struct PythonTextBuilder {
    text: String,
    code_points: Option<Vec<u32>>,
}

impl PythonTextBuilder {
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
    pub fn finish(self) -> PythonText {
        match self.code_points {
            Some(points) => PythonText::CodePoints(points),
            None => PythonText::Text(self.text),
        }
    }
}
