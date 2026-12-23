//! Text as Python holds it, which an escape can give a lone surrogate Rust text cannot hold: owned,
//! borrowed, and built a piece at a time.

mod builder;
mod reading;
mod view;

pub use builder::SurrogateTextBuilder;
pub use reading::joined;
pub use view::{Points, SurrogateStr};

/// Text as Python holds it, kept as Rust text unless it holds a lone surrogate.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub enum SurrogateText {
    Text(String),
    CodePoints(Vec<u32>),
}

impl SurrogateText {
    /// Keep code points as text, as Rust text when none is a lone surrogate. Takes them. Returns the
    /// text.
    pub fn from_code_points(points: Vec<u32>) -> SurrogateText {
        match points.iter().map(|point| char::from_u32(*point)).collect::<Option<String>>() {
            Some(text) => SurrogateText::Text(text),
            None => SurrogateText::CodePoints(points),
        }
    }

    /// Read the text with each lone surrogate written U+FFFD, borrowed when it holds none.
    pub fn as_replaced_str(&self) -> std::borrow::Cow<'_, str> {
        match self.as_str() {
            Some(text) => std::borrow::Cow::Borrowed(text),
            None => std::borrow::Cow::Owned(self.with_surrogates_replaced()),
        }
    }

    /// Write text with a middle piece between two pieces.
    pub fn surrounded(before: &str, middle: &SurrogateText, after: &str) -> SurrogateText {
        let mut text = SurrogateTextBuilder::default();
        text.push_str(before);
        text.push_view(middle.view());
        text.push_str(after);
        text.finish()
    }

    /// Borrow the text. Returns the borrowed view.
    pub fn view(&self) -> SurrogateStr<'_> {
        match self {
            SurrogateText::Text(text) => SurrogateStr::Text(text),
            SurrogateText::CodePoints(points) => SurrogateStr::CodePoints(points),
        }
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
        self.view().points().collect()
    }

    /// Return the text with every lone surrogate escaped, like `\udce9`.
    pub fn with_surrogates_escaped(&self) -> String {
        self.code_points().iter().map(|point| char::from_u32(*point).map_or_else(|| format!("\\u{point:04x}"), String::from)).collect()
    }

    /// Return the text with each lone surrogate written as U+FFFD, for showing it. Returns it, one
    /// character for each code point.
    pub fn with_surrogates_replaced(&self) -> String {
        match self {
            SurrogateText::Text(text) => text.clone(),
            SurrogateText::CodePoints(points) => replacing_surrogates(points),
        }
    }
}

impl PartialOrd for SurrogateText {
    fn partial_cmp(&self, other: &SurrogateText) -> Option<std::cmp::Ordering> {
        Some(self.cmp(other))
    }
}

/// Text sorts by code point, Rust text first where both hold the same code points.
impl Ord for SurrogateText {
    fn cmp(&self, other: &SurrogateText) -> std::cmp::Ordering {
        let held_as_points = |text: &SurrogateText| matches!(text, SurrogateText::CodePoints(_));
        self.view().points().cmp(other.view().points()).then_with(|| held_as_points(self).cmp(&held_as_points(other)))
    }
}

/// Empty text.
impl Default for SurrogateText {
    fn default() -> SurrogateText {
        SurrogateText::Text(String::new())
    }
}

impl From<&str> for SurrogateText {
    fn from(text: &str) -> SurrogateText {
        SurrogateText::Text(text.to_string())
    }
}

impl From<&String> for SurrogateText {
    fn from(text: &String) -> SurrogateText {
        SurrogateText::Text(text.clone())
    }
}

impl From<String> for SurrogateText {
    fn from(text: String) -> SurrogateText {
        SurrogateText::Text(text)
    }
}

/// Write code points as Rust text, each lone surrogate as U+FFFD, for showing them. Takes the code
/// points. Returns the text.
pub fn replacing_surrogates(points: &[u32]) -> String {
    points.iter().map(|point| char::from_u32(*point).unwrap_or('\u{FFFD}')).collect()
}
