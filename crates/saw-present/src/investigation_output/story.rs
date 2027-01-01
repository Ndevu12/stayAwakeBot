//! The plain-English report as sections of words and values, before it is written as Markdown or HTML.

/// One piece of a line: saw's own words, prose read from the evidence, or a value shown as code.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Span {
    Words(String),
    Prose(String),
    Value(String),
}

/// A line of words and values.
pub type Line = Vec<Span>;

/// One block of a section.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Block {
    Paragraph(Line),
    Items(Vec<Line>),
    Steps(Vec<Line>),
    Table { header: Vec<&'static str>, rows: Vec<Vec<Line>> },
}

/// A titled section of the report.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Section {
    pub heading: String,
    pub blocks: Vec<Block>,
}

/// Give a span of saw's own words.
pub fn words(text: impl Into<String>) -> Span {
    Span::Words(text.into())
}

/// Give a span holding a value from the evidence.
pub fn value(text: impl Into<String>) -> Span {
    Span::Value(text.into())
}

/// Give a span of prose read from the evidence.
pub fn prose(text: impl Into<String>) -> Span {
    Span::Prose(text.into())
}

/// Give a line of saw's own words alone.
pub fn sentence(text: impl Into<String>) -> Line {
    vec![words(text)]
}

/// Give values as one line, each shown as code and set apart by commas.
pub fn value_list<S: AsRef<str>>(values: &[S]) -> Line {
    let mut line = Line::new();
    for (at, item) in values.iter().enumerate() {
        if at > 0 {
            line.push(words(", "));
        }
        line.push(value(item.as_ref()));
    }
    line
}
