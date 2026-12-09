//! The tokens the scanner hands the parser.

use super::error::Mark;
use saw_model::python_text::surrogate_text::SurrogateText;

/// What a directive says: the YAML version, a tag handle and its prefix, or nothing saw reads.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DirectiveValue {
    Version { major_is_one: bool },
    Tag { handle: String, prefix: String },
    Other,
}

/// A token and what it carries.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TokenKind {
    StreamStart,
    StreamEnd,
    Directive { name: String, value: DirectiveValue },
    DocumentStart,
    DocumentEnd,
    BlockSequenceStart,
    BlockMappingStart,
    BlockEnd,
    FlowSequenceStart,
    FlowMappingStart,
    FlowSequenceEnd,
    FlowMappingEnd,
    Key,
    Value,
    BlockEntry,
    FlowEntry,
    Alias(String),
    Anchor(String),
    Tag { handle: Option<String>, suffix: String },
    Scalar { value: SurrogateText, plain: bool, style: Option<char> },
}

/// A token with the marks where it starts and ends.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Token {
    pub kind: TokenKind,
    pub start: Mark,
    pub end: Mark,
}

impl Token {
    /// Build a token. Takes what it is and its marks. Returns the token.
    pub fn new(kind: TokenKind, start: Mark, end: Mark) -> Token {
        Token { kind, start, end }
    }

    /// Name the token as main's YAML library names it in an error. Returns the name.
    pub fn id(&self) -> &'static str {
        match self.kind {
            TokenKind::StreamStart => "<stream start>",
            TokenKind::StreamEnd => "<stream end>",
            TokenKind::Directive { .. } => "<directive>",
            TokenKind::DocumentStart => "<document start>",
            TokenKind::DocumentEnd => "<document end>",
            TokenKind::BlockSequenceStart => "<block sequence start>",
            TokenKind::BlockMappingStart => "<block mapping start>",
            TokenKind::BlockEnd => "<block end>",
            TokenKind::FlowSequenceStart => "[",
            TokenKind::FlowMappingStart => "{",
            TokenKind::FlowSequenceEnd => "]",
            TokenKind::FlowMappingEnd => "}",
            TokenKind::Key => "?",
            TokenKind::Value => ":",
            TokenKind::BlockEntry => "-",
            TokenKind::FlowEntry => ",",
            TokenKind::Alias(_) => "<alias>",
            TokenKind::Anchor(_) => "<anchor>",
            TokenKind::Tag { .. } => "<tag>",
            TokenKind::Scalar { .. } => "<scalar>",
        }
    }
}
