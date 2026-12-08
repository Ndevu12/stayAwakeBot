//! Builds the regular expressions saw matches with, from patterns written in Python's `re` syntax,
//! and answers what they match as main answers it.

mod python_syntax;

use std::fmt;
use std::sync::LazyLock;

use regex::{Captures, Regex, RegexBuilder};

const SIZE_LIMIT: usize = 64 << 20;

/// Why a pattern could not be built.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PatternError {
    /// The text is not a valid pattern.
    Invalid(String),
    /// The pattern uses a construct this engine cannot match the way main matches it.
    Unsupported(String),
}

impl fmt::Display for PatternError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            PatternError::Invalid(why) => write!(formatter, "invalid pattern: {why}"),
            PatternError::Unsupported(why) => write!(formatter, "unsupported pattern: {why}"),
        }
    }
}

impl std::error::Error for PatternError {}

/// A compiled pattern.
#[derive(Debug, Clone)]
pub struct Pattern {
    regex: Regex,
    past_the_start: Option<Regex>,
    span_group: Option<&'static str>,
    source: String,
}

/// One match of a pattern: where it starts and ends, in bytes of the text, and its groups.
#[derive(Debug)]
pub struct Found<'t> {
    captures: Captures<'t>,
    span_group: Option<&'static str>,
    start: usize,
    end: usize,
    text: &'t str,
}

impl Found<'_> {
    /// Return where the match starts. Returns the byte offset.
    pub fn start(&self) -> usize {
        self.start
    }

    /// Return where the match ends. Returns the byte offset.
    pub fn end(&self) -> usize {
        self.end
    }

    /// Return the matched text. Returns it.
    pub fn as_str(&self) -> &str {
        &self.text[self.start..self.end]
    }

    /// Return the text a numbered group matched. Takes the group number, counted the way the
    /// pattern counts it. Returns the text, or None when the group did not take part.
    pub fn group(&self, number: usize) -> Option<&str> {
        let shift = usize::from(self.span_group.is_some());
        self.captures.get(number + shift).map(|found| found.as_str())
    }

    /// Return where a numbered group matched. Takes the group number. Returns its byte span, or None
    /// when the group did not take part.
    pub fn group_span(&self, number: usize) -> Option<(usize, usize)> {
        let shift = usize::from(self.span_group.is_some());
        self.captures.get(number + shift).map(|found| (found.start(), found.end()))
    }
}

impl Pattern {
    /// Compile a pattern written in Python's syntax. Takes the pattern. Returns the compiled
    /// pattern, or why it could not be compiled.
    pub fn new(source: &str) -> Result<Pattern, PatternError> {
        Pattern::build(source, false)
    }

    /// Compile a pattern written in Python's syntax that ignores case. Takes the pattern. Returns
    /// the compiled pattern, or why it could not be compiled.
    pub fn ignoring_case(source: &str) -> Result<Pattern, PatternError> {
        Pattern::build(source, true)
    }

    fn build(source: &str, ignore_case: bool) -> Result<Pattern, PatternError> {
        let rewritten = python_syntax::rewrite(source, ignore_case)?;
        let compile = |pattern: &str| {
            RegexBuilder::new(pattern)
                .size_limit(SIZE_LIMIT)
                .build()
                .map_err(|error| PatternError::Invalid(format!("{source:?}: {error}")))
        };
        let regex = compile(&rewritten.pattern)?;
        let past_the_start = rewritten.past_the_start.as_deref().map(compile).transpose()?;
        Ok(Pattern { regex, past_the_start, span_group: rewritten.span_group, source: source.to_string() })
    }

    /// Return the pattern's source text. Returns it.
    pub fn source(&self) -> &str {
        &self.source
    }

    /// Find the first match in a text. Takes the text. Returns the match, or None.
    pub fn search<'t>(&self, text: &'t str) -> Option<Found<'t>> {
        self.captures_at(text, 0)
    }

    /// Find the first match in a text that starts at or after a position. Takes the text and the
    /// byte position. Returns the match, or None.
    pub fn search_from<'t>(&self, text: &'t str, from: usize) -> Option<Found<'t>> {
        match &self.past_the_start {
            Some(inside) if from > 0 => {
                let before = text[..from].char_indices().next_back().map_or(0, |(index, _)| index);
                Self::found(inside, self.span_group, text, before)
            }
            _ => self.captures_at(text, from),
        }
    }

    /// Tell whether the pattern matches anywhere in a text. Takes the text. Returns the answer.
    pub fn is_match(&self, text: &str) -> bool {
        self.regex.is_match(text)
    }

    /// Count the pattern's numbered groups. Returns the count.
    pub fn group_count(&self) -> usize {
        self.regex.captures_len() - 1 - usize::from(self.span_group.is_some())
    }

    fn captures_at<'t>(&self, text: &'t str, at: usize) -> Option<Found<'t>> {
        Self::found(&self.regex, self.span_group, text, at)
    }

    fn found<'t>(regex: &Regex, span_group: Option<&'static str>, text: &'t str, at: usize) -> Option<Found<'t>> {
        let captures = regex.captures_at(text, at)?;
        let span = match span_group {
            Some(name) => captures.name(name)?,
            None => captures.get(0)?,
        };
        let (start, end) = (span.start(), span.end());
        Some(Found { captures, span_group, start, end, text })
    }
}

/// Tell whether a class matches a character. Takes the class in bracket form, the
/// character and whether case is ignored. Returns the answer, or why the class does not compile.
fn class_holds(class: &str, ch: char, ignore_case: bool) -> Result<bool, PatternError> {
    let regex = RegexBuilder::new(&format!("^{class}$"))
        .case_insensitive(ignore_case)
        .size_limit(SIZE_LIMIT)
        .build()
        .map_err(|error| PatternError::Invalid(error.to_string()))?;
    Ok(regex.is_match(ch.encode_utf8(&mut [0; 4])))
}

static WORD_CHARACTER: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"^[\p{L}\p{N}_]$").unwrap_or_else(|_| unreachable!("a fixed class compiles"))
});

/// Tell whether a character is a letter, a number or an underscore. Takes the character. Returns the
/// answer.
pub fn is_word_character(ch: char) -> bool {
    if ch.is_ascii() {
        return ch.is_ascii_alphanumeric() || ch == '_';
    }
    WORD_CHARACTER.is_match(ch.encode_utf8(&mut [0; 4]))
}

/// Tell whether a character is a letter or a number. Takes the character. Returns the answer.
pub fn is_letter_or_number(ch: char) -> bool {
    ch != '_' && is_word_character(ch)
}

/// Tell whether a character is white space. Takes the character. Returns the answer.
pub fn is_space(ch: char) -> bool {
    ch.is_whitespace() || ('\x1c'..='\x1f').contains(&ch)
}
