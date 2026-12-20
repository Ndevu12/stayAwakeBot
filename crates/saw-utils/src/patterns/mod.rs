//! Compiles patterns written in Python's `re` syntax and matches them exactly as Python's `re`
//! matches `str` patterns, each search held to a step budget.

mod found;
mod iterating;
mod matching;
mod program;
mod replacing;
mod surrogate_search;
mod syntax;

pub use found::{Found, FoundPoints, Searched};
pub use iterating::{Matches, escape};
pub use surrogate_search::FoundText;

use std::fmt;
use std::sync::LazyLock;

use matching::{Anchoring, Span, Stop};
use program::Program;
use syntax::Flags;

/// The fewest steps one search may take before it stops with an error.
pub const STEP_BUDGET: u64 = 200_000_000;
/// The steps one search may take for each byte of its text, when that allows more. Main's `re` has
/// no budget, so this is set to answer wherever main answers on any file saw reads, up to its
/// 2,000,000-byte limit. A search whose cost grows with its text costs at most the product of its
/// bounded windows a byte: the costliest found, a name with a word boundary at every character
/// between two 80-character windows, takes about 163,000 steps a byte, and this leaves six times
/// that. What
/// runs past it on the largest file costs main hours; a search whose cost grows faster than its
/// text is bounded where it is written instead.
pub const STEPS_PER_BYTE: u64 = 1_000_000;

/// Give the step budget of one search. Takes the text. Returns the larger of `STEP_BUDGET` and
/// `STEPS_PER_BYTE` for each byte of the text.
pub fn step_budget(text: &str) -> u64 {
    budget_for(text.len())
}

/// Give the step budget of one search over text of a length. Takes its length in bytes of
/// generalized UTF-8. Returns the larger of `STEP_BUDGET` and `STEPS_PER_BYTE` for each byte.
fn budget_for(bytes: usize) -> u64 {
    STEP_BUDGET.max(STEPS_PER_BYTE.saturating_mul(bytes as u64))
}

/// Why a pattern could not be built or could not answer.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PatternError {
    /// The text is not a pattern Python compiles.
    Invalid(String),
    /// The pattern uses a construct this engine refuses.
    Unsupported(String),
    /// A search ran past its step budget and has no answer.
    Exhausted(String),
}

impl fmt::Display for PatternError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            PatternError::Invalid(why) => write!(formatter, "invalid pattern: {why}"),
            PatternError::Unsupported(why) => write!(formatter, "unsupported pattern: {why}"),
            PatternError::Exhausted(why) => write!(formatter, "pattern search stopped: {why}"),
        }
    }
}

impl std::error::Error for PatternError {}

/// How a search is anchored.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Anchor {
    /// Anywhere from the start position on, as `Pattern.search` looks.
    Search,
    /// At the start position, as `Pattern.match` looks.
    Match,
    /// At the start position and through the end, as `Pattern.fullmatch` looks.
    FullMatch,
}

/// A compiled pattern.
#[derive(Debug, Clone)]
pub struct Pattern {
    program: Program,
    source: String,
}

impl Pattern {
    /// Compile a pattern written in Python's syntax. Takes the pattern. Returns the compiled
    /// pattern, or why it could not be compiled.
    pub fn new(source: &str) -> Result<Pattern, PatternError> {
        Pattern::build(source, Flags::default())
    }

    /// Compile a pattern written in Python's syntax that ignores case. Takes the pattern. Returns
    /// the compiled pattern, or why it could not be compiled.
    pub fn ignoring_case(source: &str) -> Result<Pattern, PatternError> {
        Pattern::build(source, Flags::IGNORE_CASE)
    }

    /// Compile a pattern that ignores case and anchors `^` and `$` at each line.
    pub fn ignoring_case_by_line(source: &str) -> Result<Pattern, PatternError> {
        Pattern::build(source, Flags(Flags::IGNORE_CASE.0 | Flags::MULTILINE.0))
    }

    fn build(source: &str, flags: Flags) -> Result<Pattern, PatternError> {
        let tagged = |error: PatternError| match error {
            PatternError::Invalid(why) => PatternError::Invalid(format!("{why} in {source:?}")),
            PatternError::Unsupported(why) => PatternError::Unsupported(format!("{why} in {source:?}")),
            exhausted => exhausted,
        };
        let parsed = syntax::parse(source, flags).map_err(tagged)?;
        let program = program::compile(&parsed).map_err(tagged)?;
        Ok(Pattern { program, source: source.to_string() })
    }

    /// Return the pattern's source text. Returns it.
    pub fn source(&self) -> &str {
        &self.source
    }

    /// Count the pattern's numbered groups. Returns the count.
    pub fn group_count(&self) -> usize {
        self.program.groups
    }

    /// Find the first match in a text. Takes the text. Returns the match or None, or why the search
    /// stopped.
    pub fn search<'t>(&self, text: &'t str) -> Result<Option<Found<'t>>, PatternError> {
        self.search_from(text, 0)
    }

    /// Find the first match that starts at or after a position, the text before it still seen by
    /// look-behinds and anchors. Takes the text and the byte position. Returns the match or None, or
    /// why the search stopped.
    pub fn search_from<'t>(&self, text: &'t str, from: usize) -> Result<Option<Found<'t>>, PatternError> {
        Ok(self.run(text, from, Anchor::Search, step_budget(text))?.found)
    }

    /// Match at a position only. Takes the text and the byte position. Returns the match or None, or
    /// why the attempt stopped.
    pub fn match_at<'t>(&self, text: &'t str, at: usize) -> Result<Option<Found<'t>>, PatternError> {
        Ok(self.run(text, at, Anchor::Match, step_budget(text))?.found)
    }

    /// Tell whether the pattern matches anywhere in a text. Takes the text. Returns the answer, or
    /// why the search stopped.
    pub fn is_match(&self, text: &str) -> Result<bool, PatternError> {
        Ok(self.search(text)?.is_some())
    }

    /// List every match in a text, as `Pattern.finditer` finds them. Takes the text. Returns the
    /// matches, or why a search stopped.
    pub fn find_all<'t>(&self, text: &'t str) -> Result<Vec<Found<'t>>, PatternError> {
        Ok(self.spans_all(text.as_bytes())?.into_iter().map(|span| self.found(text, span)).collect())
    }

    /// Find the span of every match in text, as `Pattern.finditer` finds them. Takes the text in
    /// generalized UTF-8. Returns the spans in bytes, or why a search stopped.
    fn spans_all(&self, text: &[u8]) -> Result<Vec<Span>, PatternError> {
        let (mut spans, mut from, mut advance) = (Vec::new(), 0, false);
        while from <= text.len() {
            let (span, _) = matching::run(&self.program, text, from, Anchoring::Search, advance, budget_for(text.len())).map_err(|stop| self.stopped(stop))?;
            let Some(span) = span else { break };
            advance = span.0 == span.1;
            from = span.1;
            spans.push(span);
        }
        Ok(spans)
    }

    /// Run one search or match with a given budget. Takes the text, the byte position, how the
    /// attempt is anchored and the most steps it may take. Returns the answer with the steps taken,
    /// or why it stopped.
    pub fn run<'t>(&self, text: &'t str, from: usize, anchor: Anchor, budget: u64) -> Result<Searched<'t>, PatternError> {
        if !text.is_char_boundary(from.min(text.len())) {
            return Err(PatternError::Invalid(format!("position {from} is inside a character")));
        }
        let (span, steps) = self.run_bytes(text.as_bytes(), from.min(text.len()), anchor, budget)?;
        Ok(Searched { found: span.map(|span| self.found(text, span)), steps })
    }

    /// Tell whether the pattern matches anywhere in text held as code points, as Python's `re`
    /// matches a `str` that holds lone surrogates. Takes the code points. Returns the answer, or why
    /// the search stopped.
    pub fn is_match_code_points(&self, points: &[u32]) -> Result<bool, PatternError> {
        let text = encoded(points)?;
        Ok(self.run_bytes(&text, 0, Anchor::Search, budget_for(text.len()))?.0.is_some())
    }

    /// Run one search or match over text held as code points, each lone surrogate one of them.
    /// Takes the code points, the position in code points and how the attempt is anchored. Returns
    /// the match with its spans in code points or None, or why the attempt stopped.
    pub fn run_code_points(&self, points: &[u32], from: usize, anchor: Anchor) -> Result<Option<FoundPoints>, PatternError> {
        let text = encoded(points)?;
        let from = encoded_len(&points[..from.min(points.len())]);
        let (span, _) = self.run_bytes(&text, from, anchor, budget_for(text.len()))?;
        let at = |byte: usize| text[..byte].iter().filter(|unit| !(0x80..=0xbf).contains(*unit)).count();
        Ok(span.map(|(start, end, groups)| FoundPoints {
            start: at(start),
            end: at(end),
            groups: groups.into_iter().map(|group| group.map(|(start, end)| (at(start), at(end)))).collect(),
        }))
    }

    fn run_bytes(&self, text: &[u8], from: usize, anchor: Anchor, budget: u64) -> Result<(Option<Span>, u64), PatternError> {
        let anchoring = match anchor {
            Anchor::Search => Anchoring::Search,
            Anchor::Match => Anchoring::Match,
            Anchor::FullMatch => Anchoring::FullMatch,
        };
        matching::run(&self.program, text, from, anchoring, false, budget).map_err(|stop| self.stopped(stop))
    }

    fn found<'t>(&self, text: &'t str, (start, end, groups): Span) -> Found<'t> {
        Found { text, start, end, groups }
    }

    fn stopped(&self, stop: Stop) -> PatternError {
        match stop {
            Stop::Exhausted(steps) => PatternError::Exhausted(format!("{:?} ran past {steps} steps", self.source)),
            Stop::Internal(why) => PatternError::Exhausted(format!("{:?}: {why}", self.source)),
        }
    }
}

/// Write code points in the generalized UTF-8 the matcher reads. Takes them. Returns the bytes, or
/// the error for a code point past U+10FFFF.
fn encoded(points: &[u32]) -> Result<Vec<u8>, PatternError> {
    matching::generalized_utf8(points).map_err(|point| PatternError::Invalid(format!("the code point {point:#x} is past U+10FFFF")))
}

fn encoded_len(points: &[u32]) -> usize {
    points.iter().map(|point| char::from_u32(*point).map_or(3, char::len_utf8)).sum()
}

/// A pattern compiled the first time it is used.
pub type Compiled = LazyLock<Result<Pattern, PatternError>>;

/// Give a pattern compiled once, or why it does not compile.
pub fn compiled(pattern: &Compiled) -> Result<&Pattern, PatternError> {
    pattern.as_ref().map_err(Clone::clone)
}
