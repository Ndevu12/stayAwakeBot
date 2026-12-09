//! Compiles patterns written in Python's `re` syntax and matches them exactly as Python's `re`
//! matches `str` patterns, each search held to a step budget.

mod found;
mod matching;
mod program;
mod syntax;

pub use found::{Found, Searched};

use std::fmt;

use matching::{Anchoring, Span, Stop};
use program::Program;
use syntax::Flags;

/// The fewest steps one search may take before it stops with an error.
pub const STEP_BUDGET: u64 = 200_000_000;
/// The steps one search may take for each byte of its text, when that allows more.
pub const STEPS_PER_BYTE: u64 = 100;

/// Give the step budget of one search. Takes the text. Returns the larger of `STEP_BUDGET` and
/// `STEPS_PER_BYTE` for each byte of the text.
pub fn step_budget(text: &str) -> u64 {
    STEP_BUDGET.max(STEPS_PER_BYTE.saturating_mul(text.len() as u64))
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
        let (mut found, mut from, mut advance) = (Vec::new(), 0, false);
        while from <= text.len() {
            let (span, _) = matching::run(&self.program, text, from, Anchoring::Search, advance, step_budget(text)).map_err(|stop| self.stopped(stop))?;
            let Some(span) = span else { break };
            advance = span.0 == span.1;
            from = span.1;
            found.push(self.found(text, span));
        }
        Ok(found)
    }

    /// Run one search or match with a given budget. Takes the text, the byte position, how the
    /// attempt is anchored and the most steps it may take. Returns the answer with the steps taken,
    /// or why it stopped.
    pub fn run<'t>(&self, text: &'t str, from: usize, anchor: Anchor, budget: u64) -> Result<Searched<'t>, PatternError> {
        if !text.is_char_boundary(from.min(text.len())) {
            return Err(PatternError::Invalid(format!("position {from} is inside a character")));
        }
        let anchoring = match anchor {
            Anchor::Search => Anchoring::Search,
            Anchor::Match => Anchoring::Match,
            Anchor::FullMatch => Anchoring::FullMatch,
        };
        let (span, steps) = matching::run(&self.program, text, from.min(text.len()), anchoring, false, budget).map_err(|stop| self.stopped(stop))?;
        Ok(Searched { found: span.map(|span| self.found(text, span)), steps })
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
