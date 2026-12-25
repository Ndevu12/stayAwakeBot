//! Reads a pattern written in Python's `re` syntax into the tree Python's parser builds from it.

mod branches;
mod class;
mod escapes;
mod groups;
mod reader;
mod sequence;

use std::collections::HashMap;

use super::PatternError;
use reader::Reader;

pub(crate) use branches::width;

pub(crate) const MAX_REPEAT: u64 = u32::MAX as u64;

/// A class of characters a pattern names by an escape.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Category {
    Digit,
    NotDigit,
    Space,
    NotSpace,
    Word,
    NotWord,
}

/// A position a pattern asserts without consuming text.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Anchor {
    Beginning,
    BeginningOfText,
    End,
    EndOfText,
    Boundary,
    NonBoundary,
}

/// One member of a bracketed class.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum ClassItem {
    Negate,
    Literal(u32),
    Range(u32, u32),
    Category(Category),
}

/// How a repetition gives back what it took.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Greed {
    Greedy,
    Lazy,
    Possessive,
}

/// The inline flags a pattern sets.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(crate) struct Flags(pub u8);

impl Flags {
    pub const IGNORE_CASE: Flags = Flags(1);
    pub const MULTILINE: Flags = Flags(2);
    pub const DOT_ALL: Flags = Flags(4);
    pub const ASCII: Flags = Flags(8);
    pub const UNICODE: Flags = Flags(16);

    /// Tell whether every flag of another set is on. Takes the set. Returns the answer.
    pub fn has(self, other: Flags) -> bool {
        self.0 & other.0 == other.0 && other.0 != 0
    }

    /// Combine scoped flags as Python's compiler does. Takes the flags turned on and off. Returns
    /// the flags in force inside the scope.
    pub fn scoped(self, add: Flags, remove: Flags) -> Flags {
        let types = Flags::ASCII.0 | Flags::UNICODE.0;
        let base = if add.0 & types != 0 { self.0 & !types } else { self.0 };
        Flags((base | add.0) & !remove.0)
    }
}

/// One node of a parsed pattern.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum Node {
    Literal(u32),
    NotLiteral(u32),
    Any,
    Class(Vec<ClassItem>),
    At(Anchor),
    Branch(Vec<Vec<Node>>),
    Group { index: Option<usize>, add: Flags, remove: Flags, body: Vec<Node> },
    Atomic(Vec<Node>),
    Repeat { min: u64, max: u64, greed: Greed, body: Vec<Node> },
    Look { behind: bool, negative: bool, body: Vec<Node> },
    Backreference(usize),
    Failure,
}

/// A parsed pattern: its nodes, its global flags and how many groups it numbers.
pub(crate) struct Parsed {
    pub nodes: Vec<Node>,
    pub flags: Flags,
    pub groups: usize,
}

/// What the parser tracks across the pattern: its flags, its groups and their names.
struct State {
    flags: Flags,
    closed: Vec<bool>,
    names: HashMap<String, usize>,
    in_lookbehind: bool,
}

impl State {
    fn open_group(&mut self, name: Option<String>) -> Result<usize, PatternError> {
        let index = self.closed.len();
        if let Some(name) = name
            && self.names.insert(name.clone(), index).is_some()
        {
            return Err(PatternError::Invalid(format!("redefinition of group name {name:?}")));
        }
        self.closed.push(false);
        Ok(index)
    }

    fn is_closed(&self, index: usize) -> bool {
        self.closed.get(index).copied().unwrap_or(false)
    }
}

/// Parse a pattern. Takes the pattern and the flags it is compiled with. Returns the parsed
/// pattern, or why Python refuses it or this engine does not take it.
pub(crate) fn parse(source: &str, flags: Flags) -> Result<Parsed, PatternError> {
    let mut reader = Reader::new(source)?;
    let mut state = State { flags, closed: vec![true], names: HashMap::new(), in_lookbehind: false };
    let nodes = branches::alternatives(&mut reader, &mut state, 0)?;
    if reader.peek().is_some() {
        return Err(PatternError::Invalid(format!("unbalanced parenthesis in {source:?}")));
    }
    let flags = if state.flags.has(Flags::ASCII) {
        if state.flags.has(Flags::UNICODE) {
            return Err(PatternError::Invalid("ASCII and UNICODE flags are incompatible".to_string()));
        }
        state.flags
    } else {
        Flags(state.flags.0 | Flags::UNICODE.0)
    };
    Ok(Parsed { nodes, flags, groups: state.closed.len() - 1 })
}

/// Name a pattern that does not compile by what is wrong with it.
fn invalid(what: &str) -> PatternError {
    PatternError::Invalid(what.to_string())
}
