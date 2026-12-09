//! The program a parsed pattern compiles to, instruction for instruction the shape of the program
//! Python's `re` compiler hands to `_sre`.

mod charset;
mod compile;

use crate::characters::{ascii_lowercase, lowercase};

pub(crate) use charset::CharSet;
pub(crate) use compile::compile;

use super::syntax::Greed;

/// How a character is lowered before it is tested.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Lowering {
    Exact,
    Ascii,
    Unicode,
}

impl Lowering {
    /// Lower a code point. Takes it. Returns it lowered, a lone surrogate unchanged.
    pub(crate) fn lower(self, point: u32) -> u32 {
        let Some(ch) = char::from_u32(point) else { return point };
        match self {
            Lowering::Exact => point,
            Lowering::Ascii => u32::from(ascii_lowercase(ch)),
            Lowering::Unicode => u32::from(lowercase(ch)),
        }
    }
}

/// What one character must be.
#[derive(Clone, Debug)]
pub(crate) enum CharTest {
    AnyButNewline,
    Any,
    Literal(char),
    NotLiteral(char),
    Set(CharSet),
}

/// A test of one character and how the character is lowered first.
#[derive(Clone, Debug)]
pub(crate) struct Unit {
    pub test: CharTest,
    pub lowering: Lowering,
}

impl Unit {
    /// Tell whether a code point passes. Takes the code point, which may be a lone surrogate.
    /// Returns the answer.
    pub(crate) fn matches(&self, point: u32) -> bool {
        let lowered = self.lowering.lower(point);
        match &self.test {
            CharTest::AnyButNewline => point != u32::from('\n'),
            CharTest::Any => true,
            CharTest::Literal(literal) => lowered == u32::from(*literal),
            CharTest::NotLiteral(literal) => lowered != u32::from(*literal),
            CharTest::Set(set) => set.contains(lowered),
        }
    }
}

/// A position an instruction accepts without consuming text.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Position {
    Beginning,
    BeginningOfLine,
    End,
    EndOfLine,
    EndOfText,
    Boundary { unicode: bool },
    NonBoundary { unicode: bool },
}

/// One instruction. Positions in the program are indexes into its instructions.
#[derive(Clone, Debug)]
pub(crate) enum Op {
    Failure,
    Success,
    At(Position),
    Char(Unit),
    Mark(usize),
    Jump(usize),
    Branch(Vec<usize>),
    RepeatOne { unit: Unit, min: u64, max: u64, greed: Greed },
    Repeat { min: u64, max: u64, until: usize },
    Until { lazy: bool },
    PossessiveRepeat { min: u64, max: u64, next: usize },
    Assert { negative: bool, back: usize, next: usize },
    Atomic { next: usize },
    Backreference { group: usize, lowering: Lowering },
}

/// A compiled pattern: its instructions and how many groups it numbers.
#[derive(Clone, Debug)]
pub(crate) struct Program {
    pub ops: Vec<Op>,
    pub groups: usize,
}
