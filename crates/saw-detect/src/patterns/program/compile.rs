//! Compiles a parsed pattern into its program, making each choice Python's `_compile` makes.

use saw_model::python_text::characters::{ascii_lowercase, is_ascii_cased, is_cased, lowercase, other_cases};

use super::charset::build;
use super::{CharSet, CharTest, Lowering, Op, Position, Program, Unit};
use crate::patterns::PatternError;
use crate::patterns::syntax::{Anchor, Flags, Greed, Node, Parsed, width};

const MAX_CODE: u128 = u32::MAX as u128;

/// Compile a parsed pattern. Takes it. Returns the program, or why Python refuses the pattern.
pub(crate) fn compile(parsed: &Parsed) -> Result<Program, PatternError> {
    let mut ops = Vec::new();
    emit(&mut ops, &parsed.nodes, parsed.flags)?;
    ops.push(Op::Success);
    Ok(Program { ops, groups: parsed.groups })
}

fn character(code: u32) -> Result<char, PatternError> {
    char::from_u32(code).ok_or_else(|| PatternError::Unsupported(format!("the code point {code:#x}")))
}

/// Compile a literal or a negated literal. Takes its code point, whether it is negated and the
/// flags in force. Returns the test.
fn literal(code: u32, negated: bool, flags: Flags) -> Result<Unit, PatternError> {
    let ch = character(code)?;
    let exact = |ch| Unit { test: if negated { CharTest::NotLiteral(ch) } else { CharTest::Literal(ch) }, lowering: Lowering::Exact };
    if !flags.has(Flags::IGNORE_CASE) {
        return Ok(exact(ch));
    }
    let unicode = flags.has(Flags::UNICODE);
    if !(if unicode { is_cased(ch) } else { is_ascii_cased(ch) }) {
        return Ok(exact(ch));
    }
    let lowered = if unicode { lowercase(ch) } else { ascii_lowercase(ch) };
    let lowering = if unicode { Lowering::Unicode } else { Lowering::Ascii };
    let further = if unicode { other_cases(lowered) } else { &[] };
    if further.is_empty() {
        return Ok(Unit { test: if negated { CharTest::NotLiteral(lowered) } else { CharTest::Literal(lowered) }, lowering });
    }
    let mut members = vec![lowered];
    members.extend_from_slice(further);
    Ok(Unit { test: CharTest::Set(CharSet::of(&members, negated)), lowering })
}

/// Compile a node that tests one character. Takes the node and the flags in force. Returns the
/// test, or None when the node is not a single character.
fn unit(node: &Node, flags: Flags) -> Result<Option<Unit>, PatternError> {
    Ok(Some(match node {
        Node::Literal(code) => literal(*code, false, flags)?,
        Node::NotLiteral(code) => literal(*code, true, flags)?,
        Node::Any if flags.has(Flags::DOT_ALL) => Unit { test: CharTest::Any, lowering: Lowering::Exact },
        Node::Any => Unit { test: CharTest::AnyButNewline, lowering: Lowering::Exact },
        Node::Class(items) => {
            let (set, has_case) = build(items, flags)?;
            let lowering = match (flags.has(Flags::IGNORE_CASE) && has_case, flags.has(Flags::UNICODE)) {
                (false, _) => Lowering::Exact,
                (true, false) => Lowering::Ascii,
                (true, true) => Lowering::Unicode,
            };
            Unit { test: CharTest::Set(set), lowering }
        }
        _ => return Ok(None),
    }))
}

/// Find the one character a repeated body tests, as Python's `_simple` does. Takes the body and
/// the flags in force. Returns the test, or None when the body is more than one character.
fn simple(body: &[Node], flags: Flags) -> Result<Option<Unit>, PatternError> {
    match body {
        [Node::Group { index: None, add, remove, body }] => simple(body, flags.scoped(*add, *remove)),
        [node] => unit(node, flags),
        _ => Ok(None),
    }
}

fn position(anchor: Anchor, flags: Flags) -> Position {
    let (multiline, unicode) = (flags.has(Flags::MULTILINE), flags.has(Flags::UNICODE));
    match anchor {
        Anchor::Beginning if multiline => Position::BeginningOfLine,
        Anchor::Beginning | Anchor::BeginningOfText => Position::Beginning,
        Anchor::End if multiline => Position::EndOfLine,
        Anchor::End => Position::End,
        Anchor::EndOfText => Position::EndOfText,
        Anchor::Boundary => Position::Boundary { unicode },
        Anchor::NonBoundary => Position::NonBoundary { unicode },
    }
}

/// Emit a body that a closing `Success` ends, and point its opening instruction past it. Takes the
/// program, the opening instruction's index, the body and the flags in force. Returns where the
/// program goes on.
fn enclosed(ops: &mut Vec<Op>, body: &[Node], flags: Flags) -> Result<usize, PatternError> {
    emit(ops, body, flags)?;
    ops.push(Op::Success);
    Ok(ops.len())
}

fn emit(ops: &mut Vec<Op>, nodes: &[Node], flags: Flags) -> Result<(), PatternError> {
    for node in nodes {
        if let Some(unit) = unit(node, flags)? {
            ops.push(Op::Char(unit));
            continue;
        }
        let at = ops.len();
        match node {
            Node::At(anchor) => ops.push(Op::At(position(*anchor, flags))),
            Node::Failure => ops.push(Op::Failure),
            Node::Backreference(group) => {
                let lowering = match (flags.has(Flags::IGNORE_CASE), flags.has(Flags::UNICODE)) {
                    (false, _) => Lowering::Exact,
                    (true, false) => Lowering::Ascii,
                    (true, true) => Lowering::Unicode,
                };
                ops.push(Op::Backreference { group: group - 1, lowering });
            }
            Node::Group { index, add, remove, body } => {
                if let Some(index) = index {
                    ops.push(Op::Mark((index - 1) * 2));
                }
                emit(ops, body, flags.scoped(*add, *remove))?;
                if let Some(index) = index {
                    ops.push(Op::Mark((index - 1) * 2 + 1));
                }
            }
            Node::Branch(items) => {
                ops.push(Op::Failure);
                let (mut starts, mut jumps) = (Vec::new(), Vec::new());
                for item in items {
                    starts.push(ops.len());
                    emit(ops, item, flags)?;
                    jumps.push(ops.len());
                    ops.push(Op::Jump(0));
                }
                ops.push(Op::Failure);
                let end = ops.len();
                for jump in jumps {
                    ops[jump] = Op::Jump(end);
                }
                ops[at] = Op::Branch(starts);
            }
            Node::Atomic(body) => {
                ops.push(Op::Failure);
                let next = enclosed(ops, body, flags)?;
                ops[at] = Op::Atomic { next };
            }
            Node::Look { behind, negative, body } => {
                let back = if *behind {
                    let (least, most) = width(body);
                    if least > MAX_CODE {
                        return Err(PatternError::Invalid("looks too much behind".to_string()));
                    }
                    if least != most {
                        return Err(PatternError::Invalid("look-behind requires fixed-width pattern".to_string()));
                    }
                    usize::try_from(least).map_err(|_| PatternError::Unsupported("a look-behind this wide".to_string()))?
                } else {
                    0
                };
                ops.push(Op::Failure);
                let next = enclosed(ops, body, flags)?;
                ops[at] = Op::Assert { negative: *negative, back, next };
            }
            Node::Repeat { min, max, greed, body } => {
                let (min, max) = (*min, *max);
                if let Some(unit) = simple(body, flags)? {
                    ops.push(Op::RepeatOne { unit, min, max, greed: *greed });
                } else if *greed == Greed::Possessive {
                    ops.push(Op::Failure);
                    let next = enclosed(ops, body, flags)?;
                    ops[at] = Op::PossessiveRepeat { min, max, next };
                } else {
                    ops.push(Op::Failure);
                    emit(ops, body, flags)?;
                    let until = ops.len();
                    ops.push(Op::Until { lazy: *greed == Greed::Lazy });
                    ops[at] = Op::Repeat { min, max, until };
                }
            }
            Node::Literal(_) | Node::NotLiteral(_) | Node::Any | Node::Class(_) => {}
        }
    }
    Ok(())
}
