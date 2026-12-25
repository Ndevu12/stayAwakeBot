//! Runs the attempts of a search, moving the start one character at a time, and passes over starts
//! where the program's first character test cannot pass.

use super::text::{find_bytes, next_boundary, point_at};
use super::{Anchoring, Machine, Span, Stop};
use crate::patterns::program::{CharTest, Lowering, Op, Program, Unit};

/// Find the test every match's first character must pass. Takes the program. Returns the test, or
/// None when a match may start some other way.
fn first_unit(program: &Program) -> Option<&Unit> {
    for op in &program.ops {
        match op {
            Op::Mark(_) => {}
            Op::Char(unit) => return Some(unit),
            Op::RepeatOne { unit, min, .. } if *min > 0 => return Some(unit),
            _ => return None,
        }
    }
    None
}

/// Pass over starts whose character fails the first test. Takes the text, the start and the test.
/// Returns the first start whose character passes, or the end.
fn skip(text: &[u8], at: usize, unit: &Unit) -> usize {
    if let (CharTest::Literal(literal), Lowering::Exact) = (&unit.test, unit.lowering) {
        return find_bytes(text, at, literal.encode_utf8(&mut [0; 4]).as_bytes()).unwrap_or(text.len());
    }
    let mut at = at;
    while let Some((point, length)) = point_at(text, at) {
        if unit.matches(point) {
            break;
        }
        at += length;
    }
    at
}

/// Run a program against text. Takes the program, the text, the byte position to start at, how
/// the attempt is anchored, whether an empty match at the start is refused and the step budget.
/// Returns the match or None, with the steps taken, or why matching stopped.
pub(crate) fn run(program: &Program, text: &[u8], from: usize, anchoring: Anchoring, must_advance: bool, budget: u64) -> Result<(Option<Span>, u64), Stop> {
    let mut machine = Machine {
        program,
        text,
        start: from,
        ptr: from,
        marks: vec![None; program.groups * 2],
        lastmark: -1,
        saved: Vec::new(),
        repeats: Vec::new(),
        repeat: None,
        frames: Vec::new(),
        steps: 0,
        budget,
        match_all: anchoring == Anchoring::FullMatch,
        must_advance,
    };
    let first = if anchoring == Anchoring::Search { first_unit(program) } else { None };
    let mut at = from;
    loop {
        if let Some(unit) = first {
            let passed = skip(text, at, unit);
            machine.must_advance &= passed == at;
            at = passed;
        }
        (machine.start, machine.ptr, machine.lastmark, machine.repeat) = (at, at, -1, None);
        if machine.run(0)? {
            return Ok((Some((at, machine.ptr, machine.groups()?)), machine.steps));
        }
        machine.must_advance = false;
        if anchoring != Anchoring::Search || at >= text.len() {
            return Ok((None, machine.steps));
        }
        at = next_boundary(text, at);
    }
}
