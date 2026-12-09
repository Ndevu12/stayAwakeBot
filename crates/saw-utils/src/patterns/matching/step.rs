//! Runs one instruction, as `_sre`'s match loop runs it.

use super::frames::Frame;
use super::text::{back_by, point_at};
use super::{Flow, Machine, RepeatContext, Stop};
use crate::patterns::program::Op;
use crate::patterns::syntax::{Greed, MAX_REPEAT};

impl Machine<'_, '_> {
    /// Run the instruction at a position of the program. Takes the instruction's index, the byte
    /// position in the text and whether the attempt is at the top level. Returns what follows.
    pub(super) fn step(&mut self, pc: usize, ptr: usize, toplevel: bool) -> Result<Flow, Stop> {
        let ops = &self.program.ops;
        Ok(match &ops[pc] {
            Op::Failure => Flow::Return(false),
            Op::Success => {
                let end = self.text.len();
                if toplevel && ((self.match_all && ptr != end) || (self.must_advance && ptr == self.start)) {
                    return Ok(Flow::Return(false));
                }
                self.ptr = ptr;
                Flow::Return(true)
            }
            Op::At(position) => if self.at_position(*position, ptr) { Flow::Next(pc + 1, ptr) } else { Flow::Return(false) },
            Op::Char(unit) => match point_at(self.text, ptr) {
                Some((point, length)) if unit.matches(point) => Flow::Next(pc + 1, ptr + length),
                _ => Flow::Return(false),
            },
            Op::Mark(index) => {
                self.set_mark(*index, ptr);
                Flow::Next(pc + 1, ptr)
            }
            Op::Jump(to) => Flow::Next(*to, ptr),
            Op::Branch(_) => {
                let saved = self.lastmark;
                let pushed = self.repeat.is_some();
                if pushed {
                    self.mark_push(saved);
                }
                self.try_alternative(pc, ptr, 0, saved, pushed, toplevel)
            }
            Op::RepeatOne { unit, min, max, greed } => {
                self.ptr = ptr;
                let (count, after) = self.count_units(unit, ptr, if *greed == Greed::Lazy { *min } else { *max })?;
                if count < *min {
                    return Ok(Flow::Return(false));
                }
                if *greed == Greed::Possessive {
                    return Ok(Flow::Next(pc + 1, after));
                }
                let saved = self.lastmark;
                let pushed = self.repeat.is_some();
                if pushed {
                    self.mark_push(saved);
                }
                self.ptr = after;
                let frame = if *greed == Greed::Greedy {
                    Frame::Greedy { pc, ptr: after, count, saved, pushed }
                } else {
                    Frame::Lazy { pc, ptr: after, count, saved, pushed }
                };
                Flow::Call(pc + 1, toplevel, frame)
            }
            Op::Repeat { until, .. } => {
                let rep = self.repeats.len();
                self.repeats.push(RepeatContext { count: -1, op: pc, prev: self.repeat, last_ptr: None });
                self.repeat = Some(rep);
                self.ptr = ptr;
                Flow::Call(*until, toplevel, Frame::Repeat { rep })
            }
            Op::Until { lazy } => self.until(*lazy, pc, ptr, toplevel)?,
            Op::PossessiveRepeat { .. } => {
                self.ptr = ptr;
                let rep = self.repeats.len();
                self.repeats.push(RepeatContext { count: -1, op: pc, prev: self.repeat, last_ptr: None });
                self.repeat = Some(rep);
                self.possessive_least(pc, ptr, rep, 0)
            }
            Op::Assert { negative: false, back, .. } => match back_by(self.text, ptr, *back) {
                None => Flow::Return(false),
                Some(behind) => {
                    self.ptr = behind;
                    Flow::Call(pc + 1, false, Frame::Assert { pc, ptr })
                }
            },
            Op::Assert { negative: true, back, next } => match back_by(self.text, ptr, *back) {
                None => Flow::Next(*next, ptr),
                Some(behind) => {
                    self.ptr = behind;
                    let saved = self.lastmark;
                    let pushed = self.repeat.is_some();
                    if pushed {
                        self.mark_push(saved);
                    }
                    Flow::Call(pc + 1, false, Frame::AssertNot { pc, ptr, saved, pushed })
                }
            },
            Op::Atomic { .. } => {
                self.ptr = ptr;
                Flow::Call(pc + 1, false, Frame::Atomic { pc, ptr })
            }
            Op::Backreference { group, lowering } => {
                let at = group * 2;
                let (Some(from), Some(to)) = (self.marks[at], self.marks[at + 1]) else { return Ok(Flow::Return(false)) };
                if at as isize >= self.lastmark || to < from {
                    return Ok(Flow::Return(false));
                }
                let (mut here, mut at) = (ptr, from);
                while let Some((wanted, wanted_length)) = point_at(self.text, at).filter(|_| at < to) {
                    match point_at(self.text, here) {
                        Some((point, length)) if lowering.lower(point) == lowering.lower(wanted) => here += length,
                        _ => return Ok(Flow::Return(false)),
                    }
                    at += wanted_length;
                }
                Flow::Next(pc + 1, here)
            }
        })
    }

    /// Try the alternatives of a branch from one onwards. Takes the branch's index, the byte
    /// position, the first alternative to try, the saved last mark, whether marks were saved and
    /// whether the attempt is at the top level. Returns what follows.
    pub(super) fn try_alternative(&mut self, pc: usize, ptr: usize, from: usize, saved: isize, pushed: bool, toplevel: bool) -> Flow {
        let Op::Branch(starts) = &self.program.ops[pc] else { return Flow::Return(false) };
        match starts.get(from) {
            Some(start) => {
                self.ptr = ptr;
                Flow::Call(*start, toplevel, Frame::Branch { pc, ptr, tried: from, saved, pushed })
            }
            None => {
                if pushed {
                    self.mark_discard(saved);
                }
                Flow::Return(false)
            }
        }
    }

    /// Return the bounds and body of a repetition in progress. Takes its context's index. Returns
    /// the least and most repetitions, the body's index and the index after its `Until`.
    pub(super) fn bounds(&self, rep: usize) -> (u64, u64, usize, usize) {
        let op = self.repeats[rep].op;
        match &self.program.ops[op] {
            Op::Repeat { min, max, until } => (*min, *max, op + 1, until + 1),
            Op::PossessiveRepeat { min, max, next } => (*min, *max, op + 1, *next),
            _ => (0, 0, op + 1, op + 1),
        }
    }

    /// Run an `Until`, the end of one pass of a repeated body. Takes whether the repetition is lazy,
    /// the instruction's index, the byte position and whether the attempt is at the top level.
    /// Returns what follows.
    fn until(&mut self, lazy: bool, pc: usize, ptr: usize, toplevel: bool) -> Result<Flow, Stop> {
        let rep = self.repeat.ok_or(Stop::Internal("an Until outside a repetition"))?;
        self.ptr = ptr;
        let count = self.repeats[rep].count + 1;
        let (min, max, body, _) = self.bounds(rep);
        if count < min as i64 {
            self.repeats[rep].count = count;
            return Ok(Flow::Call(body, toplevel, Frame::UntilBelowLeast { rep, count, ptr }));
        }
        if lazy {
            self.repeat = self.repeats[rep].prev;
            let saved = self.lastmark;
            let pushed = self.repeat.is_some();
            if pushed {
                self.mark_push(saved);
            }
            return Ok(Flow::Call(pc + 1, toplevel, Frame::LazyTail { rep, count, ptr, saved, pushed }));
        }
        if (count < max as i64 || max == MAX_REPEAT) && Some(self.ptr) != self.repeats[rep].last_ptr {
            self.repeats[rep].count = count;
            let saved = self.lastmark;
            self.mark_push(saved);
            let last_ptr = self.repeats[rep].last_ptr.replace(self.ptr);
            return Ok(Flow::Call(body, toplevel, Frame::GreedyMore { rep, count, ptr, saved, last_ptr }));
        }
        Ok(self.greedy_tail(pc + 1, rep, ptr, toplevel))
    }

    /// Match what follows a greedy repetition. Takes the tail's index, the context's index, the
    /// byte position and whether the attempt is at the top level. Returns what follows.
    pub(super) fn greedy_tail(&mut self, tail: usize, rep: usize, ptr: usize, toplevel: bool) -> Flow {
        self.repeat = self.repeats[rep].prev;
        self.ptr = ptr;
        Flow::Call(tail, toplevel, Frame::GreedyTail { rep, ptr })
    }
}
