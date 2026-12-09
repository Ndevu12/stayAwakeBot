//! The frames a matching attempt leaves while it tries a part, and what each does when that part
//! answers, as `_sre` resumes after each of its jumps.

use super::text::previous_boundary;
use super::{Flow, Machine, Stop};
use crate::patterns::program::Op;
use crate::patterns::syntax::MAX_REPEAT;

/// A part waiting for the answer of the part it called.
pub(super) enum Frame {
    Branch { pc: usize, ptr: usize, tried: usize, saved: isize, pushed: bool },
    Greedy { pc: usize, ptr: usize, count: u64, saved: isize, pushed: bool },
    Lazy { pc: usize, ptr: usize, count: u64, saved: isize, pushed: bool },
    Repeat { rep: usize },
    UntilBelowLeast { rep: usize, count: i64, ptr: usize },
    GreedyMore { rep: usize, count: i64, ptr: usize, saved: isize, last_ptr: Option<usize> },
    GreedyTail { rep: usize, ptr: usize },
    LazyTail { rep: usize, count: i64, ptr: usize, saved: isize, pushed: bool },
    LazyMore { rep: usize, count: i64, ptr: usize, last_ptr: Option<usize> },
    PossessiveLeast { pc: usize, ptr: usize, rep: usize, count: u64 },
    PossessiveMore { pc: usize, rep: usize, count: u64, from: usize, saved: isize },
    Assert { pc: usize, ptr: usize },
    AssertNot { pc: usize, ptr: usize, saved: isize, pushed: bool },
    Atomic { pc: usize, ptr: usize },
}

impl Machine<'_, '_> {
    fn next_of(&self, pc: usize) -> usize {
        match &self.program.ops[pc] {
            Op::Assert { next, .. } | Op::Atomic { next } | Op::PossessiveRepeat { next, .. } => *next,
            _ => pc + 1,
        }
    }

    fn give_up(&mut self, pushed: bool, saved: isize) -> Flow {
        if pushed {
            self.mark_discard(saved);
        }
        Flow::Return(false)
    }

    /// Take the answer of a called part into the frame that called it. Takes the frame, the answer
    /// and whether the frame is at the top level. Returns what follows.
    pub(super) fn resume(&mut self, frame: Frame, matched: bool, toplevel: bool) -> Result<Flow, Stop> {
        let succeeded = |machine: &mut Machine, pushed: bool, saved: isize| {
            if pushed {
                machine.mark_discard(saved);
            }
            Flow::Return(true)
        };
        Ok(match frame {
            Frame::Branch { pc, ptr, tried, saved, pushed } => {
                if matched {
                    return Ok(succeeded(self, pushed, saved));
                }
                if pushed {
                    self.mark_restore(saved, true);
                }
                self.lastmark = saved;
                self.try_alternative(pc, ptr, tried + 1, saved, pushed, toplevel)
            }
            Frame::Greedy { pc, ptr, count, saved, pushed } => {
                if matched {
                    return Ok(succeeded(self, pushed, saved));
                }
                if pushed {
                    self.mark_restore(saved, true);
                }
                self.lastmark = saved;
                let Op::RepeatOne { min, .. } = &self.program.ops[pc] else { return Err(Stop::Internal("a lost repetition")) };
                if count <= *min {
                    return Ok(self.give_up(pushed, saved));
                }
                let ptr = previous_boundary(self.text, ptr);
                self.ptr = ptr;
                Flow::Call(pc + 1, toplevel, Frame::Greedy { pc, ptr, count: count - 1, saved, pushed })
            }
            Frame::Lazy { pc, ptr, count, saved, pushed } => {
                if matched {
                    return Ok(succeeded(self, pushed, saved));
                }
                if pushed {
                    self.mark_restore(saved, true);
                }
                self.lastmark = saved;
                self.ptr = ptr;
                let Op::RepeatOne { unit, max, .. } = &self.program.ops[pc] else { return Err(Stop::Internal("a lost repetition")) };
                let (taken, after) = self.count_units(unit, ptr, 1)?;
                if taken == 0 || (*max != MAX_REPEAT && count + 1 > *max) {
                    return Ok(self.give_up(pushed, saved));
                }
                self.ptr = after;
                Flow::Call(pc + 1, toplevel, Frame::Lazy { pc, ptr: after, count: count + 1, saved, pushed })
            }
            Frame::Repeat { rep } => {
                self.repeat = self.repeats[rep].prev;
                self.repeats.truncate(rep);
                Flow::Return(matched)
            }
            Frame::UntilBelowLeast { rep, count, ptr } | Frame::LazyMore { rep, count, ptr, .. } => {
                if let Frame::LazyMore { last_ptr, .. } = frame {
                    self.repeats[rep].last_ptr = last_ptr;
                }
                if matched {
                    return Ok(Flow::Return(true));
                }
                self.repeats[rep].count = count - 1;
                self.ptr = ptr;
                Flow::Return(false)
            }
            Frame::GreedyMore { rep, count, ptr, saved, last_ptr } => {
                self.repeats[rep].last_ptr = last_ptr;
                if matched {
                    self.mark_discard(saved);
                    return Ok(Flow::Return(true));
                }
                self.mark_restore(saved, false);
                self.lastmark = saved;
                self.repeats[rep].count = count - 1;
                let tail = self.bounds(rep).3;
                self.greedy_tail(tail, rep, ptr, toplevel)
            }
            Frame::GreedyTail { rep, ptr } => {
                self.repeat = Some(rep);
                if !matched {
                    self.ptr = ptr;
                }
                Flow::Return(matched)
            }
            Frame::LazyTail { rep, count, ptr, saved, pushed } => {
                self.repeat = Some(rep);
                if matched {
                    return Ok(succeeded(self, pushed, saved));
                }
                if pushed {
                    self.mark_restore(saved, false);
                }
                self.lastmark = saved;
                self.ptr = ptr;
                let (_, max, body, _) = self.bounds(rep);
                if (count >= max as i64 && max != MAX_REPEAT) || Some(ptr) == self.repeats[rep].last_ptr {
                    return Ok(Flow::Return(false));
                }
                self.repeats[rep].count = count;
                let last_ptr = self.repeats[rep].last_ptr.replace(ptr);
                Flow::Call(body, toplevel, Frame::LazyMore { rep, count, ptr, last_ptr })
            }
            Frame::PossessiveLeast { pc, ptr, rep, count } => {
                if matched {
                    return Ok(self.possessive_least(pc, ptr, rep, count + 1));
                }
                self.ptr = ptr;
                self.repeat = self.repeats[rep].prev;
                self.repeats.truncate(rep);
                Flow::Return(false)
            }
            Frame::PossessiveMore { pc, rep, count, from, saved } => {
                if matched {
                    self.mark_discard(saved);
                    return Ok(self.possessive_more(pc, rep, count + 1, Some(from)));
                }
                self.mark_restore(saved, false);
                self.lastmark = saved;
                self.ptr = from;
                self.possessive_more(pc, rep, u64::MAX, None)
            }
            Frame::Assert { pc, ptr } => if matched { Flow::Next(self.next_of(pc), ptr) } else { Flow::Return(false) },
            Frame::AssertNot { pc, ptr, saved, pushed } => {
                if matched {
                    return Ok(self.give_up(pushed, saved));
                }
                if pushed {
                    self.mark_restore(saved, false);
                }
                self.lastmark = saved;
                Flow::Next(self.next_of(pc), ptr)
            }
            Frame::Atomic { pc, ptr } => {
                if !matched {
                    self.ptr = ptr;
                    return Ok(Flow::Return(false));
                }
                Flow::Next(self.next_of(pc), self.ptr)
            }
        })
    }

    /// Repeat a possessive body until it has its least count. Takes the instruction's index, the
    /// position it started at, its context's index and the passes made. Returns what follows.
    pub(super) fn possessive_least(&mut self, pc: usize, ptr: usize, rep: usize, count: u64) -> Flow {
        let (min, ..) = self.bounds(rep);
        if count < min {
            return Flow::Call(pc + 1, false, Frame::PossessiveLeast { pc, ptr, rep, count });
        }
        self.possessive_more(pc, rep, count, None)
    }

    /// Repeat a possessive body while it matches something new, then go on after it. Takes the
    /// instruction's index, its context's index, the passes made, `u64::MAX` to stop, and where the
    /// last pass started. Returns what follows.
    pub(super) fn possessive_more(&mut self, pc: usize, rep: usize, count: u64, from: Option<usize>) -> Flow {
        let (_, max, _, next) = self.bounds(rep);
        if count != u64::MAX && (count < max || max == MAX_REPEAT) && Some(self.ptr) != from {
            let saved = self.lastmark;
            self.mark_push(saved);
            let from = self.ptr;
            return Flow::Call(pc + 1, false, Frame::PossessiveMore { pc, rep, count, from, saved });
        }
        self.repeat = self.repeats[rep].prev;
        self.repeats.truncate(rep);
        Flow::Next(next, self.ptr)
    }
}
