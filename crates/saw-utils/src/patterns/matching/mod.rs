//! Matches a program against text with the backtracking Python's `_sre` performs, frame for frame,
//! each attempt held to a step budget.

mod frames;
mod search;
mod step;
mod text;

use super::program::Program;
use frames::Frame;

pub(crate) use search::run;
pub(crate) use text::generalized_utf8;

/// Why matching stopped without an answer.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum Stop {
    Exhausted(u64),
    Internal(&'static str),
}

/// How an attempt is anchored, as Python's `search`, `match` and `fullmatch` anchor it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Anchoring {
    Search,
    Match,
    FullMatch,
}

/// A match: its span in bytes and the span of each numbered group that took part.
pub(crate) type Span = (usize, usize, Vec<Option<(usize, usize)>>);

/// One repetition in progress.
struct RepeatContext {
    pub count: i64,
    pub op: usize,
    pub prev: Option<usize>,
    pub last_ptr: Option<usize>,
}

/// The state of one search.
struct Machine<'p, 't> {
    pub program: &'p Program,
    pub text: &'t [u8],
    pub start: usize,
    pub ptr: usize,
    pub marks: Vec<Option<usize>>,
    pub lastmark: isize,
    pub saved: Vec<Option<usize>>,
    pub repeats: Vec<RepeatContext>,
    pub repeat: Option<usize>,
    frames: Vec<(Frame, bool)>,
    pub steps: u64,
    pub budget: u64,
    pub match_all: bool,
    pub must_advance: bool,
}

/// What the machine does after one instruction or one returning frame.
enum Flow {
    Next(usize, usize),
    Call(usize, bool, Frame),
    Return(bool),
}

impl Machine<'_, '_> {
    /// Count one step. Returns why the budget ran out, if it did.
    pub(super) fn tick(&mut self) -> Result<(), Stop> {
        self.steps += 1;
        if self.steps > self.budget {
            return Err(Stop::Exhausted(self.steps));
        }
        Ok(())
    }

    /// Set a group mark as `_sre`'s MARK does. Takes the mark's index and the position.
    pub(super) fn set_mark(&mut self, index: usize, at: usize) {
        let wanted = index as isize;
        if wanted > self.lastmark {
            for cleared in (self.lastmark + 1) as usize..index {
                self.marks[cleared] = None;
            }
            self.lastmark = wanted;
        }
        self.marks[index] = Some(at);
    }

    /// Save the marks up to a last mark. Takes the last mark.
    pub(super) fn mark_push(&mut self, lastmark: isize) {
        if lastmark >= 0 {
            let count = lastmark as usize + 1;
            self.saved.extend_from_slice(&self.marks[..count]);
        }
    }

    /// Restore the marks saved last, and drop them when asked. Takes the last mark they were saved
    /// with and whether to keep them saved.
    pub(super) fn mark_restore(&mut self, lastmark: isize, keep: bool) {
        if lastmark >= 0 {
            let count = lastmark as usize + 1;
            let from = self.saved.len() - count;
            self.marks[..count].copy_from_slice(&self.saved[from..]);
            if !keep {
                self.saved.truncate(from);
            }
        }
    }

    /// Drop the marks saved last. Takes the last mark they were saved with.
    pub(super) fn mark_discard(&mut self, lastmark: isize) {
        if lastmark >= 0 {
            self.saved.truncate(self.saved.len() - (lastmark as usize + 1));
        }
    }

    /// Run the program from an instruction until it answers. Takes the instruction. Returns whether
    /// it matched, or why it stopped.
    pub(super) fn run(&mut self, entry: usize) -> Result<bool, Stop> {
        let (mut pc, mut ptr, mut toplevel) = (entry, self.ptr, true);
        loop {
            self.tick()?;
            let mut flow = self.step(pc, ptr, toplevel)?;
            loop {
                match flow {
                    Flow::Next(next_pc, next_ptr) => {
                        (pc, ptr) = (next_pc, next_ptr);
                        break;
                    }
                    Flow::Call(child, child_toplevel, frame) => {
                        self.frames.push((frame, toplevel));
                        (pc, ptr, toplevel) = (child, self.ptr, child_toplevel);
                        break;
                    }
                    Flow::Return(matched) => {
                        let Some((frame, parent_toplevel)) = self.frames.pop() else { return Ok(matched) };
                        toplevel = parent_toplevel;
                        self.tick()?;
                        flow = self.resume(frame, matched, toplevel)?;
                    }
                }
            }
        }
    }

    pub(super) fn groups(&self) -> Result<Vec<Option<(usize, usize)>>, Stop> {
        let mut groups = Vec::new();
        for group in 0..self.program.groups {
            let at = group * 2;
            let span = match (self.marks[at], self.marks[at + 1]) {
                (Some(start), Some(end)) if (at + 1) as isize <= self.lastmark => Some((start, end)),
                _ => None,
            };
            if span.is_some_and(|(start, end)| start > end) {
                return Err(Stop::Internal("a group's span runs backwards"));
            }
            groups.push(span);
        }
        Ok(groups)
    }
}
