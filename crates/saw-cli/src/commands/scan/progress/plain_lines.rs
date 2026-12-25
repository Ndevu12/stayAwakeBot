//! Tells a scan's progress with a plain line on the error stream once each of several targets
//! finishes.

use std::io::{self, Write};

use saw_engine::scan::{ScanProgress, TargetScan};
use saw_present::scan_output::target_line::{finished_target_line, stopped_target_line};

/// Writes the line of each finished target, keeping the first error writing met.
pub struct PlainLines<'w> {
    err: &'w mut dyn Write,
    total: usize,
    done: usize,
    unwritten: Option<io::Error>,
}

impl<'w> PlainLines<'w> {
    /// Make the lines for an error stream.
    pub fn new(err: &'w mut dyn Write) -> PlainLines<'w> {
        PlainLines { err, total: 0, done: 0, unwritten: None }
    }

    /// Give the first error writing a line met, None for none.
    pub fn unwritten(self) -> Option<io::Error> {
        self.unwritten
    }
}

impl ScanProgress for PlainLines<'_> {
    fn targets_started(&mut self, count: usize) {
        self.total = count;
    }

    fn target_finished(&mut self, _index: usize, scan: &TargetScan) {
        self.done += 1;
        if self.unwritten.is_none() {
            self.unwritten = writeln!(self.err, "{}", target_line(self.done, self.total, scan)).err();
        }
    }
}

/// Write the line for a finished target, from its place and its scan.
fn target_line(done: usize, total: usize, scan: &TargetScan) -> String {
    match &scan.stopped {
        Some(why) => stopped_target_line(done, total, &scan.result.target.as_replaced_str(), why),
        None => finished_target_line(done, total, &scan.result),
    }
}
