//! Finds each git command the pass of one scan did not run, or that did not answer, outside every
//! matcher: in the planner's questions, the checkout's records, the history note and the dating.
//! Main drops these lines. The engine records each among the scan's read errors, in plain words
//! with no matcher's name: no matcher asked for it.

use std::collections::BTreeSet;

use saw_git::Pass;

/// How many lines a pass held when a scan began.
pub(super) struct StallMark<'a> {
    pass: Option<&'a Pass>,
    held: usize,
}

impl<'a> StallMark<'a> {
    /// Mark how many lines a pass holds. Takes the pass, None for a scan without one. Returns the
    /// mark.
    pub(super) fn of(pass: Option<&'a Pass>) -> StallMark<'a> {
        StallMark { pass, held: pass.map_or(0, |pass| pass.stalled().len()) }
    }

    /// List the lines the pass gained after the mark, on any thread, that no matcher holds. Takes
    /// the read errors the matchers recorded and the matchers' names. Returns each such line once,
    /// in the order the pass gained them.
    pub(super) fn outside_the_matchers(&self, recorded: &BTreeSet<String>, matchers: &[String]) -> Vec<String> {
        let Some(pass) = self.pass else { return Vec::new() };
        let mut lines: Vec<String> = Vec::new();
        for line in pass.stalled().into_iter().skip(self.held) {
            let held_by_a_matcher = matchers.iter().any(|name| recorded.contains(&format!("{name}: {line}")));
            if !held_by_a_matcher && !lines.contains(&line) {
                lines.push(line);
            }
        }
        lines
    }
}
