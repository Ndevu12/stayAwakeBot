//! Tells a scan's progress with the events `--progress jsonl` writes: each target once it begins, a
//! sole target's work, and the counts its heartbeat says.

use std::path::Path;

use saw_engine::scan::{ScanProgress, TargetScan, TargetWork};
use saw_platform::files::path_text;
use saw_present::progress_events::{Pace, ProgressEvents, StepAt, TargetPlan, budget_seconds, estimate_seconds};
use saw_utils::encodings::surrogate_text::SurrogateText;

/// The phase a sole target's files are read in.
const FILES: &str = "files";
/// The phase the targets of a scan of several are read in.
const TARGETS: &str = "targets";

/// Writes the events of a scan and keeps its pace.
pub struct EventLines<'r, 'e> {
    events: &'r ProgressEvents<'e>,
    pace: &'r Pace,
    count: usize,
}

impl<'r, 'e> EventLines<'r, 'e> {
    /// Make the teller for the run's events and its pace.
    pub fn new(events: &'r ProgressEvents<'e>, pace: &'r Pace) -> EventLines<'r, 'e> {
        EventLines { events, pace, count: 0 }
    }
}

impl ScanProgress for EventLines<'_, '_> {
    fn shows_work(&self) -> bool {
        true
    }

    fn sole_target_started(&mut self, root: &Path) {
        let _ = self.events.target(&path_text(root), StepAt { index: Some(1), of: Some(1) });
    }

    fn sole_target_work(&mut self, shown: &str, work: &TargetWork) {
        let estimate = estimate_seconds(work.files, work.bytes, work.commits, work.workers);
        let plan = TargetPlan {
            files: work.files,
            bytes: work.bytes,
            commits: work.commits,
            workers: work.workers,
            estimate_seconds: estimate,
            budget_seconds: budget_seconds(estimate),
        };
        let _ = self.events.plan(&SurrogateText::from(shown), plan);
        self.pace.begin(shown, FILES, work.files, work.workers > 1);
    }

    fn targets_started(&mut self, count: usize) {
        self.count = count;
        self.pace.begin("", TARGETS, count as u64, true);
    }

    fn target_started(&mut self, index: usize, shown: &str) {
        let _ = self.events.target(&SurrogateText::from(shown), StepAt { index: Some(index as u64 + 1), of: Some(self.count as u64) });
    }

    fn target_finished(&mut self, _index: usize, _scan: &TargetScan) {
        self.pace.advance(1);
    }
}
