//! Runs one repository's operation over each item and gives the outcomes in submission order.

use std::panic::{AssertUnwindSafe, catch_unwind};

use super::outcome::{FixOutcome, fix_tag, review};
use super::targets::board_detail;
use super::services::Progress;

/// Run `make_outcome(index, spin)` over each item in submission order, the per-repository lines shown
/// on one worker and each finished item's line shown by the sweep for more, a failed item graded for review.
pub fn run_fix_sweep<V>(labels: &[String], make_outcome: &dyn Fn(usize, bool) -> FixOutcome<V>, progress: &dyn Progress, workers: usize) -> Vec<FixOutcome<V>> {
    let count = labels.len();
    let mut outcomes = Vec::new();
    if workers <= 1 {
        for (index, label) in labels.iter().enumerate() {
            progress.target(label, index + 1, count);
            progress.line(&format!("  [{}/{count}] {label}", index + 1));
            let outcome = make_outcome(index, progress.enabled());
            progress.line(&format!("      → {}", outcome.summary));
            outcomes.push(outcome);
        }
        return outcomes;
    }
    progress.swept(count, &mut |shown| {
        for (index, label) in labels.iter().enumerate() {
            shown.started(label);
            let outcome = match catch_unwind(AssertUnwindSafe(|| make_outcome(index, false))) {
                Ok(outcome) => {
                    shown.finished(label, fix_tag(&outcome), "", &format!("      → {}", board_detail(label, &outcome.summary)));
                    outcome
                }
                Err(_) => {
                    shown.finished(label, "[ERROR   ]", "the worker stopped", "");
                    review(format!("{label}: error — the worker stopped"), label)
                }
            };
            outcomes.push(outcome);
        }
    });
    outcomes
}
