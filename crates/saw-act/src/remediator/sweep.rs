//! Runs one repository's operation over each item and gives the outcomes in submission order.

use std::panic::{AssertUnwindSafe, catch_unwind};

use super::outcome::{FixOutcome, review};
use super::services::Progress;

/// Run `make_outcome(index, spin)` over each item in submission order: with the per-repository lines
/// on one worker, and with them and the spinners off for more, a failed item graded for review. The
/// work the items share runs on the engine's own workers before this.
pub fn run_fix_sweep<V>(labels: &[String], make_outcome: &dyn Fn(usize, bool) -> FixOutcome<V>, progress: &dyn Progress, workers: usize) -> Vec<FixOutcome<V>> {
    let count = labels.len();
    let mut outcomes = Vec::new();
    for (index, label) in labels.iter().enumerate() {
        if workers <= 1 {
            progress.target(label, index + 1, count);
            progress.line(&format!("  [{}/{count}] {label}", index + 1));
            let outcome = make_outcome(index, progress.enabled());
            progress.line(&format!("      → {}", outcome.summary));
            outcomes.push(outcome);
        } else {
            let outcome = catch_unwind(AssertUnwindSafe(|| make_outcome(index, false)));
            outcomes.push(outcome.unwrap_or_else(|_| review(format!("{label}: error — the worker stopped"), label)));
        }
    }
    outcomes
}
