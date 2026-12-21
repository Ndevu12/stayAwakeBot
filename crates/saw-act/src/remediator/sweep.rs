//! Runs one repository's operation over each item and gives the outcomes in submission order.

use std::panic::{AssertUnwindSafe, catch_unwind};

use saw_platform::deadline::Deadline;
use saw_platform::worker_pool::{Moment, Work, run_ordered_told};

use super::outcome::{FixOutcome, fix_tag, review};
use super::targets::board_detail;
use super::services::{Progress, SweepShown};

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

/// The items of a sweep acted on by several workers, each with what it built on its own thread.
pub trait SweepItems: Sync {
    type Verdict: Send;
    /// What one worker builds before its first item.
    type Worker;
    /// Build one worker's parts.
    fn worker(&self) -> Self::Worker;
    /// Act on one item with a worker's parts, live spinners off.
    fn outcome(&self, worker: &mut Self::Worker, index: usize) -> FixOutcome<Self::Verdict>;
}

/// Act on each item on up to `workers` at once, each item's line shown by the sweep when it starts and
/// when it finishes, and give the outcomes in submission order, an item whose worker stopped graded for review.
pub fn run_fix_sweep_on_workers<I: SweepItems>(labels: &[String], items: &I, progress: &dyn Progress, workers: usize) -> Vec<FixOutcome<I::Verdict>> {
    let indexes: Vec<usize> = (0..labels.len()).collect();
    let mut acted = Vec::new();
    progress.swept(labels.len(), &mut |shown| {
        acted = run_ordered_told(&indexes, workers, &OnWorkers(items), Deadline::none(), |moment| show(shown, labels, moment));
    });
    acted.into_iter().zip(labels).map(|(outcome, label)| outcome.unwrap_or_else(|| review(format!("{label}: error — the worker stopped"), label))).collect()
}

/// Show one moment of an item's work on the sweep.
fn show<V>(shown: &dyn SweepShown, labels: &[String], moment: Moment<'_, Option<FixOutcome<V>>>) {
    match moment {
        Moment::Started(index) => shown.started(&labels[index]),
        Moment::Finished(index, Some(outcome)) => shown.finished(&labels[index], fix_tag(outcome), "", &format!("      → {}", board_detail(&labels[index], &outcome.summary))),
        Moment::Finished(index, None) => shown.finished(&labels[index], "[ERROR   ]", "the worker stopped", ""),
    }
}

/// Runs a sweep's items on the worker pool, None for an item whose worker stopped.
struct OnWorkers<'i, I>(&'i I);

impl<I: SweepItems> Work<usize> for OnWorkers<'_, I> {
    type State = I::Worker;
    type Value = Option<FixOutcome<I::Verdict>>;

    fn state(&self) -> I::Worker {
        self.0.worker()
    }

    fn run(&self, worker: &mut I::Worker, index: &usize) -> Option<FixOutcome<I::Verdict>> {
        Some(self.0.outcome(worker, *index))
    }

    fn stopped(&self, _index: &usize, _why: Option<String>) -> Option<FixOutcome<I::Verdict>> {
        None
    }

    fn past_deadline(&self, _index: &usize) -> Option<FixOutcome<I::Verdict>> {
        None
    }
}
