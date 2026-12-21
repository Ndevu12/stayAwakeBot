//! Runs one repository's operation over each item and gives the outcomes in submission order.

use std::panic::{AssertUnwindSafe, catch_unwind};
use std::sync::Mutex;
use std::sync::atomic::{AtomicUsize, Ordering};

use super::outcome::{FixOutcome, review};
use super::services::Progress;

/// Run `make_outcome(index, spin)` over each item, inline with the per-repository lines on one worker
/// and on `workers` threads with spinners off for more, a failed worker graded for review.
pub fn run_fix_sweep<V: Send>(
    labels: &[String],
    make_outcome: &(dyn Fn(usize, bool) -> FixOutcome<V> + Sync),
    progress: &dyn Progress,
    workers: usize,
) -> Vec<FixOutcome<V>> {
    let count = labels.len();
    if workers <= 1 {
        return run_in_order(labels, make_outcome, progress);
    }
    let next = AtomicUsize::new(0);
    let done: Mutex<Vec<Option<FixOutcome<V>>>> = Mutex::new((0..count).map(|_| None).collect());
    std::thread::scope(|scope| {
        for _ in 0..workers.min(count) {
            scope.spawn(|| {
                loop {
                    let index = next.fetch_add(1, Ordering::SeqCst);
                    if index >= count {
                        break;
                    }
                    let outcome = catch_unwind(AssertUnwindSafe(|| make_outcome(index, false)))
                        .unwrap_or_else(|_| review(format!("{}: error — the worker stopped", labels[index]), &labels[index]));
                    if let Ok(mut slots) = done.lock() {
                        slots[index] = Some(outcome);
                    }
                }
            });
        }
    });
    let slots = done.into_inner().unwrap_or_default();
    slots
        .into_iter()
        .enumerate()
        .map(|(index, outcome)| outcome.unwrap_or_else(|| review(format!("{}: error — the worker stopped", labels[index]), &labels[index])))
        .collect()
}

/// Run `make_outcome(index, spin)` over each item in order on this thread, with the per-repository lines.
pub fn run_in_order<V>(labels: &[String], make_outcome: &dyn Fn(usize, bool) -> FixOutcome<V>, progress: &dyn Progress) -> Vec<FixOutcome<V>> {
    let count = labels.len();
    let mut outcomes = Vec::new();
    for (index, label) in labels.iter().enumerate() {
        progress.target(label, index + 1, count);
        progress.line(&format!("  [{}/{count}] {label}", index + 1));
        let outcome = make_outcome(index, progress.enabled());
        progress.line(&format!("      → {}", outcome.summary));
        outcomes.push(outcome);
    }
    outcomes
}
