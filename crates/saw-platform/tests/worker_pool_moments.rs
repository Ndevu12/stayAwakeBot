//! The worker pool tells, on the calling thread, when each item's work begins and when it finishes in
//! time: each once, the beginning first, and nothing for an item the deadline reached first.

use std::thread;

use saw_platform::deadline::Deadline;
use saw_platform::worker_pool::{Moment, Work, run_inline_told, run_ordered_told};

/// Doubles each number.
struct Doubling;

impl Work<u64> for Doubling {
    type State = ();
    type Value = u64;

    fn state(&self) {}

    fn run(&self, _: &mut (), item: &u64) -> u64 {
        item * 2
    }

    fn stopped(&self, _: &u64, _: Option<String>) -> u64 {
        0
    }

    fn past_deadline(&self, _: &u64) -> u64 {
        u64::MAX
    }
}

fn items() -> Vec<u64> {
    (0..24).collect()
}

/// Record a moment as its item's place and whether it finished.
fn seen(moment: &Moment<'_, u64>) -> (usize, bool) {
    match moment {
        Moment::Started(index) => (*index, false),
        Moment::Finished(index, _) => (*index, true),
    }
}

#[test]
fn each_item_is_told_begun_then_finished_once_on_the_calling_thread() {
    let caller = thread::current().id();
    for workers in [1, 2, 8] {
        let mut told = Vec::new();
        let values = run_ordered_told(&items(), workers, &Doubling, Deadline::none(), |moment| {
            assert_eq!(thread::current().id(), caller);
            told.push(seen(&moment));
        });
        assert_eq!(values, items().iter().map(|item| item * 2).collect::<Vec<_>>());
        assert_eq!(told.len(), items().len() * 2);
        for index in 0..items().len() {
            let begun = told.iter().position(|moment| *moment == (index, false)).expect("told it began");
            let finished = told.iter().position(|moment| *moment == (index, true)).expect("told it finished");
            assert!(begun < finished, "item {index} at {workers} workers");
        }
    }
}

#[test]
fn an_item_the_deadline_reached_first_is_never_told() {
    let passed = Deadline::after_seconds(0.0);
    let mut told = Vec::new();
    let values = run_inline_told(&items(), &Doubling, passed, |moment| told.push(seen(&moment)));
    assert!(told.is_empty());
    assert!(values.iter().all(|value| *value == u64::MAX));
    let values = run_ordered_told(&items(), 4, &Doubling, passed, |moment| told.push(seen(&moment)));
    assert!(told.is_empty());
    assert!(values.iter().all(|value| *value == u64::MAX));
}
