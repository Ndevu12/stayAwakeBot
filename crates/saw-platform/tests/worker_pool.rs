//! The worker pool gives every value in the list's order at any worker count, finishes each item once
//! on the calling thread, and gives a panicking item or worker the stopped value with the panic's text.

use std::collections::{BTreeSet, HashSet};
use std::sync::Mutex;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::thread::{self, ThreadId};

use saw_platform::deadline::Deadline;
use saw_platform::worker_pool::{Work, run_inline, run_ordered};

/// Doubles each number on worker threads, panicking for the numbers it is told to.
struct Doubling {
    panics_on: BTreeSet<u64>,
    state_panics: bool,
    states_built: AtomicUsize,
    threads: Mutex<HashSet<ThreadId>>,
}

impl Doubling {
    fn new(panics_on: &[u64], state_panics: bool) -> Doubling {
        Doubling { panics_on: panics_on.iter().copied().collect(), state_panics, states_built: AtomicUsize::new(0), threads: Mutex::default() }
    }
}

impl Work<u64> for Doubling {
    type State = usize;
    type Value = Result<u64, Option<String>>;

    fn state(&self) -> usize {
        assert!(!self.state_panics, "no state for this worker");
        self.states_built.fetch_add(1, Ordering::Relaxed)
    }

    fn run(&self, _: &mut usize, item: &u64) -> Result<u64, Option<String>> {
        self.threads.lock().expect("the thread list").insert(thread::current().id());
        assert!(!self.panics_on.contains(item), "item {item} stops");
        Ok(item * 2)
    }

    fn stopped(&self, _: &u64, why: Option<String>) -> Result<u64, Option<String>> {
        Err(why)
    }

    fn past_deadline(&self, _: &u64) -> Result<u64, Option<String>> {
        Err(None)
    }
}

fn items() -> Vec<u64> {
    (0..40).collect()
}

#[test]
fn every_value_comes_back_in_the_list_order_at_any_worker_count() {
    for workers in [0, 1, 2, 4, 64] {
        let work = Doubling::new(&[], false);
        let mut finished = Vec::new();
        let values = run_ordered(&items(), workers, &work, Deadline::none(), |index, _| finished.push(index));
        assert_eq!(values, items().iter().map(|item| Ok(item * 2)).collect::<Vec<_>>());
        finished.sort_unstable();
        assert_eq!(finished, (0..40).collect::<Vec<usize>>());
        assert!(work.states_built.load(Ordering::Relaxed) <= workers.max(1));
    }
}

#[test]
fn one_worker_runs_on_the_calling_thread_and_several_do_not() {
    let work = Doubling::new(&[], false);
    run_ordered(&items(), 1, &work, Deadline::none(), |_, _| {});
    assert_eq!(*work.threads.lock().expect("the thread list"), HashSet::from([thread::current().id()]));
    let (work, caller) = (Doubling::new(&[], false), thread::current().id());
    run_ordered(&items(), 4, &work, Deadline::none(), |_, _| assert_eq!(thread::current().id(), caller));
    assert!(!work.threads.lock().expect("the thread list").contains(&caller));
}

#[test]
fn an_item_whose_work_panics_is_given_the_stopped_value_and_the_rest_run() {
    for workers in [1, 4] {
        let values = run_ordered(&items(), workers, &Doubling::new(&[3, 17], false), Deadline::none(), |_, _| {});
        assert_eq!(values[3], Err(Some("item 3 stops".to_string())));
        assert_eq!(values[17], Err(Some("item 17 stops".to_string())));
        assert_eq!(values.iter().filter(|value| value.is_ok()).count(), 38);
    }
}

#[test]
fn a_worker_whose_state_panics_gives_every_item_it_takes_the_stopped_value() {
    for workers in [1, 4] {
        let values = run_inline(&items()[..workers], &Doubling::new(&[], true), Deadline::none(), |_, _| {});
        assert!(values.iter().all(|value| *value == Err(Some("no state for this worker".to_string()))));
        let values = run_ordered(&items(), workers, &Doubling::new(&[], true), Deadline::none(), |_, _| {});
        assert_eq!(values.len(), 40);
        assert!(values.iter().all(|value| *value == Err(Some("no state for this worker".to_string()))));
    }
}

/// Work that recurses deeper than a thread's default stack holds.
struct DeepRecursion;

impl Work<usize> for DeepRecursion {
    type State = ();
    type Value = usize;

    fn state(&self) {}

    fn run(&self, _: &mut (), depth: &usize) -> usize {
        descend(*depth)
    }

    fn stopped(&self, _: &usize, _: Option<String>) -> usize {
        0
    }

    fn past_deadline(&self, _: &usize) -> usize {
        0
    }
}

/// Recurse to a depth, each call holding a kilobyte on the stack, and give the depth reached.
fn descend(depth: usize) -> usize {
    let frame = std::hint::black_box([0u8; 1024]);
    if depth == 0 { usize::from(frame[0]) } else { descend(depth - 1) + 1 }
}

#[test]
fn a_worker_thread_holds_as_deep_a_stack_as_the_main_thread() {
    assert_eq!(run_ordered(&[3000, 3000], 2, &DeepRecursion, Deadline::none(), |_, _| {}), vec![3000, 3000]);
}
