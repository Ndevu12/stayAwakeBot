//! A deadline cuts a time limit to the time left. The worker pool keeps each value its work gives,
//! and gives an item the deadline reached before it began, or ended, its past-deadline value.

use std::sync::atomic::{AtomicUsize, Ordering};
use std::thread;
use std::time::{Duration, Instant};

use saw_platform::deadline::Deadline;
use saw_platform::worker_pool::{Work, run_ordered};

/// The deadline a run of quick and slow items is given: far beyond a quick item's few microseconds.
const SECONDS_TO_THE_DEADLINE: f64 = 2.0;

/// The longest a slow item runs, for a pool that never stops it.
const LONGEST_SLOW_ITEM: Duration = Duration::from_secs(60);

/// One item of a run: a number given back doubled at once, an item that checks the deadline until
/// it passes, or one that sleeps past it without checking.
enum Item {
    Quick(u64),
    Checking,
    Sleeping(Duration),
}

/// What an item came to.
#[derive(Debug, Clone, PartialEq, Eq)]
enum Outcome {
    Done(u64),
    Stopped(Option<String>),
    Late,
}

/// Runs the items, counting each run, under the deadline the pool is given.
struct Items {
    deadline: Deadline,
    runs: AtomicUsize,
}

impl Items {
    fn new(deadline: Deadline) -> Items {
        Items { deadline, runs: AtomicUsize::new(0) }
    }
}

impl Work<Item> for Items {
    type State = ();
    type Value = Outcome;

    fn state(&self) {}

    fn run(&self, _: &mut (), item: &Item) -> Outcome {
        self.runs.fetch_add(1, Ordering::Relaxed);
        match item {
            Item::Quick(number) => Outcome::Done(number * 2),
            Item::Checking => {
                let started = Instant::now();
                while started.elapsed() < LONGEST_SLOW_ITEM {
                    self.deadline.stop_if_passed();
                    thread::sleep(Duration::from_millis(10));
                }
                Outcome::Done(u64::MAX)
            }
            Item::Sleeping(how_long) => {
                thread::sleep(*how_long);
                Outcome::Done(0)
            }
        }
    }

    fn stopped(&self, _: &Item, why: Option<String>) -> Outcome {
        Outcome::Stopped(why)
    }

    fn past_deadline(&self, _: &Item) -> Outcome {
        Outcome::Late
    }
}

#[test]
fn a_finished_item_keeps_its_value_and_a_slow_one_the_deadline_reaches_is_cut_short() {
    for workers in [1, 2] {
        let deadline = Deadline::after_seconds(SECONDS_TO_THE_DEADLINE);
        let work = Items::new(deadline);
        let mut finished = Vec::new();
        let started = Instant::now();
        let values = run_ordered(&[Item::Quick(21), Item::Checking], workers, &work, deadline, |index, value| finished.push((index, value.clone())));
        assert!(started.elapsed() < LONGEST_SLOW_ITEM, "the slow item was never stopped");
        assert_eq!(values, vec![Outcome::Done(42), Outcome::Late], "with {workers} workers");
        assert_eq!(finished, vec![(0, Outcome::Done(42))], "with {workers} workers");
    }
}

#[test]
fn no_item_runs_once_the_deadline_has_passed() {
    let deadline = Deadline::after_seconds(0.001);
    thread::sleep(Duration::from_millis(50));
    for workers in [1, 4] {
        let work = Items::new(deadline);
        let mut finished = 0;
        let values = run_ordered(&[Item::Quick(1), Item::Quick(2), Item::Checking], workers, &work, deadline, |_, _| finished += 1);
        assert_eq!(values, vec![Outcome::Late, Outcome::Late, Outcome::Late]);
        assert_eq!((work.runs.load(Ordering::Relaxed), finished), (0, 0));
    }
}

#[test]
fn an_item_that_ends_after_the_deadline_without_checking_it_keeps_its_value_untold() {
    for workers in [1, 2] {
        let deadline = Deadline::after_seconds(0.2);
        let work = Items::new(deadline);
        let mut finished = 0;
        let values = run_ordered(&[Item::Quick(4), Item::Sleeping(Duration::from_secs(1))], workers, &work, deadline, |_, _| finished += 1);
        assert_eq!((values, finished), (vec![Outcome::Done(8), Outcome::Done(0)], 1), "with {workers} workers");
    }
}

#[test]
fn a_deadline_cuts_a_time_limit_to_the_time_left_and_none_leaves_it() {
    let limit = Duration::from_secs(60);
    assert_eq!(Deadline::none().capped(limit), limit);
    assert!(!Deadline::none().passed());
    assert!(Deadline::after_seconds(5.0).capped(limit) <= Duration::from_secs(5));
    assert_eq!(Deadline::after_seconds(1e300).capped(limit), limit);
    let passed = Deadline::after_seconds(0.001);
    thread::sleep(Duration::from_millis(50));
    assert!(passed.passed());
    assert_eq!(passed.capped(limit), Duration::ZERO);
}
