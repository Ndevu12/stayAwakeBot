//! Holds the moment a run must stop by: work checks it at fixed points, and a check that finds it
//! passed ends the work by unwinding to the boundary that runs it.

use std::any::Any;
use std::panic::{AssertUnwindSafe, catch_unwind, resume_unwind};
use std::time::{Duration, Instant};

/// The moment a run must stop by, none for a run with no deadline.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Deadline {
    moment: Option<Instant>,
}

/// The payload work a passed deadline ends unwinds with.
#[derive(Debug)]
pub struct DeadlineReached;

impl Deadline {
    /// Return no deadline.
    pub fn none() -> Deadline {
        Deadline::default()
    }

    /// Give the deadline a number of seconds from now, no deadline for seconds past what the clock holds.
    pub fn after_seconds(seconds: f64) -> Deadline {
        let moment = Duration::try_from_secs_f64(seconds).ok().and_then(|wait| Instant::now().checked_add(wait));
        Deadline { moment }
    }

    /// Tell whether the deadline has passed, never for no deadline.
    pub fn passed(&self) -> bool {
        self.moment.is_some_and(|moment| Instant::now() >= moment)
    }

    /// Cut a time limit to the time left before the deadline.
    pub fn capped(&self, limit: Duration) -> Duration {
        self.moment.map_or(limit, |moment| limit.min(moment.saturating_duration_since(Instant::now())))
    }

    /// End the work this is called in when the deadline has passed, unwinding with `DeadlineReached`.
    pub fn stop_if_passed(&self) {
        if self.passed() {
            resume_unwind(Box::new(DeadlineReached));
        }
    }
}

/// Tell whether what a panic carried is `DeadlineReached`.
pub fn reached(carried: &(dyn Any + Send)) -> bool {
    carried.is::<DeadlineReached>()
}

/// Run work, giving its value, or None when a passed deadline ended it. Any other panic goes on
/// unwinding.
pub fn finished_before_deadline<R>(work: impl FnOnce() -> R) -> Option<R> {
    match catch_unwind(AssertUnwindSafe(work)) {
        Ok(value) => Some(value),
        Err(carried) if reached(&*carried) => None,
        Err(carried) => resume_unwind(carried),
    }
}
