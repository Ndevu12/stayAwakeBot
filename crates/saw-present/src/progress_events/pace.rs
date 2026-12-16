//! Counts how long a target should take and how far a run has come, and beats a heartbeat that
//! says it.

use std::io;
use std::sync::Mutex;
use std::sync::mpsc::{self, RecvTimeoutError};
use std::thread;
use std::time::Duration;

use saw_utils::encodings::surrogate_text::SurrogateText;

use super::ProgressEvents;

/// How often the heartbeat says how far a run has come.
pub const HEARTBEAT: Duration = Duration::from_secs(5);
const MINIMUM_BUDGET_SECONDS: u64 = 60;
const BUDGET_TIMES_ESTIMATE: u64 = 3;
const START_SECONDS: f64 = 2.0;
const FILES_PER_WORKER_SECOND: f64 = 250.0;
const MEGABYTES_PER_WORKER_SECOND: f64 = 8.0;
const COMMITS_PER_SECOND: f64 = 400.0;

/// Give how many seconds saw expects a target to take, from its files, its size in bytes, the
/// commits its references reach and the workers that read it.
pub fn estimate_seconds(files: u64, bytes: u64, commits: u64, workers: u64) -> u64 {
    let workers = workers.max(1) as f64;
    let seconds = START_SECONDS + files as f64 / (FILES_PER_WORKER_SECOND * workers)
        + bytes as f64 / 1e6 / (MEGABYTES_PER_WORKER_SECOND * workers)
        + commits as f64 / COMMITS_PER_SECOND;
    seconds.ceil() as u64
}

/// Give how long a target with an estimate may take before saw considers something wrong.
pub fn budget_seconds(estimate: u64) -> u64 {
    MINIMUM_BUDGET_SECONDS.max(BUDGET_TIMES_ESTIMATE.saturating_mul(estimate))
}

#[derive(Debug, Default)]
struct Place {
    target: String,
    phase: String,
    done: Option<u64>,
    total: u64,
}

/// One run's place in its work: the target, the phase, how much of it is done and its total.
#[derive(Debug, Default)]
pub struct Pace {
    place: Mutex<Place>,
}

impl Pace {
    /// Start counting a phase of a target, from the target, the phase, its total, and whether its
    /// progress is counted while it runs.
    pub fn begin(&self, target: &str, phase: &str, total: u64, counted: bool) {
        *self.place.lock().unwrap_or_else(|poisoned| poisoned.into_inner()) =
            Place { target: target.to_string(), phase: phase.to_string(), done: counted.then_some(0), total };
    }

    /// Count an amount more of the current phase as done, never past its total.
    pub fn advance(&self, amount: u64) {
        let mut place = self.place.lock().unwrap_or_else(|poisoned| poisoned.into_inner());
        let total = place.total;
        if let Some(done) = place.done.as_mut() {
            *done = total.min(done.saturating_add(amount));
        }
    }

    /// Say how far the run has come on its progress events, nothing before a phase begins, giving the
    /// error writing it met.
    pub fn beat(&self, events: &ProgressEvents<'_>) -> io::Result<()> {
        let (target, phase, done, total) = {
            let place = self.place.lock().unwrap_or_else(|poisoned| poisoned.into_inner());
            (place.target.clone(), place.phase.clone(), place.done, place.total)
        };
        if phase.is_empty() {
            return Ok(());
        }
        events.progress(&SurrogateText::from(target), &phase, done, total)
    }
}

/// Run work while a heartbeat says the pace on the run's progress events at each interval, giving
/// what the work gives. A run that asked for no events gets no heartbeat.
pub fn with_heartbeat<T>(events: &ProgressEvents<'_>, pace: &Pace, every: Duration, work: impl FnOnce() -> T) -> T {
    if !events.enabled() {
        return work();
    }
    let (stop_beating, stop) = mpsc::channel::<()>();
    thread::scope(|scope| {
        scope.spawn(move || {
            while matches!(stop.recv_timeout(every), Err(RecvTimeoutError::Timeout)) {
                let _ = pace.beat(events);
            }
        });
        let _stops_when_dropped = stop_beating;
        work()
    })
}
