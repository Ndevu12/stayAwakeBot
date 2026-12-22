//! Reads what `saw watch` left on this machine for the self-check: its scheduled item, its record
//! and `saw harden`'s acknowledgement, settled and judged as main's audit judges them.

use std::path::{Path, PathBuf};

use saw_platform::env::Environment;
use saw_platform::programs::Runner;
use saw_platform::sandbox::stores::Stores;
use saw_platform::services::Manager;
use saw_platform::watch::acknowledgement::{acknowledgement_path, load_acknowledgement, Counted};
use saw_platform::watch::record::{read_record, record_path, same_time, shared_folder, time_seconds, RecordRead};
use saw_platform::watch::schedule::{is_running, placed_since, supported, verdict, was_placed};
use saw_utils::data_value::Value;

use super::outcome::CheckStopped;
use super::watching::{OpenMatter, ScheduleState, WatchSources};

pub const STALE_AFTER_SECONDS: f64 = 600.0;
const CAME_BACK: &str = "came-back";
const NOT_STOPPED: &str = "not-stopped";

/// The watcher's files on this machine, the service manager that holds it, and the clock.
pub struct WatchOnThisMachine<'a> {
    pub install_record: PathBuf,
    pub schedule_item: PathBuf,
    pub own_program: Vec<String>,
    pub manager: Option<Manager>,
    pub runner: &'a dyn Runner,
    pub watch_record: PathBuf,
    pub acknowledgement: PathBuf,
    pub clock: &'a dyn Fn() -> f64,
}

impl<'a> WatchOnThisMachine<'a> {
    /// Find the watcher's files and service manager on this machine. Takes the environment, the
    /// command saw runs as, the runner that asks the service manager and the clock, in seconds.
    /// Returns the sources.
    pub fn new(env: &Environment, own_program: Vec<String>, runner: &'a dyn Runner, clock: &'a dyn Fn() -> f64) -> WatchOnThisMachine<'a> {
        let stores = Stores::new(env);
        let shared = shared_folder(env);
        WatchOnThisMachine {
            install_record: stores.watch_install(),
            schedule_item: stores.watch_schedule(),
            own_program,
            manager: Manager::find(),
            runner,
            watch_record: record_path(&shared),
            acknowledgement: acknowledgement_path(&shared),
            clock,
        }
    }
}

impl WatchSources for WatchOnThisMachine<'_> {
    fn supported(&self) -> Result<bool, CheckStopped> {
        Ok(supported())
    }

    fn placed(&self) -> Result<bool, CheckStopped> {
        Ok(was_placed(&self.install_record))
    }

    fn verdict(&self) -> Result<ScheduleState, CheckStopped> {
        Ok(verdict(&self.schedule_item, &self.install_record, &self.own_program))
    }

    fn running(&self) -> Result<bool, CheckStopped> {
        Ok(is_running(self.manager.as_ref(), self.runner))
    }

    fn open_matters(&self, held: bool) -> Result<Vec<OpenMatter>, CheckStopped> {
        let open = open_in_record(&self.watch_record, &self.acknowledgement, (self.clock)(), held, placed_since(&self.install_record));
        if open == [OpenMatter::RecordUnread] {
            return Err(CheckStopped { kind: "watch-record".into(), message: RECORD_UNREAD.into() });
        }
        Ok(open)
    }
}

/// Say the watcher's record could not be read.
pub const RECORD_UNREAD: &str = "What `saw watch` has recorded could not be read, so what it found is not known.";

/// Give the matters a watcher's record leaves open, only the unread record when it cannot be read.
pub fn open_in_record(record: &Path, acknowledgement: &Path, now: f64, placed: bool, placed_since: Option<f64>) -> Vec<OpenMatter> {
    match read_record(record) {
        RecordRead::Unreadable => vec![OpenMatter::RecordUnread],
        RecordRead::Kept(kept) => still_open(&settled(&kept, load_acknowledgement(acknowledgement).as_ref()), now, placed, placed_since),
    }
}

/// Apply `saw harden`'s acknowledgement to the watcher's record. Takes the record and the
/// acknowledgement, if any. Returns the record with code that came back marked dealt with when the
/// acknowledgement names this record and its exact count of returns, and code that could not be
/// stopped marked dealt with when it names the same streak.
pub fn settled(record: &Value, acknowledgement: Option<&Counted>) -> Value {
    let mut entries: Vec<(Value, Value)> = record.as_map().map(|held| held.iter().collect()).unwrap_or_default();
    let Some(acknowledgement) = acknowledgement else { return Value::map(entries) };
    if record.get("epoch").as_ref().and_then(Value::as_text) != Some(acknowledgement.epoch.as_str()) {
        return Value::map(entries);
    }
    let mut dealt_with = Vec::new();
    let returns_seen = match record.get("returns_seen") {
        Some(Value::Integer(count)) => count,
        _ => 0,
    };
    if record.get("unacknowledged").is_some() && returns_seen == acknowledgement.returns {
        entries.retain(|(name, _)| name.as_text() != Some("unacknowledged"));
        dealt_with.push(CAME_BACK);
    }
    let same_streak = |since: &Value| acknowledgement.not_stopped.as_ref().is_some_and(|acknowledged| same_time(since, acknowledged));
    if record.get("not_stopped").as_ref().is_some_and(same_streak) {
        entries.retain(|(name, _)| name.as_text() != Some("not_stopped"));
        dealt_with.push(NOT_STOPPED);
    }
    if !dealt_with.is_empty() {
        let pending: Vec<(Value, Value)> = record
            .get("pending")
            .and_then(|pending| pending.as_map().map(|held| held.iter().collect::<Vec<_>>()))
            .unwrap_or_default()
            .into_iter()
            .filter(|(kind, _)| !kind.as_text().is_some_and(|kind| dealt_with.contains(&kind)))
            .collect();
        put(&mut entries, "pending", Value::map(pending));
        put(&mut entries, "window_reopened", Value::Bool(true));
    }
    Value::map(entries)
}

/// Set a field of a mapping's entries the way a Python dict sets one: in place when it is there,
/// else at the end. Takes the entries, the field and its value.
fn put(entries: &mut Vec<(Value, Value)>, field: &str, value: Value) {
    match entries.iter_mut().find(|(name, _)| name.as_text() == Some(field)) {
        Some(entry) => entry.1 = value,
        None => entries.push((Value::Text(field.to_string()), value)),
    }
}

/// Decide what the user still has to know. Takes the settled record, the time now, whether the
/// watcher is placed and when. Returns the open matters, most urgent first.
pub fn still_open(record: &Value, now: f64, placed: bool, placed_since: Option<f64>) -> Vec<OpenMatter> {
    let mut open = Vec::new();
    if record.get("unacknowledged").is_some() {
        open.push(OpenMatter::CameBack);
    }
    if record.get("not_stopped").is_some() {
        open.push(OpenMatter::NotStopped);
    }
    if placed && stale(record, now, placed_since) {
        open.push(OpenMatter::NotChecking);
    }
    if placed && record.get("undelivered").is_some() {
        open.push(OpenMatter::NotShown);
    }
    open
}

/// Tell whether the watcher has stopped completing passes. Takes the record, the time now and when
/// the watcher was placed, if known. Returns true for a last pass too old or dated in the future,
/// and with no pass, for a placement too old, dated in the future or not known.
pub fn stale(record: &Value, now: f64, placed_since: Option<f64>) -> bool {
    let recent = |moment: f64| (0.0..=STALE_AFTER_SECONDS).contains(&(now - moment));
    match record.get("last_good").as_ref().and_then(time_seconds) {
        Some(last_good) => !recent(last_good),
        None => !placed_since.is_some_and(recent),
    }
}
