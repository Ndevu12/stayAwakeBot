//! Tells the operator after each pass: reads the watcher's record, applies `saw harden`'s
//! acknowledgement, decides, sends what fits, and keeps the record.

use std::path::PathBuf;

use saw_domains::host::watch_alerts::{decide, delivered, fields, mapping, Alert, WatchRecord, TITLE, URGENT_EVERY_SECONDS};
use saw_domains::host::watch_on_this_machine::settled;
use saw_platform::programs::notifications::Notifier;
use saw_platform::watch::acknowledgement::load_acknowledgement;
use saw_platform::watch::record::{load, time_seconds, well_formed, write_state};
use saw_utils::data_value::Value;
use saw_utils::local_time::{iso_text, Now};

use super::pass::PassEvent;

/// How long a quiet pass may go without the record being written again.
const SAVE_QUIET_EVERY_SECONDS: f64 = 300.0;
const MOST_SENT_PER_PASS: usize = 2;
const FIRST_BACKOFF_SECONDS: i64 = 60;
const LONGEST_BACKOFF_SECONDS: i64 = 3600;

/// The record could not be written, and the teller holds it until it can be.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RecordNotKept;

/// Tells the operator after each pass, holding the record in memory while it cannot be written.
pub struct Teller<'a> {
    pub notifier: &'a dyn Notifier,
    pub record_path: PathBuf,
    pub acknowledgement_path: PathBuf,
    pub clock: &'a dyn Fn() -> Now,
    pub new_epoch: &'a dyn Fn() -> String,
    pub held: Option<WatchRecord>,
}

impl Teller<'_> {
    /// Tell the operator what one pass found, and keep the record.
    pub fn tell(&mut self, events: &[PassEvent]) -> Result<(), RecordNotKept> {
        let moment = (self.clock)();
        let now = moment.utc_microseconds as f64 / 1e6;
        let local = iso_text(&moment);
        let today = &local[..10];
        let hour: u32 = local[11..13].parse().unwrap_or(0);
        let read = match &self.held {
            Some(held) => mapping(held),
            None => load(&self.record_path),
        };
        let record = fields(&settled(&read, load_acknowledgement(&self.acknowledgement_path).as_ref()));
        let kinds: Vec<&str> = events.iter().map(|event| event.name()).collect();
        let (mut updated, alerts) = decide(fields(&well_formed(Some(&mapping(&record)))), &kinds, now, today, hour, self.new_epoch);
        let (shown, failed) = send_some(self.notifier, &mut updated, &alerts, now);
        let mut updated = delivered(updated, &shown, now, today);
        if failed {
            updated.entry("undelivered".into()).or_insert(Value::Float(now));
        } else if !shown.is_empty() {
            updated.remove("undelivered");
        }
        let recently = record.get("saved").and_then(time_seconds).is_some_and(|saved| (0.0..SAVE_QUIET_EVERY_SECONDS).contains(&(now - saved)));
        let counting = failures(&record) != failures(&updated);
        if kinds == ["quiet"] && alerts.is_empty() && recently && self.held.is_none() && !counting {
            return Ok(());
        }
        updated.insert("saved".into(), Value::Float(now));
        if write_state(&self.record_path, &mapping(&updated)) {
            self.held = None;
            return Ok(());
        }
        self.held = Some(updated);
        Err(RecordNotKept)
    }
}

fn failures(record: &WatchRecord) -> Value {
    record.get("failures").cloned().unwrap_or(Value::Integer(0))
}

fn backoff(record: &WatchRecord) -> i64 {
    match record.get("backoff") {
        Some(Value::Integer(count)) => *count,
        _ => 0,
    }
}

/// Send the first alerts that fit in a pass, pausing sending after a failure. Gives the alerts shown
/// and whether any could not be.
fn send_some(notifier: &dyn Notifier, record: &mut WatchRecord, alerts: &[Alert], now: f64) -> (Vec<Alert>, bool) {
    if alerts.is_empty() {
        return (Vec::new(), false);
    }
    if paused(record, now, alerts.iter().any(|alert| alert.urgent)) {
        return (Vec::new(), true);
    }
    let mut shown = Vec::new();
    for alert in alerts.iter().take(MOST_SENT_PER_PASS) {
        if !notifier.send(TITLE, &alert.body, alert.urgent).delivered() {
            let pause = (2 * backoff(record)).max(FIRST_BACKOFF_SECONDS).min(LONGEST_BACKOFF_SECONDS);
            record.insert("backoff".into(), Value::Integer(pause));
            record.insert("backoff_until".into(), Value::Float(now + pause as f64));
            return (shown, true);
        }
        shown.push(alert.clone());
    }
    record.remove("backoff");
    record.remove("backoff_until");
    (shown, false)
}

/// Tell whether sending is paused after a failure. An urgent alert waits at most the urgent interval,
/// and a pause too long or dated in the future is ignored.
fn paused(record: &WatchRecord, now: f64, urgent: bool) -> bool {
    let pause = backoff(record) as f64;
    let until = record.get("backoff_until").and_then(time_seconds).unwrap_or(now);
    if !(until - now > 0.0 && until - now <= LONGEST_BACKOFF_SECONDS as f64) {
        return false;
    }
    let failed_at = until - pause;
    let longest = if urgent { pause.min(URGENT_EVERY_SECONDS) } else { pause };
    (0.0..longest).contains(&(now - failed_at))
}
