//! When the watcher tells the operator something, and what it says: a notification for what
//! matters, repeated until it is dealt with, and one report a day.

use std::collections::BTreeMap;

use saw_platform::watch::record::{time_seconds, MOST_COUNT};
use saw_utils::data_value::Value;

pub const TITLE: &str = "saw";
/// The local hour from which the day's report is sent.
const DAILY_HOUR: u32 = 9;
pub const URGENT_EVERY_SECONDS: f64 = 900.0;
const REMIND_EVERY_SECONDS: f64 = 3600.0;
const INFORM_EVERY_SECONDS: f64 = 3600.0;
const FAILED_PASSES_BEFORE_TELLING: i64 = 10;
/// The most characters a notification's body keeps.
const TEXT_LIMIT: usize = 240;
pub const DAILY: &str = "daily";
const CAME_BACK: &str = "came-back";
const NOT_STOPPED: &str = "not-stopped";
const DEAL_WITH_IT: &str = "Run `saw harden`, then `saw audit` to find what brings it back.";
const NOT_STOPPED_LINE: &str = "Code was running here that could not be stopped. Run `saw harden`.";
const QUIET_DAY: &str = "`saw watch` found nothing running that should not be.";

/// The watcher's record, each field by name.
pub type WatchRecord = BTreeMap<String, Value>;

/// One thing to tell the operator: its body, whether it is urgent, and what it is about.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Alert {
    pub body: String,
    pub urgent: bool,
    pub about: String,
}

/// Read a mapping of the record into its fields by name.
pub fn fields(value: &Value) -> WatchRecord {
    value.as_map().map(|held| held.iter().filter_map(|(name, value)| Some((name.as_text()?.to_string(), value))).collect()).unwrap_or_default()
}

/// Turn fields by name into a mapping.
pub fn mapping(fields: &WatchRecord) -> Value {
    Value::map(fields.iter().map(|(name, value)| (Value::Text(name.clone()), value.clone())).collect())
}

fn nested(record: &WatchRecord, name: &str) -> WatchRecord {
    record.get(name).map(fields).unwrap_or_default()
}

fn seconds(record: &WatchRecord, name: &str) -> Option<f64> {
    record.get(name).and_then(time_seconds)
}

fn count(record: &WatchRecord, name: &str) -> i64 {
    match record.get(name) {
        Some(Value::Integer(count)) => *count,
        _ => 0,
    }
}

fn line_for(kind: &str) -> String {
    if kind == CAME_BACK { format!("Code stopped here before came back and has not been dealt with. {DEAL_WITH_IT}") } else { NOT_STOPPED_LINE.to_string() }
}

fn new_body(kind: &str) -> String {
    if kind == CAME_BACK { format!("Code stopped here before is running again. {DEAL_WITH_IT}") } else { NOT_STOPPED_LINE.to_string() }
}

fn inform_body(kind: &str) -> &'static str {
    match kind {
        "ended" => "Code running on this machine was stopped. Run `saw watch status`.",
        "not-read" => "`saw watch` could not finish a pass. Run `saw watch status`.",
        _ => "`saw watch` could not keep its record of what it stopped, so code that comes back may not be recognised. Run `saw audit`.",
    }
}

/// Count one pass and decide what to tell the operator, most urgent first. Nothing is marked as
/// told until `delivered`.
pub fn decide(mut rec: WatchRecord, kinds: &[&str], now: f64, today: &str, hour: u32, new_epoch: &dyn Fn() -> String) -> (WatchRecord, Vec<Alert>) {
    let told: WatchRecord = nested(&rec, "told").into_iter().filter(|(_, at)| time_seconds(at).is_some_and(|at| at <= now)).collect();
    rec.insert("told".into(), mapping(&told));
    if seconds(&rec, "urgent_at").is_some_and(|at| at > now) {
        rec.remove("urgent_at");
    }
    rec.entry("epoch".into()).or_insert_with(|| Value::Text(new_epoch()));
    rec.entry("watching_since".into()).or_insert(Value::Float(now));
    let mut since = nested(&rec, "since");
    for kind in kinds.iter().filter(|kind| **kind != "quiet") {
        let counted = count(&since, kind);
        since.insert(kind.to_string(), Value::Integer((counted + 1).min(MOST_COUNT)));
    }
    rec.insert("since".into(), mapping(&since));
    let mut pending = nested(&rec, "pending");
    let failed = kinds.contains(&"not-read") || kinds.contains(&"pass-failed");
    let failures = if failed { (count(&rec, "failures") + 1).min(MOST_COUNT) } else { 0 };
    rec.insert("failures".into(), Value::Integer(failures));
    if kinds.contains(&"returned") {
        if count(&rec, "returns_seen") >= MOST_COUNT {
            rec.insert("epoch".into(), Value::Text(new_epoch()));
            rec.insert("returns_seen".into(), Value::Integer(0));
        }
        let returns = count(&rec, "returns_seen") + 1;
        rec.insert("returns_seen".into(), Value::Integer(returns));
        rec.entry("unacknowledged".into()).or_insert(Value::Float(now));
        pending.insert(CAME_BACK.into(), Value::Bool(true));
    }
    if !failed {
        rec.insert("last_good".into(), Value::Float(now));
        if kinds.contains(&"left") {
            if !rec.contains_key("not_stopped") {
                pending.insert(NOT_STOPPED.into(), Value::Bool(true));
            }
            rec.entry("not_stopped".into()).or_insert(Value::Float(now));
        } else {
            rec.remove("not_stopped");
        }
    }
    rec.insert("pending".into(), mapping(&pending));

    let mut alerts = Vec::new();
    if let Some(urgent) = urgent_due(&rec, now) {
        let body = if pending.get(urgent).is_some_and(Value::is_truthy) { new_body(urgent) } else { line_for(urgent) };
        alerts.push(Alert { body, urgent: true, about: urgent.to_string() });
    }
    if hour >= DAILY_HOUR && rec.get("daily_for").and_then(Value::as_text) != Some(today) {
        alerts.push(daily_report(&rec));
    }
    let told = nested(&rec, "told");
    for (kind, due) in [("ended", kinds.contains(&"ended")), ("not-read", failed && failures >= FAILED_PASSES_BEFORE_TELLING), ("not-remembered", kinds.contains(&"not-remembered"))] {
        if due && seconds(&told, kind).is_none_or(|at| now - at >= INFORM_EVERY_SECONDS) {
            alerts.push(Alert { body: inform_body(kind).to_string(), urgent: false, about: kind.to_string() });
        }
    }
    (rec, alerts)
}

/// Choose the matter of this pass's urgent alert: one not yet told first, at once unless told
/// within the urgent interval, else the worst open one due a reminder.
fn urgent_due(rec: &WatchRecord, now: f64) -> Option<&'static str> {
    let told = nested(rec, "told");
    let since_told = |kind: &str| seconds(&told, kind).map_or(f64::INFINITY, |at| now - at);
    let flagged = nested(rec, "pending");
    let pending: Vec<&'static str> = [CAME_BACK, NOT_STOPPED].into_iter().filter(|kind| flagged.get(*kind).is_some_and(Value::is_truthy)).collect();
    if let Some(kind) = pending.iter().find(|kind| since_told(kind) >= URGENT_EVERY_SECONDS) {
        return Some(kind);
    }
    let reopened = rec.get("window_reopened").is_some_and(Value::is_truthy);
    if seconds(rec, "urgent_at").map_or(f64::INFINITY, |at| now - at) < URGENT_EVERY_SECONDS && !reopened {
        return None;
    }
    if let Some(kind) = pending.first() {
        return Some(kind);
    }
    [(CAME_BACK, "unacknowledged"), (NOT_STOPPED, "not_stopped")]
        .into_iter()
        .filter(|(_, field)| rec.contains_key(*field))
        .map(|(kind, _)| kind)
        .find(|kind| since_told(kind) >= REMIND_EVERY_SECONDS)
}

/// Record the alerts the operator was shown.
pub fn delivered(mut rec: WatchRecord, alerts: &[Alert], now: f64, today: &str) -> WatchRecord {
    let mut told = nested(&rec, "told");
    let mut pending = nested(&rec, "pending");
    for alert in alerts {
        if alert.about == DAILY {
            rec.insert("daily_for".into(), Value::Text(today.to_string()));
            rec.insert("since".into(), Value::map(Vec::new()));
            continue;
        }
        told.insert(alert.about.clone(), Value::Float(now));
        if alert.urgent {
            rec.insert("urgent_at".into(), Value::Float(now));
            pending.remove(&alert.about);
            rec.remove("window_reopened");
        }
    }
    rec.insert("told".into(), mapping(&told));
    rec.insert("pending".into(), mapping(&pending));
    rec
}

/// Build the day's report, sent on quiet days too, leading with what to do and adding as many facts
/// as fit.
pub fn daily_report(rec: &WatchRecord) -> Alert {
    let said = what_happened(&nested(rec, "since"));
    let lead = if rec.contains_key("unacknowledged") {
        format!("Daily report: code that came back has not been dealt with. {DEAL_WITH_IT}")
    } else if rec.contains_key("not_stopped") {
        format!("Daily report: {NOT_STOPPED_LINE}")
    } else if !said.is_empty() {
        "Daily report: run `saw watch status`.".to_string()
    } else {
        return Alert { body: format!("Daily report: {QUIET_DAY}"), urgent: false, about: DAILY.into() };
    };
    let mut body = lead;
    for sentence in said {
        if body.chars().count() + 1 + sentence.chars().count() > TEXT_LIMIT {
            break;
        }
        body = format!("{body} {sentence}");
    }
    Alert { body, urgent: rec.contains_key("unacknowledged") || rec.contains_key("not_stopped"), about: DAILY.into() }
}

/// Say what happened since the last report, one sentence per kind of event, worst first.
pub fn what_happened(since: &WatchRecord) -> Vec<String> {
    let times = |n: i64| if n == 1 { "once".to_string() } else { format!("{n} times") };
    let mut said = Vec::new();
    for (kind, sentence) in [("returned", "Code stopped before came back"), ("left", "Code could not be stopped"), ("ended", "Code running here was stopped"), ("unnamed", "Suspicious code ran here")] {
        let happened = count(since, kind);
        if happened != 0 {
            said.push(format!("{sentence} {}.", times(happened)));
        }
    }
    let unchecked = count(since, "not-read") + count(since, "pass-failed");
    if unchecked != 0 {
        said.push(format!("`saw watch` could not finish a pass {}.", times(unchecked)));
    }
    let unkept = count(since, "not-remembered");
    if unkept != 0 {
        said.push(format!("Its record could not be kept {}.", times(unkept)));
    }
    said
}
