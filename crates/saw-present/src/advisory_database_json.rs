//! Writes `saw db status --json`: the advisory database's health report as one JSON object, its
//! fields named as main's health report names them, then the verdict and the command to run.

use saw_model::advisory_cache::{CacheHealth, CacheReading, CacheVerdict};
use saw_utils::data_value::Value;
use saw_utils::json::writing::{Style, to_string};
use saw_utils::numbers::UnboundedInt;

/// The command that puts a database right.
const UPDATE: &str = "saw db update";

fn number(number: &UnboundedInt) -> Value {
    Value::integer(number.clone())
}

/// Name a verdict in the JSON's words. Takes it. Returns the word.
pub fn verdict_word(verdict: CacheVerdict) -> &'static str {
    match verdict {
        CacheVerdict::Absent => "absent",
        CacheVerdict::Fresh => "fresh",
        CacheVerdict::OlderFormat => "older-format",
        CacheVerdict::SavedByOlderSaw => "older-saw",
        CacheVerdict::IntegrityFailed => "integrity-failed",
        CacheVerdict::SnapshotDiffers => "snapshot-differs",
        CacheVerdict::AgeUnknown => "age-unknown",
        CacheVerdict::Stale => "stale",
    }
}

fn health_fields(health: &CacheHealth) -> Vec<(&'static str, Value)> {
    let ecosystems = health
        .ecosystems
        .iter()
        .map(|tally| {
            let counts = Value::map(vec![
                (Value::plain_text("count"), number(&tally.count)),
                (Value::plain_text("malicious"), number(&tally.malicious)),
                (Value::plain_text("vulnerabilities"), number(&tally.vulnerabilities)),
            ]);
            (Value::plain_text(&tally.ecosystem), counts)
        })
        .collect();
    vec![
        ("present", Value::Bool(true)),
        ("cache_dir", Value::plain_text(&health.folder)),
        ("schema", health.schema.value.clone()),
        ("schema_compatible", Value::Bool(health.schema_compatible)),
        ("saved_by_this_saw", Value::Bool(health.saved_by_this_saw)),
        ("snapshot", health.snapshot.value.clone()),
        ("generated_at", health.generated_at.value.clone()),
        ("age_days", health.age_days.map_or(Value::Null, Value::Integer)),
        ("ecosystems", Value::map(ecosystems)),
        ("total_malicious", number(&health.total_malicious)),
        ("total_vulnerabilities", number(&health.total_vulnerabilities)),
        ("integrity_ok", Value::Bool(health.integrity_ok)),
        ("mismatches", Value::list(health.mismatches.iter().map(|name| Value::plain_text(name)).collect())),
    ]
}

/// Write the health report as `saw db status --json` prints it. Takes what reading the database
/// found, the verdict, and whether `saw db update` puts it right. Returns the text, ending in a
/// line end.
pub fn health_json(reading: &CacheReading, verdict: CacheVerdict, update_needed: bool) -> Result<String, String> {
    let mut fields = match reading {
        CacheReading::Absent { folder } => vec![("present", Value::Bool(false)), ("cache_dir", Value::plain_text(folder))],
        CacheReading::Present(health) => health_fields(health),
    };
    fields.push(("verdict", Value::plain_text(verdict_word(verdict))));
    fields.push(("run", if update_needed { Value::plain_text(UPDATE) } else { Value::Null }));
    let document = Value::map(fields.into_iter().map(|(key, value)| (Value::plain_text(key), value)).collect());
    Ok(to_string(&document, Style::INDENTED).map_err(|error| error.to_string())? + "\n")
}
