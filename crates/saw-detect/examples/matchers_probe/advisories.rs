//! Answers requests about the advisory database: its health, one raw OSV record and the ages of written times. Every Python
//! string and value is answered in the form Python's `repr` writes it.

use std::path::Path;

use serde_json::{Value as Json, json};

use saw_detect::dependencies::advisories::iso_time::{Now, age_days};
use saw_detect::dependencies::advisories::osv_reading::{advisory_severity, is_malicious, parse_osv_record};
use saw_detect::dependencies::advisories::values::{repr, repr_of_text};
use saw_detect::dependencies::advisories::{CacheStatus, OsvAffected, OsvRecord, Raised, cache_status};
use saw_utils::data_value::Value;
use saw_utils::encodings::surrogate_text::SurrogateText;
use saw_utils::json::reading::loads;

fn raised(error: &Raised) -> Json {
    json!([error.exception, error.text])
}

fn sorted_texts<'a>(texts: impl Iterator<Item = &'a SurrogateText>) -> Vec<String> {
    let mut texts: Vec<&SurrogateText> = texts.collect();
    texts.sort_by_key(|text| text.code_points());
    texts.into_iter().map(repr_of_text).collect()
}

fn affected(entry: &OsvAffected) -> Json {
    let ranges: Vec<Json> = entry
        .ranges
        .iter()
        .map(|range| json!({"type": repr_of_text(&range.range_type), "events": range.events.iter().map(|event| event.iter().map(repr).collect::<Vec<_>>()).collect::<Vec<_>>()}))
        .collect();
    json!({"ecosystem": repr_of_text(&entry.ecosystem), "name": repr_of_text(&entry.name), "versions": sorted_texts(entry.versions.texts()),
           "other_versions": entry.versions.holds_other_values(), "ranges": ranges})
}

fn record(found: &OsvRecord) -> Json {
    json!({"id": repr_of_text(&found.id), "aliases": found.aliases.iter().map(repr).collect::<Vec<_>>(), "malicious": found.malicious,
           "severity": found.severity, "affected": found.affected.iter().map(affected).collect::<Vec<_>>()})
}

fn now_of(request: &Json) -> Now {
    Now {
        utc_microseconds: i128::from(request["now"][0].as_i64().unwrap_or_default()),
        local_offset_seconds: request["now"][1].as_i64().unwrap_or_default(),
    }
}

/// Report a folder's health. Takes the request. Returns the report or what was raised.
pub fn status_answer(request: &Json) -> Json {
    let folder = Path::new(request["folder"].as_str().unwrap_or_default());
    match cache_status(folder, &now_of(request)) {
        Err(error) => json!({"raised": raised(&error)}),
        Ok(CacheStatus::Absent { cache_dir }) => json!({"present": false, "cache_dir": cache_dir.display().to_string()}),
        Ok(CacheStatus::Present(found)) => json!({
            "present": true, "cache_dir": found.cache_dir.display().to_string(), "schema": repr(&found.schema),
            "schema_compatible": found.schema_compatible, "saved_by_this_saw": found.saved_by_this_saw,
            "snapshot": repr(&found.snapshot), "generated_at": repr(&found.generated_at), "age_days": found.age_days,
            "ecosystems": found.ecosystems.iter().map(|(name, counts)| json!([repr_of_text(name), {"count": counts.count.decimal_text(),
                "malicious": counts.malicious.decimal_text(), "vulnerabilities": counts.vulnerabilities.decimal_text()}])).collect::<Vec<_>>(),
            "total_malicious": found.total_malicious.decimal_text(), "total_vulnerabilities": found.total_vulnerabilities.decimal_text(),
            "integrity_ok": found.integrity_ok, "mismatches": found.mismatches.iter().map(repr_of_text).collect::<Vec<_>>(),
        }),
    }
}

fn parsed(text: &Json) -> Result<Value, Json> {
    loads(text.as_str().unwrap_or_default()).map_err(|error| json!([format!("{:?}", error.exception()), error.to_string()]))
}

/// Read one raw OSV record. Takes the request. Returns the record, its tier and its severity, each
/// with what was raised.
pub fn osv_answer(request: &Json) -> Json {
    let value = match parsed(&request["text"]) {
        Ok(value) => value,
        Err(failure) => return json!({"raised": failure}),
    };
    let answer = |outcome: Result<Json, Raised>| outcome.map_or_else(|error| json!({"raised": raised(&error)}), |found| json!({"value": found}));
    json!({
        "record": answer(parse_osv_record(&value).map(|found| found.as_ref().map_or(Json::Null, record))),
        "malicious": answer(is_malicious(&value).map(Json::Bool)),
        "severity": answer(advisory_severity(&value).map(|severity| json!(severity))),
    })
}

/// Count the ages of written times. Takes the request. Returns each age, null when unreadable.
pub fn ages_answer(request: &Json) -> Json {
    let now = now_of(request);
    let values = request["values"].as_array().cloned().unwrap_or_default();
    Json::Array(values.iter().map(|text| parsed(text).map_or(Json::Null, |value| json!(age_days(&value, &now)))).collect())
}
