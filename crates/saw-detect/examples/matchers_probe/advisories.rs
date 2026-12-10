//! Answers requests about the advisory database: the index a folder loads to, its health, one raw
//! OSV record, the ages of written times and the store over a list of signatures. Every Python
//! string and value is answered in the form Python's `repr` writes it.

use std::path::Path;

use serde_json::{Value as Json, json};

use saw_detect::dependencies::advisories::iso_time::{Now, age_days};
use saw_detect::dependencies::advisories::osv_reading::{advisory_severity, is_malicious, parse_osv_record};
use saw_detect::dependencies::advisories::store::AdvisoryStore;
use saw_detect::dependencies::advisories::values::{from_code_points, repr, repr_of_text};
use saw_detect::dependencies::advisories::{
    AdvisoryCorpus, CacheStatus, OsvAffected, OsvRecord, Raised, RecordsVerification, WhyUnverified, cache_status, load_corpus,
};
use saw_detect::signatures::Signature;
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

fn corpus(index: &AdvisoryCorpus) -> Json {
    let key = |package: &saw_detect::dependencies::advisories::PackageKey| (package.ecosystem.code_points(), package.name.code_points());
    let mut whole: Vec<_> = index.whole_packages().collect();
    whole.sort_by_key(|(package, _)| key(package));
    let mut bounded: Vec<_> = index.bounded_packages().collect();
    bounded.sort_by_key(|(package, _)| key(package));
    json!({
        "whole": whole.iter().map(|(package, records)| json!([repr_of_text(&package.ecosystem), repr_of_text(&package.name), records.iter().map(|found| record(found)).collect::<Vec<_>>()])).collect::<Vec<_>>(),
        "bounded": bounded.iter().map(|(package, advisories)| json!([repr_of_text(&package.ecosystem), repr_of_text(&package.name),
            advisories.iter().map(|advisory| json!([affected(&advisory.affected), record(&advisory.record)])).collect::<Vec<_>>()])).collect::<Vec<_>>(),
        "is_empty": index.is_empty(),
    })
}

fn ascii_lowered(text: &SurrogateText) -> SurrogateText {
    from_code_points(text.code_points().into_iter().map(|point| if (0x41..=0x5a).contains(&point) { point + 0x20 } else { point }).collect())
}

/// Load the index a folder holds. Takes the request. Returns the warnings, the index and what was raised.
pub fn corpus_answer(request: &Json) -> Json {
    let folder = Path::new(request["folder"].as_str().unwrap_or_default());
    let identity = |text: &SurrogateText| text.clone();
    let key: &dyn Fn(&SurrogateText) -> SurrogateText = if request["ecosystem_key"] == "ascii-lower" { &ascii_lowered } else { &identity };
    let reading = load_corpus(folder, key);
    let (found, failure) = match &reading.corpus {
        Ok(Some(index)) => (corpus(index), Json::Null),
        Ok(None) => (Json::Null, Json::Null),
        Err(error) => (Json::Null, raised(error)),
    };
    json!({"warnings": reading.warnings, "corpus": found, "raised": failure, "verification": verification(&reading.verification)})
}

fn verification(verification: &RecordsVerification) -> Json {
    match verification {
        RecordsVerification::NoIndexBuilt => json!("no-index-built"),
        RecordsVerification::EveryFileVerified => json!("every-file-verified"),
        RecordsVerification::NotEveryFileVerified(files) => files
            .iter()
            .map(|file| {
                let why = match file.why {
                    WhyUnverified::DiffersFromItsDigest => "differs-from-its-digest",
                    WhyUnverified::CouldNotBeRead => "could-not-be-read",
                    WhyUnverified::LoadedWithoutADigest => "loaded-without-a-digest",
                };
                json!([repr_of_text(&file.ecosystem), why])
            })
            .collect(),
    }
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

/// Build the store over a list of signatures. Takes the request. Returns what it answers and how
/// many times it loaded the index.
pub fn store_answer(request: &Json) -> Json {
    let signatures = match parsed(&request["signatures"]) {
        Ok(Value::List(items)) => items.iter().map(Signature::new).collect::<Vec<_>>(),
        _ => return json!({"raised": ["probe", "signatures are not a list"]}),
    };
    let loads = std::rc::Rc::new(std::cell::Cell::new(0));
    let counted = std::rc::Rc::clone(&loads);
    let empty_corpus = request["corpus_is_empty"].as_bool() == Some(true);
    let loader = Box::new(move || {
        counted.set(counted.get() + 1);
        Ok(Some(if empty_corpus { AdvisoryCorpus::default() } else { stand_in_corpus() }))
    });
    let reporter = Box::new(|| Ok(CacheStatus::Absent { cache_dir: Path::new("/opt/x").to_path_buf() }));
    let mut store = match AdvisoryStore::new(&signatures, loader, reporter) {
        Ok(store) => store,
        Err(error) => return json!({"raised": raised(&error)}),
    };
    let id = |signature: Option<&Signature>| signature.map(Signature::id);
    let coordinates: Vec<Json> = request["coordinates"]
        .as_array()
        .cloned()
        .unwrap_or_default()
        .iter()
        .map(|coordinate| {
            let text = parsed(coordinate).ok().and_then(|value| value.to_surrogate_text()).unwrap_or(SurrogateText::Text(String::new()));
            json!(id(store.seeded(&text)))
        })
        .collect();
    let empty = store.is_empty().map_err(|error| raised(&error));
    json!({"seeded": coordinates, "corpus_signature": id(store.corpus_signature()), "vulnerability_signature": id(store.vulnerability_signature()),
           "is_empty": empty.ok(), "reports_status": store.advisory_cache_status().is_some(), "loads": loads.get()})
}

fn stand_in_corpus() -> AdvisoryCorpus {
    let text = r#"{"id": "MAL-1", "affected": [{"package": {"ecosystem": "npm", "name": "x"}, "versions": ["1"]}]}"#;
    let value = loads(text).unwrap_or(Value::Null);
    let found = saw_detect::dependencies::advisories::osv_reading::parse_osv_record(&value).ok().flatten();
    AdvisoryCorpus::from_records(found, &|text: &SurrogateText| text.clone()).unwrap_or_default()
}
