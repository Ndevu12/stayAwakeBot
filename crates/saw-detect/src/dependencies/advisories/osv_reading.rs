//! Normalises one raw OSV advisory as main does: its tier from structured signals only, its
//! severity from its own label, and the packages it names with versions or ranges.

use saw_utils::data_value::Value;
use saw_utils::encodings::surrogate_text::SurrogateText;

use super::osv::{AffectedVersions, OsvAffected, OsvRange, OsvRecord, UNSTATED_SEVERITY};
use super::raised::Raised;
use super::values::{in_capitals, is_empty_text, is_mapping, is_text, items_unless_false, starts_with, stripped, text_of, text_of_field};

const MALWARE_PREFIX: &str = "MAL-";
const MALWARE_CWE: &str = "CWE-506";
const SEVERITY_LABELS: [&str; 5] = ["low", "moderate", "medium", "high", "critical"];
const EVENT_KINDS: [&str; 3] = ["introduced", "fixed", "last_affected"];

/// Return the mapping a field holds as `field or {}` gives it. Takes the field. Returns the mapping,
/// None for an absent or false field, or the AttributeError of reading a value that is not one.
fn mapping_or_none(field: Option<Value>) -> Result<Option<Value>, Raised> {
    match field {
        Some(value) if value.is_truthy() && !is_mapping(&value) => Err(Raised::no_get(&value)),
        Some(value) if value.is_truthy() => Ok(Some(value)),
        _ => Ok(None),
    }
}

/// Lower text and compare it with an ASCII word, as `str(x).lower() == word` does. Takes the text and
/// the word. Returns the answer.
fn lowers_to(text: &SurrogateText, word: &str) -> bool {
    // Outside ASCII only U+212A lowers into ASCII (k), measured over every code point in Python 3.14,
    // and no word compared here holds a k.
    text.as_str().is_some_and(|text| text.is_ascii() && text.to_ascii_lowercase() == word)
}

/// Tell whether a raw OSV advisory describes malware: a MAL- id or alias, a malware type or
/// CWE-506. Takes the raw advisory. Returns the answer, the AttributeError of a value that is not a
/// mapping, or the TypeError of iterating its aliases.
pub fn is_malicious(record: &Value) -> Result<bool, Raised> {
    if !is_mapping(record) {
        return Err(Raised::no_get(record));
    }
    if starts_with(&text_of_field(record.get("id")), MALWARE_PREFIX) {
        return Ok(true);
    }
    for alias in items_unless_false(record.get("aliases"))? {
        if starts_with(&text_of(&alias), MALWARE_PREFIX) {
            return Ok(true);
        }
    }
    let Some(specific) = record.get("database_specific").filter(is_mapping) else { return Ok(false) };
    if lowers_to(&text_of_field(specific.get("type")), "malware") {
        return Ok(true);
    }
    let names_malware_cwe = matches!(specific.get("cwe_ids"), Some(Value::List(cwes)) if cwes.iter().any(|cwe| is_text(&cwe, MALWARE_CWE)));
    Ok(names_malware_cwe)
}

/// Read an advisory's severity from its `database_specific.severity` label. Takes the raw advisory.
/// Returns the label lowered, medium when it names none of the five, or the AttributeError of an
/// advisory or a `database_specific` that is not a mapping.
pub fn advisory_severity(record: &Value) -> Result<&'static str, Raised> {
    if !is_mapping(record) {
        return Err(Raised::no_get(record));
    }
    let Some(specific) = mapping_or_none(record.get("database_specific"))? else { return Ok(UNSTATED_SEVERITY) };
    let label = text_of_field(specific.get("severity"));
    Ok(SEVERITY_LABELS.into_iter().find(|known| lowers_to(&label, known)).unwrap_or(UNSTATED_SEVERITY))
}

/// Read an entry's ranges, keeping each that names a type and at least one event. Takes the raw
/// affected entry. Returns the ranges, or the TypeError of iterating them.
fn ranges_of(entry: &Value) -> Result<Vec<OsvRange>, Raised> {
    let mut ranges = Vec::new();
    for range in items_unless_false(entry.get("ranges"))? {
        if !is_mapping(&range) {
            continue;
        }
        let range_type = in_capitals(&stripped(&text_of_field(range.get("type"))));
        let mut events = Vec::new();
        for event in items_unless_false(range.get("events"))?.into_iter().filter(is_mapping) {
            for kind in EVENT_KINDS {
                if let Some(version) = event.get(kind) {
                    events.push(vec![Value::Text(kind.to_string()), Value::text(text_of(&version))]);
                }
            }
        }
        if !is_empty_text(&range_type) && !events.is_empty() {
            ranges.push(OsvRange { range_type, events });
        }
    }
    Ok(ranges)
}

/// Normalise one raw OSV advisory. Takes the raw value. Returns the record, None when it carries
/// nothing to match (not a mapping, withdrawn, no id, or no package with versions or ranges), or
/// the exception main raises on a malformed field.
pub fn parse_osv_record(record: &Value) -> Result<Option<OsvRecord>, Raised> {
    if !is_mapping(record) || record.get("withdrawn").is_some_and(|withdrawn| withdrawn.is_truthy()) {
        return Ok(None);
    }
    let id = stripped(&text_of_field(record.get("id")));
    if is_empty_text(&id) {
        return Ok(None);
    }
    let aliases: Vec<Value> = items_unless_false(record.get("aliases"))?.into_iter().filter(|alias| alias.to_surrogate_text().is_some()).collect();
    let mut affected = Vec::new();
    for entry in items_unless_false(record.get("affected"))?.into_iter().filter(is_mapping) {
        let package = mapping_or_none(entry.get("package"))?;
        let field = |key: &str| package.as_ref().and_then(|package| package.get(key));
        let ecosystem = stripped(&text_of_field(field("ecosystem")));
        let name = stripped(&text_of_field(field("name")));
        let texts = items_unless_false(entry.get("versions"))?.into_iter().filter_map(|version| version.to_surrogate_text());
        let versions = AffectedVersions::of_texts(texts);
        let ranges = ranges_of(&entry)?;
        if !is_empty_text(&name) && (!versions.is_empty() || !ranges.is_empty()) {
            affected.push(OsvAffected { ecosystem, name, versions, ranges });
        }
    }
    if affected.is_empty() {
        return Ok(None);
    }
    let malicious = is_malicious(record)?;
    Ok(Some(OsvRecord { id, aliases, malicious, affected, severity: advisory_severity(record)? }))
}

/// Read one raw OSV advisory from JSON text. Takes the text. Returns the record, as
/// `parse_osv_record` does, or the exception the JSON reader raises.
pub fn parse_osv_text(text: &str) -> Result<Option<OsvRecord>, Raised> {
    let value = saw_utils::json::reading::loads(text).map_err(|error| Raised::from_json(&error))?;
    parse_osv_record(&value)
}
