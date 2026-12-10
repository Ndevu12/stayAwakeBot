//! Reads one record line of the database in the shape `saw db update` writes it, as main reads it
//! back, with every check main makes on a value of the wrong type.

use saw_utils::data_value::Value;

use super::osv::{AffectedVersions, OsvAffected, OsvRange, OsvRecord, UNSTATED_SEVERITY};
use super::raised::Raised;
use super::values::{is_mapping, items, items_unless_false, text_of, text_of_field};

/// Read one stored range. Takes the raw range. Returns it, None when it is not a mapping or names no
/// events, or the TypeError of iterating its events or one of them.
fn range_from_stored(range: &Value) -> Result<Option<OsvRange>, Raised> {
    let Some(events) = range.get("events").filter(|events| is_mapping(range) && events.is_truthy()) else { return Ok(None) };
    let range_type = text_of_field(range.get("type"));
    let events = items(&events)?.iter().map(items).collect::<Result<Vec<_>, _>>()?;
    Ok(Some(OsvRange { range_type, events }))
}

/// Read one stored affected package. Takes the raw entry. Returns it, None when it is not a mapping,
/// has no name, or names no version and no range, or the TypeError main raises on its versions or
/// ranges.
fn affected_from_stored(entry: &Value) -> Result<Option<OsvAffected>, Raised> {
    let Some(name) = entry.get("name").filter(|name| is_mapping(entry) && name.is_truthy()) else { return Ok(None) };
    let versions = AffectedVersions::collected(items_unless_false(entry.get("versions"))?)?;
    let mut ranges = Vec::new();
    for range in items_unless_false(entry.get("ranges"))? {
        ranges.extend(range_from_stored(&range)?);
    }
    if versions.is_empty() && ranges.is_empty() {
        return Ok(None);
    }
    Ok(Some(OsvAffected { ecosystem: text_of_field(entry.get("ecosystem")), name: text_of(&name), versions, ranges }))
}

/// Read one stored record. Takes the parsed line. Returns the record, None when it is not a mapping
/// or names no package that can be matched, or the TypeError main raises on a malformed field.
pub fn record_from_stored(record: &Value) -> Result<Option<OsvRecord>, Raised> {
    if !is_mapping(record) {
        return Ok(None);
    }
    let mut affected = Vec::new();
    for entry in items_unless_false(record.get("affected"))? {
        affected.extend(affected_from_stored(&entry)?);
    }
    if affected.is_empty() {
        return Ok(None);
    }
    let id = text_of_field(record.get("id"));
    let aliases = items_unless_false(record.get("aliases"))?;
    let malicious = record.get("malicious").is_none_or(|malicious| malicious.is_truthy());
    Ok(Some(OsvRecord { id, aliases, malicious, affected, severity: UNSTATED_SEVERITY }))
}
