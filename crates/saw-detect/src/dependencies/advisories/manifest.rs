//! Reads the database's manifest as main does: a JSON object, or no usable database.

use std::path::Path;

use saw_platform::files::{Follow, read_regular};
use saw_utils::data_value::Value;
use saw_utils::encodings::surrogate_text::SurrogateText;
use saw_utils::encodings::utf8::decode_error_text;
use saw_utils::json::reading::loads;
use saw_utils::numbers::UnboundedInt;
use saw_utils::read_error::ReadErrorKind;

use super::raised::Raised;
use super::values::is_mapping;

/// The layout of the records this saw reads.
pub const SCHEMA: i64 = 2;
/// The rules a database saved by this saw left out what it does by.
pub const FILTER: i64 = 1;
/// What a database holding records an older saw saved is marked with.
pub const OLDER_FILTER: i64 = 0;

/// Read the manifest. Takes its path. Returns the manifest, None when it is missing, unreadable, not
/// JSON or not an object, or the exception main raises on text that is not UTF-8 or a number too long.
pub fn read_manifest(path: &Path) -> Result<Option<Value>, Raised> {
    let Ok(bytes) = read_regular(path, u64::MAX, Follow::Links, None) else { return Ok(None) };
    let text = match String::from_utf8(bytes) {
        Ok(text) => text,
        Err(error) => {
            let why = decode_error_text(error.as_bytes()).unwrap_or_default();
            return Err(Raised::new("UnicodeDecodeError", why));
        }
    };
    match loads(&text) {
        Ok(manifest) => Ok(Some(manifest).filter(is_mapping)),
        Err(error) if error.exception() == ReadErrorKind::JSONDecodeError => Ok(None),
        Err(error) => Err(Raised::from_json(&error)),
    }
}

/// Tell whether a field equals a whole number as Python's `==` compares. Takes the field and the
/// number. Returns the answer.
fn equals_number(field: Option<Value>, number: i64) -> bool {
    match field {
        Some(Value::Integer(value)) => value == number,
        Some(Value::Float(value)) => value == number as f64,
        Some(Value::Bool(value)) => i64::from(value) == number,
        _ => false,
    }
}

/// Tell whether this saw's record layout wrote the manifest. Takes the manifest. Returns the answer.
pub fn is_schema_compatible(manifest: &Value) -> bool {
    equals_number(manifest.get("schema"), SCHEMA)
}

/// Tell whether a saw that leaves out what this one does saved the database. Takes the manifest.
/// Returns false for a database an older saw saved.
pub fn saved_by_this_saw(manifest: &Value) -> bool {
    equals_number(manifest.get("filter"), FILTER)
}

/// List the manifest's ecosystems with their entries, dropping each entry that is not an object.
/// Takes the manifest. Returns them in the order written, none when `ecosystems` is not an object.
pub fn ecosystems(manifest: &Value) -> Vec<(SurrogateText, Value)> {
    let Some(Value::Map(entries)) = manifest.get("ecosystems") else { return Vec::new() };
    entries.iter().filter(|(_, entry)| is_mapping(entry)).filter_map(|(name, entry)| Some((name.to_surrogate_text()?, entry))).collect()
}

/// Read a count from an ecosystem's entry: a whole number not below zero, else zero. Takes the
/// field. Returns the count.
pub fn count_of(field: Option<Value>) -> UnboundedInt {
    match field {
        Some(Value::Integer(value)) if value >= 0 => UnboundedInt::from_i64(value),
        Some(Value::UnboundedInteger(value)) if !value.is_negative() => (*value).clone(),
        _ => UnboundedInt::default(),
    }
}
