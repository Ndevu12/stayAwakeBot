//! Reads the document a command printed and names its verdict: a scan's, or an audit's rotation
//! verdict.

use serde_json::Value;

pub(super) const NOT_VERIFIED: &str = "not verified";

const AUDIT_VERDICTS: [&str; 4] = ["safe", "safe-once-confirmed", "unsafe", "incomplete"];

/// What a command printed: its document, none when it printed none, or a document saw cannot carry.
pub(super) enum Printed {
    Document(Option<Value>),
    Unrepresentable,
}

impl Printed {
    /// Read a printed document: an object that names its schema version.
    pub(super) fn read(printed: &[u8]) -> Printed {
        match serde_json::from_slice::<Value>(printed.trim_ascii()) {
            Ok(Value::Object(document)) if document.contains_key("schema_version") => Printed::Document(Some(Value::Object(document))),
            Ok(_) => Printed::Document(None),
            Err(error) if uncarried(&error) => Printed::Unrepresentable,
            Err(_) => Printed::Document(None),
        }
    }

    /// Read the scan document inside a printed `saw govern prepare` answer.
    pub(super) fn read_scan_in(printed: &[u8]) -> Printed {
        match serde_json::from_slice::<Value>(printed.trim_ascii()) {
            Ok(Value::Object(mut answer)) => match answer.remove("scan") {
                Some(Value::Object(scan)) => Printed::Document(Some(Value::Object(scan))),
                _ => Printed::Document(None),
            },
            Ok(_) => Printed::Document(None),
            Err(error) if uncarried(&error) => Printed::Unrepresentable,
            Err(_) => Printed::Document(None),
        }
    }
}

/// Tell a document with half of a surrogate pair, which JSON allows and saw's replies cannot carry.
fn uncarried(error: &serde_json::Error) -> bool {
    let said = error.to_string();
    said.contains("surrogate") || said.contains("end of hex escape")
}

fn flag(document: &Value, name: &str) -> bool {
    document.get(name).is_some_and(truthy)
}

fn truthy(value: &Value) -> bool {
    match value {
        Value::Null => false,
        Value::Bool(set) => *set,
        Value::Number(number) => number.as_f64().is_some_and(|number| number != 0.0),
        Value::String(text) => !text.is_empty(),
        Value::Array(items) => !items.is_empty(),
        Value::Object(fields) => !fields.is_empty(),
    }
}

/// Name a scan document's verdict: not verified for a missing one or one with a target not read.
pub(super) fn scan_verdict(document: Option<&Value>) -> String {
    let verdict = match document.filter(|document| document.get("schema_version").is_some()) {
        None => NOT_VERIFIED,
        Some(document) if flag(document, "any_error") => NOT_VERIFIED,
        Some(document) if flag(document, "any_infected") => "infected",
        Some(document) if flag(document, "any_suspicious") => "suspicious",
        Some(document) if flag(document, "any_residue") => "residue",
        Some(_) => "clean",
    };
    verdict.into()
}

/// Name an audit document's rotation verdict: not verified for a missing one or one with none.
pub(super) fn audit_verdict(document: Option<&Value>) -> String {
    let named = document.and_then(|document| document.get("rotation")).and_then(|rotation| rotation.get("verdict")).and_then(Value::as_str);
    named.filter(|verdict| AUDIT_VERDICTS.contains(verdict)).unwrap_or(NOT_VERIFIED).into()
}
