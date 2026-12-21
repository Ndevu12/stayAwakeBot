//! Reads the document a command printed and names its verdict: a scan's, or an audit's rotation
//! verdict.

use saw_utils::json::document::Document;

pub(super) const NOT_VERIFIED: &str = "not verified";

const AUDIT_VERDICTS: [&str; 4] = ["safe", "safe-once-confirmed", "unsafe", "incomplete"];

/// What a command printed: its document, none when it printed none, or a document saw cannot carry.
pub(super) enum Printed {
    Document(Option<Document>),
    Unrepresentable,
}

impl Printed {
    /// Read a printed document: an object that names its schema version.
    pub(super) fn read(printed: &[u8]) -> Printed {
        match serde_json::from_slice::<Document>(printed.trim_ascii()) {
            Ok(document) if matches!(document, Document::Object(_)) && field(&document, "schema_version").is_some() => Printed::Document(Some(document)),
            Ok(_) => Printed::Document(None),
            Err(error) if uncarried(&error) => Printed::Unrepresentable,
            Err(_) => Printed::Document(None),
        }
    }

    /// Read the scan document inside a printed `saw govern prepare` answer.
    pub(super) fn read_scan_in(printed: &[u8]) -> Printed {
        match serde_json::from_slice::<Document>(printed.trim_ascii()) {
            Ok(answer) => match field(&answer, "scan") {
                Some(scan @ Document::Object(_)) => Printed::Document(Some(scan.clone())),
                _ => Printed::Document(None),
            },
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

/// Read an object's field by name, the last one written when a name repeats.
pub(super) fn field<'d>(document: &'d Document, name: &str) -> Option<&'d Document> {
    match document {
        Document::Object(fields) => fields.0.iter().rev().find(|(key, _)| key == name).map(|(_, value)| value),
        _ => None,
    }
}

/// Tell whether a value is set: false for null, false, zero and an empty text, list or object.
pub(super) fn truthy(value: &Document) -> bool {
    match value {
        Document::Null => false,
        Document::Bool(set) => *set,
        Document::Number(number) => number.as_f64().is_some_and(|number| number != 0.0),
        Document::String(text) => !text.is_empty(),
        Document::Array(items) => !items.is_empty(),
        Document::Object(fields) => !fields.0.is_empty(),
    }
}

/// Tell whether an object's field is set.
pub(super) fn flag(document: &Document, name: &str) -> bool {
    field(document, name).is_some_and(truthy)
}

/// Name a scan document's verdict: not verified for a missing one or one with a target not read.
pub(super) fn scan_verdict(document: Option<&Document>) -> String {
    let verdict = match document.filter(|document| field(document, "schema_version").is_some()) {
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
pub(super) fn audit_verdict(document: Option<&Document>) -> String {
    let named = document.and_then(|document| field(document, "rotation")).and_then(|rotation| field(rotation, "verdict"));
    match named {
        Some(Document::String(verdict)) if AUDIT_VERDICTS.contains(&verdict.as_str()) => verdict.clone(),
        _ => NOT_VERIFIED.into(),
    }
}
