//! Loads the signature database and groups it by the matcher each signature names.

use std::collections::BTreeSet;
use std::path::Path;
use std::sync::LazyLock;

use saw_platform::files::{self, Follow};

use saw_utils::encodings::utf8::decode_error_text;

use saw_utils::data_value::Value;
use saw_utils::text_forms::quoted_text;
use saw_utils::yaml;
use crate::matchers::MATCHER_NAMES;

use super::{Signature, SignatureError, Signatures};

const PACKAGED: &str = saw_data::SIGNATURES;
const REQUIRED: [&str; 6] = ["id", "category", "severity", "matcher", "description", "confidence"];
const CONFIDENCE_LEVELS: [&str; 4] = ["confirmed", "heuristic", "residue", "informational"];
const CLAIMS: [&str; 1] = ["weakness"];
const REMEDIATION_VERBS: [&str; 7] =
    ["manual", "recover", "remove-file", "remove-foreign-vscode", "strip-gitignore-markers", "remove-git-exec-payload", "report"];

/// Load the signature database. Takes the path of a database file, or None for the packaged one.
/// Returns the signatures grouped by matcher, or why the database is malformed.
pub fn load_signatures(path: Option<&Path>) -> Result<Signatures, SignatureError> {
    match path {
        Some(path) => signatures_from_file_bytes(&signature_file_bytes(path)?, path),
        None => signatures_from_text(PACKAGED, "packaged default"),
    }
}

/// Read the bytes of a signature database file, or why they cannot be read.
pub fn signature_file_bytes(path: &Path) -> Result<Vec<u8>, SignatureError> {
    files::read_regular(path, u64::MAX, Follow::Links, None).map_err(|error| SignatureError(format!("{}: {error}", path.display())))
}

/// Load the signatures, grouped by matcher, from the bytes of a database file at a path, or why
/// the database is malformed.
pub fn signatures_from_file_bytes(bytes: &[u8], path: &Path) -> Result<Signatures, SignatureError> {
    let text = String::from_utf8(bytes.to_vec()).map_err(|error| SignatureError(decode_error_text(error.as_bytes()).unwrap_or_default()))?;
    signatures_from_text(&text.replace("\r\n", "\n").replace('\r', "\n"), &path.display().to_string())
}

/// Read a signature database from its text. Takes the text and the name of where it came from.
/// Returns the signatures grouped by matcher, or why the database is malformed.
pub fn signatures_from_text(text: &str, source: &str) -> Result<Signatures, SignatureError> {
    let document = yaml::load(text).map_err(|error| SignatureError(error.to_string()))?;
    if document.is_truthy() && document.as_map().is_none() {
        return Err(SignatureError(format!("'{}' object has no attribute 'get'", type_name(&document))));
    }
    let entries = match document.get("signatures") {
        Some(Value::List(entries)) if !entries.is_empty() => entries,
        _ => return Err(SignatureError(format!("No signatures found in {source}"))),
    };
    let mut groups: Vec<(String, Vec<Signature>)> = Vec::new();
    let mut seen = BTreeSet::new();
    let mut seen_numbers = BTreeSet::new();
    for entry in entries.iter() {
        let signature = Signature::new(entry.clone());
        let missing: Vec<String> = REQUIRED.iter().filter(|field| signature.get(field).is_none()).map(|field| quoted_text(field)).collect();
        if !missing.is_empty() {
            let named = signature.get("id").map_or_else(|| entry.repr_text(), Value::display_text);
            return Err(SignatureError(format!("Signature missing [{}]: {named}", missing.join(", "))));
        }
        let stated_id = signature.get("id").cloned().unwrap_or(Value::Null);
        if matches!(stated_id, Value::List(_) | Value::Map(_) | Value::Set(_)) {
            let kind = type_name(&stated_id);
            return Err(SignatureError(format!("cannot use '{kind}' as a set element (unhashable type: '{kind}')")));
        }
        let id = signature.id();
        let same_number_seen = number_key(&stated_id).is_some_and(|key| !seen_numbers.insert(key));
        if !seen.insert(id.clone()) || same_number_seen {
            return Err(SignatureError(format!("Duplicate signature id: {id}")));
        }
        let matcher = signature.matcher();
        if !MATCHER_NAMES.contains(&matcher.as_str()) {
            return Err(SignatureError(format!("Unknown matcher '{matcher}' in signature {id}")));
        }
        if let Some(remediation) = signature.get("remediation").filter(|value| **value != Value::Null) {
            let verb = remediation.display_text();
            if !REMEDIATION_VERBS.contains(&verb.as_str()) {
                return Err(SignatureError(format!(
                    "Signature {id}: unknown remediation '{verb}' (use one of {})",
                    tuple_text(&REMEDIATION_VERBS)
                )));
            }
        }
        let confidence = signature.written("confidence");
        if !CONFIDENCE_LEVELS.contains(&confidence.as_str()) {
            return Err(SignatureError(format!(
                "Signature {id}: invalid confidence '{confidence}' (use one of {})",
                tuple_text(&CONFIDENCE_LEVELS)
            )));
        }
        if signature.get("claim").is_some() {
            let claim = signature.written("claim");
            if !CLAIMS.contains(&claim.as_str()) {
                return Err(SignatureError(format!("Signature {id}: invalid claim '{claim}' (use one of {})", tuple_text(&CLAIMS))));
            }
        }
        if let Some(carrier) = signature.get("carrier").filter(|carrier| **carrier != Value::Bool(true)) {
            return Err(SignatureError(format!("Signature {id}: invalid carrier '{}' (use true)", carrier.display_text())));
        }
        match groups.iter_mut().find(|(name, _)| *name == matcher) {
            Some((_, group)) => group.push(signature),
            None => groups.push((matcher, vec![signature])),
        }
    }
    Ok(Signatures { groups })
}

/// Name the Python type of a value. Takes it. Returns the name.
fn type_name(value: &Value) -> &'static str {
    match value {
        Value::Null => "NoneType",
        Value::Bool(_) => "bool",
        Value::Integer(_) | Value::UnboundedInteger(_) => "int",
        Value::Float(_) => "float",
        Value::Text(_) | Value::TextWithSurrogates(_) => "str",
        Value::Bytes(_) => "bytes",
        Value::Date(_) => "datetime.date",
        Value::DateTime(_) => "datetime.datetime",
        Value::Time(_) => "datetime.time",
        Value::List(_) => "list",
        Value::Map(_) => "dict",
        Value::Set(_) => "set",
        Value::Pair(_) => "tuple",
        Value::Uid(_) => "UID",
    }
}

/// Write names as Python writes a tuple of strings. Takes the names. Returns the text.
fn tuple_text(names: &[&str]) -> String {
    format!("({})", names.iter().map(|name| quoted_text(name)).collect::<Vec<_>>().join(", "))
}

static RUNS_ON_THIS_MACHINE: LazyLock<Result<BTreeSet<String>, SignatureError>> = LazyLock::new(|| {
    load_signatures(None).map(|signatures| {
        signatures
            .every_signature()
            .into_iter()
            .filter(|signature| signature.get("runs_on_this_machine") == Some(&Value::Bool(true)))
            .map(Signature::id)
            .collect()
    })
});

/// Name the packaged signatures whose confirmed finding is code that runs on this machine when its
/// folder is opened, installed or built. Returns their ids, or why the packaged database is malformed.
pub fn runs_on_this_machine() -> Result<&'static BTreeSet<String>, SignatureError> {
    RUNS_ON_THIS_MACHINE.as_ref().map_err(Clone::clone)
}

/// Read the number an id holds: 1, 1.0 and true all hold 1. Takes the id. Returns the number, or
/// None for an id that is not a number.
fn number_key(id: &Value) -> Option<i64> {
    match id {
        Value::Bool(on) => Some(i64::from(*on)),
        Value::Integer(number) => Some(*number),
        Value::Float(number) if number.is_finite() && number.fract() == 0.0 && number.abs() < 9.0e18 => Some(*number as i64),
        _ => None,
    }
}
