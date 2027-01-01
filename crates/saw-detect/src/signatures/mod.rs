//! The signature database, grouped by the matcher each signature names.

use std::fmt;

use saw_model::finding::Severity;

use saw_utils::data_value::Value;

use saw_utils::patterns::PatternError;

mod loading;

pub use loading::{load_signatures, runs_on_this_machine, signature_file_bytes, signatures_from_file_bytes, signatures_from_text};

/// Why the signature database could not be loaded.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SignatureError(pub String);

impl fmt::Display for SignatureError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(&self.0)
    }
}

impl std::error::Error for SignatureError {}

/// One signature: every field its entry in the database holds.
#[derive(Debug, Clone, PartialEq)]
pub struct Signature {
    fields: Value,
    entries: Vec<(Value, Value)>,
}

impl Signature {
    /// Hold a signature's entry. Takes the entry. Returns the signature.
    pub fn new(fields: Value) -> Signature {
        let entries = fields.as_map().map(|entries| entries.iter().collect()).unwrap_or_default();
        Signature { fields, entries }
    }

    /// Return the value a field holds. Takes the field name. Returns the value, or None when the
    /// signature has no such field.
    pub fn get(&self, field: &str) -> Option<&Value> {
        self.entries.iter().find(|(name, _)| name.as_text() == Some(field)).map(|(_, value)| value)
    }

    /// Return the text a field holds. Takes the field name. Returns the text, or None when the field
    /// is missing or not text.
    pub fn text(&self, field: &str) -> Option<&str> {
        self.get(field).and_then(Value::as_text)
    }

    /// Return the non-empty text a field holds. Takes the field name. Returns the text, or None.
    pub fn non_empty_text(&self, field: &str) -> Option<&str> {
        self.text(field).filter(|text| !text.is_empty())
    }

    /// Tell whether the signature is for saw's own harmless test marker.
    pub fn is_a_test(&self) -> bool {
        self.get("test") == Some(&Value::Bool(true))
    }

    /// Tell whether the signature names a carrier: a setting or list line a rebase or merge recreates.
    pub fn is_a_carrier(&self) -> bool {
        self.get("carrier") == Some(&Value::Bool(true))
    }

    /// Return the pattern the signature matches with. Returns it, None when the field is missing
    /// or empty, or the error for a pattern that is not text or holds a lone surrogate.
    pub fn pattern(&self) -> Result<Option<&str>, PatternError> {
        match self.get("pattern") {
            Some(Value::TextWithSurrogates(_)) => Err(PatternError::Unsupported(format!("a lone surrogate in the pattern of {}", self.id()))),
            _ if self.is_set_but_not_text("pattern") => Err(PatternError::Invalid(format!("the pattern of {} is not text", self.id()))),
            _ => Ok(self.non_empty_text("pattern")),
        }
    }

    /// Tell whether a field holds a value main takes as set that is not text. Takes the field name.
    /// Returns the answer.
    pub fn is_set_but_not_text(&self, field: &str) -> bool {
        self.get(field).is_some_and(|value| value.is_truthy() && !matches!(value, Value::Text(_) | Value::TextWithSurrogates(_)))
    }

    /// Gives the text items of a list field, none for a missing field, or the error for a field that
    /// is not a list of text.
    pub fn text_list(&self, field: &str) -> Result<Vec<String>, PatternError> {
        let Some(value) = self.get(field) else { return Ok(Vec::new()) };
        let malformed = || PatternError::Invalid(format!("the {field} of {} is not a list of text", self.id()));
        let Value::List(items) = value else { return Err(malformed()) };
        items.iter().map(|item| item.as_text().map(str::to_string).ok_or_else(malformed)).collect()
    }

    /// Return a field written as text. Takes the field name. Returns the text, empty when missing.
    pub fn written(&self, field: &str) -> String {
        self.get(field).map(Value::display_text).unwrap_or_default()
    }

    /// Return the signature's id. Returns it.
    pub fn id(&self) -> String {
        self.written("id")
    }

    /// Return the signature's category. Returns it.
    pub fn category(&self) -> String {
        self.written("category")
    }

    /// Return the signature's description. Returns it.
    pub fn description(&self) -> String {
        self.written("description")
    }

    /// Return the matcher the signature names. Returns it.
    pub fn matcher(&self) -> String {
        self.written("matcher")
    }

    /// Return how serious a finding of the signature is. Returns the severity.
    pub fn severity(&self) -> Severity {
        severity_of(self.get("severity"))
    }

    /// Return what saw does about a finding of the signature. Returns the remediation verb.
    pub fn remediation(&self) -> String {
        self.get("remediation").map_or_else(|| "manual".to_string(), Value::display_text)
    }

    /// Return every field of the signature. Returns the mapping.
    pub fn fields(&self) -> &Value {
        &self.fields
    }

    /// Return what the signature states for a finding at a path. Takes the field and the relative
    /// path. Returns its `<field>_when_installed` value for a path inside a `node_modules` folder when
    /// it states one, else the field's own value.
    pub fn stated_at(&self, field: &str, path: &str) -> Option<&Value> {
        let folders: Vec<&str> = path.split('/').collect();
        if let Some(value) = self.get(&format!("{field}_when_installed"))
            && folders[..folders.len() - 1].contains(&"node_modules")
        {
            return Some(value);
        }
        self.get(field)
    }
}

/// Read a severity as main reads it. Takes the stated value. Returns the severity, medium when the
/// value names none.
pub fn severity_of(stated: Option<&Value>) -> Severity {
    let written = stated.map_or_else(|| "None".to_string(), Value::display_text);
    match written.trim_matches(saw_utils::characters::is_space).to_uppercase().as_str() {
        "LOW" => Severity::Low,
        "HIGH" => Severity::High,
        "CRITICAL" => Severity::Critical,
        _ => Severity::Medium,
    }
}

/// The signatures, grouped by the matcher each names, in the order the matchers first appear.
#[derive(Debug, Clone, PartialEq, Default)]
pub struct Signatures {
    groups: Vec<(String, Vec<Signature>)>,
}

impl Signatures {
    /// Return the signatures one matcher serves. Takes the matcher's name. Returns them, empty when
    /// it serves none.
    pub fn for_matcher(&self, matcher: &str) -> &[Signature] {
        self.groups.iter().find(|(name, _)| name == matcher).map_or(&[], |(_, group)| group)
    }

    /// Return each matcher name with its signatures. Returns the groups in order.
    pub fn groups(&self) -> &[(String, Vec<Signature>)] {
        &self.groups
    }

    /// Keep the groups of some matchers. Takes whether to keep a matcher, by its name. Returns the
    /// signatures of the matchers kept, in order.
    pub fn only(&self, keep: impl Fn(&str) -> bool) -> Signatures {
        Signatures { groups: self.groups.iter().filter(|(name, _)| keep(name)).cloned().collect() }
    }

    /// Leave out the signature of saw's own harmless test marker.
    pub fn without_tests(&self) -> Signatures {
        let kept = |group: &[Signature]| group.iter().filter(|signature| !signature.is_a_test()).cloned().collect();
        Signatures { groups: self.groups.iter().map(|(name, group)| (name.clone(), kept(group))).collect() }
    }

    /// List every signature in one list. Returns them, group by group.
    pub fn every_signature(&self) -> Vec<&Signature> {
        self.groups.iter().flat_map(|(_, group)| group).collect()
    }
}
