//! One credential shape a signature states as data: the files it looks in, its pattern, and which
//! matched values count as credentials.

use saw_utils::data_value::Value;
use saw_utils::patterns::{Pattern, PatternError};

use super::value::is_credential;
use crate::matchers::base::{globs_ok, in_folder_named};
use crate::signatures::Signature;

/// A credential the shape found in a text: where its value starts, and the key that names it.
pub struct Held<'t> {
    pub start: usize,
    pub key: Option<&'t str>,
}

/// A credential shape compiled from its signature.
pub struct Shape<'s> {
    pub signature: &'s Signature,
    pattern: Pattern,
    prefilters: Vec<String>,
    value_group: Option<usize>,
    key_group: Option<usize>,
    least_entropy: f64,
    example_markers: Vec<String>,
    skip_folders: Vec<String>,
}

impl<'s> Shape<'s> {
    /// Gives the shape a signature states, or the error for data that is malformed.
    pub fn of(signature: &'s Signature) -> Result<Shape<'s>, PatternError> {
        let source = signature.pattern()?.ok_or_else(|| malformed(signature, "pattern"))?;
        let pattern = Pattern::new(source)?;
        let value_group = group_number(signature, "value_group", &pattern)?;
        let key_group = group_number(signature, "key_group", &pattern)?;
        let least_entropy = match signature.get("least_entropy") {
            None => 0.0,
            Some(Value::Float(bits)) => *bits,
            Some(Value::Integer(bits)) => *bits as f64,
            Some(_) => return Err(malformed(signature, "least_entropy")),
        };
        let example_markers = signature.text_list("example_markers")?.iter().map(|marker| marker.to_lowercase()).collect();
        let prefilters = signature.text_list("prefilters")?.iter().map(|prefilter| prefilter.to_lowercase()).collect();
        let skip_folders = signature.text_list("skip_folders")?;
        Ok(Shape { signature, pattern, prefilters, value_group, key_group, least_entropy, example_markers, skip_folders })
    }

    /// Tells whether the shape looks in a file of the given path.
    pub fn looks_in(&self, path: &str) -> bool {
        globs_ok(path, self.signature) && !in_folder_named(path, &self.skip_folders)
    }

    /// Gives each credential of the shape a text holds, example values left out, the text's
    /// lower-case copy telling whether to look.
    pub fn credentials_in<'t>(&self, text: &'t str, lowered: &str) -> Result<Vec<Held<'t>>, PatternError> {
        if !self.prefilters.is_empty() && !self.prefilters.iter().any(|prefilter| lowered.contains(prefilter.as_str())) {
            return Ok(Vec::new());
        }
        let mut held = Vec::new();
        for found in self.pattern.find_all(text)? {
            let (start, end) = self.value_group.and_then(|group| found.group_span(group)).unwrap_or((found.start(), found.end()));
            if is_credential(&text[start..end], &self.example_markers, self.least_entropy) {
                held.push(Held { start, key: self.key_group.and_then(|group| found.group_span(group)).map(|(start, end)| &text[start..end]) });
            }
        }
        Ok(held)
    }
}

/// Gives the group a field names, none for a missing field, or the error for a group the pattern
/// does not have.
fn group_number(signature: &Signature, field: &str, pattern: &Pattern) -> Result<Option<usize>, PatternError> {
    match signature.get(field) {
        None => Ok(None),
        Some(Value::Integer(group)) if *group >= 1 && (*group as usize) <= pattern.group_count() => Ok(Some(*group as usize)),
        Some(_) => Err(malformed(signature, field)),
    }
}

/// Gives the error for a signature field that is malformed.
fn malformed(signature: &Signature, field: &str) -> PatternError {
    PatternError::Invalid(format!("the {field} of {} is malformed", signature.id()))
}
