//! The advisory records the database holds, as main normalises them: each advisory's identity, its
//! tier and severity, and the packages, versions and ranges it names.

use std::collections::HashSet;

use saw_utils::data_value::Value;
use saw_utils::encodings::surrogate_text::SurrogateText;

use super::raised::Raised;

/// One affected range: the ordering rule it is written in and its events, each kept as the values
/// it was written with.
#[derive(Debug, Clone, PartialEq)]
pub struct OsvRange {
    pub range_type: SurrogateText,
    pub events: Vec<Vec<Value>>,
}

impl OsvRange {
    /// Unpack each event into its kind and its version, in order, as `for kind, value in events`
    /// does. Returns each pair, or the ValueError of unpacking an event that is not a pair.
    pub fn event_pairs(&self) -> impl Iterator<Item = Result<(&Value, &Value), Raised>> {
        self.events.iter().map(|event| match event.as_slice() {
            [kind, version] => Ok((kind, version)),
            _ => Err(Raised::unpacking(event.len(), 2)),
        })
    }
}

/// The explicit versions an affected entry names: the text ones, which a version can match, and
/// whether it names any value of another type.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct AffectedVersions {
    texts: HashSet<SurrogateText>,
    holds_other_values: bool,
}

impl AffectedVersions {
    /// Collect versions as Python's `frozenset` collects them. Takes the values. Returns the set, or
    /// the TypeError of the first list or mapping among them.
    pub fn collected(values: Vec<Value>) -> Result<AffectedVersions, Raised> {
        let mut versions = AffectedVersions::default();
        for value in values {
            match value.to_surrogate_text() {
                Some(text) => {
                    versions.texts.insert(text);
                }
                None if matches!(value, Value::List(_) | Value::Map(_)) => return Err(Raised::unhashable(&value)),
                None => versions.holds_other_values = true,
            }
        }
        Ok(versions)
    }

    /// Collect only the text versions, as main does for a raw OSV entry. Takes the texts. Returns
    /// the set.
    pub fn of_texts(texts: impl IntoIterator<Item = SurrogateText>) -> AffectedVersions {
        AffectedVersions { texts: texts.into_iter().collect(), holds_other_values: false }
    }

    /// Tell whether a version is named. Takes the version. Returns the answer.
    pub fn contains(&self, version: &SurrogateText) -> bool {
        self.texts.contains(version)
    }

    /// Tell whether no version is named. Returns the answer.
    pub fn is_empty(&self) -> bool {
        self.texts.is_empty() && !self.holds_other_values
    }

    /// List the text versions, in no order. Returns them.
    pub fn texts(&self) -> impl Iterator<Item = &SurrogateText> {
        self.texts.iter()
    }

    /// Tell whether a value of a type other than text is named. Returns the answer.
    pub fn holds_other_values(&self) -> bool {
        self.holds_other_values
    }
}

/// One affected package: its ecosystem and name as written, and its versions and ranges.
#[derive(Debug, Clone, PartialEq)]
pub struct OsvAffected {
    pub ecosystem: SurrogateText,
    pub name: SurrogateText,
    pub versions: AffectedVersions,
    pub ranges: Vec<OsvRange>,
}

/// One advisory: its id, its aliases as written, whether it describes malware, the packages it
/// names and its severity, one of low, moderate, medium, high and critical.
#[derive(Debug, Clone, PartialEq)]
pub struct OsvRecord {
    pub id: SurrogateText,
    pub aliases: Vec<Value>,
    pub malicious: bool,
    pub affected: Vec<OsvAffected>,
    pub severity: &'static str,
}

impl OsvRecord {
    /// Tell whether the advisory is one of some ids, by its own id or an alias, or give the TypeError
    /// of an alias that is a list or a mapping.
    pub fn is_named_in(&self, ids: &[&str]) -> Result<bool, Raised> {
        if self.id.as_str().is_some_and(|id| ids.contains(&id)) {
            return Ok(true);
        }
        for alias in &self.aliases {
            if matches!(alias, Value::List(_) | Value::Map(_)) {
                return Err(Raised::unhashable(alias));
            }
            if alias.as_text().is_some_and(|alias| ids.contains(&alias)) {
                return Ok(true);
            }
        }
        Ok(false)
    }
}

/// The severity of an advisory that names none.
pub const UNSTATED_SEVERITY: &str = "medium";
