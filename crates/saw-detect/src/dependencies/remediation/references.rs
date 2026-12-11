//! Links a flagged package to the page a reader opens for its advisory, offered only for an
//! advisory id that is a plain identifier.

use std::fmt;
use std::sync::LazyLock;

use saw_utils::data_value::Value;
use saw_utils::encodings::surrogate_text::SurrogateText;
use saw_utils::patterns::{Pattern, PatternError};

use crate::dependencies::advisories::raised::{Raised, type_name};

static ADVISORY_ID: LazyLock<Result<Pattern, PatternError>> = LazyLock::new(|| Pattern::new(r"[A-Za-z][A-Za-z0-9._-]{1,80}\Z"));

/// Why an advisory's link could not be built: the exception main raises on an alias that is not
/// text, or a pattern search that stopped.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ReferenceError {
    Raised(Raised),
    Pattern(PatternError),
}

impl From<PatternError> for ReferenceError {
    fn from(error: PatternError) -> ReferenceError {
        ReferenceError::Pattern(error)
    }
}

impl fmt::Display for ReferenceError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            ReferenceError::Raised(error) => error.fmt(formatter),
            ReferenceError::Pattern(error) => error.fmt(formatter),
        }
    }
}

impl std::error::Error for ReferenceError {}

/// Tell whether a text is a plain advisory id. Takes the text. Returns it when it is, None when
/// it is not, or why the match stopped.
fn plain_id(text: &SurrogateText) -> Result<Option<String>, PatternError> {
    let pattern = ADVISORY_ID.as_ref().map_err(Clone::clone)?;
    let Some(text) = text.as_str() else { return Ok(None) };
    Ok(pattern.match_at(text, 0)?.map(|_| text.to_string()))
}

/// Read an alias as main matches it: an empty or false value is passed over, text is matched, and
/// any other value raises. Takes the alias. Returns the plain id, None, or the TypeError main raises.
fn plain_alias(alias: &Value) -> Result<Option<String>, ReferenceError> {
    if !alias.is_truthy() {
        return Ok(None);
    }
    match alias {
        Value::Bytes(_) => Err(ReferenceError::Raised(Raised::new("TypeError", "cannot use a string pattern on a bytes-like object"))),
        _ => match alias.to_surrogate_text() {
            Some(text) => Ok(plain_id(&text)?),
            None => Err(ReferenceError::Raised(Raised::new(
                "TypeError",
                format!("expected string or bytes-like object, got '{}'", type_name(alias)),
            ))),
        },
    }
}

/// Build the link a reader opens for an advisory: the GitHub advisory of a GHSA id, else the OSV
/// page of the advisory's own id, else the OSV page of a CVE id. Takes the advisory's id, None when
/// it has none, and its aliases as written. Returns the link, None when no id is a plain
/// identifier, or the TypeError main raises on an alias that is not text.
pub fn advisory_reference(osv_id: Option<&SurrogateText>, aliases: &[Value]) -> Result<Option<String>, ReferenceError> {
    let own_id = match osv_id {
        Some(id) => plain_id(id)?,
        None => None,
    };
    let mut ids: Vec<String> = own_id.iter().cloned().collect();
    for alias in aliases {
        ids.extend(plain_alias(alias)?);
    }
    if let Some(ghsa) = ids.iter().find(|id| id.starts_with("GHSA-")) {
        return Ok(Some(format!("https://github.com/advisories/{ghsa}")));
    }
    if let Some(own_id) = own_id {
        return Ok(Some(format!("https://osv.dev/vulnerability/{own_id}")));
    }
    Ok(ids.iter().find(|id| id.starts_with("CVE-")).map(|cve| format!("https://osv.dev/vulnerability/{cve}")))
}
