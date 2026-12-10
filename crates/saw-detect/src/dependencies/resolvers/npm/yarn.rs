//! Reads the packages a `yarn.lock` locks, classic (`version "x"`) and berry (`version: x`).

use std::sync::LazyLock;

use saw_utils::characters::is_space;
use saw_utils::encodings::surrogate_text::SurrogateText;
use saw_utils::patterns::{Pattern, PatternError};

use crate::lines::split_lines;

use super::super::reading::{LockfileError, Pinned};
use super::real_name;

static VERSION_LINE: LazyLock<Result<Pattern, PatternError>> = LazyLock::new(|| Pattern::new(r#"version:?\s+"?([^"\s]+)"?"#));

/// Read each locked package of a `yarn.lock`, every name of an entry's header with the entry's
/// version. Takes the lockfile's text. Returns the packages, or why a search stopped.
pub(super) fn yarn_lock_packages(text: &str) -> Result<Vec<Pinned>, LockfileError> {
    let pattern = VERSION_LINE.as_ref().map_err(Clone::clone)?;
    let mut pinned = Vec::new();
    let mut names: Vec<String> = Vec::new();
    for line in split_lines(text) {
        let stripped = line.trim_matches(is_space);
        let unindented = line.chars().next().is_some_and(|first| !is_space(first));
        if let Some(header) = line.trim_end_matches(is_space).strip_suffix(':').filter(|_| unindented) {
            names = header.split(',').map(|part| spec_name(part.trim_matches(is_space).trim_matches('"')).to_string()).collect();
        } else if stripped.starts_with("version")
            && let Some(found) = pattern.match_at(stripped, 0)?
        {
            let version = found.group(1).unwrap_or_default();
            for name in names.iter().filter(|name| !name.is_empty()) {
                pinned.push((real_name(&SurrogateText::Text(name.clone())), SurrogateText::Text(version.to_string())));
            }
        }
    }
    Ok(pinned)
}

/// Read the package name of a header spec: all before its last `@`, a lone leading scope `@` kept.
/// Takes the spec. Returns the name.
fn spec_name(spec: &str) -> &str {
    match spec.rfind('@') {
        Some(at) if at > 0 => &spec[..at],
        _ => spec,
    }
}
