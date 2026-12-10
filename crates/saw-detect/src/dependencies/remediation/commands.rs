//! Builds the command that removes a flagged package, for each ecosystem saw knows the package
//! manager of, offered only for a name and version that are plain package identifiers.

use std::sync::LazyLock;

use saw_utils::encodings::surrogate_text::SurrogateText;
use saw_utils::patterns::{Pattern, PatternError};
use saw_utils::shell_words::quote;

use crate::dependencies::ecosystems::canonical_ecosystem;

static PLAIN_NAME: LazyLock<Result<Pattern, PatternError>> =
    LazyLock::new(|| Pattern::new(r"@?[A-Za-z0-9][A-Za-z0-9._-]{0,99}(/[A-Za-z0-9][A-Za-z0-9._-]{0,99})?\Z"));
static PLAIN_VERSION: LazyLock<Result<Pattern, PatternError>> = LazyLock::new(|| Pattern::new(r"[A-Za-z0-9][A-Za-z0-9._+-]{0,63}\Z"));

/// The version a removal command is checked with, as main checks it: removal names no version.
const ANY_VERSION: &str = "0";

/// Each package type with the words its removal command puts before and after the package name.
const REMOVAL_COMMANDS: [(&str, &str, &str); 7] = [
    ("npm", "npm uninstall ", ""),
    ("pypi", "pip uninstall -y ", ""),
    ("gem", "gem uninstall ", ""),
    ("cargo", "cargo remove ", ""),
    ("composer", "composer remove ", ""),
    ("nuget", "dotnet remove package ", ""),
    ("golang", "go mod edit -droprequire ", " && go mod tidy"),
];

/// Tell whether a pattern matches the whole of a text from its start. Takes the pattern and the
/// text. Returns the answer, false for text holding a lone surrogate, which no plain identifier
/// holds, or why the match stopped.
fn matches_whole(pattern: &LazyLock<Result<Pattern, PatternError>>, text: &SurrogateText) -> Result<bool, PatternError> {
    let pattern = pattern.as_ref().map_err(Clone::clone)?;
    match text.as_str() {
        Some(text) => Ok(pattern.match_at(text, 0)?.is_some()),
        None => Ok(false),
    }
}

/// Quote a package name and version for a shell. Takes both. Returns them quoted, None when either
/// is not a plain package identifier, or why a check stopped.
fn quoted(name: &SurrogateText, version: &SurrogateText) -> Result<Option<(String, String)>, PatternError> {
    if !matches_whole(&PLAIN_NAME, name)? || !matches_whole(&PLAIN_VERSION, version)? {
        return Ok(None);
    }
    Ok(Some((quote(&name.with_surrogates_replaced()), quote(&version.with_surrogates_replaced()))))
}

/// Build the command that removes a package. Takes its ecosystem, as a package type or an OSV
/// ecosystem name, and its name. Returns the command, None for an ecosystem with no command or a
/// name that is not a plain package identifier, or why a check stopped.
pub fn removal_command(ecosystem: &str, name: &SurrogateText) -> Result<Option<String>, PatternError> {
    let package_type = canonical_ecosystem(&SurrogateText::Text(ecosystem.to_string()));
    let command = REMOVAL_COMMANDS.iter().find(|(known, _, _)| package_type.as_str() == Some(known));
    let safe = quoted(name, &SurrogateText::Text(ANY_VERSION.to_string()))?;
    Ok(match (command, safe) {
        (Some((_, before, after)), Some((name, _))) => Some(format!("{before}{name}{after}")),
        _ => None,
    })
}
