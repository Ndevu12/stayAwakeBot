//! Tells a path written the Windows way, and puts one in the form its folders are compared in.

use std::collections::BTreeMap;
use std::sync::LazyLock;

use crate::patterns::{Pattern, PatternError};

static WINDOWS_PATH: LazyLock<Result<Pattern, PatternError>> =
    LazyLock::new(|| Pattern::new(r"^(?:[A-Za-z]:[\\/]|%[A-Za-z_][A-Za-z0-9_()]*%|\\\\|\\SystemRoot\\)"));
static WINDOWS_VARIABLE: LazyLock<Result<Pattern, PatternError>> = LazyLock::new(|| Pattern::new(r"%([A-Za-z_][A-Za-z0-9_()]*)%"));

fn pattern(compiled: &'static LazyLock<Result<Pattern, PatternError>>) -> Result<&'static Pattern, PatternError> {
    compiled.as_ref().map_err(Clone::clone)
}

/// Tell whether a path is written the Windows way: a drive, a `%VARIABLE%`, a share or
/// `\SystemRoot`. Takes the path. Returns the answer.
pub fn is_windows_path(path: &str) -> Result<bool, PatternError> {
    pattern(&WINDOWS_PATH)?.is_match(path)
}

/// Read a variable's value, its name in any case on Windows. Takes the variables and the name.
/// Returns the value, or none.
fn variable(variables: &BTreeMap<String, String>, name: &str) -> Option<String> {
    if cfg!(windows) {
        return variables.iter().find(|(set, _)| set.eq_ignore_ascii_case(name)).map(|(_, value)| value.clone());
    }
    variables.get(name).cloned()
}

/// Put a Windows path in the form its folders are compared in: each set `%VARIABLE%` expanded,
/// forward slashes, lower case. Takes the path and the environment's variables. Returns the form.
pub fn comparable_windows_path(path: &str, variables: &BTreeMap<String, String>) -> Result<String, PatternError> {
    let expanded = pattern(&WINDOWS_VARIABLE)?.replace_all(path, &mut |found| {
        found.group(1).and_then(|name| variable(variables, name)).unwrap_or_else(|| found.as_str().to_string())
    })?;
    Ok(expanded.replace('\\', "/").to_lowercase())
}
