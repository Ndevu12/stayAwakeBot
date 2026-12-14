//! Expands the environment variables a path names, as Python's `os.path.expandvars` does on each
//! system: `$name` and `${name}` on POSIX, and also `%name%` and quoted text left alone on Windows.
//! A variable that is not set is left unchanged.

use crate::patterns::{Found, Pattern, PatternError};

const POSIX_FORMS: &str = r"(?a)\$(\w+|\{[^}]*\}?)";
const WINDOWS_FORMS: &str = r"(?a)'[^']*'?|%(%|[^%]*%?)|\$(\$|[-\w]+|\{[^}]*\}?)";

/// Expand the variables a path names. Takes the path, the value of a variable by its name, none when
/// it is not set, and whether Windows' rules apply. Returns the path with each set variable's value
/// in place of its name, or why the forms could not be searched.
pub fn expanded_variables(path: &str, value_of: &dyn Fn(&str) -> Option<String>, windows: bool) -> Result<String, PatternError> {
    if !path.contains('$') && !(windows && path.contains('%')) {
        return Ok(path.to_string());
    }
    let forms = Pattern::new(if windows { WINDOWS_FORMS } else { POSIX_FORMS })?;
    let mut expanded = String::with_capacity(path.len());
    let mut at = 0;
    while let Some(found) = forms.search_from(path, at)? {
        expanded.push_str(&path[at..found.start()]);
        let value = if windows { windows_value(&found, value_of) } else { posix_value(&found, value_of) };
        expanded.push_str(value.as_deref().unwrap_or(found.as_str()));
        at = found.end();
    }
    expanded.push_str(&path[at..]);
    Ok(expanded)
}

/// Read the value one POSIX form names. Takes the form found and the variables. Returns the value,
/// or none to leave the form as written.
fn posix_value(found: &Found<'_>, value_of: &dyn Fn(&str) -> Option<String>) -> Option<String> {
    let name = found.group(1)?;
    value_of(braced_name(name)?)
}

/// Read the value one Windows form names. Takes the form found and the variables. Returns the
/// value, or none to leave the form as written.
fn windows_value(found: &Found<'_>, value_of: &dyn Fn(&str) -> Option<String>) -> Option<String> {
    if let Some(name) = found.group(2) {
        if name == "$" {
            return Some(name.to_string());
        }
        return value_of(braced_name(name)?);
    }
    let name = found.group(1)?;
    if name == "%" {
        return Some(name.to_string());
    }
    value_of(name.strip_suffix('%')?)
}

/// Take a name out of its braces. Takes the name as written. Returns it, the name itself when it has
/// no opening brace, or none when an opening brace is not closed.
fn braced_name(name: &str) -> Option<&str> {
    match name.strip_prefix('{') {
        Some(inner) => inner.strip_suffix('}'),
        None => Some(name),
    }
}
