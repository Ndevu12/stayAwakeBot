//! Expands the environment variables a path names, the way `os.path.expandvars` does.

use crate::encodings::surrogate_text::{SurrogateText, SurrogateTextBuilder};
use crate::patterns::{Found, Pattern, PatternError};

const POSIX_FORMS: &str = r"(?a)\$(\w+|\{[^}]*\}?)";
const WINDOWS_FORMS: &str = r"(?a)'[^']*'?|%(%|[^%]*%?)|\$(\$|[-\w]+|\{[^}]*\}?)";

/// Expand the variables a path names.
pub fn expanded_variables(path: &str, value_of: &dyn Fn(&str) -> Option<SurrogateText>, windows: bool) -> Result<SurrogateText, PatternError> {
    if !path.contains('$') && !(windows && path.contains('%')) {
        return Ok(SurrogateText::from(path));
    }
    let forms = Pattern::new(if windows { WINDOWS_FORMS } else { POSIX_FORMS })?;
    let mut expanded = SurrogateTextBuilder::with_capacity(path.len());
    let mut at = 0;
    while let Some(found) = forms.search_from(path, at)? {
        expanded.push_str(&path[at..found.start()]);
        let value = if windows { windows_value(&found, value_of) } else { posix_value(&found, value_of) };
        match value {
            Some(value) => expanded.push_view(value.view()),
            None => expanded.push_str(found.as_str()),
        }
        at = found.end();
    }
    expanded.push_str(&path[at..]);
    Ok(expanded.finish())
}

/// Read the value one POSIX form names. Takes the form found and the variables. Returns the value,
/// or none to leave the form as written.
fn posix_value(found: &Found<'_>, value_of: &dyn Fn(&str) -> Option<SurrogateText>) -> Option<SurrogateText> {
    let name = found.group(1)?;
    value_of(braced_name(name)?)
}

/// Read the value one Windows form names. Takes the form found and the variables. Returns the
/// value, or none to leave the form as written.
fn windows_value(found: &Found<'_>, value_of: &dyn Fn(&str) -> Option<SurrogateText>) -> Option<SurrogateText> {
    if let Some(name) = found.group(2) {
        if name == "$" {
            return Some(SurrogateText::from(name));
        }
        return value_of(braced_name(name)?);
    }
    let name = found.group(1)?;
    if name == "%" {
        return Some(SurrogateText::from(name));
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
