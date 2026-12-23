//! Reads an environment as text for reading git's command line, refusing one where a variable git
//! finds its settings by is not text.

use std::ffi::OsString;

use super::Environment;

/// The variables git finds its settings and home folder by, beside every `GIT_` and `XDG_` one.
const LOCATING: [&str; 4] = ["HOME", "USERPROFILE", "HOMEDRIVE", "HOMEPATH"];

/// Read the variables as text, dropping a name that is not text and replacing each byte past UTF-8
/// in other values. Gives the reason when a variable git finds its settings by is not text.
pub fn environment_as_text(variables: impl IntoIterator<Item = (OsString, OsString)>) -> Result<Environment, String> {
    let mut environment = Environment::new();
    for (name, value) in variables {
        let Ok(name) = name.into_string() else { continue };
        let value = match value.into_string() {
            Ok(value) => value,
            Err(_) if locates_settings(&name) => return Err(format!("the variable {name} is not text")),
            Err(value) => value.to_string_lossy().into_owned(),
        };
        environment.insert(name, value);
    }
    Ok(environment)
}

/// Tell whether git finds its settings or home folder by a variable.
fn locates_settings(name: &str) -> bool {
    let upper = name.to_ascii_uppercase();
    LOCATING.contains(&upper.as_str()) || upper.starts_with("GIT_") || upper.starts_with("XDG_")
}
