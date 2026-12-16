//! Tells whether an operator config exists and its allowlist can be applied, printing nothing.

use std::path::Path;

use saw_utils::yaml;

use super::allowlist_shape::applicable;

/// Tell whether a config file exists, reads to a mapping and holds an allowlist saw can apply.
pub fn config_usable(path: &Path) -> bool {
    let Ok(text) = std::fs::read_to_string(path) else { return false };
    let Ok(contents) = yaml::load(&text.replace("\r\n", "\n").replace('\r', "\n")) else { return false };
    if !contents.is_truthy() {
        return true;
    }
    contents.as_map().is_some() && applicable(contents.get("allowlist").as_ref())
}

