//! Matches the names tools open files by, in any letter case, the same on every system.

use crate::matchers::base::name_matches;

/// Write a name in the one letter case names are compared in.
fn folded(name: &str) -> String {
    name.to_uppercase().to_lowercase()
}

/// Tell whether a name is a tool's name for a file or folder, in any letter case.
pub fn is_named(name: &str, tool_name: &str) -> bool {
    name == tool_name || folded(name) == folded(tool_name)
}

/// Tell whether the file at a relative path, written with `/`, has a tool's name, in any letter case.
pub fn file_is_named(path: &str, tool_name: &str) -> bool {
    path.rsplit('/').next().is_some_and(|name| is_named(name, tool_name))
}

/// Tell whether the file name at a relative path, written with `/`, ends with a tool's name, in any letter case.
pub fn file_name_ends_with(path: &str, end: &str) -> bool {
    path.rsplit('/').next().is_some_and(|name| folded(name).ends_with(&folded(end)))
}

/// Tell whether a relative path, written with `/`, lies at any depth below a folder of a tool's name, in any letter case.
pub fn is_below_folder_named(path: &str, folder: &str) -> bool {
    let mut names = path.split('/').collect::<Vec<_>>();
    names.pop();
    names.into_iter().any(|name| is_named(name, folder))
}

/// Tell whether a name matches a shell pattern of a tool's names, in any letter case.
pub fn matches_in_any_case(name: &str, pattern: &str) -> bool {
    name_matches(&folded(name), &folded(pattern))
}

/// Tell whether two relative paths, written with `/`, lie in the same folder, in any letter case.
pub fn in_the_same_folder(one: &str, other: &str) -> bool {
    let folder_of = |path: &str| path.rfind('/').map_or(String::new(), |slash| folded(&path[..=slash]));
    folder_of(one) == folder_of(other)
}
