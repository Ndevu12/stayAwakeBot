//! Matches the names tools open files by, in any letter case, the same on every system.

use crate::matchers::base::name_matches;

/// Each folder a tool reads files from by their names there, with those names.
const TOOL_FOLDERS: [(&str, [&str; 2]); 2] = [(".vscode", ["tasks.json", "settings.json"]), (".claude", ["settings.json", "settings.local.json"])];

/// The file package managers read in every folder.
const PACKAGE_FILE: &str = "package.json";

/// Give each folder a tool reads files from by their names there, with those names.
pub fn files_tools_read() -> &'static [(&'static str, [&'static str; 2])] {
    &TOOL_FOLDERS
}

/// Tell whether a tool reads a file of this name from a folder of this name, in any letter case.
pub fn is_read_by_a_tool(folder: &str, name: &str) -> bool {
    TOOL_FOLDERS.iter().any(|(tool_folder, names)| is_named(folder, tool_folder) && names.iter().any(|read| is_named(name, read)))
}

/// Tell whether a tool reads files from a folder of this name, in any letter case.
pub fn is_a_tool_folder(name: &str) -> bool {
    TOOL_FOLDERS.iter().any(|(tool_folder, _)| is_named(name, tool_folder))
}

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

/// The folders tools read files from by name, for a listing of what commits hold.
pub const READ_BY_TOOLS: saw_git::pushed::ToolFolders = saw_git::pushed::ToolFolders { is_one: is_a_tool_folder, reads: is_read_by_a_tool, reads_anywhere: |name| is_named(name, PACKAGE_FILE) };
