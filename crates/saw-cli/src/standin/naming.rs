//! Tells which tool the stand-in stands in for, from the name it was run under.

use std::env;
use std::path::Path;

/// The variable a build run by its own name reads the tool from.
pub const TOOL_VARIABLE: &str = "SAW_STANDIN_TOOL";
const EXE_ENDING: &str = ".exe";
const TOOLS: [&str; 2] = ["git", "gh"];

/// Name the tool the stand-in stands in for: `git` or `gh` by the name it was run under, else
/// the one `SAW_STANDIN_TOOL` names.
pub fn tool_name(argv0: &str) -> Option<String> {
    let base = invoked_name(argv0);
    match TOOLS.into_iter().find(|tool| same_file_name(&base, tool)) {
        Some(tool) => Some(tool.into()),
        None => env::var(TOOL_VARIABLE).ok().filter(|tool| TOOLS.contains(&tool.as_str())),
    }
}

/// Give the name a program was run under, without its folder or a `.exe` ending.
pub fn invoked_name(argv0: &str) -> String {
    let base = Path::new(argv0).file_name().and_then(|name| name.to_str()).unwrap_or("");
    let stem = base.len().checked_sub(EXE_ENDING.len()).filter(|&at| base.is_char_boundary(at));
    match stem.filter(|&at| same_file_name(&base[at..], EXE_ENDING)) {
        Some(at) => base[..at].to_string(),
        None => base.to_string(),
    }
}

/// Tell whether two file names name the same file in one folder: the same bytes.
#[cfg(not(windows))]
pub fn same_file_name(one: &str, other: &str) -> bool {
    one == other
}

/// Tell whether two file names name the same file in one folder: the same letters in either case.
#[cfg(windows)]
pub fn same_file_name(one: &str, other: &str) -> bool {
    one.to_lowercase() == other.to_lowercase()
}
