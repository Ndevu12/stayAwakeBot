//! Reads the entries of a Windows PATH, and tells which folder a terminal finds a program in.

use saw_platform::programs::on_path::{DEFAULT_PATHEXT, file_names};
use saw_platform::search_paths::search_folder;

const POWERSHELL_SCRIPT: &str = ".ps1";
/// How often a variable's value may name another variable in turn.
const VALUES_IN_VALUES: usize = 3;

/// One entry of a PATH.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Entry {
    Folder(String),
    /// Text that names no full folder.
    NoFullFolder(String),
}

/// List the entries of a PATH's text. One with a name between `%` that no variable has, or with a
/// quote that is not around the whole of it, names no full folder.
pub fn entries(path: &str) -> Vec<Entry> {
    path.split(';')
        .filter(|entry| !bare(entry).is_empty())
        .map(|entry| match full_folder(entry.trim()) {
            Some(folder) => Entry::Folder(folder.to_string()),
            None => Entry::NoFullFolder(entry.trim().to_string()),
        })
        .collect()
}

fn full_folder(entry: &str) -> Option<&str> {
    let unquoted = entry.strip_prefix('"').and_then(|rest| rest.strip_suffix('"')).unwrap_or(entry).trim();
    search_folder(unquoted, true).filter(|_| !unquoted.contains('"') && unquoted.split('%').count() < 3)
}

/// Give an entry without the spaces and quotes around it.
fn bare(entry: &str) -> &str {
    entry.trim_matches([' ', '\t', '"'])
}

/// Tell whether an entry names a folder, in any spelling.
pub fn names_folder(entry: &str, folder: &str) -> bool {
    let plain = |folder: &str| folder.replace('/', "\\").trim_end_matches('\\').to_lowercase();
    plain(bare(entry)) == plain(folder)
}

/// Replace each `%NAME%` by its variable's value. A name with no variable stays written.
pub fn with_variables(text: &str, variable: &dyn Fn(&str) -> Option<String>) -> String {
    let mut text = text.to_string();
    for _ in 0..VALUES_IN_VALUES {
        let replaced = with_variables_once(&text, variable);
        if replaced == text {
            break;
        }
        text = replaced;
    }
    text
}

fn with_variables_once(text: &str, variable: &dyn Fn(&str) -> Option<String>) -> String {
    let mut out = String::new();
    let mut rest = text;
    while let Some((before, after)) = rest.split_once('%') {
        out.push_str(before);
        match after.split_once('%').and_then(|(name, left)| Some((variable(name)?, left))) {
            Some((value, left)) => {
                out.push_str(&value);
                rest = left;
            }
            None => {
                out.push('%');
                rest = after;
            }
        }
    }
    out + rest
}

/// What a terminal runs for a program saw's folder holds a stand-in for.
#[derive(Debug, PartialEq, Eq)]
pub enum TerminalRuns {
    TheStandin,
    /// The program in these folders of the system's PATH.
    TheSystems(Vec<String>),
    /// The program in these folders of the user's own PATH.
    TheUsers(Vec<String>),
    /// These entries before saw's folder name no full folder.
    NotKnown(Vec<String>),
    /// saw's folder is on neither PATH.
    NoStandin,
}

/// Tell what a terminal runs: the system's entries are searched before the user's own.
pub fn terminal_runs(systems: &[Entry], users: &[Entry], saws: &str, holds: &dyn Fn(&str) -> bool) -> TerminalRuns {
    let is_saws = |entry: &Entry| matches!(entry, Entry::Folder(folder) if names_folder(folder, saws));
    let before = |entries: &[Entry]| entries.iter().take_while(|entry| !is_saws(entry)).cloned().collect::<Vec<_>>();
    let (of_the_system, of_the_user) = match (systems.iter().any(is_saws), users.iter().any(is_saws)) {
        (true, _) => (before(systems), Vec::new()),
        (false, true) => (systems.to_vec(), before(users)),
        (false, false) => return TerminalRuns::NoStandin,
    };
    let (systems, users) = (holding(&of_the_system, holds), holding(&of_the_user, holds));
    let not_known = no_full_folders(&[of_the_system, of_the_user].concat());
    match (systems.is_empty(), users.is_empty(), not_known.is_empty()) {
        (false, ..) => TerminalRuns::TheSystems(systems),
        (true, false, _) => TerminalRuns::TheUsers(users),
        (true, true, false) => TerminalRuns::NotKnown(not_known),
        (true, true, true) => TerminalRuns::TheStandin,
    }
}

/// List the folders among entries that hold a program, each once.
fn holding(entries: &[Entry], holds: &dyn Fn(&str) -> bool) -> Vec<String> {
    let mut found: Vec<String> = Vec::new();
    for entry in entries {
        if let Entry::Folder(folder) = entry && holds(folder) && !found.iter().any(|named| names_folder(named, folder)) {
            found.push(folder.clone());
        }
    }
    found
}

fn no_full_folders(entries: &[Entry]) -> Vec<String> {
    entries.iter().filter_map(|entry| if let Entry::NoFullFolder(text) = entry { Some(text.clone()) } else { None }).collect()
}

/// Tell whether a program is in a folder of these entries other than saw's, none when an entry
/// names no full folder and no other holds it.
pub fn found_outside(entries: &[Entry], saws: &str, holds: &dyn Fn(&str) -> bool) -> Option<bool> {
    let found = holding(entries, holds).iter().any(|folder| !names_folder(folder, saws));
    (found || no_full_folders(entries).is_empty()).then_some(found)
}

/// List the files cmd or PowerShell runs for a program's name in one folder, by the endings given
/// and those Windows starts with.
pub fn files_run_for(tool: &str, pathext: &str) -> Vec<String> {
    let mut names = file_names(tool, true, &format!("{pathext};{DEFAULT_PATHEXT}"));
    names.push(format!("{tool}{POWERSHELL_SCRIPT}"));
    names
}

/// Read a variable by its name in any case: from the first list that has it, else from this process.
pub fn stored_variable(lists: &[&[(String, String)]], name: &str, in_this_process: &dyn Fn(&str) -> Option<String>) -> Option<String> {
    let stored = lists.iter().flat_map(|list| list.iter()).find(|(held, _)| held.eq_ignore_ascii_case(name));
    stored.map(|(_, value)| value.clone()).or_else(|| in_this_process(name))
}
