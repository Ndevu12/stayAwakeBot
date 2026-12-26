//! Keeps the folder saw runs in out of the search settings the programs saw starts read: PATH,
//! PYTHONPATH and Python's folder settings.

use std::collections::BTreeMap;
use std::ffi::{OsStr, OsString};
use std::path::{Component, Path, PathBuf};

use crate::env::Environment;
use crate::files::same_file;
use crate::os_text::{os_string_of_text, os_text};
use crate::working_folder::WorkingFolder;

pub const PATH: &str = "PATH";
pub const PYTHONPATH: &str = "PYTHONPATH";
pub const PYTHONHOME: &str = "PYTHONHOME";
pub const PYTHONUSERBASE: &str = "PYTHONUSERBASE";
pub const PYTHONPYCACHEPREFIX: &str = "PYTHONPYCACHEPREFIX";
pub const PYTHON_FOLDER_SETTINGS: &[&str] = &[PYTHONHOME, PYTHONUSERBASE, PYTHONPYCACHEPREFIX];

#[cfg(windows)]
pub const HOST_DEFAULT_PATH: &str = ".;C:\\bin";
#[cfg(not(windows))]
pub const HOST_DEFAULT_PATH: &str = "/bin:/usr/bin";

#[cfg(windows)]
pub const HOST_PATH_SEPARATOR: char = ';';
#[cfg(not(windows))]
pub const HOST_PATH_SEPARATOR: char = ':';

/// The folder saw runs in, the home folder, and whether a search setting is read by Windows' rules.
#[derive(Debug, Clone)]
pub struct SearchRules {
    pub working_folder: Option<PathBuf>,
    pub home: PathBuf,
    pub windows: bool,
}

impl SearchRules {
    /// Read the rules this process runs by. Takes its environment. Returns them.
    pub fn for_this_process(env: &Environment) -> Self {
        SearchRules { working_folder: std::env::current_dir().ok(), home: env.home(), windows: cfg!(windows) }
    }

    fn separator(&self) -> char {
        separator(self.windows)
    }
}

fn separator(windows: bool) -> char {
    if windows { ';' } else { ':' }
}

#[cfg(windows)]
fn key_of(variables: &BTreeMap<String, String>, name: &str) -> Option<String> {
    variables.keys().find(|key| key.eq_ignore_ascii_case(name)).cloned()
}

#[cfg(not(windows))]
fn key_of(variables: &BTreeMap<String, String>, name: &str) -> Option<String> {
    variables.contains_key(name).then(|| name.to_string())
}

/// Read one variable as given, by this system's rules for names. Takes the variables and the
/// name. Returns the value, or none when it is unset.
pub fn variable<'a>(variables: &'a BTreeMap<String, String>, name: &str) -> Option<&'a str> {
    key_of(variables, name).and_then(|key| variables.get(&key)).map(String::as_str)
}

/// Read one variable in the operating system's form, by this system's rules for names. Takes the
/// variables and the name. Returns the value, or none when it is unset.
pub fn os_variable<'a>(variables: &'a BTreeMap<OsString, OsString>, name: &str) -> Option<&'a OsStr> {
    let found = if cfg!(windows) { variables.iter().find(|(key, _)| key.eq_ignore_ascii_case(name)) } else { variables.get_key_value(OsStr::new(name)) };
    found.map(|(_, value)| value.as_os_str())
}

/// Read one search-path entry the way a program lookup does. Takes the entry and whether the rules
/// are Windows'. Returns the absolute folder it names, or none.
pub fn search_folder(entry: &str, windows: bool) -> Option<&str> {
    let folder = if windows { entry.trim_matches('"') } else { entry };
    is_absolute(folder, windows).then_some(folder)
}

/// List the absolute folders a PATH names in order, each entry read by `search_folder`, or kept
/// under its exact name when that is not text.
pub fn search_folders(path: &OsStr, windows: bool) -> Vec<PathBuf> {
    let text = os_text(path);
    let entries = text.view().split_where(|point| point == u32::from(separator(windows)));
    entries.into_iter().filter_map(|entry| os_string_of_text(&entry.to_text())).filter_map(|entry| match entry.to_str() {
        Some(entry) => search_folder(entry, windows).map(PathBuf::from),
        None => Some(PathBuf::from(entry)).filter(|folder| folder.is_absolute()),
    }).collect()
}

/// Tell whether a folder names the same place from any working folder. Takes it and whether the
/// rules are Windows'. Returns the answer.
pub fn is_absolute(folder: &str, windows: bool) -> bool {
    if folder.is_empty() {
        return false;
    }
    if !windows {
        return folder.starts_with('/');
    }
    let slash = |c: char| c == '\\' || c == '/';
    let first: Vec<char> = folder.chars().take(3).collect();
    let drive_rooted = first.len() == 3 && first[0].is_alphabetic() && first[1] == ':' && slash(first[2]);
    let unc = first.len() == 3 && slash(first[0]) && slash(first[1]) && !slash(first[2]);
    drive_rooted || unc
}

/// Tell whether a search setting's entry names the working folder or a folder in it. Takes the
/// entry and the rules. Returns the answer.
pub fn names_the_working_folder(entry: &str, rules: &SearchRules) -> bool {
    let Some(folder) = search_folder(entry, rules.windows) else { return true };
    Path::new(folder).is_absolute() && is_the_working_folder_or_in_it(Path::new(folder), rules)
}

/// Tell whether the absolute PATH folders in the working folder are left out: true for a known
/// working folder that holds none of the system's own program folders.
pub fn guards_absolute_folders(rules: &SearchRules, variables: &BTreeMap<String, String>) -> bool {
    let Some(working) = rules.working_folder.as_deref().map(WorkingFolder::at) else { return false };
    let system = system_program_folders(variables, rules.windows).unwrap_or_default();
    let mut folders = system.split(separator(rules.windows)).filter(|folder| !folder.is_empty());
    !folders.any(|folder| working.holds(Path::new(folder)))
}

/// Tell whether an absolute folder is the working folder or a folder in it, counting only the
/// working folder itself when that is the home folder or a folder above it.
pub fn is_the_working_folder_or_in_it(folder: &Path, rules: &SearchRules) -> bool {
    WorkingFolder::of(rules).is_some_and(|working| working.holds(folder))
}

fn absolute_from(working: &Path, entry: &str) -> PathBuf {
    let mut out = PathBuf::new();
    for part in working.join(if entry.is_empty() { "." } else { entry }).components() {
        match part {
            Component::CurDir => {}
            Component::ParentDir => {
                if !matches!(out.components().next_back(), Some(Component::RootDir | Component::Prefix(_)) | None) {
                    out.pop();
                }
            }
            other => out.push(other.as_os_str()),
        }
    }
    out
}

fn names_folder(entry: &str, folder: &Path, rules: &SearchRules) -> bool {
    rules.working_folder.as_deref().is_some_and(|working| same_file(&absolute_from(working, entry), folder))
}

struct Removal<'a> {
    name: &'a str,
    keep: Option<&'a str>,
    absolute_folders_there_count: bool,
    empty_value_is_an_entry: bool,
    when_none_is_left: Option<String>,
}

fn entries_off_the_working_directory(variables: &mut BTreeMap<String, String>, rules: &SearchRules, removal: Removal) -> Vec<String> {
    let Some(key) = key_of(variables, removal.name) else { return Vec::new() };
    let value = variables[&key].clone();
    if value.is_empty() && !removal.empty_value_is_an_entry {
        return Vec::new();
    }
    let entries: Vec<&str> = value.split(rules.separator()).collect();
    let names_keep = |entry: &str| removal.keep.is_some_and(|keep| names_folder(entry, Path::new(keep), rules));
    let is_kept = |entry: &str| {
        if search_folder(entry, rules.windows).is_none() {
            return false;
        }
        !removal.absolute_folders_there_count || names_keep(entry) || !names_the_working_folder(entry, rules)
    };
    let stays: Vec<bool> = entries.iter().map(|entry| is_kept(entry)).collect();
    let removed: Vec<String> = entries.iter().zip(&stays).filter(|(_, kept)| !**kept).map(|(entry, _)| entry.to_string()).collect();
    if removed.is_empty() {
        return removed;
    }
    let mut kept: Vec<String> = Vec::new();
    for (entry, stays) in entries.iter().zip(&stays) {
        if *stays {
            kept.push(entry.to_string());
        } else if let Some(keep) = removal.keep {
            if !entries.contains(&keep) && !kept.iter().any(|k| k == keep) && names_keep(entry) {
                kept.push(keep.to_string());
            }
        }
    }
    if !kept.is_empty() {
        variables.insert(key, kept.join(&rules.separator().to_string()));
    } else if let Some(folders) = removal.when_none_is_left {
        variables.insert(key, folders);
    } else {
        variables.remove(&key);
    }
    removed
}

/// Name the system's own program folders. Takes the variables and whether to name Windows'
/// folders. Returns them joined as PATH holds them, or none when there are none.
pub fn system_program_folders(variables: &BTreeMap<String, String>, windows: bool) -> Option<String> {
    let folders: Vec<String> = if windows {
        let root = key_of(variables, "SystemRoot").map(|key| variables[&key].trim_end_matches(['\\', '/']).to_string()).unwrap_or_default();
        if root.is_empty() { Vec::new() } else { vec![format!("{root}\\System32"), root] }
    } else {
        HOST_DEFAULT_PATH.split(HOST_PATH_SEPARATOR).map(str::to_string).collect()
    };
    let kept: Vec<String> = folders.into_iter().filter(|folder| search_folder(folder, windows).is_some()).collect();
    (!kept.is_empty()).then(|| kept.join(&separator(windows).to_string()))
}

/// Remove from PATH, and give, each entry that is empty, relative, or the working folder or a folder
/// in it. With no absolute entry left, PATH names the system's own program folders.
pub fn path_off_the_working_directory(variables: &mut BTreeMap<String, String>, rules: &SearchRules) -> Vec<String> {
    let when_none_is_left = system_program_folders(variables, rules.windows);
    let absolute_folders_there_count = guards_absolute_folders(rules, variables);
    entries_off_the_working_directory(variables, rules, Removal {
        name: PATH,
        keep: None,
        absolute_folders_there_count,
        empty_value_is_an_entry: true,
        when_none_is_left,
    })
}

/// Remove from PYTHONPATH every entry that means the working folder or a folder in it: an empty or
/// relative one, or an absolute one there. Takes the variables, the rules, and the absolute folder
/// saw's own code comes from or none, which stays and takes the place of a removed entry that named
/// it. Returns the removed entries.
pub fn import_path_off_the_working_directory(variables: &mut BTreeMap<String, String>, rules: &SearchRules, keep: Option<&str>) -> Vec<String> {
    entries_off_the_working_directory(variables, rules, Removal {
        name: PYTHONPATH,
        keep,
        absolute_folders_there_count: true,
        empty_value_is_an_entry: false,
        when_none_is_left: None,
    })
}

/// Unset each of Python's folder settings that names the working folder or a folder in it: a
/// relative folder, or an absolute one there. An empty setting stays. Takes the variables and the
/// rules. Returns each unset setting's name and value.
pub fn interpreter_folder_settings_off_the_working_directory(variables: &mut BTreeMap<String, String>, rules: &SearchRules) -> Vec<(String, String)> {
    let mut unset = Vec::new();
    for name in PYTHON_FOLDER_SETTINGS {
        let Some(key) = key_of(variables, name) else { continue };
        let value = variables[&key].clone();
        if value.is_empty() {
            continue;
        }
        let folders: Vec<&str> = if *name == PYTHONHOME { value.split(rules.separator()).collect() } else { vec![value.as_str()] };
        if folders.iter().any(|folder| names_the_working_folder(folder, rules)) {
            variables.remove(&key);
            unset.push((name.to_string(), value));
        }
    }
    unset
}
