//! Gives the PATH saw looks the programs it starts up on and hands them, without entries that name
//! no absolute folder or a folder saw or a command runs in that holds no system program folder.

use std::collections::BTreeMap;
use std::env;
use std::ffi::{OsStr, OsString};
use std::path::{Path, PathBuf};

use crate::env::{environment_key, Environment};
use crate::files::same_file;
use crate::sandbox::paths::real_path;
use crate::search_paths::{PATH, SearchRules, guards_absolute_folders, is_the_working_folder_or_in_it, system_program_folders};
use crate::working_folder::WorkingFolder;

/// The PATH entries taken out: those that name no absolute folder, and the absolute folders that
/// are a folder saw or a command runs in, or lie in one.
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct LeftOut {
    pub not_absolute: Vec<String>,
    pub in_a_working_folder: Vec<String>,
}

impl LeftOut {
    /// Tell whether no entry was taken out.
    pub fn is_empty(&self) -> bool {
        self.not_absolute.is_empty() && self.in_a_working_folder.is_empty()
    }
}

/// Give the entries of this process's PATH to tell its owner about.
pub fn path_entries_to_tell() -> LeftOut {
    let environment = Environment::from_process();
    let Some(path) = environment.os_value(PATH) else { return LeftOut::default() };
    entries_to_tell(path, &SearchRules::for_this_process(&environment))
}

/// Give the entries of a PATH that no program saw starts is looked up in or handed, without an empty one on Windows.
pub fn entries_to_tell(path: &OsStr, rules: &SearchRules) -> LeftOut {
    let mut left_out = split(path, rules, &[]).1;
    left_out.not_absolute.retain(|entry| !(rules.windows && entry.is_empty()));
    left_out
}

/// Give the PATH a program saw starts is looked up on and handed, for a command run in or acting on
/// these folders: the system's program folders when no folder is kept, none when it names none.
pub fn program_path(path: &OsStr, command_folders: &[&Path]) -> Option<OsString> {
    let environment = Environment::from_process();
    let (kept, left_out) = split(path, &SearchRules::for_this_process(&environment), command_folders);
    if left_out.is_empty() {
        return Some(path.to_os_string());
    }
    let joined = (!kept.is_empty()).then(|| env::join_paths(&kept).ok()).flatten();
    joined.or_else(|| system_program_folders(environment.variables(), cfg!(windows)).map(OsString::from))
}

/// Give an environment to look programs up in, its PATH made the `program_path` of it.
pub fn for_lookups(environment: &Environment) -> Environment {
    Environment::from_os_variables(with_program_path(environment.os_variables(), &[]))
}

/// Tell whether a program file lies in the folder saw runs in, when that holds none of the system's
/// own program folders, and not beside saw's own program.
pub fn lies_in_the_working_folder(program: &Path) -> bool {
    let environment = Environment::from_process();
    let rules = SearchRules::for_this_process(&environment);
    let place = real_path(program);
    let Some(folder) = place.parent() else { return false };
    guards_absolute_folders(&rules, environment.variables()) && is_the_working_folder_or_in_it(folder, &rules) && !is_beside_saw(folder)
}

fn is_beside_saw(folder: &Path) -> bool {
    let saw = env::current_exe().map(|saw| real_path(&saw));
    saw.ok().and_then(|saw| saw.parent().map(Path::to_path_buf)).is_some_and(|saws| saws == folder || same_file(&saws, folder))
}

/// Give a program's environment with its PATH, when set, made the `program_path` of it.
pub fn with_program_path(variables: &BTreeMap<OsString, OsString>, command_folders: &[&Path]) -> BTreeMap<OsString, OsString> {
    let path_name = environment_key(OsStr::new(PATH));
    let mut given = variables.clone();
    let names: Vec<OsString> = given.keys().filter(|name| environment_key(name) == path_name).cloned().collect();
    for name in names {
        match program_path(&given[&name], command_folders) {
            Some(path) => given.insert(name, path),
            None => given.remove(&name),
        };
    }
    given
}

/// Split a PATH into the folders it keeps, in order, and the entries taken out, for a command run in
/// or acting on these folders as well as in the rules' working folder.
pub fn split(path: &OsStr, rules: &SearchRules, command_folders: &[&Path]) -> (Vec<PathBuf>, LeftOut) {
    let command_rules = command_folders.iter().map(|folder| SearchRules { working_folder: Some(folder.to_path_buf()), ..rules.clone() });
    let variables = Environment::from_process().variables().clone();
    let guarded_rules = std::iter::once(rules.clone()).chain(command_rules).filter(|rules| guards_absolute_folders(rules, &variables));
    let guarded: Vec<WorkingFolder> = guarded_rules.filter_map(|rules| WorkingFolder::of(&rules)).collect();
    let mut left_out = LeftOut::default();
    let mut kept = Vec::new();
    for entry in env::split_paths(path) {
        let shown = entry.to_string_lossy().into_owned();
        if !entry.is_absolute() {
            left_out.not_absolute.push(shown);
        } else if guarded.iter().any(|working| working.holds(&entry)) {
            left_out.in_a_working_folder.push(shown);
        } else {
            kept.push(entry);
        }
    }
    (kept, left_out)
}
