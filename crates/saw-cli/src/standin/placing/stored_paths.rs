//! Reads the PATHs Windows keeps for the system and for the user the way a new terminal gets them.

use std::env;
use std::path::Path;

use saw_domains::govern::path_entries::{Entry, entries, files_run_for, found_outside, stored_variable, terminal_runs, TerminalRuns};
use saw_domains::govern::users_path::{NotDone, as_a_terminal_gets};
use saw_platform::programs::on_path::PATHEXT;
use saw_platform::registry::{Data, values};
use saw_platform::registry_value::{RawValue, RegistryValue, StoredValue};
use saw_platform::search_paths::PATH;

/// The variables Windows keeps for the system and for the user, each with its name.
pub struct Variables {
    systems: Vec<(String, String)>,
    users: Vec<(String, String)>,
}

impl Variables {
    pub fn read() -> Variables {
        Variables { systems: texts(&RegistryValue::machines_path()), users: texts(&RegistryValue::users_path()) }
    }

    /// Give a variable's value the way the system's own PATH gets it.
    fn for_the_system(&self, name: &str) -> Option<String> {
        stored_variable(&[&self.systems, &self.users], name, &|name| env::var(name).ok())
    }

    /// Give a variable's value the way the user's PATH gets it, where `%PATH%` is the system's.
    pub fn for_the_user(&self, name: &str) -> Option<String> {
        if name.eq_ignore_ascii_case(PATH) {
            return self.for_the_system(name);
        }
        stored_variable(&[&self.users, &self.systems], name, &|name| env::var(name).ok())
    }

    /// Read the system's PATH with its variables replaced.
    pub fn systems_path(&self) -> Result<String, NotDone> {
        as_a_terminal_gets(read(&RegistryValue::machines_path())?.as_ref(), &|name| self.for_the_system(name))
    }

    fn users_path(&self) -> Result<String, NotDone> {
        as_a_terminal_gets(read(&RegistryValue::users_path())?.as_ref(), &|name| self.for_the_user(name))
    }
}

fn read(path: &RegistryValue) -> Result<Option<RawValue>, NotDone> {
    path.read().map_err(|error| NotDone::NotRead(error.to_string()))
}

/// List the text values kept beside a stored PATH.
fn texts(path: &RegistryValue) -> Vec<(String, String)> {
    let kept = values(path.hive, &path.key, false).unwrap_or_default();
    kept.into_iter().filter_map(|(name, data)| if let Data::Text(text) = data { Some((name, text)) } else { None }).collect()
}

/// The entries of the stored PATHs a new terminal searches.
pub struct StoredPaths {
    systems: Vec<Entry>,
    users: Vec<Entry>,
}

impl StoredPaths {
    pub fn read() -> Result<StoredPaths, NotDone> {
        let variables = Variables::read();
        Ok(StoredPaths { systems: entries(&variables.systems_path()?), users: entries(&variables.users_path()?) })
    }

    /// Tell what a new terminal runs for a tool.
    pub fn new_terminal_runs(&self, tool: &str, saws: &str) -> TerminalRuns {
        terminal_runs(&self.systems, &self.users, saws, &|folder| holds(folder, tool))
    }

    /// Tell whether a new terminal finds a tool outside saw's folder, none when that is not known.
    pub fn find(&self, tool: &str, saws: &str) -> Option<bool> {
        found_outside(&[self.systems.as_slice(), &self.users].concat(), saws, &|folder| holds(folder, tool))
    }
}

/// Tell what this terminal runs for a tool.
pub fn this_terminal_runs(tool: &str, saws: &str) -> TerminalRuns {
    let here = entries(&env::var_os(PATH).unwrap_or_default().to_string_lossy());
    terminal_runs(&[], &here, saws, &|folder| holds(folder, tool))
}

/// Tell whether a folder holds a file cmd or PowerShell runs for a tool's name.
fn holds(folder: &str, tool: &str) -> bool {
    files_run_for(tool, &env::var(PATHEXT).unwrap_or_default()).iter().any(|name| Path::new(folder).join(name).is_file())
}
