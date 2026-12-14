//! Reads this process's environment the way Python's `os.environ` reads it: each variable once,
//! with the value of its first entry.

use std::collections::{HashMap, HashSet};
use std::ffi::OsString;

use super::names::environment_key;

/// Hold given variables the way `os.environ` holds the process environment, in the order given. A
/// name given twice keeps the value of its first entry. On Windows, names that differ only in case
/// are one variable, keyed in upper case, in the place of its first spelling and holding the value
/// of its last. Takes the variables in the order the system gives them. Returns each variable once.
pub fn as_os_environ(given: impl IntoIterator<Item = (OsString, OsString)>) -> Vec<(OsString, OsString)> {
    let mut seen = HashSet::new();
    let first_entries: Vec<(OsString, OsString)> = given.into_iter().filter(|(name, _)| seen.insert(name.clone())).collect();
    let mut kept: Vec<(OsString, OsString)> = Vec::with_capacity(first_entries.len());
    let mut place_of: HashMap<OsString, usize> = HashMap::new();
    for (name, value) in first_entries {
        let key = environment_key(&name);
        match place_of.get(&key) {
            Some(&place) => kept[place].1 = value,
            None => {
                place_of.insert(key.clone(), kept.len());
                kept.push((key, value));
            }
        }
    }
    kept
}

/// Read this process's environment the way `os.environ` reads it. Returns each variable once, in
/// the order the system gives them.
pub fn process_environment() -> Vec<(OsString, OsString)> {
    as_os_environ(std::env::vars_os())
}
