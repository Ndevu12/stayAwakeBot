//! Builds the environment a program saw starts sees: saw's own, its search settings kept off the
//! folder saw runs in.

use std::collections::BTreeMap;
use std::ffi::OsString;

use crate::env::Environment;
use crate::search_paths::{SearchRules, path_off_the_working_directory, interpreter_folder_settings_off_the_working_directory, import_path_off_the_working_directory};

/// Return saw's variables with PATH, PYTHONPATH and the interpreter's folder settings kept off the working folder.
pub fn off_the_working_folder(environment: &Environment, rules: &SearchRules) -> BTreeMap<OsString, OsString> {
    let given = environment.variables();
    let mut kept = given.clone();
    path_off_the_working_directory(&mut kept, rules);
    import_path_off_the_working_directory(&mut kept, rules, None);
    interpreter_folder_settings_off_the_working_directory(&mut kept, rules);
    let mut variables = environment.os_variables().clone();
    for name in given.keys().filter(|name| !kept.contains_key(*name)) {
        variables.remove(&OsString::from(name));
    }
    for (name, value) in kept.iter().filter(|(name, value)| given.get(*name) != Some(*value)) {
        variables.insert(OsString::from(name), OsString::from(value));
    }
    variables
}
