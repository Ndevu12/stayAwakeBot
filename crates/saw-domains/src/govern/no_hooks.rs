//! Finds saw's lasting empty hooks folder, which every git run of a governed command uses.

use std::path::PathBuf;

use saw_git::folder_guard::{self, Environment as GitEnvironment};
use saw_platform::env::{environment_key, Environment};

/// Find saw's lasting empty hooks folder, made when missing, or why it cannot be used.
pub fn no_hooks_folder(environment: &Environment) -> Result<PathBuf, String> {
    folder_guard::no_hooks_folder(&git_environment(environment))
}

/// Give the environment in the form the git reads take, each name spelled the way this system
/// compares names.
pub fn git_environment(environment: &Environment) -> GitEnvironment {
    environment.os_variables().iter()
        .map(|(name, value)| (environment_key(name).to_string_lossy().into_owned(), value.to_string_lossy().into_owned()))
        .collect()
}
