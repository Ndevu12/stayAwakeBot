//! Gives an environment in the form the git reads of a governed command take.

use saw_git::folder_guard::Environment as GitEnvironment;
use saw_platform::env::{environment_key, Environment};

/// Give the environment in the form the git reads take, each name spelled the way this system
/// compares names.
pub fn git_environment(environment: &Environment) -> GitEnvironment {
    environment.os_variables().iter()
        .map(|(name, value)| (environment_key(name).to_string_lossy().into_owned(), value.to_string_lossy().into_owned()))
        .collect()
}
