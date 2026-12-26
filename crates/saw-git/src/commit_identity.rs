//! Who a commit saw makes names as its author and committer.

use std::collections::BTreeMap;
use std::ffi::{OsStr, OsString};

use saw_platform::env::environment_key;

/// Each author and committer variable a commit is made with, given to git whatever the environment names.
pub type CommitIdentity = Vec<(&'static str, OsString)>;

/// The variables git reads who and when from.
const READ_BY_GIT: [&str; 6] = ["GIT_AUTHOR_NAME", "GIT_AUTHOR_EMAIL", "GIT_AUTHOR_DATE", "GIT_COMMITTER_NAME", "GIT_COMMITTER_EMAIL", "GIT_COMMITTER_DATE"];

/// Give the author and committer the operator's environment names, for a commit the operator's own command makes.
pub fn named_in_the_environment(environment: &BTreeMap<OsString, OsString>) -> CommitIdentity {
    let value = |variable: &str| environment.iter().find(|(name, _)| environment_key(name) == OsStr::new(variable)).map(|(_, value)| value.clone());
    READ_BY_GIT.into_iter().filter_map(|variable| Some((variable, value(variable)?))).collect()
}

/// Name one person as both the author and the committer.
pub fn author_and_committer(name: &str, email: &str) -> CommitIdentity {
    let variables = [("GIT_AUTHOR_NAME", name), ("GIT_COMMITTER_NAME", name), ("GIT_AUTHOR_EMAIL", email), ("GIT_COMMITTER_EMAIL", email)];
    variables.into_iter().map(|(variable, value)| (variable, value.into())).collect()
}
