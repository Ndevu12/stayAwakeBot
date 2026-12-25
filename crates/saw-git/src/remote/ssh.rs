//! Builds what an SSH clone of a GitHub repository runs with: its address, and the variables that
//! keep ssh and git from asking anything.

use std::collections::BTreeMap;
use std::ffi::OsString;

use saw_platform::env::environment_key;

/// The ssh command a clone runs when the environment names none: no questions, a bounded connect.
pub const SSH_COMMAND: &str = "ssh -o BatchMode=yes -o ConnectTimeout=15";

/// The variable that names the ssh command git runs.
const SSH_COMMAND_VARIABLE: &str = "GIT_SSH_COMMAND";

/// The variables an SSH clone runs with: no prompt, no editor, and an empty askpass.
const SSH_VARIABLES: [(&str, &str); 3] = [("GIT_TERMINAL_PROMPT", "0"), ("GIT_EDITOR", "true"), ("GIT_ASKPASS", "")];

/// Write the SSH address of a repository slug.
pub fn ssh_url(slug: &str) -> String {
    format!("git@github.com:{slug}.git")
}

/// List the variables an SSH clone adds to an inherited environment, the ssh command included when
/// that environment names none.
pub fn ssh_variables(inherited: &BTreeMap<OsString, OsString>) -> Vec<(OsString, OsString)> {
    let named = inherited.keys().any(|key| environment_key(key) == SSH_COMMAND_VARIABLE);
    let command = (!named).then(|| (OsString::from(SSH_COMMAND_VARIABLE), OsString::from(SSH_COMMAND)));
    SSH_VARIABLES.iter().map(|(key, value)| (OsString::from(key), OsString::from(value))).chain(command).collect()
}
