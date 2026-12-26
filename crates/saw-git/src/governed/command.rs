//! The operator's git command a replay runs: where its repository is named, its settings, git's own
//! flags it keeps, and its subcommand with the arguments typed after it.

use std::collections::BTreeMap;
use std::ffi::OsString;

use crate::command_typing::typed_command::{IDENTITY_VARIABLES, TypedCommand};
use crate::commit_identity::CommitIdentity;

/// Setting keys a replay leaves out of the settings the command gives, written lowercase.
pub const RECURSION_KEYS: [&str; 2] = ["submodule.recurse", "fetch.recursesubmodules"];
const LOCATION_SETTINGS: [&str; 2] = ["core.worktree", "core.bare"];

/// A git command the operator typed, read through git's own options.
#[derive(Debug, Default, Clone)]
pub struct ReplayedCommand {
    /// What names its repository, and the settings it gives.
    pub typed: TypedCommand,
    /// The subcommand.
    pub sub: String,
    /// The arguments after the subcommand.
    pub rest: Vec<String>,
    /// Git's own options a replay keeps, as typed.
    pub flags: Vec<String>,
    /// What `--namespace` names, empty when none.
    pub namespace: String,
}

impl ReplayedCommand {
    /// Make the command a replay runs from one read through git's own options.
    pub fn of(typed: TypedCommand) -> ReplayedCommand {
        ReplayedCommand { sub: typed.sub.clone(), rest: typed.rest.clone(), flags: typed.flags.clone(), namespace: typed.namespace.clone(), typed }
    }

    /// List the options that name the command's repository, in git's own spelling.
    pub fn location_options(&self) -> Vec<String> {
        self.typed.location_options()
    }

    /// List the options that ask git about the command's repository the way the command names it.
    pub fn asking(&self) -> Vec<String> {
        let mut asking = Vec::new();
        for (key, value) in &self.typed.settings {
            if let Some(value) = value.as_ref().filter(|_| LOCATION_SETTINGS.contains(&key.to_ascii_lowercase().as_str())) {
                asking.extend(["-c".to_string(), format!("{key}={value}")]);
            }
        }
        asking.extend(self.location_options());
        asking
    }

    /// Give the variables that name the command's repository.
    pub fn location_variables(&self) -> BTreeMap<OsString, OsString> {
        self.typed.locations.iter().map(|(name, value)| (OsString::from(name), OsString::from(value))).collect()
    }

    /// Name the author and committer the command's environment gives, for each commit a replay
    /// makes.
    pub fn identity(&self) -> CommitIdentity {
        let given = |name: &str| self.typed.identity.iter().rev().find(|(variable, _)| variable == name).map(|(_, value)| OsString::from(value));
        IDENTITY_VARIABLES.iter().filter_map(|name| given(name).map(|value| (*name, value))).collect()
    }

    /// Give a location variable's value, None when the command does not set it.
    pub fn location(&self, name: &str) -> Option<&str> {
        self.typed.locations.iter().rev().find(|(given, _)| given == name).map(|(_, value)| value.as_str())
    }

    /// List the `-c` settings the command gives git, without those that recurse into submodules.
    pub fn settings_given(&self) -> Vec<String> {
        let mut given = Vec::new();
        for (key, value) in &self.typed.settings {
            if RECURSION_KEYS.contains(&key.to_ascii_lowercase().as_str()) {
                continue;
            }
            given.push("-c".to_string());
            given.push(match value {
                Some(value) => format!("{key}={value}"),
                None => key.clone(),
            });
        }
        given
    }
}
