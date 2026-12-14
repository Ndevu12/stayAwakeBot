//! The user-owned persistence locations whose unreadability must withhold an all-clear, each
//! folder that holds records expanded into the records it holds.

use std::fs;
use std::path::{Path, PathBuf};

use crate::host::autorun::name_order::text_order;

/// The label of a launch-agent or service folder.
pub const AGENT_LABEL: &str = "launch-agent / service dir";
/// The label of a self-hosted runner's install folder.
pub const RUNNER_LABEL: &str = "self-hosted-runner dir";
/// The label of a git hooks folder.
pub const HOOKS_LABEL: &str = "git hooks dir";
/// The label of a shell startup file.
pub const ANCHOR_LABEL: &str = "shell startup file";
/// The label of an SSH authorized keys file.
pub const SSH_LABEL: &str = "SSH authorized_keys";

const RUNNER_MARKER: &str = ".runner";
const SSH_AUTHORIZED_KEYS: [&str; 2] = ["authorized_keys", "authorized_keys2"];
const RECORD_SUBFOLDER_DEPTH: usize = 1;

/// The locations the detection probes read, taken from their own definitions.
pub struct CertifiedPlaces {
    pub home: PathBuf,
    pub persistence_dirs: Vec<PathBuf>,
    pub runner_dirs: Vec<PathBuf>,
    pub shell_rc_locations: Vec<PathBuf>,
    pub git_hook_dirs: Vec<PathBuf>,
}

/// Name every path inside a folder, sorted, and inside its subfolders to a depth, without grading
/// any: the grading is asked once, of each. Takes the folder and the depth. Returns the paths, none
/// when the folder cannot be listed.
fn record_paths(folder: &Path, depth: usize) -> Vec<PathBuf> {
    let Ok(listed) = fs::read_dir(folder) else {
        return Vec::new();
    };
    let Ok(mut names) = listed.map(|child| child.map(|child| child.file_name())).collect::<Result<Vec<_>, _>>() else {
        return Vec::new();
    };
    names.sort_by_key(|name| text_order(name));
    let mut found = Vec::new();
    for name in names {
        let child = folder.join(name);
        found.push(child.clone());
        if depth > 0 {
            found.extend(record_paths(&child, depth - 1));
        }
    }
    found
}

/// List the locations to certify, each labelled, a folder that holds records followed by its
/// records. Takes the places. Returns the labelled paths.
pub fn must_verify_locations(places: &CertifiedPlaces) -> Vec<(&'static str, PathBuf)> {
    let ssh = places.home.join(".ssh");
    let mut locations: Vec<(&'static str, PathBuf)> = places.persistence_dirs.iter().map(|dir| (AGENT_LABEL, dir.clone())).collect();
    locations.extend(places.runner_dirs.iter().map(|dir| (RUNNER_LABEL, dir.clone())));
    locations.extend(SSH_AUTHORIZED_KEYS.iter().map(|name| (SSH_LABEL, ssh.join(name))));
    locations.extend(places.shell_rc_locations.iter().map(|path| (ANCHOR_LABEL, path.clone())));
    locations.extend(places.git_hook_dirs.iter().map(|dir| (HOOKS_LABEL, dir.clone())));
    locations.extend(places.runner_dirs.iter().map(|dir| (RUNNER_LABEL, dir.join(RUNNER_MARKER))));
    let mut expanded = Vec::new();
    for (label, path) in locations {
        let holds_records = [AGENT_LABEL, ANCHOR_LABEL, HOOKS_LABEL].contains(&label);
        let records = if holds_records { record_paths(&path, RECORD_SUBFOLDER_DEPTH) } else { Vec::new() };
        expanded.push((label, path));
        expanded.extend(records.into_iter().map(|record| (label, record)));
    }
    expanded
}
