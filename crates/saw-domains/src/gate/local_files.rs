//! Reads a checkout's workflows, and the `action.yml` of a local action one of them uses, from its
//! working tree.

use std::collections::BTreeMap;
use std::fs;
use std::path::Path;

use saw_utils::program_text::decoded_text;

use super::constants::WORKFLOW_DIR;

/// The file names a local action's definition goes by, in the order they are tried.
pub const ACTION_FILES: [&str; 2] = ["action.yml", "action.yaml"];

/// Tell whether a file name ends in a YAML extension after a name of its own.
fn is_yaml_name(name: &str) -> bool {
    [".yml", ".yaml"].iter().any(|extension| name.len() > extension.len() && name.ends_with(extension))
}

/// Read a file's text, each bad byte sequence written as U+FFFD and every line ending a newline.
fn file_text(path: &Path) -> Option<String> {
    fs::read(path).ok().map(|bytes| decoded_text(&bytes))
}

/// Read each workflow file of a checkout by its path, none when the folder cannot be listed.
pub fn local_workflows(repo: &Path) -> BTreeMap<String, String> {
    let Ok(entries) = fs::read_dir(repo.join(WORKFLOW_DIR)) else { return BTreeMap::new() };
    let mut workflows = BTreeMap::new();
    for entry in entries.flatten() {
        let name = entry.file_name().to_string_lossy().into_owned();
        if let Some(text) = is_yaml_name(&name).then(|| file_text(&entry.path())).flatten() {
            workflows.insert(format!("{WORKFLOW_DIR}/{name}"), text);
        }
    }
    workflows
}

/// Read the definition of the local action a `uses: ./path` names in a checkout, none when it has
/// none that can be read.
pub fn local_action(repo: &Path, uses: &str) -> Option<String> {
    let folder = repo.join(uses[2..].trim_matches('/'));
    ACTION_FILES.iter().find_map(|name| file_text(&folder.join(name)))
}
