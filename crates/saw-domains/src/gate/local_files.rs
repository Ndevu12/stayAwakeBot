//! Reads a checkout's workflows, and the `action.yml` of a local action one of them uses, from its
//! working tree.

use std::collections::BTreeMap;
use std::fs;
use std::path::Path;

use saw_platform::os_text::os_text;
use saw_utils::encodings::surrogate_text::{SurrogateText, SurrogateTextBuilder};
use saw_utils::program_text::decoded_text;

use super::constants::WORKFLOW_DIR;

/// The file names a local action's definition goes by, in the order they are tried.
pub const ACTION_FILES: [&str; 2] = ["action.yml", "action.yaml"];

/// Tell whether a file name ends in a YAML extension after a name of its own.
fn is_yaml_name(name: &SurrogateText) -> bool {
    let name = name.view();
    [".yml", ".yaml"].iter().any(|extension| name.point_count() > extension.len() && name.ends_with(extension))
}

/// Read a file's text, each bad byte sequence written as U+FFFD and every line ending a newline.
fn file_text(path: &Path) -> Option<String> {
    fs::read(path).ok().map(|bytes| decoded_text(&bytes))
}

/// Read each workflow file of a checkout by its path, a name that is not UTF-8 kept byte for byte,
/// none when the folder cannot be listed.
pub fn local_workflows(repo: &Path) -> BTreeMap<SurrogateText, String> {
    let Ok(entries) = fs::read_dir(repo.join(WORKFLOW_DIR)) else { return BTreeMap::new() };
    let mut workflows = BTreeMap::new();
    for entry in entries.flatten() {
        let name = os_text(&entry.file_name());
        if let Some(text) = is_yaml_name(&name).then(|| file_text(&entry.path())).flatten() {
            let mut path = SurrogateTextBuilder::default();
            path.push_str(&format!("{WORKFLOW_DIR}/"));
            path.push_view(name.view());
            workflows.insert(path.finish(), text);
        }
    }
    workflows
}

/// Read the definition of the local action a `uses: ./path` names in a checkout, none when it has
/// none that can be read, and the fault for a path holding a NUL.
pub fn local_action(repo: &Path, uses: &str) -> Result<Option<String>, String> {
    let folder = uses[2..].trim_matches('/');
    if folder.contains('\0') {
        return Err("embedded null byte".to_string());
    }
    Ok(ACTION_FILES.iter().find_map(|name| file_text(&repo.join(folder).join(name))))
}
