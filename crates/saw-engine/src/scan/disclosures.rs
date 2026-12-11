//! What a scan of one local target owes the operator beside its findings: why it cannot be called
//! clean, and the notes on what it did not look at.

use std::collections::BTreeSet;
use std::path::Component;

use saw_detect::signatures::Signatures;
use saw_utils::data_value::Value;

use crate::planner::PlannedTarget;

/// The folder names the workflow matcher keys on in its code, beside the signatures' own.
const ANCHORS_IN_CODE: [&str; 2] = [".github", "workflows"];

/// List the folder names a signature's file globs key on. Takes the signatures. Returns them.
pub fn anchored_segments(signatures: &Signatures) -> BTreeSet<String> {
    let mut found: BTreeSet<String> = ANCHORS_IN_CODE.iter().map(|name| name.to_string()).collect();
    for signature in signatures.every_signature() {
        let globs: Vec<String> = match signature.get("file_globs") {
            Some(Value::List(items)) => items.iter().filter_map(|item| item.as_text().map(str::to_string)).collect(),
            Some(Value::Text(text)) => text.chars().map(String::from).collect(),
            _ => Vec::new(),
        };
        for glob in globs {
            let parts: Vec<&str> = glob.split('/').collect();
            found.extend(parts[..parts.len() - 1].iter().filter(|part| !part.is_empty() && !part.contains('*')).map(|part| part.to_string()));
        }
    }
    found
}

/// Say why a target cannot be called clean: it sits inside a folder a signature's place keys on,
/// with no repository above it. Takes the target and the signatures. Returns the reason, or None.
pub fn unsure_reason(planned: &PlannedTarget, signatures: &Signatures) -> Option<String> {
    if planned.paths_are_project_relative() {
        return None;
    }
    let root = planned.scan_root();
    let parts: BTreeSet<String> = root.components().filter_map(|part| match part {
        Component::Normal(name) => Some(name.to_string_lossy().into_owned()),
        _ => None,
    }).collect();
    let cut: Vec<String> = anchored_segments(signatures).intersection(&parts).cloned().collect();
    if cut.is_empty() {
        return None;
    }
    Some(format!(
        "this path sits inside `{}` and nothing above it is a repository, so the checks that key on where a file sits in a \
         project could not be evaluated here — scan the folder the project starts at to get them",
        cut.join("`, `")
    ))
}

/// List every note a target owes the operator. Takes the target and the folders its walk left
/// out. Returns the notes.
pub fn notes_for(planned: &PlannedTarget, pruned: &BTreeSet<String>) -> Vec<String> {
    let pruning = (!planned.is_repo() && !pruned.is_empty()).then(|| "Folders the `exclude_dirs` setting leaves out were not scanned.".to_string());
    [planned.unlooked_at(), planned.where_paths_are_from().map(str::to_string), planned.destination_note(), pruning]
        .into_iter()
        .flatten()
        .filter(|note| !note.is_empty())
        .collect()
}
