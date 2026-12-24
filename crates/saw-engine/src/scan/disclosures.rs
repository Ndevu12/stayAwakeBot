//! What a scan of one local target owes the operator beside its findings: why it cannot be called
//! clean, and the notes on what it did not look at.

use std::collections::BTreeSet;
use std::path::Component;

use saw_detect::matchers::FilePath;
use saw_detect::signatures::Signatures;
use saw_utils::data_value::Value;
use saw_utils::safe_text::plain;

use crate::examiner::folder::exact_name;
use crate::examiner::local::HeldInGit;
use crate::planner::PlannedTarget;

/// The most names one note lists.
const MOST_NAMES_LISTED: usize = 5;

/// The most characters a note shows of one name.
const NAME_LENGTH: usize = 200;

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

/// List every note a target owes the operator, given the folders its walk left out by the folder
/// names alone.
pub fn notes_for(planned: &PlannedTarget, pruned: &BTreeSet<String>) -> Vec<String> {
    let pruning = (!pruned.is_empty()).then(|| "Folders the `exclude_dirs` setting leaves out were not scanned.".to_string());
    [planned.unlooked_at(), planned.where_paths_are_from().map(str::to_string), planned.destination_note(), pruning]
        .into_iter()
        .flatten()
        .filter(|note| !note.is_empty())
        .collect()
}

/// Say which files were read from git and which file has the place of each on disk. None when there are none.
pub fn read_from_git(held: &HeldInGit<'_>) -> Option<String> {
    let read: Vec<(&FilePath, &FilePath)> = held.names().iter().zip(held.shown_instead()).filter(|(name, _)| !held.unread().contains(name)).collect();
    if read.is_empty() && held.behind_the_disk().is_empty() {
        return None;
    }
    let shown = |name: &FilePath| format!("`{}`", plain(name.exact(), NAME_LENGTH));
    let hidden = read.iter().map(|(name, instead)| format!("{} (your folder has {} there)", shown(name), shown(instead)));
    let every: Vec<String> = hidden.chain(held.behind_the_disk().iter().map(|name| format!("{} (your folder has other text there)", shown(name)))).collect();
    let more = if every.len() > MOST_NAMES_LISTED { format!(" and {} more", every.len() - MOST_NAMES_LISTED) } else { String::new() };
    let listed = &every[..every.len().min(MOST_NAMES_LISTED)];
    Some(format!("This disk takes two names in your repository for one, so these files were checked as git holds them: {}{more}.", listed.join(", ")))
}

/// List each file whose place on disk another one has that could not be read from git either, and each repository git could not list.
pub fn not_read_from_git(held: &HeldInGit<'_>) -> Vec<String> {
    let files = held.unread().iter().map(|name| format!("{}: another file has its place on this disk, and git gave no single version of it", plain(name.exact(), NAME_LENGTH)));
    let unlisted = held.unlisted().iter().map(|place| format!("{}: git could not list the files of this repository, and this disk can show one file in the place of another", plain(&exact_name(&place.join(".git")), NAME_LENGTH)));
    files.chain(unlisted).collect()
}
