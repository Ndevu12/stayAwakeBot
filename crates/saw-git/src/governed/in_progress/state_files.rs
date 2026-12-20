//! Reads the files git keeps for an operation in progress in the holding copy, each checked against
//! the form git writes it in, and the commits, trees and branch they name.

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::Path;

use crate::attributes::regular_file;
use saw_platform::files::presence::anything_at;

use super::forms::{Form, REBASE_STATE, form_of, id_in, in_form, lines, rebase_state_form, second_word, words};
use super::{CHERRY_PICK, LARGEST_STATE_FILE, MERGE, REBASE, REVERT, STAGED};

const MARKERS: [(&str, &str); 4] = [("rebase-merge", REBASE), ("MERGE_HEAD", MERGE), ("CHERRY_PICK_HEAD", CHERRY_PICK), ("REVERT_HEAD", REVERT)];
const NOT_CARRIED: [&str; 2] = ["rebase-apply", "sequencer"];
const PREPARED_MESSAGES: [&str; 2] = ["MERGE_MSG", "SQUASH_MSG"];
const REBASE_STATE_NEEDED: [&str; 7] = ["head-name", "onto", "orig-head", "git-rebase-todo", "done", "end", "msgnum"];

fn needed(operation: &str) -> &'static [&'static str] {
    match operation {
        MERGE => &["MERGE_HEAD", "MERGE_MSG", "MERGE_MODE", "ORIG_HEAD"],
        REBASE => &["REBASE_HEAD", "ORIG_HEAD", "MERGE_MSG"],
        CHERRY_PICK => &["CHERRY_PICK_HEAD", "MERGE_MSG"],
        REVERT => &["REVERT_HEAD", "MERGE_MSG"],
        _ => &[],
    }
}

fn kept_when_present(operation: &str) -> &'static [&'static str] {
    if operation == STAGED { &["MERGE_MSG", "SQUASH_MSG", "AUTO_MERGE", "ORIG_HEAD"] } else { &["AUTO_MERGE"] }
}

/// Name the operation a command left in progress in a holding git directory: merge, rebase,
/// cherry-pick, revert or staged, empty when none is left that saw brings into a folder.
pub fn operation_left(holding: &Path) -> &'static str {
    if NOT_CARRIED.iter().any(|name| anything_at(&holding.join(name))) {
        return "";
    }
    let found: Vec<&'static str> = MARKERS.iter().filter(|(marker, _)| anything_at(&holding.join(marker))).map(|(_, operation)| *operation).collect();
    match found.as_slice() {
        [one] => one,
        [] if PREPARED_MESSAGES.iter().any(|name| anything_at(&holding.join(name))) => STAGED,
        _ => "",
    }
}

/// Read the files git keeps for an operation in progress in a holding git directory, by their
/// place in a git directory. None when one is missing or not in the form git writes it in.
pub fn operation_files(holding: &Path, operation: &str, base: &str) -> Option<BTreeMap<String, Vec<u8>>> {
    let mut names: Vec<String> = needed(operation).iter().map(|name| name.to_string()).collect();
    names.extend(kept_when_present(operation).iter().filter(|name| anything_at(&holding.join(name))).map(|name| name.to_string()));
    if operation == REBASE {
        let mut listed: Vec<String> = fs::read_dir(holding.join(REBASE_STATE)).ok()?.map(|entry| entry.map(|entry| entry.file_name().to_string_lossy().into_owned())).collect::<Result<_, _>>().ok()?;
        listed.sort();
        if listed.iter().any(|name| rebase_state_form(name).is_none()) || !REBASE_STATE_NEEDED.iter().all(|name| listed.iter().any(|found| found == name)) {
            return None;
        }
        names.extend(listed.iter().map(|name| format!("{REBASE_STATE}/{name}")));
    }
    let mut files = BTreeMap::new();
    for name in names {
        if files.contains_key(&name) {
            continue;
        }
        let data = regular_file(&holding.join(&name), LARGEST_STATE_FILE)?;
        if !in_form(form_of(&name)?, &data) {
            return None;
        }
        files.insert(name, data);
    }
    if operation == STAGED && files.get("ORIG_HEAD").map(|data| id_in(data)).unwrap_or_default() != base {
        files.remove("ORIG_HEAD");
    }
    Some(files)
}

/// Collect every commit an operation's files name.
pub fn commits_named(files: &BTreeMap<String, Vec<u8>>) -> BTreeSet<String> {
    let mut named = BTreeSet::new();
    for (place, data) in files {
        match form_of(place) {
            Some(Form::OneCommit) => {
                named.insert(id_in(data));
            }
            Some(Form::Todo) => named.extend(lines(data).into_iter().filter(|line| line.starts_with(b"pick ")).map(|line| String::from_utf8_lossy(second_word(line)).into_owned())),
            Some(Form::CommitLines) => named.extend(lines(data).into_iter().flat_map(words).map(|word| String::from_utf8_lossy(word).into_owned())),
            _ => {}
        }
    }
    named
}

/// Collect every tree an operation's files name.
pub fn trees_named(files: &BTreeMap<String, Vec<u8>>) -> BTreeSet<String> {
    files.iter().filter(|(place, _)| form_of(place) == Some(Form::OneTree)).map(|(_, data)| id_in(data)).collect()
}

/// Read the branch a rebase replays: its ref, `detached HEAD`, or empty for any other operation.
/// None for a name that is not UTF-8.
pub fn branch_named(files: &BTreeMap<String, Vec<u8>>) -> Option<String> {
    files.get(&format!("{REBASE_STATE}/head-name")).map_or(Some(String::new()), |data| std::str::from_utf8(data).ok().map(|named| named.trim().to_string()))
}
