//! Lists the other versions of files a stopped update brings: each incoming commit's, the holding
//! copy's HEAD's after a rebase moved it, and each commit a sequence has yet to apply.

use std::path::Path;

use crate::attributes::regular_file;
use crate::calls::{DIFF_NAMES_IN_A_COPY, DIFF_NAMES_OF_A_COMMIT, DIFF_RAW_IN_A_COPY, LS_TREE_NAMES_IN_A_COPY, LS_TREE_NAMES_OF_A_COMMIT, MERGE_BASE_OF_TWO_IN_A_COPY, REV_PARSE_QUIETLY, REV_PARSE_QUIETLY_IN_A_COPY};
use crate::governed::{output_of, text_of};
use saw_platform::files::presence::anything_at;
use crate::{Call, Git, Request};

use super::forms::{is_abbreviation, is_object_id, lines};
use super::{CHERRY_PICK, LARGEST_STATE_FILE, MERGE, REBASE, REVERT};

/// A version of some paths: the commit or tree that holds them, and the paths.
pub type Version = (String, Vec<Vec<u8>>);

const INCOMING_PLACES: [(&str, &str); 5] = [("MERGE_HEAD", MERGE), ("rebase-merge/onto", REBASE), ("rebase-apply/onto", REBASE), ("CHERRY_PICK_HEAD", CHERRY_PICK), ("REVERT_HEAD", REVERT)];
const FILE_AND_LINK_MODES: [&[u8]; 3] = [b"100644", b"100755", b"120000"];

fn names(git: &Git, work: &Path, call: Call) -> Option<Vec<Vec<u8>>> {
    let listed = output_of(git, &Request::new(Some(work), call))?;
    Some(listed.split(|byte| *byte == 0).filter(|name| !name.is_empty()).map(<[u8]>::to_vec).collect())
}

/// List the other versions of files a stopped update brings, None when they cannot be listed.
pub fn versions_brought(git: &Git, work: &Path, base: &str, operation: &str, incoming: &[String], head: &str, left: &[String]) -> Option<Vec<Version>> {
    let mut versions = Vec::new();
    for commit in incoming {
        if operation == CHERRY_PICK || operation == REVERT {
            versions.push(as_applied(git, work, operation, commit)?);
            continue;
        }
        let parted = text_of(git, &Request::new(Some(work), MERGE_BASE_OF_TWO_IN_A_COPY.with(&[base, commit])));
        let listed = if parted.is_empty() { names(git, work, LS_TREE_NAMES_IN_A_COPY.with(&[commit])) } else { names(git, work, DIFF_NAMES_IN_A_COPY.with(&[&parted, commit])) };
        versions.push((commit.clone(), listed?));
    }
    if head != base && !incoming.iter().any(|commit| commit == head) {
        versions.push((head.to_string(), names(git, work, DIFF_NAMES_IN_A_COPY.with(&[base, head]))?));
    }
    for commit in left {
        versions.push(as_applied(git, work, operation, commit)?);
    }
    Some(versions)
}

/// Name the version of the paths a commit changes that applying it brings: the commit's own when
/// it is picked, its parent's when it is reverted.
fn as_applied(git: &Git, work: &Path, operation: &str, commit: &str) -> Option<Version> {
    let changed = changed_by(git, work, commit)?;
    if operation != REVERT {
        return Some((commit.to_string(), changed));
    }
    let parent = text_of(git, &Request::new(Some(work), REV_PARSE_QUIETLY_IN_A_COPY.with(&[&format!("{commit}^")])));
    (!parent.is_empty()).then_some((parent, changed))
}

/// List the paths a commit changes from its first parent, or every path of a commit with none.
/// None when git could not list them.
pub fn changed_by(git: &Git, repo: &Path, commit: &str) -> Option<Vec<Vec<u8>>> {
    let parent = text_of(git, &Request::new(Some(repo), REV_PARSE_QUIETLY.with(&[&format!("{commit}^")])));
    if parent.is_empty() { names(git, repo, LS_TREE_NAMES_OF_A_COMMIT.with(&[commit])) } else { names(git, repo, DIFF_NAMES_OF_A_COMMIT.with(&[&parent, commit])) }
}

/// List each file or link `head` records that differs from `base` in a holding copy. None when git
/// could not list them.
pub fn files_brought(git: &Git, work: &Path, base: &str, head: &str) -> Option<Vec<Vec<u8>>> {
    if base == head {
        return Some(Vec::new());
    }
    let listed = output_of(git, &Request::new(Some(work), DIFF_RAW_IN_A_COPY.with(&[base, head])))?;
    let fields: Vec<&[u8]> = listed.split(|byte| *byte == 0).collect();
    let mut found = Vec::new();
    for pair in fields.chunks_exact(2) {
        let modes: Vec<&[u8]> = pair[0].split(|byte| *byte == b' ').collect();
        if modes.len() >= 2 && FILE_AND_LINK_MODES.contains(&modes[1]) {
            found.push(pair[1].to_vec());
        }
    }
    Some(found)
}

/// Read the commits an operation in progress in a holding git directory brings: the operation and
/// their ids, none when they cannot be read.
pub fn incoming_commits(holding: &Path) -> (&'static str, Vec<String>) {
    for (place, operation) in INCOMING_PLACES {
        let Some(data) = regular_file(&holding.join(place), LARGEST_STATE_FILE) else { continue };
        let named: Vec<&[u8]> = data.split(|byte| byte.is_ascii_whitespace() || *byte == 0x0b).filter(|word| !word.is_empty()).collect();
        let whole = !named.is_empty() && named.iter().all(|word| is_object_id(word));
        return (operation, if whole { named.iter().map(|word| String::from_utf8_lossy(word).into_owned()).collect() } else { Vec::new() });
    }
    ("", Vec::new())
}

/// Read the commits a stopped sequence of cherry-picks or reverts has yet to apply, with which it
/// is: empty when none is under way, None when its list cannot be read.
pub fn sequence_left(git: &Git, work: &Path, holding: &Path) -> Option<(&'static str, Vec<String>)> {
    if !anything_at(&holding.join("sequencer")) {
        return Some(("", Vec::new()));
    }
    let todo = regular_file(&holding.join("sequencer").join("todo"), LARGEST_STATE_FILE)?;
    let (mut operation, mut commits) = ("", Vec::new());
    for line in lines(&todo) {
        if line.trim_ascii().is_empty() || line.starts_with(b"#") {
            continue;
        }
        let words: Vec<&[u8]> = line.splitn(3, |byte| *byte == b' ').collect();
        let named = match words[0] {
            b"pick" => CHERRY_PICK,
            b"revert" => REVERT,
            _ => return None,
        };
        if words.len() < 2 || !(operation.is_empty() || operation == named) || !is_abbreviation(words[1]) {
            return None;
        }
        operation = named;
        let full = text_of(git, &Request::new(Some(work), REV_PARSE_QUIETLY_IN_A_COPY.with(&[&format!("{}^{{commit}}", String::from_utf8_lossy(words[1]))])));
        if !is_object_id(full.as_bytes()) {
            return None;
        }
        commits.push(full);
    }
    Some((operation, commits))
}

/// Name the operation in progress in a holding git directory: merge when a merge is under way,
/// else rebase.
pub fn operation_in(holding: &Path) -> &'static str {
    if anything_at(&holding.join("MERGE_HEAD")) { MERGE } else { REBASE }
}
