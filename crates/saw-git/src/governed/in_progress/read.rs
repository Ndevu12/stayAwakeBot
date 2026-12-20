//! Reads what a command left in progress in the holding copy: its conflicted index entries, the
//! tree the open folder's files take, and a tree of each conflict stage.

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::io;
use std::path::Path;

use saw_platform::sandbox::scratch::Scratch;

use crate::calls::{HASH_OBJECT_STORED_IN_A_COPY, LS_FILES_UNMERGED_IN_A_COPY, LS_TREE_IN_A_COPY, REV_PARSE_QUIETLY_IN_A_COPY, UPDATE_INDEX_ENTRIES_IN_A_COPY, WRITE_TREE_IN_A_COPY};
use crate::governed::listings::IndexEntry;
use crate::governed::{fed, naming_the_index, output_of, succeeded, text_of};
use crate::working_tree::index_lock::copy_index;
use crate::working_tree::listings::native_path;
use crate::{Git, Request};

use super::forms::{id_in, picks_in};
use super::state_files::{operation_files, operation_left};
use super::{CANNOT_CARRY, CANNOT_CARRY_IN_PROGRESS, MERGE, REBASE, Stopped};

const FILE_MODES: [&[u8]; 2] = [b"100644", b"100755"];
const INCOMING_AT: [(&str, &str); 4] = [(MERGE, "MERGE_HEAD"), (REBASE, "rebase-merge/onto"), (super::CHERRY_PICK, "CHERRY_PICK_HEAD"), (super::REVERT, "REVERT_HEAD")];

/// Read the conflicted entries of a holding copy's index, each path's (mode, object, stage)
/// entries. None when the index cannot be read.
pub fn unmerged_entries(git: &Git, work: &Path) -> Option<BTreeMap<Vec<u8>, Vec<IndexEntry>>> {
    let listed = output_of(git, &Request::new(Some(work), LS_FILES_UNMERGED_IN_A_COPY.call()))?;
    let mut found: BTreeMap<Vec<u8>, Vec<IndexEntry>> = BTreeMap::new();
    for record in listed.split(|byte| *byte == 0).filter(|record| !record.is_empty()) {
        let tab = record.iter().position(|byte| *byte == b'\t').unwrap_or(record.len());
        let path = record.get(tab + 1..).unwrap_or_default();
        let parts: Vec<&[u8]> = record[..tab].split(|byte| *byte == b' ').collect();
        let [mode, oid, stage] = parts.as_slice() else { return None };
        if path.is_empty() {
            return None;
        }
        found.entry(path.to_vec()).or_default().push((mode.to_vec(), oid.to_vec(), stage.to_vec()));
    }
    Some(found)
}

/// Read what a command left in progress in the holding copy, and write the tree the open folder's
/// files take. Gives the sentence saying why it cannot be carried when it cannot.
pub fn read(git: &Git, scratch: &Scratch, work: &Path, holding: &Path, base: &str) -> Result<Stopped, &'static str> {
    let stages = unmerged_entries(git, work);
    let cannot = if stages.as_ref().is_some_and(|stages| !stages.is_empty()) { CANNOT_CARRY } else { CANNOT_CARRY_IN_PROGRESS };
    let operation = operation_left(holding);
    let Some(stages) = stages.filter(|_| !operation.is_empty()) else { return Err(cannot) };
    if stages.values().flatten().any(|(mode, _, _)| !FILE_MODES.contains(&mode.as_slice())) {
        return Err(cannot);
    }
    let files = operation_files(holding, operation, base).ok_or(cannot)?;
    let named = |place: &str| files.get(place).map(|data| id_in(data)).unwrap_or_default();
    if (operation == MERGE || operation == REBASE) && named("ORIG_HEAD") != base {
        return Err(cannot);
    }
    if operation == REBASE && (named("rebase-merge/orig-head") != base || named("REBASE_HEAD") != named("rebase-merge/stopped-sha")) {
        return Err(cannot);
    }
    let head = text_of(git, &Request::new(Some(work), REV_PARSE_QUIETLY_IN_A_COPY.with(&["HEAD"])));
    if head.is_empty() || (operation != REBASE && head != base) {
        return Err(cannot);
    }
    let landed = landed_tree(git, scratch, work, holding, &stages, head.len()).unwrap_or_default();
    if landed.is_empty() {
        return Err(cannot);
    }
    let incoming = INCOMING_AT.iter().find(|(named_operation, _)| *named_operation == operation).map(|(_, place)| named(place)).unwrap_or_default();
    let mut entries = Vec::new();
    for (path, listed) in &stages {
        let path = String::from_utf8(path.clone()).map_err(|_| cannot)?;
        for (mode, oid, stage) in listed {
            entries.push((path.clone(), text(mode), text(oid), text(stage)));
        }
    }
    entries.sort();
    let file_digests = files.iter().map(|(place, data)| (place.clone(), crate::governed::written::hex_sha256(data))).collect();
    let picks = picks_in(files.get("rebase-merge/git-rebase-todo").map(Vec::as_slice).unwrap_or_default());
    Ok(Stopped { operation: operation.into(), incoming, landed, head, stages: entries, file_digests, picks, files })
}

fn text(bytes: &[u8]) -> String {
    String::from_utf8_lossy(bytes).into_owned()
}

/// Write the tree the open folder's files take: the holding index, each conflicted path holding
/// the bytes on disk in the holding work tree, conflict markers included. None when it could not.
fn landed_tree(git: &Git, scratch: &Scratch, work: &Path, holding: &Path, stages: &BTreeMap<Vec<u8>, Vec<IndexEntry>>, width: usize) -> Option<String> {
    let folder = scratch.new_dir("the index a stopped update leaves in the folder", None).ok()?;
    let private = folder.join("index");
    let written = (|| {
        copy_index(&holding.join("index"), &private).ok()?;
        let env = naming_the_index(git, &private);
        let mut feed = Vec::new();
        for (path, entries) in stages {
            feed.extend([b"0 ".as_slice(), &vec![b'0'; width], b"\t", path, b"\0"].concat());
            match fs::symlink_metadata(work.join(native_path(path)?)) {
                Err(error) if error.kind() == io::ErrorKind::NotFound => continue,
                Err(_) => return None,
                Ok(found) if !found.is_file() => return None,
                Ok(_) => {}
            }
            let mut request = Request::new(Some(work), HASH_OBJECT_STORED_IN_A_COPY.call());
            request.paths = vec![path.clone()];
            let hashed = text_of(git, &request);
            if hashed.is_empty() {
                return None;
            }
            let by_stage = |wanted: &[u8]| entries.iter().find(|(_, _, stage)| stage.as_slice() == wanted).map(|(mode, _, _)| mode.clone());
            let mode = by_stage(b"2").or_else(|| by_stage(b"3")).or_else(|| by_stage(b"1")).unwrap_or_default();
            feed.extend([mode.as_slice(), b" ", hashed.as_bytes(), b"\t", path, b"\0"].concat());
        }
        let mut request = fed(work, UPDATE_INDEX_ENTRIES_IN_A_COPY.call(), feed.clone());
        request.env = Some(&env);
        if !feed.is_empty() && !succeeded(git, &request) {
            return None;
        }
        let mut request = Request::new(Some(work), WRITE_TREE_IN_A_COPY.call());
        request.env = Some(&env);
        Some(text_of(git, &request)).filter(|tree| !tree.is_empty())
    })();
    scratch.release_path(&folder);
    written
}

/// Write a tree of the objects each conflict stage of the holding copy's index holds, as (tree,
/// paths) one per stage. None for a stage whose tree misses an entry.
pub fn stage_versions(git: &Git, scratch: &Scratch, work: &Path) -> Option<Vec<(String, Vec<Vec<u8>>)>> {
    let stages = unmerged_entries(git, work)?;
    let mut versions = Vec::new();
    for wanted in [b"1", b"2", b"3"] {
        let mut entries: Vec<(Vec<u8>, Vec<u8>, Vec<u8>)> = stages.iter().flat_map(|(path, listed)| {
            listed.iter().filter(|(_, _, stage)| stage.as_slice() == wanted).map(|(mode, oid, _)| (path.clone(), mode.clone(), oid.clone()))
        }).collect();
        entries.sort();
        if entries.is_empty() {
            continue;
        }
        let tree = tree_of(git, scratch, work, &entries)?;
        versions.push((tree, entries.into_iter().map(|(path, _, _)| path).collect()));
    }
    Some(versions)
}

/// Write a tree holding each (path, mode, object) entry, None for one that misses an entry.
fn tree_of(git: &Git, scratch: &Scratch, work: &Path, entries: &[(Vec<u8>, Vec<u8>, Vec<u8>)]) -> Option<String> {
    let folder = scratch.new_dir("the index of one side of a conflict", None).ok()?;
    let private = folder.join("index");
    let written = (|| {
        let env = naming_the_index(git, &private);
        let feed: Vec<u8> = entries.iter().flat_map(|(path, mode, oid)| [mode.as_slice(), b" ", oid, b"\t", path, b"\0"].concat()).collect();
        let mut request = fed(work, UPDATE_INDEX_ENTRIES_IN_A_COPY.call(), feed);
        request.env = Some(&env);
        if !succeeded(git, &request) {
            return None;
        }
        let mut request = Request::new(Some(work), WRITE_TREE_IN_A_COPY.call());
        request.env = Some(&env);
        let tree = text_of(git, &request);
        let listed = output_of(git, &Request::new(Some(work), LS_TREE_IN_A_COPY.with(&[&tree]))).filter(|_| !tree.is_empty())?;
        let mut held = BTreeSet::new();
        for record in listed.split(|byte| *byte == 0) {
            let tab = record.iter().position(|byte| *byte == b'\t').unwrap_or(record.len());
            let parts: Vec<&[u8]> = record[..tab].split(|byte| *byte == b' ').collect();
            if let [mode, _, oid] = parts.as_slice() {
                held.insert((record.get(tab + 1..).unwrap_or_default().to_vec(), mode.to_vec(), oid.to_vec()));
            }
        }
        (held == entries.iter().cloned().collect::<BTreeSet<_>>()).then_some(tree)
    })();
    scratch.release_path(&folder);
    written
}
