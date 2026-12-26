//! Reads what a commit records for each file and the blobs themselves.

use std::collections::BTreeMap;
use std::path::Path;

use crate::calls::{CAT_FILE_BLOB, LS_TREE_ALL};
use crate::governed::{FileChange, output_of};
use crate::history::GitRepo;
use crate::history::objects::read_blobs as read_in_batches;
use crate::{Git, Request};

pub const FILE_AND_LINK_MODES: [&str; 3] = ["100644", "100755", "120000"];
const BLOBS_PER_READ: usize = 256;
const LARGEST_BATCHED_BLOB: u64 = 16 << 20;
const MOST_BYTES_PER_READ: u64 = 128 << 20;

/// List each file and link a commit records, by path, with its blob id. None when git could not.
pub fn file_entries(git: &Git, repo: &Path, commit: &str) -> Option<BTreeMap<Vec<u8>, String>> {
    let every = every_entry(git, repo, commit)?.into_iter();
    Some(every.filter(|(_, (mode, _))| FILE_AND_LINK_MODES.contains(&mode.as_str())).map(|(path, (_, id))| (path, id)).collect())
}

/// List what two commits or trees record differently, a removed path with no mode and id. None
/// when git could not.
pub fn changes_between(git: &Git, repo: &Path, before: &str, after: &str) -> Option<Vec<FileChange>> {
    let (before, mut after) = (every_entry(git, repo, before)?, every_entry(git, repo, after)?);
    let mut changes = Vec::new();
    for (path, entry) in before {
        let left = after.remove(&path);
        if left.as_ref() != Some(&entry) {
            let (mode, blob) = left.unwrap_or_default();
            changes.push(FileChange { path, mode, blob });
        }
    }
    changes.extend(after.into_iter().map(|(path, (mode, blob))| FileChange { path, mode, blob }));
    Some(changes)
}

/// List each entry a commit records, by path, with its mode and id. None when git could not.
fn every_entry(git: &Git, repo: &Path, commit: &str) -> Option<BTreeMap<Vec<u8>, (String, String)>> {
    let listed = output_of(git, &Request::new(Some(repo), LS_TREE_ALL.with(&[commit])))?;
    let mut found = BTreeMap::new();
    for record in listed.split(|byte| *byte == 0).filter(|record| !record.is_empty()) {
        let tab = record.iter().position(|byte| *byte == b'\t')?;
        let parts: Vec<&[u8]> = record[..tab].split(|byte| *byte == b' ').collect();
        if parts.len() == 3 {
            found.insert(record[tab + 1..].to_vec(), (String::from_utf8_lossy(parts[0]).into_owned(), String::from_utf8_lossy(parts[2]).into_owned()));
        }
    }
    Some(found)
}

/// Read blobs by id in batches, each one a batch leaves out read alone.
pub fn read_blobs(git: &Git, repo: &Path, ids: &[String]) -> BTreeMap<String, Vec<u8>> {
    let mut unique: Vec<String> = Vec::new();
    for id in ids {
        if !unique.contains(id) {
            unique.push(id.clone());
        }
    }
    let reader = GitRepo::new(repo, git, None);
    let mut contents = BTreeMap::new();
    for batch in unique.chunks(BLOBS_PER_READ) {
        contents.extend(read_in_batches(&reader, batch, LARGEST_BATCHED_BLOB, MOST_BYTES_PER_READ));
        for id in batch {
            if !contents.contains_key(id)
                && let Some(data) = output_of(git, &Request::new(Some(repo), CAT_FILE_BLOB.with(&[id])))
            {
                contents.insert(id.clone(), data);
            }
        }
    }
    contents
}
