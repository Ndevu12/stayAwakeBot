//! Reads what a commit records for each file and the blobs themselves.

use std::collections::BTreeMap;
use std::path::Path;

use crate::calls::{CAT_FILE_BLOB, LS_TREE_ALL};
use crate::governed::output_of;
use crate::history::GitRepo;
use crate::history::objects::read_blobs as read_in_batches;
use crate::{Git, Request};

const FILE_AND_LINK_MODES: [&[u8]; 3] = [b"100644", b"100755", b"120000"];
const BLOBS_PER_READ: usize = 256;
const LARGEST_BATCHED_BLOB: u64 = 16 << 20;
const MOST_BYTES_PER_READ: u64 = 128 << 20;

/// List each file and link a commit records, by path, with its blob id. None when git could not.
pub fn file_entries(git: &Git, repo: &Path, commit: &str) -> Option<BTreeMap<Vec<u8>, String>> {
    let listed = output_of(git, &Request::new(Some(repo), LS_TREE_ALL.with(&[commit])))?;
    let mut found = BTreeMap::new();
    for record in listed.split(|byte| *byte == 0).filter(|record| !record.is_empty()) {
        let tab = record.iter().position(|byte| *byte == b'\t')?;
        let parts: Vec<&[u8]> = record[..tab].split(|byte| *byte == b' ').collect();
        if parts.len() == 3 && FILE_AND_LINK_MODES.contains(&parts[0]) {
            found.insert(record[tab + 1..].to_vec(), String::from_utf8_lossy(parts[2]).into_owned());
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
