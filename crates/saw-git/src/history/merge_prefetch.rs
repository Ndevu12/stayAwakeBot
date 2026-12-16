//! The blobs reading a merge against its replayed tree asks for, listed from trees alone for one fetch.

use std::collections::BTreeSet;

use saw_utils::encodings::surrogate_escape::decoded;
use saw_utils::encodings::surrogate_text::SurrogateText;

use crate::calls::{CAT_FILE_OBJECT_IDS, DIFF_TREE_ENTRIES};
use crate::history::GitRepo;
use crate::history::reads::{GITLINK_MODE, ObjectReads};

/// List the blobs a merge's read will ask for: those the replayed tree and the merge hold apart, and
/// the parents' blobs at the paths the merge holds. Empty when the trees agree or git cannot list them.
pub fn blobs_read_for(replay: &GitRepo<'_>, merge: &str, parents: &[String], tree: &str) -> Vec<String> {
    let Some(raw) = replay.listing(DIFF_TREE_ENTRIES.with(&[tree, merge]), Vec::new()) else { return Vec::new() };
    let mut blobs = BTreeSet::new();
    let mut paths = Vec::new();
    let mut records = raw.split(|byte| *byte == 0).filter(|record| !record.is_empty());
    while let (Some(header), Some(path)) = (records.next(), records.next()) {
        let header = String::from_utf8_lossy(header);
        let fields: Vec<&str> = header.trim_start_matches(':').split(' ').collect();
        let [old_mode, new_mode, old_oid, new_oid, ..] = fields[..] else { return Vec::new() };
        for (mode, oid) in [(old_mode, old_oid), (new_mode, new_oid)] {
            if mode != GITLINK_MODE && oid.bytes().any(|digit| digit != b'0') {
                blobs.insert(oid.to_string());
            }
        }
        if new_oid.bytes().any(|digit| digit != b'0') {
            paths.push(decoded(path));
        }
    }
    if !paths.is_empty() {
        for parent in parents {
            let held: Vec<(SurrogateText, _)> = replay.entries_at(parent, Some(&paths)).unwrap_or_default();
            blobs.extend(held.into_iter().filter(|(_, entry)| entry.is_blob()).map(|(_, entry)| entry.oid));
        }
    }
    blobs.into_iter().collect()
}

/// Keep the blobs a repository lacks, asking without fetching any. Empty when git cannot say.
pub fn lacking(repo: &GitRepo<'_>, oids: &[String]) -> Vec<String> {
    let fed: Vec<u8> = oids.iter().flat_map(|oid| format!("{oid}\n").into_bytes()).collect();
    let Some(answer) = repo.bytes_fed(CAT_FILE_OBJECT_IDS.call(), fed) else { return Vec::new() };
    String::from_utf8_lossy(&answer).lines().filter_map(|line| line.strip_suffix(" missing")).map(String::from).collect()
}
