//! Writes what a commit records at some paths into the operator's working tree the way a move to
//! it writes them, and deletes each path it does not record.

use std::collections::BTreeMap;
use std::fs;
use std::path::Path;

use saw_platform::sandbox::scratch::Scratch;
use saw_platform::sandbox::write;

use crate::calls::LS_TREE_ALL;
use crate::governed::output_of;
use crate::working_tree::checkout_copy::CopyCheckout;
use crate::working_tree::conversion::passes_through_a_link;
use crate::working_tree::listings::{Entry, Listing, entries};
use crate::{Git, Request};
use saw_platform::files::path_of_bytes;

const GITLINK: &[u8] = b"160000";

/// Write what `commit` records at `paths` into `worktree` the way a move to it writes them, and
/// delete each path it does not record. Tells whether every one was written.
pub fn write_files(git: &Git, scratch: &Scratch, repo: &Path, worktree: &Path, commit: &str, paths: &[Vec<u8>]) -> bool {
    let Some(recorded) = landing_entries(git, repo, commit) else { return false };
    let removed: Vec<bool> = paths.iter().filter(|rel| !recorded.contains_key(*rel)).map(|rel| removed(worktree, rel)).collect();
    let whole = removed.iter().all(|done| *done);
    let written: Vec<Vec<u8>> = paths.iter().filter(|rel| recorded.get(*rel).is_some_and(|entry| entry.0 != GITLINK)).cloned().collect();
    if written.is_empty() {
        return whole;
    }
    let (attributes, rest): (Vec<Vec<u8>>, Vec<Vec<u8>>) = written.into_iter().partition(|rel| is_attributes_file(rel));
    let Some(copy) = CopyCheckout::open(git, scratch, repo, commit, worktree, None) else { return false };
    for batch in [attributes, rest] {
        if !batch.is_empty() && copy.write(&batch, false).is_none() {
            return false;
        }
    }
    whole
}

/// List every entry `commit` records under the name a move writes it, None when git could not.
pub(crate) fn landing_entries(git: &Git, repo: &Path, commit: &str) -> Option<BTreeMap<Vec<u8>, Entry>> {
    entries(&output_of(git, &Request::new(Some(repo), LS_TREE_ALL.with(&[commit])))?, Listing::Tree)
}

fn is_attributes_file(rel: &[u8]) -> bool {
    rel == b".gitattributes" || rel.ends_with(b"/.gitattributes")
}

/// Delete a path a commit does not record, and every folder it leaves empty, leaving a path reached
/// through a link and a folder holding anything in place. Tells whether nothing else is left there.
fn removed(worktree: &Path, rel: &[u8]) -> bool {
    let Some(relative) = path_of_bytes(rel) else { return false };
    if passes_through_a_link(worktree, &relative) {
        return false;
    }
    let target = worktree.join(&relative);
    let found = fs::symlink_metadata(&target);
    if found.as_ref().is_ok_and(fs::Metadata::is_dir) {
        let empty = fs::read_dir(&target).map(|mut listed| listed.next().is_none());
        return match empty {
            Ok(true) => fs::remove_dir(&target).is_ok(),
            Ok(false) => true,
            Err(_) => false,
        };
    }
    if found.is_ok() && write::remove_file(&target).is_err() {
        return false;
    }
    let mut parent = target.parent().map(Path::to_path_buf);
    while let Some(folder) = parent.filter(|folder| folder.as_path() != worktree && is_empty_folder(folder)) {
        if fs::remove_dir(&folder).is_err() {
            return false;
        }
        parent = folder.parent().map(Path::to_path_buf);
    }
    true
}

fn is_empty_folder(folder: &Path) -> bool {
    fs::read_dir(folder).is_ok_and(|mut listed| listed.next().is_none())
}
