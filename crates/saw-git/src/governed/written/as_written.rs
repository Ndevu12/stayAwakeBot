//! Produces each path's bytes in the form a move to a commit writes into the operator's working
//! tree: checked out in a repository saw makes over the operator's objects and attributes.

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::Path;

use saw_platform::sandbox::scratch::Scratch;

use crate::Git;
use crate::attributes::regular_file;
use crate::working_tree::checkout_copy::CopyCheckout;

const LARGEST_WRITTEN_FILE: u64 = 1 << 40;

/// Produce each path's bytes in the form a move to `commit` writes into `repo`'s working tree, the
/// commit read also from `also_objects`. None when git could not produce every one.
pub fn bytes_as_written(git: &Git, scratch: &Scratch, repo: &Path, commit: &str, paths: &[Vec<u8>], also_objects: &Path) -> Option<BTreeMap<Vec<u8>, Vec<u8>>> {
    if paths.is_empty() {
        return Some(BTreeMap::new());
    }
    let destination = scratch.new_dir("the files an update writes", None).ok()?;
    let listed = CopyCheckout::open(git, scratch, repo, commit, &destination, Some(also_objects)).and_then(|copy| copy.write(paths, true));
    let found = listed.and_then(|listed| read_listed(&listed, &destination));
    let _ = fs::remove_dir_all(&destination);
    let found = found?;
    let wanted: BTreeSet<&Vec<u8>> = paths.iter().collect();
    (found.keys().collect::<BTreeSet<_>>() == wanted).then_some(found)
}

/// Read each temporary file git's listing names, by the path it holds.
fn read_listed(listed: &[u8], destination: &Path) -> Option<BTreeMap<Vec<u8>, Vec<u8>>> {
    let mut found = BTreeMap::new();
    for record in listed.split(|byte| *byte == 0) {
        let Some(tab) = record.iter().position(|byte| *byte == b'\t') else { continue };
        let (temporary, path) = (&record[..tab], &record[tab + 1..]);
        if path.is_empty() {
            continue;
        }
        let data = regular_file(&destination.join(String::from_utf8_lossy(temporary).as_ref()), LARGEST_WRITTEN_FILE);
        found.insert(path.to_vec(), data?);
    }
    Some(found)
}
