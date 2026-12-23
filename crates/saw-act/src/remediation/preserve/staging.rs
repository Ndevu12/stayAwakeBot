//! Staging files into this run's own index from the bytes on disk, and taking paths out of it.

use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};

use saw_git::history::GitRepo;
use saw_git::history::reads::ObjectReads;
use saw_git::working_tree::saved_branch::{PrivateIndex, store_blob};
use saw_platform::files::{Follow, passes_through_a_link, path_of_bytes, read_regular};

use super::Confirms;
use super::snapshot::Checkout;

const BATCH: usize = 200;
const LINK_MODE: &str = "120000";
const SUBMODULE_MODE: &[u8] = b"160000";

/// Give the all-zero object id of the repository's hash, which removes an index entry.
fn no_object(head_length: usize) -> Vec<u8> {
    vec![b'0'; if head_length == 0 { 40 } else { head_length }]
}

/// Give where a stored path lies on disk, None when it cannot be named there.
fn on_disk_at(repo: &Path, path: &[u8]) -> Option<PathBuf> {
    path_of_bytes(path).map(|relative| repo.join(relative))
}

/// Tell whether a path is still there to be saved. What a link in place of a folder leads to is not.
pub fn on_disk(repo: &Path, path: &[u8]) -> bool {
    path_of_bytes(path).is_some_and(|relative| !passes_through_a_link(repo, &relative) && fs::symlink_metadata(repo.join(relative)).is_ok())
}

/// Give the mode git records for a file and the bytes it stores, None for what is not a regular file or a link, is larger than the limit, or cannot be read.
fn entry(path: &Path, limit: u64) -> Option<(&'static str, Vec<u8>)> {
    let found = fs::symlink_metadata(path).ok()?;
    if found.file_type().is_symlink() {
        return Some((LINK_MODE, link_bytes(&fs::read_link(path).ok()?)));
    }
    if !found.is_file() || found.len() > limit {
        return None;
    }
    let bytes = read_regular(path, limit, Follow::NoLinks, None).ok()?;
    Some((
        if is_executable(&found) {
            "100755"
        } else {
            "100644"
        },
        bytes,
    ))
}

#[cfg(unix)]
fn link_bytes(target: &Path) -> Vec<u8> {
    use std::os::unix::ffi::OsStrExt;
    target.as_os_str().as_bytes().to_vec()
}

#[cfg(not(unix))]
fn link_bytes(target: &Path) -> Vec<u8> {
    target.to_string_lossy().into_owned().into_bytes()
}

#[cfg(unix)]
fn is_executable(found: &fs::Metadata) -> bool {
    use std::os::unix::fs::PermissionsExt;
    found.permissions().mode() & 0o100 != 0
}

#[cfg(not(unix))]
fn is_executable(_found: &fs::Metadata) -> bool {
    false
}

/// Make one index line: a mode, an object id and a path.
fn index_line(mode: &[u8], object: &[u8], path: &[u8]) -> Vec<u8> {
    [mode, b" ", object, b"\t", path].concat()
}

/// Feed index lines to the index in batches, telling whether every batch was taken.
fn set_in_batches(index: &PrivateIndex<'_>, lines: &[Vec<u8>]) -> bool {
    lines.chunks(BATCH).all(|batch| {
        let mut feed = batch.join(&0u8);
        feed.push(0);
        index.set_entries(feed)
    })
}

/// The staged versions of files a sparse checkout leaves out: each path's mode and object.
pub type StagedOffDisk = BTreeMap<Vec<u8>, (Vec<u8>, Vec<u8>)>;

/// Tell for each staged version saw could read whether its bytes confirm.
fn judged(checkout: &Checkout<'_>, versions: &StagedOffDisk, confirms: Option<Confirms<'_>>, limit: u64) -> BTreeMap<Vec<u8>, bool> {
    let (mut verdicts, mut paths_of) = (BTreeMap::new(), BTreeMap::<String, Vec<(&Vec<u8>, bool)>>::new());
    for (path, (mode, object)) in versions {
        if mode == SUBMODULE_MODE {
            verdicts.insert(path.clone(), false);
        } else {
            paths_of.entry(String::from_utf8_lossy(object).into_owned()).or_default().push((path, mode == LINK_MODE.as_bytes()));
        }
    }
    let objects: Vec<String> = paths_of.keys().cloned().collect();
    GitRepo::new(checkout.repo, checkout.git, None).visit_blobs(&objects, limit, u64::MAX, &mut |object, bytes| {
        for (path, is_link) in paths_of.get(object).into_iter().flatten() {
            verdicts.insert((*path).clone(), confirms.is_some_and(|confirms| confirms(bytes, path, *is_link)));
        }
    });
    verdicts
}

/// Stage paths from the bytes on disk or from `off_disk`, any other missing path leaving the index, and give the paths refused and those withheld for confirming.
pub fn stage(
    checkout: &Checkout<'_>,
    index: &PrivateIndex<'_>,
    head_length: usize,
    paths: &[Vec<u8>],
    off_disk: &StagedOffDisk,
    confirms: Option<Confirms<'_>>,
    limit: u64,
) -> (Vec<Vec<u8>>, Vec<Vec<u8>>) {
    let (mut refused, mut withheld, mut lines) = (Vec::new(), Vec::new(), Vec::new());
    let zero = no_object(head_length);
    let verdicts = judged(checkout, off_disk, confirms, limit);
    for path in paths {
        if let Some((mode, object)) = off_disk.get(path) {
            match verdicts.get(path) {
                None => refused.push(path.clone()),
                Some(true) => withheld.push(path.clone()),
                Some(false) => lines.push(index_line(mode, object, path)),
            }
            continue;
        }
        let Some(target) = on_disk_at(checkout.repo, path) else {
            refused.push(path.clone());
            continue;
        };
        if !on_disk(checkout.repo, path) {
            lines.push(index_line(b"0", &zero, path));
            continue;
        }
        let Some((mode, data)) = entry(&target, limit) else {
            refused.push(path.clone());
            continue;
        };
        if confirms.is_some_and(|confirms| confirms(&data, path, mode == LINK_MODE)) {
            withheld.push(path.clone());
            continue;
        }
        let Some(blob) = store_blob(checkout.git, checkout.repo, data) else {
            refused.push(path.clone());
            continue;
        };
        lines.push(index_line(mode.as_bytes(), blob.as_bytes(), path));
    }
    if !set_in_batches(index, &lines) {
        return (paths.to_vec(), withheld);
    }
    (refused, withheld)
}

/// Take paths out of the index, leaving the files on disk, and count how many it held, None when git failed.
pub fn drop_from_index(
    index: &PrivateIndex<'_>,
    head_length: usize,
    paths: &[Vec<u8>],
) -> Option<usize> {
    let zero = no_object(head_length);
    let mut gone = 0;
    for batch in paths.chunks(BATCH) {
        let held = index.held(batch.to_vec())?;
        let present: Vec<&[u8]> = held
            .split(|byte| *byte == 0)
            .filter(|path| !path.is_empty())
            .collect();
        gone += present.len();
        if present.is_empty() {
            continue;
        }
        let lines: Vec<Vec<u8>> = present
            .iter()
            .map(|path| index_line(b"0", &zero, path))
            .collect();
        if !set_in_batches(index, &lines) {
            return None;
        }
    }
    Some(gone)
}
