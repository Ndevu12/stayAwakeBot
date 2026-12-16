//! Copies every object the scanned repository stores into a replay repository, reading the scanned
//! repository's object files and never opening them for writing.

use std::collections::BTreeSet;
use std::fs;
use std::path::{Path, PathBuf};
use std::time::Duration;

use crate::Request;
use crate::calls::{CAT_FILE_EVERY_OBJECT_ID, CAT_FILE_OBJECT_IDS, INDEX_PACK_STDIN, PACK_OBJECTS_LISTED};
use crate::history::GitRepo;
use saw_platform::files::free_space::available_bytes;

const LEAST_COPY_TIME: Duration = Duration::from_secs(60);
const BYTES_COPIED_PER_SECOND: u64 = 8 << 20;
const SPARE_BYTES: u64 = 64 << 20;
const MOST_ALTERNATES_BYTES: u64 = 1 << 20;

/// Copy every object the scanned repository stores, its alternates' included, into the replay repository, or say why it could not.
pub fn copy_every_object(scanned: &GitRepo<'_>, scanned_objects: &Path, replay: &GitRepo<'_>) -> Result<(), String> {
    let size = store_bytes(scanned_objects);
    let free = available_bytes(&replay.repo).ok_or("the free space in the scratch area could not be read")?;
    if free < size.saturating_add(size / 4).saturating_add(SPARE_BYTES) {
        return Err("the scratch area has too little free space for a copy".to_string());
    }
    let listed = object_ids(scanned).ok_or("git could not list them")?;
    if listed.is_empty() {
        return Ok(());
    }
    let limit = LEAST_COPY_TIME + Duration::from_secs(size / BYTES_COPIED_PER_SECOND);
    let mut packing = Request::new(Some(&scanned.repo), PACK_OBJECTS_LISTED.call());
    packing.stdin = Some(listed.iter().flat_map(|oid| [oid.as_bytes(), b"\n"].concat()).collect());
    packing.timeout = limit;
    let mut indexing = Request::new(Some(&replay.repo), INDEX_PACK_STDIN.call());
    indexing.timeout = limit;
    match scanned.git.run_piped(scanned.pass, &[packing, indexing]) {
        Ok(true) => {}
        Ok(false) => return Err("git could not copy them".to_string()),
        Err(error) => return Err(format!("git could not copy them: {error}")),
    }
    let copied = object_ids(replay).ok_or("git could not list the copy")?;
    match listed.difference(&copied).count() {
        0 => Ok(()),
        missing => Err(format!("{missing} of them are missing from the copy")),
    }
}

/// Tell whether a repository holds every one of some objects.
pub fn holds_every(repo: &GitRepo<'_>, oids: &[&str]) -> bool {
    let fed: Vec<u8> = oids.iter().flat_map(|oid| [oid.as_bytes(), b"\n"].concat()).collect();
    let Some(done) = repo.finished(CAT_FILE_OBJECT_IDS.call(), Vec::new(), Some(fed)) else { return false };
    let text = String::from_utf8_lossy(&done.stdout);
    done.succeeded() && text.lines().count() == oids.len() && text.lines().zip(oids).all(|(line, oid)| line == *oid)
}

/// List the id of every object a repository stores, its alternates' included.
fn object_ids(repo: &GitRepo<'_>) -> Option<BTreeSet<String>> {
    let done = repo.finished(CAT_FILE_EVERY_OBJECT_ID.call(), Vec::new(), None)?;
    done.succeeded().then(|| String::from_utf8_lossy(&done.stdout).lines().filter(|line| !line.is_empty()).map(String::from).collect())
}

/// Add up the bytes of an object store's files and those of the stores it names as its alternates.
fn store_bytes(objects: &Path) -> u64 {
    let mut stores = vec![objects.to_path_buf()];
    let listed = objects.join("info").join("alternates");
    if fs::metadata(&listed).is_ok_and(|meta| meta.is_file() && meta.len() <= MOST_ALTERNATES_BYTES) {
        let text = fs::read_to_string(&listed).unwrap_or_default();
        stores.extend(text.lines().filter(|line| !line.is_empty() && !line.starts_with('#')).map(|line| objects.join(line)));
    }
    stores.iter().map(|store| folder_bytes(store)).fold(0, u64::saturating_add)
}

/// Add up the bytes of the files under a folder, following no link.
fn folder_bytes(folder: &Path) -> u64 {
    let mut total = 0u64;
    let mut pending: Vec<PathBuf> = vec![folder.to_path_buf()];
    while let Some(next) = pending.pop() {
        let Ok(entries) = fs::read_dir(&next) else { continue };
        for entry in entries.flatten() {
            let Ok(meta) = entry.path().symlink_metadata() else { continue };
            if meta.is_dir() {
                pending.push(entry.path());
            } else {
                total = total.saturating_add(meta.len());
            }
        }
    }
    total
}
