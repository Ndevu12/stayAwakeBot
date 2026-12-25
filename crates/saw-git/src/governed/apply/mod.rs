//! Writes what a replayed command changes into the operator's folder with saw's own writers, each
//! written file holding the digest it was judged with.

pub(crate) mod after_the_index;
mod backups;
mod unchanged;

use std::collections::{BTreeMap, BTreeSet};
use std::path::PathBuf;

use saw_platform::sandbox::scratch::Scratch;

use crate::Git;
use crate::governed::listings::{IndexEntries, IndexEntry, index_lines};
use crate::governed::upstreams::Upstream;
use crate::transfer::{Carry, adopt_objects, missing_objects};
use crate::working_tree::index_lock::IndexLock;
use crate::working_tree::write_files::write_files;
use after_the_index::{is_object_id, named_in_fetch_head, update_refs};
use backups::Backups;

pub use unchanged::{ABSENT, FOLDER, state_of};

pub const CHANGED_SINCE: &str = "the open folder changed while the update was checked";
pub const NOT_WRITTEN: &str = "the update could not be written into the open folder";
pub const LEFT_PART_WAY: &str = "the update could not be written into the open folder, and the folder may have changed; check it with git status";
const NOT_COPIED: &str = "the update could not be copied into the open folder";

/// A replayed result to write: files as (path bytes, mode, blob) with their state before and digest
/// after, index paths with their entries before and after, refs as (ref, new, old), HEAD and state files.
#[derive(Debug, Clone, Default)]
pub struct Written {
    pub top: PathBuf,
    pub git_dir: PathBuf,
    pub holding: PathBuf,
    pub files_after: String,
    pub files: Vec<(Vec<u8>, String, String)>,
    pub before: BTreeMap<Vec<u8>, String>,
    pub digests: BTreeMap<Vec<u8>, String>,
    pub index: Vec<(Vec<u8>, Vec<IndexEntry>, Vec<IndexEntry>)>,
    pub refs: Vec<(String, String, String)>,
    pub head_before: String,
    pub head_after: String,
    pub state_removed: Vec<String>,
    pub stash_log: Option<Vec<u8>>,
    pub base: String,
    pub pseudo_refs: Vec<(String, String)>,
    pub fetch_head: Option<Vec<u8>>,
    pub upstreams: Vec<Upstream>,
}

/// Write a replayed result into the folder. Gives nothing once the folder holds it, else a
/// sentence that also says when the folder may have changed.
pub fn write(git: &Git, scratch: &Scratch, result: &Written) -> Result<(), String> {
    if let Some(why) = unchanged::changed_since_the_check(git, result) {
        return Err(why.to_string());
    }
    let tips = tips(result);
    let known: Vec<String> = [result.base.clone()].into_iter().filter(|base| !base.is_empty()).collect();
    let carry = Carry { into: &result.top, from: &result.holding, tips: &tips, staged: &[], known: &known };
    adopt_objects(git, scratch, &carry).map_err(|why| format!("{NOT_COPIED}: {why}"))?;
    let blobs: Vec<String> = result.index.iter().flat_map(|(_, _, after)| after.iter().map(|(_, oid, _)| String::from_utf8_lossy(oid).into_owned())).collect::<BTreeSet<_>>().into_iter().collect();
    if missing_objects(git, &result.top, &blobs) != Some(Vec::new()) {
        return Err(NOT_COPIED.to_string());
    }
    let Some(mut lock) = IndexLock::take(scratch, &result.git_dir) else { return Err(NOT_WRITTEN.to_string()) };
    if !lock.stage(git, &result.top, index_feed(result)) {
        return Err(NOT_WRITTEN.to_string());
    }
    let paths: Vec<&[u8]> = result.files.iter().map(|(rel, _, _)| rel.as_slice()).collect();
    let Some(saved) = Backups::take(&result.top, &paths) else { return Err(NOT_WRITTEN.to_string()) };
    let written = write_under_the_lock(git, scratch, result, &mut lock, &saved);
    drop(saved);
    drop(lock);
    written.map_err(str::to_string)?;
    after_the_index::finish(git, result).map_err(str::to_string)
}

/// Write the files, the refs and the index while the index lock is held, putting the files back
/// when a step fails.
fn write_under_the_lock(git: &Git, scratch: &Scratch, result: &Written, lock: &mut IndexLock, saved: &Backups) -> Result<(), &'static str> {
    let put_back = |reason: &'static str| if saved.put_back() { reason } else { LEFT_PART_WAY };
    let paths: Vec<Vec<u8>> = result.files.iter().map(|(rel, _, _)| rel.clone()).collect();
    if !(write_files(git, scratch, &result.top, &result.top, &result.files_after, &paths) && unchanged::holds_the_digests(result)) {
        return Err(put_back(NOT_WRITTEN));
    }
    if !update_refs(git, &result.top, &result.refs) {
        return Err(put_back(CHANGED_SINCE));
    }
    if !lock.swap() {
        let reversed: Vec<(String, String, String)> = result.refs.iter().map(|(name, new, old)| (name.clone(), old.clone(), new.clone())).collect();
        update_refs(git, &result.top, &reversed);
        return Err(put_back(NOT_WRITTEN));
    }
    Ok(())
}

/// List the objects the folder must hold before anything points at them.
fn tips(result: &Written) -> Vec<String> {
    let held = after_the_index::read_state_file(&result.git_dir.join("FETCH_HEAD"));
    let mut tips = vec![result.files_after.clone()];
    tips.extend(result.refs.iter().filter(|(_, new, _)| !new.is_empty()).map(|(_, new, _)| new.clone()));
    tips.extend(result.pseudo_refs.iter().filter(|(_, named)| is_object_id(named)).map(|(_, named)| named.clone()));
    tips.extend(named_in_fetch_head(result.fetch_head.as_deref(), &held));
    let head = result.head_after.trim();
    if !head.is_empty() && !head.starts_with("ref: ") {
        tips.push(head.to_string());
    }
    tips
}

/// Write the `update-index --index-info` lines that set each changed path.
fn index_feed(result: &Written) -> Vec<u8> {
    let width = if result.base.is_empty() { 40 } else { result.base.len() };
    let entries: IndexEntries = result.index.iter().map(|(rel, _, after)| (rel.clone(), after.clone())).collect();
    let paths: Vec<Vec<u8>> = result.index.iter().map(|(rel, _, _)| rel.clone()).collect();
    index_lines(&entries, &paths, &vec![b'0'; width])
}
