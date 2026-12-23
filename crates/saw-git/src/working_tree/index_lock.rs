//! Holds git's own `index.lock` for a checkout while a new index is prepared on a private copy, and
//! swaps the copy in while the lock is still held.

use std::collections::{BTreeMap, BTreeSet};
use std::fs::{self, File, FileTimes};
use std::io;
use std::path::{Path, PathBuf};

use saw_platform::sandbox::scratch::Scratch;
use saw_platform::sandbox::write::{self, AtALink, Mode};

use crate::calls::{UPDATE_INDEX_ASSUMED_UNCHANGED, UPDATE_INDEX_ENTRIES, UPDATE_INDEX_LEFT_OUT};
use crate::working_tree::filters_off::filters_off;
use crate::governed::{fed, naming_the_index, succeeded};
use crate::{Call, Git};
use super::left_out::{LeftOut, Marks, holds_exactly, marks, nothing_at};

const LOCK_NAME: &str = "index.lock";
const INDEX_NAME: &str = "index";

/// The checkout's index lock, keeping every other writer off the index, and the private copy the
/// new index is prepared on.
pub struct IndexLock<'a> {
    scratch: &'a Scratch,
    git_dir: PathBuf,
    private_folder: PathBuf,
    held: bool,
}

impl<'a> IndexLock<'a> {
    /// Take the lock of the index in a git directory, the way git takes it. None when someone holds
    /// it or it cannot be taken.
    pub fn take(scratch: &'a Scratch, git_dir: &Path) -> Option<IndexLock<'a>> {
        let private_folder = scratch.new_dir("the index a replayed command writes", None).ok()?;
        let mut lock = IndexLock { scratch, git_dir: git_dir.to_path_buf(), private_folder, held: false };
        lock.held = write::write_new(&lock.lock(), b"", Mode::Set(0o644), AtALink::Refuse).is_ok();
        lock.held.then_some(lock)
    }

    fn lock(&self) -> PathBuf {
        self.git_dir.join(LOCK_NAME)
    }

    fn private(&self) -> PathBuf {
        self.private_folder.join(INDEX_NAME)
    }

    /// Copy the index and set the entries on the input on the copy, with git run in `top`. Tells
    /// whether the copy holds them.
    pub fn stage(&self, git: &Git, top: &Path, feed: Vec<u8>) -> bool {
        let index = self.git_dir.join(INDEX_NAME);
        let copied = if index.exists() { copy_index(&index, &self.private()) } else { fs::remove_file(self.private()).or_else(absent_is_fine) };
        if copied.is_err() {
            return false;
        }
        if feed.is_empty() {
            return true;
        }
        let Some(filters_switched_off) = filters_off(git, top) else { return false };
        let env = naming_the_index(git, &self.private());
        let mut request = fed(top, UPDATE_INDEX_ENTRIES.call(), feed);
        request.env = Some(&env);
        request.saw_settings = Some(&filters_switched_off);
        succeeded(git, &request)
    }

    /// Set the entries on the input on a copy of the index as `stage` does, and give the paths they set their marks again.
    pub fn stage_marked(&self, git: &Git, top: &Path, feed: Vec<u8>, marks: &Marks) -> bool {
        let set = entries_set(&feed);
        let marks = marks.on(&|path| set.contains_key(path));
        self.stage(git, top, feed) && self.mark(git, top, UPDATE_INDEX_LEFT_OUT.call(), &marks.left_out) && self.mark(git, top, UPDATE_INDEX_ASSUMED_UNCHANGED.call(), &marks.assumed_unchanged)
    }

    /// Put one mark on paths of the copy, with git run in `top`. Tells whether the copy holds it.
    fn mark(&self, git: &Git, top: &Path, call: Call, paths: &BTreeSet<Vec<u8>>) -> bool {
        if paths.is_empty() {
            return true;
        }
        let env = naming_the_index(git, &self.private());
        let mut request = fed(top, call, paths.iter().flat_map(|path| [path.as_slice(), b"\0"].concat()).collect());
        request.env = Some(&env);
        succeeded(git, &request)
    }

    /// Put the prepared copy in place of the index. Tells whether it is in place.
    pub fn swap(&mut self) -> bool {
        let moved = copy_index(&self.private(), &self.lock()).and_then(|()| write::rename_in(&self.git_dir, LOCK_NAME, INDEX_NAME).map_err(io::Error::from));
        if moved.is_ok() {
            self.held = false;
        }
        moved.is_ok()
    }
}

impl Drop for IndexLock<'_> {
    fn drop(&mut self) {
        if self.held {
            let _ = write::remove_file(&self.lock());
        }
        self.scratch.release_path(&self.private_folder);
    }
}

fn absent_is_fine(error: io::Error) -> io::Result<()> {
    if error.kind() == io::ErrorKind::NotFound { Ok(()) } else { Err(error) }
}

/// Apply `update-index --index-info` lines to a checkout's index: on a private copy first, then swapped in while git's own
/// `index.lock` is held. A path keeps its mark when it is still left out of the folder, or its file is the entry it gets, so
/// a mark never hides what changed. Tells whether the index holds them.
pub fn rewrite_index(git: &Git, scratch: &Scratch, worktree: &Path, git_dir: &Path, feed: Vec<u8>, left_out_before: &LeftOut) -> bool {
    let Some(mut lock) = IndexLock::take(scratch, git_dir) else { return false };
    let Some(marks) = marks(git, worktree) else { return false };
    let set = entries_set(&feed);
    let still_left_out = |path: &[u8]| left_out_before.contains_key(path) && nothing_at(worktree, path);
    let marks = marks.on(&|path| still_left_out(path) || set.get(path).is_some_and(|(mode, object)| holds_exactly(worktree, path, mode, object)));
    lock.stage_marked(git, worktree, feed, &marks) && lock.swap()
}

/// The mode and object of each path `update-index --index-info` lines leave with one settled entry.
fn entries_set(feed: &[u8]) -> BTreeMap<Vec<u8>, (Vec<u8>, Vec<u8>)> {
    let mut set = BTreeMap::new();
    for line in feed.split(|byte| *byte == 0) {
        let Some(tab) = line.iter().position(|byte| *byte == b'\t') else { continue };
        let (fields, path) = (line[..tab].split(|byte| *byte == b' ').collect::<Vec<_>>(), &line[tab + 1..]);
        match fields[..] {
            [mode, object] | [mode, object, b"0"] if mode != b"0" => set.insert(path.to_vec(), (mode.to_vec(), object.to_vec())),
            _ => set.remove(path),
        };
    }
    set
}

/// Copy an index file, keeping its times and permissions.
pub(crate) fn copy_index(source: &Path, target: &Path) -> io::Result<()> {
    fs::copy(source, target)?;
    let found = fs::metadata(source)?;
    let times = FileTimes::new().set_accessed(found.accessed()?).set_modified(found.modified()?);
    File::options().write(true).open(target)?.set_times(times)
}
