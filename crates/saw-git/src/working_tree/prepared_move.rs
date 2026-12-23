//! Moves a checkout to another commit: its index rewritten on a private copy while git's own
//! `index.lock` is held, the changed paths written, then the copy swapped in.

use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};

use saw_platform::sandbox::scratch::Scratch;

use super::conversion::{Borrowed, conversion_settings, converted_as_in};
use super::index_lock::IndexLock;
use super::left_out::{marked_as_left_out, nothing_at};
use super::listings::{Entry, Listing, entries};
use super::uncommitted::uncommitted_paths;
use super::write_files::{landing_entries, write_files};
use crate::calls::LS_FILES_STAGE;
use crate::governed::apply::state_of;
use crate::governed::listings::IndexEntry;
use crate::governed::output_of;
use crate::{Git, Request};
use saw_platform::files::path_of_bytes;

const SUBMODULE: &[u8] = b"160000";

/// What was staged at each kept path: its mode and object, None for no entry.
pub type StagedEntries = BTreeMap<Vec<u8>, Option<(Vec<u8>, Vec<u8>)>>;

/// What a checkout had at the paths a move changed: what was staged at each kept path, the files the index marked as left out,
/// and those of them the folder did not hold.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct HeldBefore {
    pub staged: StagedEntries,
    pub marked: BTreeSet<Vec<u8>>,
    pub left_out: BTreeSet<Vec<u8>>,
}

/// A checkout about to move from `old` to `new`, with the paths it leaves on disk, the entries put
/// back at them, the conflict stages it puts at paths left in conflict, and what was staged at the kept paths.
pub struct PreparedMove<'a> {
    git: &'a Git,
    scratch: &'a Scratch,
    worktree: PathBuf,
    git_dir: PathBuf,
    old: String,
    new: String,
    pub keep: BTreeSet<Vec<u8>>,
    pub restore: Option<HeldBefore>,
    pub conflict_stages: BTreeMap<Vec<u8>, Vec<IndexEntry>>,
    pub held_before: HeldBefore,
    lock: Option<IndexLock<'a>>,
    paths: Vec<Vec<u8>>,
    target: BTreeMap<Vec<u8>, Entry>,
}

impl<'a> PreparedMove<'a> {
    /// Name a move of the checkout at `worktree`, whose git directory is `git_dir`, from `old` to `new`.
    pub fn new(git: &'a Git, scratch: &'a Scratch, worktree: &Path, git_dir: &Path, old: &str, new: &str) -> PreparedMove<'a> {
        PreparedMove { git, scratch, worktree: worktree.into(), git_dir: git_dir.into(), old: old.into(), new: new.into(), keep: BTreeSet::new(), restore: None, conflict_stages: BTreeMap::new(), held_before: HeldBefore::default(), lock: None, paths: Vec::new(), target: BTreeMap::new() }
    }

    /// Rewrite a copy of the index to `new` and take the index lock. Tells whether both happened;
    /// no when a path the move rewrites passes through a filter, with nothing held.
    pub fn prepare(&mut self) -> bool {
        let (git, worktree) = (self.git, self.worktree.clone());
        let (Some(before), Some(target)) = (landing_entries(git, &worktree, &self.old), landing_entries(git, &worktree, &self.new)) else { return false };
        let recorded = |side: &BTreeMap<Vec<u8>, Entry>, path: &Vec<u8>| side.get(path).map(|(mode, id, _)| (mode.clone(), id.clone()));
        let every: BTreeSet<Vec<u8>> = before.keys().chain(target.keys()).chain(self.conflict_stages.keys()).cloned().collect();
        self.paths = every.into_iter().filter(|path| recorded(&before, path) != recorded(&target, path) || self.conflict_stages.contains_key(path)).collect();
        if !self.paths.is_empty() {
            let Some(now) = marked_as_left_out(git, &worktree) else { return false };
            let once = self.restore.clone().unwrap_or_default();
            let settled = || self.paths.iter().filter(|path| !self.conflict_stages.contains_key(*path));
            self.held_before.marked = settled().filter(|path| now.contains(*path) || once.marked.contains(*path)).cloned().collect();
            self.held_before.left_out = settled().filter(|path| (now.contains(*path) || once.left_out.contains(*path)) && nothing_at(&worktree, path)).cloned().collect();
        }
        let files: Vec<&Vec<u8>> = self.on_disk().filter(|path| [&before, &target].iter().any(|side| side.get(*path).is_some_and(|entry| entry.0 != SUBMODULE))).collect();
        if !files.is_empty() && !self.converts_alike(&files) {
            return false;
        }
        let staged = if self.keep.is_empty() { Some(BTreeMap::new()) } else { output_of(git, &Request::new(Some(&worktree), LS_FILES_STAGE.call())).and_then(|listed| entries(&listed, Listing::Index)) };
        let Some(staged) = staged else { return false };
        self.held_before.staged = self.paths.iter().filter(|path| self.keep.contains(*path)).map(|path| (path.clone(), recorded(&staged, path))).collect();
        let zero = vec![b'0'; self.new.len()];
        let (mut feed, mut marked_again) = (Vec::new(), Vec::new());
        for path in &self.paths {
            // git keeps the old entry beside a new one for a file in a folder its sparse index holds as one entry.
            let old_entry_out = [b"0 ".as_slice(), &zero, b"\t", path, b"\0"].concat();
            if let Some(stages) = self.conflict_stages.get(path) {
                feed.extend(old_entry_out);
                for (mode, oid, stage) in stages {
                    feed.extend([mode.as_slice(), b" ", oid, b" ", stage, b"\t", path, b"\0"].concat());
                }
                continue;
            }
            let put_back = self.restore.as_ref().filter(|_| self.keep.contains(path)).and_then(|before| before.staged.get(path));
            let entry = match put_back {
                Some(entry) => entry.clone(),
                None if !self.keep.contains(path) || recorded(&staged, path) == recorded(&before, path) => recorded(&target, path),
                None => continue,
            };
            feed.extend(old_entry_out);
            if let Some((mode, id)) = &entry {
                feed.extend([mode.as_slice(), b" ", id, b"\t", path, b"\0"].concat());
            }
            let own_file_stays = self.restore.is_none() && self.keep.contains(path) && !self.held_before.left_out.contains(path);
            if entry.is_some() && self.held_before.marked.contains(path) && !own_file_stays {
                marked_again.push(path);
            }
        }
        self.target = target;
        let Some(lock) = IndexLock::take(self.scratch, &self.git_dir) else { return false };
        if !(lock.stage(git, &worktree, feed) && lock.leave_out(git, &worktree, &marked_again)) {
            return false;
        }
        self.lock = Some(lock);
        true
    }

    /// Give the changed paths the folder has on disk, or will have.
    fn on_disk(&self) -> impl Iterator<Item = &Vec<u8>> {
        self.paths.iter().filter(|path| !self.held_before.left_out.contains(*path))
    }

    /// Tell whether saw's own repository converts the paths the way the checkout does.
    fn converts_alike(&self, files: &[&Vec<u8>]) -> bool {
        let Some(place) = self.scratch.new_dir("a repository to compare files in", None).ok() else { return false };
        let settings = conversion_settings(self.git, &self.worktree);
        let alike = Borrowed::over(self.git, &self.worktree, &place.join("repo.git")).is_some_and(|borrowed| converted_as_in(self.git, &self.worktree, &borrowed, files, &settings));
        self.scratch.release_path(&place);
        alike
    }

    /// Write the changed paths, check each against its digest when given, and swap in the prepared
    /// index. Tells whether all landed with the index swapped.
    pub fn apply(&mut self, expected: Option<&BTreeMap<Vec<u8>, String>>) -> bool {
        let Some(mut lock) = self.lock.take() else { return false };
        let written: Vec<Vec<u8>> = self.on_disk().filter(|path| !self.keep.contains(*path)).cloned().collect();
        if !write_files(self.git, self.scratch, &self.worktree, &self.worktree, &self.new, &written) {
            return false;
        }
        if expected.is_some_and(|expected| !self.holds(expected, &written)) {
            return false;
        }
        lock.swap()
    }

    /// Tell whether each written file holds the digest expected of it.
    fn holds(&self, expected: &BTreeMap<Vec<u8>, String>, written: &[Vec<u8>]) -> bool {
        written.iter().filter(|rel| self.target.get(*rel).is_some_and(|entry| entry.0 != SUBMODULE)).all(|rel| {
            path_of_bytes(rel).is_some_and(|relative| expected.get(rel) == Some(&state_of(&self.worktree.join(relative))))
        })
    }

    /// Write back to `old` each changed path that matched `old` before the move, given what
    /// `uncommitted_paths` listed then. Tells whether the checkout differs from HEAD where it did.
    pub fn undo(&mut self, before: &[Vec<u8>]) -> bool {
        self.lock = None;
        let back: Vec<Vec<u8>> = self.on_disk().filter(|path| !self.keep.contains(*path) && !before.contains(path)).cloned().collect();
        let _ = write_files(self.git, self.scratch, &self.worktree, &self.worktree, &self.old, &back);
        let Some(place) = self.scratch.new_dir("a repository to compare files in", None).ok() else { return false };
        let now = uncommitted_paths(self.git, &self.worktree, &place.join("repo.git"));
        self.scratch.release_path(&place);
        let mut sorted = before.to_vec();
        sorted.sort();
        now == Some(sorted)
    }
}
