//! The files a commit stores, in a folder of saw's, written there by git the way a checkout of the commit writes them.

use std::collections::BTreeSet;
use std::fs;
use std::path::{Path, PathBuf};

use saw_git::Git;
use saw_git::history::GitRepo;
use saw_git::history::reads::{GITLINK_MODE, ObjectReads};
use saw_git::working_tree::listed_entries::{Entries, tree_entries};
use saw_git::working_tree::write_files::write_files;
use saw_platform::files::{path_of_text, path_text, walk_by_path};
use saw_platform::sandbox::scratch::Scratch;
use saw_utils::encodings::surrogate_escape::{decoded, encoded};
use saw_utils::encodings::surrogate_text::SurrogateText;
use saw_utils::git_paths::composed_path;

use crate::examiner::folder::exact_name;
use crate::planner::{HeldApart, PlannedTarget};

/// What a name in a checkout holds: a file's bytes, or the place a link names.
#[derive(Debug, PartialEq, Eq)]
pub(super) enum Held {
    File(Vec<u8>),
    Link(SurrogateText),
}

impl Held {
    /// Read what a place holds, None for a folder or a place that cannot be read.
    pub(super) fn at(place: &Path) -> Option<Held> {
        let kind = fs::symlink_metadata(place).ok()?.file_type();
        if kind.is_symlink() {
            return fs::read_link(place).ok().map(|target| Held::Link(path_text(&target)));
        }
        if kind.is_file() { fs::read(place).ok().map(Held::File) } else { None }
    }
}

/// A commit's files in a folder of saw's, and the ones the folder cannot hold under their own names.
pub(super) struct CommitCopy<'a> {
    git: &'a Git,
    repo: PathBuf,
    commit: String,
    folder: PathBuf,
    held_apart: Vec<HeldApart>,
}

impl<'a> CommitCopy<'a> {
    /// Write a commit's files into a new folder, None when one could not be read or written.
    pub(super) fn written(git: &'a Git, scratch: &Scratch, repo: &Path, commit: &str) -> Option<CommitCopy<'a>> {
        let mut stored = tree_entries(git, repo, commit)?;
        stored.retain(|_, listed| listed.iter().all(|(mode, _)| mode != GITLINK_MODE));
        let names: Vec<Vec<u8>> = stored.keys().map(encoded).collect::<Option<_>>()?;
        let folder = scratch.new_dir("the files of a commit", None).ok()?;
        if !names.is_empty() && !write_files(git, scratch, repo, &folder, commit, &names) {
            scratch.release_path(&folder);
            return None;
        }
        let held_apart = held_apart(&folder, &stored);
        Some(CommitCopy { git, repo: repo.to_path_buf(), commit: commit.to_string(), folder, held_apart })
    }

    /// Plan some of the copy's files, judged with the repository's own git settings and none of its merges.
    pub(super) fn planned(&self, files: Vec<PathBuf>) -> PlannedTarget {
        PlannedTarget::fix_copy(self.folder.clone(), self.repo.clone(), self.commit.clone()).with_files_held_apart(self.held_apart.clone()).changes_since(self.commit.clone(), files, Vec::new())
    }

    /// Read what the commit has under a name, None for nothing or what cannot be read.
    pub(super) fn holds(&self, name: &SurrogateText) -> Option<Held> {
        let Some(apart) = self.held_apart.iter().find(|file| file.path == *name) else { return Held::at(&self.folder.join(path_of_text(name)?)) };
        let bytes = GitRepo::new(&self.repo, self.git, None).read_blobs(std::slice::from_ref(&apart.object), u64::MAX, u64::MAX).remove(&apart.object)?;
        Some(if apart.mode.starts_with("100") { Held::File(bytes) } else { Held::Link(decoded(&bytes)) })
    }
}

/// List each stored file with no place of its own in a folder: another one has it, or shares it, on a disk that takes two names for one.
fn held_apart(folder: &Path, stored: &Entries) -> Vec<HeldApart> {
    let found = walk_by_path(folder, folder, &|_, _| false);
    let there: BTreeSet<SurrogateText> = found.files.iter().chain(found.links.iter().map(|link| &link.path)).map(|path| exact_name(path)).collect();
    let folded = |name: &SurrogateText| composed_path(&name.as_replaced_str(), true);
    let shared: BTreeSet<String> = stored.keys().filter(|name| !there.contains(*name)).map(folded).collect();
    if shared.is_empty() {
        return Vec::new();
    }
    let apart = stored.iter().filter(|(name, _)| shared.contains(&folded(name)));
    apart.filter_map(|(name, listed)| listed.first().map(|(mode, object)| HeldApart { path: name.clone(), mode: mode.clone(), object: object.clone() })).collect()
}
