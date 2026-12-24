//! The files a commit stores, in a folder of saw's, written there by git the way a checkout of the commit writes them.

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::{Path, PathBuf};

use saw_git::Git;
use saw_git::history::GitRepo;
use saw_git::history::reads::{GITLINK_MODE, ObjectReads, SYMLINK_MODE};
use saw_git::working_tree::listed_entries::{Entries, tree_entries};
use saw_git::working_tree::write_files::write_files;
use saw_platform::files::{path_of_text, path_text, walk_by_path};
use saw_platform::sandbox::scratch::Scratch;
use saw_utils::encodings::surrogate_escape::{decoded, encoded};
use saw_utils::encodings::surrogate_text::SurrogateText;
use saw_utils::git_paths::composed_path;

use crate::examiner::folder::exact_name;
use crate::planner::{HeldApart, PlannedTarget, RepositoryRevision, SettingsOf};

const ATTRIBUTES: &str = ".gitattributes";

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
    versions: BTreeMap<SurrogateText, String>,
}

impl<'a> CommitCopy<'a> {
    /// Write a commit's files into a new folder, None when one could not be read or written.
    pub(super) fn written(git: &'a Git, scratch: &Scratch, repo: &Path, commit: &str) -> Option<CommitCopy<'a>> {
        CommitCopy::holding(git, scratch, repo, commit, &stored_files(git, repo, commit)?)
    }

    /// Write a commit's files, only the ones that differ when the folder of an earlier copy can take them. That folder is gone when it cannot.
    pub(super) fn written_over(earlier: Option<CommitCopy<'a>>, git: &'a Git, scratch: &Scratch, repo: &Path, commit: &str) -> Option<CommitCopy<'a>> {
        let stored = stored_files(git, repo, commit);
        if let Some(earlier) = earlier {
            if let Some(moved) = stored.as_ref().and_then(|stored| earlier.moved_to(scratch, commit, stored)) {
                return Some(moved);
            }
            scratch.release_path(&earlier.folder);
        }
        CommitCopy::holding(git, scratch, repo, commit, &stored?)
    }

    fn holding(git: &'a Git, scratch: &Scratch, repo: &Path, commit: &str, stored: &Entries) -> Option<CommitCopy<'a>> {
        let names: Vec<Vec<u8>> = stored.keys().map(encoded).collect::<Option<_>>()?;
        let folder = scratch.new_dir("the files of a commit", None).ok()?;
        if !names.is_empty() && !write_files(git, scratch, repo, &folder, commit, &names) {
            scratch.release_path(&folder);
            return None;
        }
        let held_apart = held_apart(&folder, stored);
        Some(CommitCopy { git, repo: repo.to_path_buf(), commit: commit.to_string(), folder, held_apart, versions: versions(stored) })
    }

    /// Give the same folder with another commit's files, None when it does not hold each of them under its own name and nothing else.
    fn moved_to(&self, scratch: &Scratch, commit: &str, stored: &Entries) -> Option<CommitCopy<'a>> {
        if !self.held_apart.is_empty() {
            return None;
        }
        let versions = versions(stored);
        let differs = |name: &&SurrogateText| self.versions.get(*name) != versions.get(*name);
        let names: BTreeSet<&SurrogateText> = self.versions.keys().chain(versions.keys()).filter(differs).collect();
        let names: Vec<Vec<u8>> = names.into_iter().map(encoded).collect::<Option<_>>()?;
        let written = names.is_empty() || write_files(self.git, scratch, &self.repo, &self.folder, commit, &names);
        let whole = written && names_in(&self.folder).iter().eq(versions.keys());
        whole.then(|| CommitCopy { git: self.git, repo: self.repo.clone(), commit: commit.to_string(), folder: self.folder.clone(), held_apart: Vec::new(), versions })
    }

    /// Give what tells one version of a file from every other: its mode and content, and the attribute files that decide how git writes it.
    /// None for a link, whose file can change while it stays, and for a file the folder cannot hold.
    pub(super) fn version(&self, name: &SurrogateText) -> Option<&str> {
        let version = self.versions.get(name).filter(|version| !version.starts_with(SYMLINK_MODE));
        version.filter(|_| !self.held_apart.iter().any(|file| file.path == *name)).map(String::as_str)
    }

    /// Tell whether the commit stores a file or a link of this name.
    pub(super) fn has(&self, name: &SurrogateText) -> bool {
        self.versions.contains_key(name)
    }

    /// Plan the copy in the place of a target of its repository, judged with the repository's own git settings.
    pub(super) fn in_place_of(&self, planned: &PlannedTarget) -> PlannedTarget {
        let stands_for = Some(RepositoryRevision { repository: self.repo.clone(), revision: self.commit.clone(), settings_of: SettingsOf::TheRepository });
        PlannedTarget { root: self.folder.clone(), stands_for, held_apart: self.held_apart.clone(), also_read: Vec::new(), ..planned.clone() }
    }

    /// Delete the copy's folder.
    pub(super) fn release(self, scratch: &Scratch) {
        scratch.release_path(&self.folder);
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

/// List the files and links a commit stores, None when git could not.
fn stored_files(git: &Git, repo: &Path, commit: &str) -> Option<Entries> {
    let mut stored = tree_entries(git, repo, commit)?;
    stored.retain(|_, listed| listed.iter().all(|(mode, _)| mode != GITLINK_MODE));
    Some(stored)
}

/// Name the version of each stored file.
fn versions(stored: &Entries) -> BTreeMap<SurrogateText, String> {
    let object = |name: &SurrogateText| stored.get(name).and_then(|listed| listed.first()).map(|(mode, object)| format!("{mode} {object}"));
    let folded = |name: &SurrogateText| name.as_replaced_str().to_lowercase();
    let folder_of = |name: &str| name.strip_suffix(ATTRIBUTES).filter(|folder| folder.is_empty() || folder.ends_with('/')).map(str::to_string);
    let attributes: Vec<(String, String)> = stored.keys().filter_map(|name| Some((folder_of(&folded(name))?, object(name)?))).collect();
    let deciding = |name: &SurrogateText| attributes.iter().filter(|(folder, _)| folded(name).starts_with(folder)).map(|(_, version)| format!(" {version}")).collect::<String>();
    stored.keys().filter_map(|name| Some((name.clone(), object(name)? + &deciding(name)))).collect()
}

/// Name every file and link in a folder.
fn names_in(folder: &Path) -> BTreeSet<SurrogateText> {
    let found = walk_by_path(folder, folder, &|_, _| false);
    found.files.iter().chain(found.links.iter().map(|link| &link.path)).map(|path| exact_name(path)).collect()
}

/// List each stored file with no place of its own in a folder: another one has it, or shares it, on a disk that takes two names for one.
fn held_apart(folder: &Path, stored: &Entries) -> Vec<HeldApart> {
    let there = names_in(folder);
    let folded = |name: &SurrogateText| composed_path(&name.as_replaced_str(), true);
    let shared: BTreeSet<String> = stored.keys().filter(|name| !there.contains(*name)).map(folded).collect();
    if shared.is_empty() {
        return Vec::new();
    }
    let apart = stored.iter().filter(|(name, _)| shared.contains(&folded(name)));
    apart.filter_map(|(name, listed)| listed.first().map(|(mode, object)| HeldApart { path: name.clone(), mode: mode.clone(), object: object.clone() })).collect()
}
