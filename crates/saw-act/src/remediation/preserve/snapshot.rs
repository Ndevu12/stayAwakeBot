//! The working tree at one moment, held in an index of this run's own until it is committed.

use std::io;
use std::path::{Path, PathBuf};

use saw_git::Git;
use saw_git::working_tree::left_out::{LeftOut, left_out};
use saw_git::working_tree::saved_branch::{PrivateIndex, head_commit};
use saw_git::working_tree::uncommitted::uncommitted_paths;
use saw_platform::sandbox::scratch::Scratch;

use super::Confirms;
use super::shown_for_another_name::shown_for_another_name;
use super::staging::{on_disk, stage};

/// A repository's working tree, the git that reads it and the scratch space this run works in.
#[derive(Clone, Copy)]
pub struct Checkout<'a> {
    pub git: &'a Git,
    pub repo: &'a Path,
    pub scratch: &'a Scratch,
}

impl Checkout<'_> {
    /// List what the working tree holds that is not committed, None when git could not say.
    fn listed(&self) -> Option<Vec<Vec<u8>>> {
        let place = self.scratch.new_dir("converted files", None).ok()?;
        let found = uncommitted_paths(self.git, self.repo, &place);
        self.scratch.release_path(&place);
        found
    }
}

/// Make the error that says git could not list the working tree.
pub fn working_tree_unlisted() -> io::Error {
    io::Error::other("git could not list the working tree")
}

/// Give a reason a run could not put this working tree on a branch, empty when it could.
pub fn can_hold(checkout: &Checkout<'_>) -> String {
    if checkout.listed().is_none() {
        return "git could not list the working tree".to_string();
    }
    if head_commit(checkout.git, checkout.repo).is_empty() {
        return "this repository has no commit to branch from".to_string();
    }
    String::new()
}

/// List the paths the working tree holds that are not committed, in stored form, both ends of a rename included.
pub fn uncommitted(checkout: &Checkout<'_>) -> io::Result<Vec<Vec<u8>>> {
    checkout.listed().ok_or_else(working_tree_unlisted)
}

/// The working tree at one moment: what was staged, what could not be, what was withheld for confirming, and what stopped it.
pub struct Snapshot<'a> {
    pub checkout: Checkout<'a>,
    pub head: String,
    pub index_folder: Option<PathBuf>,
    pub staged: Vec<Vec<u8>>,
    pub unsaved: Vec<Vec<u8>>,
    pub withheld: Vec<Vec<u8>>,
    pub reason: String,
    pub blocked: bool,
}

impl<'a> Snapshot<'a> {
    /// Start a snapshot that holds nothing yet.
    fn empty(checkout: Checkout<'a>) -> Snapshot<'a> {
        Snapshot {
            checkout,
            head: String::new(),
            index_folder: None,
            staged: Vec::new(),
            unsaved: Vec::new(),
            withheld: Vec::new(),
            reason: String::new(),
            blocked: false,
        }
    }

    /// Name the index this snapshot is held in.
    pub fn index(&self) -> Option<PrivateIndex<'a>> {
        let folder = self.index_folder.as_ref()?;
        Some(PrivateIndex::new(
            self.checkout.git,
            self.checkout.repo,
            &folder.join("index"),
        ))
    }

    /// Give up the index this snapshot was held in.
    pub fn release(&mut self) {
        if let Some(folder) = self.index_folder.take() {
            self.checkout.scratch.release_path(&folder);
        }
    }
}

/// Hold the working tree in this run's own index: only the paths given, none of those to skip, and no file whose bytes confirm.
pub fn capture<'a>(
    checkout: Checkout<'a>,
    only: Option<&[Vec<u8>]>,
    skip: &[Vec<u8>],
    confirms: Option<Confirms<'_>>,
    limit: u64,
) -> io::Result<Snapshot<'a>> {
    let mut entries = uncommitted(&checkout)?;
    if let Some(only) = only {
        entries.retain(|path| only.contains(path));
    }
    entries.retain(|path| !skip.contains(path));
    let not_yours = shown_for_another_name(&checkout, &entries);
    entries.retain(|path| !not_yours.contains(path));
    let mut off_disk = LeftOut::default();
    if entries.iter().any(|path| !on_disk(checkout.repo, path)) {
        off_disk = left_out(checkout.git, checkout.repo).ok_or_else(working_tree_unlisted)?;
        off_disk.retain(|path, _| entries.contains(path));
    }
    let mut snapshot = Snapshot::empty(checkout);
    snapshot.head = head_commit(checkout.git, checkout.repo);
    if snapshot.head.is_empty() {
        snapshot.reason = "this repository has no commit to branch from".to_string();
        return Ok(snapshot);
    }
    snapshot.index_folder = Some(
        checkout
            .scratch
            .new_dir("the uncommitted-work branch", None)?,
    );
    let Some(index) = snapshot.index() else {
        return Ok(snapshot);
    };
    if !index.read_tree(&snapshot.head) {
        (snapshot.reason, snapshot.blocked) =
            ("the current commit could not be read".to_string(), true);
        return Ok(snapshot);
    }
    (snapshot.unsaved, snapshot.withheld) = stage(
        &checkout,
        &index,
        snapshot.head.len(),
        &entries,
        &off_disk,
        confirms,
        limit,
    );
    if !entries.is_empty() && snapshot.unsaved.len() == entries.len() {
        (snapshot.reason, snapshot.blocked) =
            ("the working tree could not be staged".to_string(), true);
        return Ok(snapshot);
    }
    snapshot.staged = entries
        .into_iter()
        .filter(|path| {
            !snapshot.unsaved.contains(path)
                && !snapshot.withheld.contains(path)
                && (on_disk(checkout.repo, path) || off_disk.contains_key(path))
        })
        .collect();
    Ok(snapshot)
}
