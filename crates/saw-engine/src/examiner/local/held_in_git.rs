//! The files git tracks that the disk shows under another name: read as git holds them where another file has their place, else from the disk by git's name.

use std::collections::{BTreeSet, HashSet};
use std::fs;
use std::path::{Path, PathBuf};

use saw_detect::matchers::FilePath;
use saw_detect::matchers::symlink::LinkOnDisk;
use saw_git::history::object_hash::names_blob;
use saw_git::history::reads::{GITLINK_MODE, SYMLINK_MODE};
use saw_git::working_tree::listed_entries::{blob, index_entries};
use saw_platform::files::{path_of_bytes, path_of_text, path_text};
use saw_platform::sandbox::paths::real_path;
use saw_utils::encodings::surrogate_escape::encoded;
use saw_utils::encodings::surrogate_text::SurrogateText;

use super::{GitAccess, LocalTarget};
use crate::examiner::folder::Misnamed;
use crate::examiner::stored_tree::StoredTree;
use crate::planner::HeldApart;

/// The files git tracks whose place on disk another file has: the ones read from git, the links among them, and the ones git gave no one version of. Beside them the files the disk only spells otherwise.
#[derive(Default)]
pub struct HeldInGit<'a> {
    pub(super) tree: Option<StoredTree<'a>>,
    readable: HashSet<FilePath>,
    links: Vec<(FilePath, String)>,
    names: Vec<FilePath>,
    shown_instead: Vec<FilePath>,
    behind_the_disk: Vec<(FilePath, String)>,
    respelled: Vec<(FilePath, FilePath)>,
    unread: Vec<FilePath>,
}

impl HeldInGit<'_> {
    /// Name every such file.
    pub fn names(&self) -> &[FilePath] {
        &self.names
    }

    /// Name what the disk lists in the place of each such file, in the same order, none for a copy that was told what it cannot hold.
    pub fn shown_instead(&self) -> &[FilePath] {
        &self.shown_instead
    }

    /// Name the files that lie in such a place themselves with other content than git holds for them, each with git's blob.
    pub fn behind_the_disk(&self) -> &[(FilePath, String)] {
        &self.behind_the_disk
    }

    /// List the files the disk holds under another spelling, each with the name the disk lists.
    pub fn respelled(&self) -> &[(FilePath, FilePath)] {
        &self.respelled
    }

    /// Name the ones that were not read: in conflict, or not listed by git.
    pub fn unread(&self) -> &[FilePath] {
        &self.unread
    }
}

impl<'a> LocalTarget<'a> {
    /// Read from git the files a copy of a repository could not hold.
    pub fn with_files_held_apart(mut self, apart: Vec<HeldApart>) -> LocalTarget<'a> {
        self.held_apart = apart;
        self
    }

    /// Give the files git tracks whose place on disk another file has: none for a target that names one file, is no
    /// repository, reads what a commit holds, or asks git nothing.
    pub fn held_in_git(&self) -> &HeldInGit<'a> {
        self.held_in_git.get_or_init(|| match self.git {
            Some(access) if self.is_repo && !self.names_one_file && self.stored.is_none() => self.find_held_in_git(access),
            _ => HeldInGit::default(),
        })
    }

    /// List every file read under a name the disk does not list.
    pub(super) fn files_beside_the_listing(&self) -> Vec<FilePath> {
        let held = self.held_in_git();
        held.tree.iter().flat_map(|tree| tree.files(self.folder.gaps())).chain(held.respelled.iter().map(|(name, _)| name.clone())).collect()
    }

    /// Give git's own version of a file: every file of a target that reads what a commit holds, else one whose place on disk another file has.
    pub(super) fn in_git(&self, name: &FilePath) -> Option<&StoredTree<'a>> {
        self.stored.as_ref().or_else(|| {
            let held = self.held_in_git();
            held.tree.as_ref().filter(|_| held.readable.contains(name))
        })
    }

    fn find_held_in_git(&self, access: GitAccess<'a>) -> HeldInGit<'a> {
        let root = self.repository();
        let copy = self.history_at.is_some();
        let Misnamed { hidden, respelled } = if copy { Misnamed::default() } else { self.folder.misnamed() };
        let (hidden, shown_instead): (Vec<FilePath>, Vec<FilePath>) = hidden.into_iter().unzip();
        let names = if copy { self.names_held_apart() } else { hidden };
        if names.is_empty() {
            return HeldInGit { respelled, ..HeldInGit::default() };
        }
        let entries = if copy { self.held_apart.iter().map(HeldApart::entry).collect() } else { index_entries(access.git, root).unwrap_or_default() };
        let (mut files, mut links, mut unread) = (Vec::new(), Vec::new(), Vec::new());
        for name in &names {
            match entries.get(name.exact()).map(Vec::as_slice) {
                Some([(mode, _)]) if mode == GITLINK_MODE => {}
                Some([(mode, object)]) if mode == SYMLINK_MODE => links.push((name.clone(), object.clone())),
                Some([(_, object)]) => files.push((name.clone(), object.clone())),
                _ => unread.push(name.clone()),
            }
        }
        let mut behind_the_disk = Vec::new();
        for name in shown_instead.iter().collect::<BTreeSet<_>>() {
            let Some([(mode, object)]) = entries.get(name.exact()).map(Vec::as_slice) else { continue };
            if mode == GITLINK_MODE || self.folder.path_of(name).is_some_and(|place| holds_blob(&place, mode, object)) {
                continue;
            }
            if mode == SYMLINK_MODE { links.push((name.clone(), object.clone())) } else { behind_the_disk.push((name.clone(), object.clone())) }
        }
        let readable = files.iter().map(|(name, _)| name.clone()).collect();
        HeldInGit { readable, tree: Some(StoredTree::of_files(root, access.git, access.pass, files, &self.options)), links, names, shown_instead, behind_the_disk, respelled, unread }
    }

    /// Name the files the copy could not hold and this reading covers.
    fn names_held_apart(&self) -> Vec<FilePath> {
        let covered = |name: &SurrogateText| path_of_text(name).is_some_and(|path| self.folder.coverage().reads_tracked(&path));
        self.held_apart.iter().filter(|file| covered(&file.path)).map(|file| FilePath::new(file.path.clone())).collect()
    }

    /// The repository whose git holds this target's files: the one a copy stands for, else the folder.
    fn repository(&self) -> &Path {
        self.history_at.as_ref().map_or(self.folder.root(), |at| &at.repository)
    }

    /// Describe each link git tracks whose place on disk another file has, as if it lay in the folder.
    pub(super) fn links_in_git(&self) -> Vec<LinkOnDisk> {
        let Some(access) = self.git else { return Vec::new() };
        let stored = |object: &str| blob(access.git, self.repository(), object);
        self.held_in_git().links.iter().filter_map(|(name, object)| Some(described(name, self.folder.path_of(name)?, stored(object)))).collect()
    }
}

/// Tell whether a place holds exactly what git stores for an entry.
fn holds_blob(place: &Path, mode: &str, object: &str) -> bool {
    let is_link = fs::symlink_metadata(place).is_ok_and(|found| found.file_type().is_symlink());
    let content = if is_link { fs::read_link(place).ok().and_then(|target| encoded(&path_text(&target))) } else { fs::read(place).ok() };
    is_link == (mode == SYMLINK_MODE) && content.is_some_and(|content| names_blob(object, &content))
}

/// Describe a link from its place and the target git stores for it, `?` when that cannot be read.
fn described(name: &FilePath, place: PathBuf, stored: Option<Vec<u8>>) -> LinkOnDisk {
    let target = stored.as_deref().and_then(path_of_bytes);
    let leads_to = place.with_file_name(target.as_deref().unwrap_or("?".as_ref()));
    LinkOnDisk {
        path: name.exact().clone(),
        target: target.as_ref().map_or_else(|| "?".into(), |target| path_text(target)),
        resolved: path_text(&real_path(&leads_to)),
        names_folder: leads_to.is_dir(),
        name_left_out: false,
    }
}
