//! Reads the files git tracks that the disk shows under another name: from git where another file has their place, else from the disk by git's name.

use std::cell::OnceCell;
use std::collections::{BTreeMap, HashMap, HashSet};
use std::fs;
use std::path::{Component, Path, PathBuf};
use std::rc::Rc;

use saw_detect::matchers::FilePath;
use saw_detect::matchers::symlink::LinkOnDisk;
use saw_git::history::GitRepo;
use saw_git::history::object_hash::names_blob;
use saw_git::history::reads::{GITLINK_MODE, ObjectReads, SYMLINK_MODE};
use saw_platform::files::{path_of_bytes, path_of_text, path_text, with_every_folder_there};
use saw_utils::encodings::surrogate_escape::encoded;
use saw_utils::encodings::surrogate_text::SurrogateText;

use super::git_listings::{GitListings, Listed};
use super::{GitAccess, LocalTarget};
use crate::examiner::folder::Misnamed;
use crate::examiner::stored_tree::{StoredFile, StoredTree};
use crate::planner::HeldApart;

/// The most bytes read of one link git stores, and of all of them.
const LONGEST_LINK: u64 = 1 << 16;
const MOST_LINK_BYTES: u64 = 1 << 26;

/// The files git tracks whose place on disk another file has: those read from git, the links among them, and those git gave no one version of.
/// Beside them the files the disk lists there with other content than git holds, and those it spells in other letters.
#[derive(Default)]
pub struct HeldInGit<'a> {
    tree: Option<StoredTree<'a>>,
    readable: HashSet<FilePath>,
    links: Vec<(FilePath, Vec<u8>)>,
    names: Vec<FilePath>,
    shown_instead: Vec<FilePath>,
    behind_the_disk: Vec<FilePath>,
    respelled: Vec<(FilePath, FilePath)>,
    unread: Vec<FilePath>,
    unlisted: Vec<PathBuf>,
    on_disk_too: Vec<(FilePath, FilePath)>,
    told_by_the_disk: Vec<(FilePath, FilePath)>,
}

impl<'a> HeldInGit<'a> {
    /// Name every such file.
    pub fn names(&self) -> &[FilePath] {
        &self.names
    }

    /// Name what the disk lists in the place of each such file, in the same order, none for a copy that was told what it cannot hold.
    pub fn shown_instead(&self) -> &[FilePath] {
        &self.shown_instead
    }

    /// Name the files the disk lists in such a place with other content than git holds for them.
    pub fn behind_the_disk(&self) -> &[FilePath] {
        &self.behind_the_disk
    }

    /// List the files the disk holds under another spelling, each with the name the disk lists.
    pub fn respelled(&self) -> &[(FilePath, FilePath)] {
        &self.respelled
    }

    /// List the ones whose exact content the disk has, each with the name the disk lists.
    pub fn on_disk_too(&self) -> &[(FilePath, FilePath)] {
        &self.on_disk_too
    }

    /// List those of them the disk lists under a name git does not track.
    pub fn told_by_the_disk(&self) -> &[(FilePath, FilePath)] {
        &self.told_by_the_disk
    }

    /// Name the ones that were not read: in conflict, not listed by git, or a link whose target git could not give.
    pub fn unread(&self) -> &[FilePath] {
        &self.unread
    }

    /// Name the git folder of each repository whose index git could not read, on a disk that may take two names for one, by its place in
    /// the folder or, for the one kept apart, by its whole path.
    pub fn unlisted(&self) -> &[PathBuf] {
        &self.unlisted
    }

    /// Name the links git holds in such a place.
    pub fn links(&self) -> impl Iterator<Item = &FilePath> {
        self.links.iter().map(|(name, _)| name)
    }

    /// Give git's version of every file here, none when there are none.
    pub fn tree(&self) -> Option<&StoredTree<'a>> {
        self.tree.as_ref()
    }
}

impl<'a> LocalTarget<'a> {
    /// Read from git the files a copy of a repository could not hold.
    pub fn with_files_held_apart(mut self, apart: Vec<HeldApart>) -> LocalTarget<'a> {
        self.held_apart = apart;
        self
    }

    /// Read git's version of each file another target of the same folder found behind its disk, in place of the disk's.
    pub fn reading_git_before_disk(self, of: &LocalTarget<'a>) -> LocalTarget<'a> {
        LocalTarget { held_in_git: of.held_in_git.clone(), git_before_disk: true, ..self }
    }

    /// Read every file from the disk, none from git.
    pub fn as_the_disk_shows_it(self) -> LocalTarget<'a> {
        LocalTarget { held_in_git: OnceCell::from(Rc::default()), ..self }
    }

    /// Give the files git tracks whose place on disk another file has: none for a target outside a repository, or one that
    /// reads what a commit holds or asks git nothing.
    pub fn held_in_git(&self) -> &HeldInGit<'a> {
        self.held_in_git.get_or_init(|| Rc::new(match self.git {
            Some(access) if self.stored.is_none() => self.find_held_in_git(access),
            _ => HeldInGit::default(),
        }))
    }

    /// List every file read under a name the disk does not list.
    pub(super) fn files_beside_the_listing(&self) -> Vec<FilePath> {
        let held = self.held_in_git();
        let hidden = held.names.iter().filter(|name| held.readable.contains(name));
        hidden.chain(held.respelled.iter().map(|(name, _)| name)).cloned().collect()
    }

    /// Give git's own version of a file: every file of a target that reads what a commit holds, else one whose place on disk another file has.
    pub(super) fn in_git(&self, name: &FilePath) -> Option<&StoredTree<'a>> {
        self.stored.as_ref().or_else(|| {
            let held = self.held_in_git();
            held.tree.as_ref().filter(|_| held.readable.contains(name) || self.git_before_disk && held.behind_the_disk.contains(name))
        })
    }

    fn find_held_in_git(&self, access: GitAccess<'a>) -> HeldInGit<'a> {
        let root = self.repository();
        let copy = self.history_at.is_some();
        let mut listings = if copy { GitListings::default() } else { self.git_listings(access) };
        let Misnamed { hidden, shared, respelled } = self.folder.misnamed(&listings.tracked(), self.names_one_file);
        let hidden: Vec<(FilePath, Option<FilePath>)> = if copy { self.names_held_apart().into_iter().map(|name| (name, None)).collect() } else { hidden.into_iter().map(|(name, instead)| (name, Some(instead))).collect() };
        let mut held = HeldInGit { respelled, unlisted: std::mem::take(&mut listings.unlisted), ..HeldInGit::default() };
        if hidden.is_empty() && shared.is_empty() {
            return held;
        }
        let entries = if copy { self.entries_held_apart() } else { listings.entries(access) };
        let stages = |name: &FilePath| entries.get(name.exact()).map(|listed| listed.stages.as_slice());
        let stored = |name: &FilePath, object: &str| StoredFile { name: name.clone(), object: object.to_string(), repository: entries.get(name.exact()).map_or(root, |listed| &listed.repository).to_path_buf() };
        let (mut files, mut links) = (Vec::new(), Vec::new());
        for (name, instead) in hidden {
            if let (Some(listed), Some([(mode, object)])) = (&instead, stages(&name)) && self.folder.path_of(&name).is_some_and(|place| holds_blob(&place, mode, object)) {
                held.on_disk_too.push((name.clone(), listed.clone()));
                held.told_by_the_disk.extend(stages(listed).is_none().then(|| (name.clone(), listed.clone())));
            }
            match stages(&name) {
                Some([(mode, _)]) if mode == GITLINK_MODE => continue,
                Some([(mode, object)]) if mode == SYMLINK_MODE => links.push(stored(&name, object)),
                Some([(_, object)]) => {
                    held.readable.insert(name.clone());
                    files.push(stored(&name, object));
                }
                _ => held.unread.push(name.clone()),
            }
            held.names.push(name);
            held.shown_instead.extend(instead);
        }
        for name in shared {
            match stages(&name) {
                Some([(mode, object)]) if mode == GITLINK_MODE || self.folder.path_of(&name).is_some_and(|place| holds_blob(&place, mode, object)) => {}
                Some([(mode, object)]) if mode == SYMLINK_MODE => links.push(stored(&name, object)),
                Some([(_, object)]) => {
                    files.push(stored(&name, object));
                    held.behind_the_disk.push(name);
                }
                _ => held.unread.push(name),
            }
        }
        let mut wanted: BTreeMap<&Path, Vec<String>> = BTreeMap::new();
        links.iter().for_each(|link| wanted.entry(&link.repository).or_default().push(link.object.clone()));
        let read = |(repository, objects): (&Path, Vec<String>)| GitRepo::new(repository, access.git, access.pass).read_blobs(&objects, LONGEST_LINK, MOST_LINK_BYTES);
        let targets: BTreeMap<String, Vec<u8>> = wanted.into_iter().flat_map(read).collect();
        for StoredFile { name, object, .. } in links {
            match targets.get(&object) {
                Some(target) => held.links.push((name, target.clone())),
                None => held.unread.push(name),
            }
        }
        held.tree = Some(StoredTree::of_files(root, access.git, access.pass, files, &self.options));
        held
    }

    /// Give the entries of the files the copy could not hold.
    fn entries_held_apart(&self) -> HashMap<SurrogateText, Listed> {
        let listed = |stages| Listed { repository: self.repository().to_path_buf(), stages };
        self.held_apart.iter().map(HeldApart::entry).map(|(name, stages)| (name, listed(stages))).collect()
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
        self.held_in_git().links.iter().filter_map(|(name, target)| Some(self.described(name, &self.folder.path_of(name)?, target))).collect()
    }

    /// Describe a link from its place and the target git stores for it, `?` for a target no path can have.
    fn described(&self, name: &FilePath, place: &Path, stored: &[u8]) -> LinkOnDisk {
        let target = path_of_bytes(stored);
        let named = named_place(self.folder.root(), place, target.as_deref().unwrap_or("?".as_ref()));
        LinkOnDisk {
            path: name.exact().clone(),
            target: target.as_ref().map_or_else(|| "?".into(), |target| path_text(target)),
            names_folder: self.stands_in.as_ref().map_or_else(|| with_every_folder_there(&named).into_owned(), |stands_in| stands_in.on_disk(&named)).is_dir(),
            resolved: path_text(&self.where_it_leads(&named)),
            leads_through: named.strip_prefix(self.folder.root()).map_or_else(|_| Vec::new(), |named| self.links_below_the_root(named)),
            name_left_out: false,
        }
    }
}

/// Tell whether a place holds what git stores for an entry, its line endings written as `\r\n` or not.
fn holds_blob(place: &Path, mode: &str, object: &str) -> bool {
    let is_link = fs::symlink_metadata(place).is_ok_and(|found| found.file_type().is_symlink());
    let content = if is_link { fs::read_link(place).ok().and_then(|target| encoded(&path_text(&target))) } else { fs::read(place).ok() };
    is_link == (mode == SYMLINK_MODE) && content.is_some_and(|content| names_blob(object, &content) || !is_link && names_blob(object, &with_plain_line_endings(&content)))
}

fn with_plain_line_endings(content: &[u8]) -> Vec<u8> {
    content.iter().enumerate().filter(|(at, byte)| **byte != b'\r' || content.get(at + 1) != Some(&b'\n')).map(|(_, byte)| *byte).collect()
}

/// Give the place a link's target names, each `..` taken from the path's own text where a file or a link has the place of a folder above it.
fn named_place(root: &Path, place: &Path, target: &Path) -> PathBuf {
    let joined = place.with_file_name(target);
    let mut folders = place.ancestors().skip(1).take_while(|folder| *folder != root);
    if folders.all(|folder| fs::symlink_metadata(folder).is_ok_and(|found| found.is_dir())) {
        return joined;
    }
    joined.components().fold(PathBuf::new(), |mut path, part| {
        if part == Component::ParentDir { path.pop(); } else { path.push(part); }
        path
    })
}
