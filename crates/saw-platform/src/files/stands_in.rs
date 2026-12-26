//! Finds where a path leads with a copy of a folder's files at the folder's place, and where to read what lies there.

use std::collections::{BTreeMap, BTreeSet, HashSet};
use std::ffi::OsString;
use std::path::{Component, Path, PathBuf};
use std::sync::Arc;
use std::{fs, io};

use super::{FileId, Follow, identity};
use crate::sandbox::paths::real_path;

/// The most links followed for one path.
const MOST_LINKS: usize = 64;

/// A place in the copy that is never there.
const NOWHERE: &str = ".git/nowhere";

/// The name of the git folder of a checkout.
const GIT_FOLDER: &str = ".git";

/// A folder and a copy of other files that is read in its place, the way the folder would be with those files checked out there.
/// What is in the folder stays, but for the files its checkout tracks.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StandsIn {
    folder: PathBuf,
    folder_id: Option<FileId>,
    copy: PathBuf,
    as_made: PathBuf,
    tracked: Arc<Tracked>,
    submodules: Vec<PathBuf>,
    stored_links: BTreeMap<PathBuf, PathBuf>,
    git_folder: Option<PathBuf>,
}

/// The files a folder's checkout tracks and the folders they are in, each by its path in the folder.
#[derive(Debug, Default, PartialEq, Eq)]
pub struct Tracked {
    files: HashSet<PathBuf>,
    folders: HashSet<PathBuf>,
}

impl FromIterator<PathBuf> for Tracked {
    fn from_iter<I: IntoIterator<Item = PathBuf>>(files: I) -> Tracked {
        let mut tracked = Tracked::default();
        for file in files {
            for above in file.ancestors().skip(1) {
                if !tracked.folders.insert(above.to_path_buf()) {
                    break;
                }
            }
            tracked.files.insert(file);
        }
        tracked
    }
}

/// Whether the system can go the way a path leads.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Way {
    /// It can, up to the last part.
    Open,
    /// It can once a folder on the way is there.
    OnceAFolderIsThere,
    /// It goes up from a file, or ends the name of one with a separator.
    Broken,
    /// Its links lead back to themselves.
    Loops,
}

impl StandsIn {
    /// Read a copy in the place of a folder whose checkout tracks these files.
    pub fn new(folder: &Path, copy: &Path, tracked: Arc<Tracked>) -> StandsIn {
        let folder = real_path(folder);
        StandsIn { folder_id: identity(&folder, Follow::Links).ok(), folder, copy: real_path(copy), as_made: copy.to_path_buf(), tracked, submodules: Vec::new(), stored_links: BTreeMap::new(), git_folder: None }
    }

    /// Let a copy stand for a checkout of a bare repository, at a free place beside it.
    pub fn a_checkout_of(bare_repository: &Path, copy: &Path) -> StandsIn {
        let git_folder = real_path(bare_repository);
        let beside = |name: String| git_folder.with_file_name(name);
        let place = (0..).map(|number| beside(format!("checkout-{number}"))).find(|place| !is_there(place)).unwrap_or_else(|| git_folder.clone());
        StandsIn { git_folder: Some(git_folder), ..StandsIn::new(&place, copy, Arc::default()) }
    }

    /// Give the place of the checkout a copy of a bare repository stands for.
    pub fn checkout_of_a_bare_repository(&self) -> Option<&Path> {
        self.git_folder.as_ref().map(|_| self.folder.as_path())
    }

    /// Name the places where the files of the copy have submodules.
    pub fn with_submodules(self, submodules: Vec<PathBuf>) -> StandsIn {
        StandsIn { submodules, ..self }
    }

    /// Name the links the copy holds with another target than the one stored, each with the stored one.
    pub fn with_stored_links(self, stored_links: BTreeMap<PathBuf, PathBuf>) -> StandsIn {
        StandsIn { stored_links, ..self }
    }

    /// List the links the copy holds with another target than the one stored.
    pub fn stored_links(&self) -> &BTreeMap<PathBuf, PathBuf> {
        &self.stored_links
    }

    /// Give the target of a link in the copy, the stored one when the copy holds another. None for no link.
    pub fn link_target(&self, link: &Path) -> Option<PathBuf> {
        let stored = [&self.as_made, &self.copy].into_iter().find_map(|above| self.stored_links.get(link.strip_prefix(above).ok()?));
        stored.cloned().or_else(|| fs::read_link(link).ok())
    }

    /// Give the copy.
    pub fn copy(&self) -> &Path {
        &self.copy
    }

    /// Name the submodules of the copy when a path leads to the folder, None for any other path.
    pub fn submodules_at(&self, path: &Path) -> Option<&[PathBuf]> {
        (self.real_path(path) == self.folder).then_some(self.submodules.as_slice())
    }

    /// List what a folder holds, each by its path there. What the copy holds and what stays beside it are both listed.
    pub fn entries(&self, folder: &Path) -> io::Result<Vec<PathBuf>> {
        let led_to = self.real_path(folder);
        let in_the_copy = led_to.strip_prefix(&self.folder).ok().map(|inside| self.copy.join(inside));
        let mut names = BTreeSet::new();
        for place in in_the_copy.iter().chain([&led_to]).filter(|place| place.is_dir()) {
            for entry in fs::read_dir(place)? {
                names.insert(entry?.file_name());
            }
        }
        Ok(names.into_iter().filter(|name| self.read_at(&led_to.join(name)).symlink_metadata().is_ok()).map(|name| folder.join(name)).collect())
    }

    /// Follow every link and `..` of a path as they lead with the copy at the folder's place, the links a bare repository has in its own folder left out. What lies in the copy is named as in the folder.
    pub fn real_path(&self, path: &Path) -> PathBuf {
        self.followed(path).0
    }

    /// Follow a path as `real_path` does, and give the place to read what it leads to, one that is never there when the system cannot go that way.
    pub fn on_disk(&self, path: &Path) -> PathBuf {
        match self.followed(path) {
            (_, Way::Broken) => self.copy.join(NOWHERE),
            (leads_to, Way::Open | Way::OnceAFolderIsThere | Way::Loops) => self.read_at(&leads_to),
        }
    }

    /// Follow a path as `real_path` does, and tell whether the system can go the same way.
    pub fn followed(&self, path: &Path) -> (PathBuf, Way) {
        let mut left = Vec::new();
        let from_here = std::path::absolute(path).unwrap_or_else(|_| path.to_path_buf());
        let Some(mut at) = walk_down(&self.in_the_folder(&from_here), &mut left) else { return (real_path(path), Way::Open) };
        let (mut links, mut way, mut ends_in_a_folder) = (0, Way::Open, false);
        while let Some(part) = left.pop() {
            if part == ".." {
                let above = self.read_at(&at);
                if is_there(&above) && !above.is_dir() {
                    way = Way::Broken;
                } else if way == Way::Open && !is_there(&above) && !self.leads_to_a_submodule(&at) {
                    way = Way::OnceAFolderIsThere;
                }
                at.pop();
                continue;
            }
            at.push(part);
            if self.in_the_git_folder(&at).is_some() {
                continue;
            }
            let stored = at.strip_prefix(&self.folder).ok().and_then(|inside| self.stored_links.get(inside).cloned());
            if let Some(target) = stored.or_else(|| fs::read_link(self.read_at(&at)).ok()) {
                links += 1;
                if links > MOST_LINKS {
                    return (at, Way::Loops);
                }
                ends_in_a_folder |= left.is_empty() && names_a_folder(&target);
                at.pop();
                at = walk_down(&target, &mut left).unwrap_or(at);
            }
            if self.is_the_folder(&at) {
                at = self.folder.clone();
            }
        }
        if ends_in_a_folder && is_there(&self.read_at(&at)) && !self.read_at(&at).is_dir() {
            way = Way::Broken;
        }
        (at, way)
    }

    /// Give the place to read a path in the git folder of a checkout, when that folder is a bare repository elsewhere.
    fn in_the_git_folder(&self, path: &Path) -> Option<PathBuf> {
        let inside = path.strip_prefix(self.folder.join(GIT_FOLDER)).ok()?;
        self.git_folder.as_ref().map(|git_folder| git_folder.components().chain(inside.components()).collect())
    }

    /// Tell whether a checkout has a folder at a path for a submodule there or below it.
    fn leads_to_a_submodule(&self, path: &Path) -> bool {
        path.strip_prefix(&self.folder).is_ok_and(|inside| self.submodules.iter().any(|submodule| submodule.starts_with(inside)))
    }

    /// Name a path in the copy as in the folder.
    fn in_the_folder(&self, path: &Path) -> PathBuf {
        let inside = path.strip_prefix(&self.as_made).or_else(|_| path.strip_prefix(&self.copy));
        inside.map_or_else(|_| path.to_path_buf(), |inside| if inside.as_os_str().is_empty() { self.folder.clone() } else { self.folder.join(inside) })
    }

    /// Give the place to read what lies at a path with no link or `..` in it.
    fn read_at(&self, path: &Path) -> PathBuf {
        if let Some(place) = self.in_the_git_folder(path) {
            return place;
        }
        match path.strip_prefix(&self.folder) {
            Ok(inside) if inside.as_os_str().is_empty() => self.copy.clone(),
            Ok(inside) if !self.stays(inside) => self.copy.join(inside),
            _ => path.to_path_buf(),
        }
    }

    /// Tell whether something in the folder is still there with the copy's files checked out: the copy has nothing in its place, and the checkout does not track it.
    /// A folder of tracked files stays with what else it holds.
    fn stays(&self, inside: &Path) -> bool {
        let is_folder = |place: &Path| place.symlink_metadata().is_ok_and(|found| found.is_dir());
        let is_open = |above: &Path| is_folder(&self.folder.join(above)) && (is_folder(&self.copy.join(above)) || !is_there(&self.copy.join(above)));
        !is_there(&self.copy.join(inside)) && inside.ancestors().skip(1).all(is_open) && self.is_left(inside)
    }

    /// Tell whether git leaves something in the folder when it takes the files it tracks out.
    fn is_left(&self, inside: &Path) -> bool {
        if self.tracked.files.contains(inside) || !is_there(&self.folder.join(inside)) {
            return false;
        }
        let holds_what_is_left = || fs::read_dir(self.folder.join(inside)).is_ok_and(|found| found.flatten().any(|entry| self.is_left(&inside.join(entry.file_name()))));
        !self.tracked.folders.contains(inside) || holds_what_is_left()
    }

    fn is_the_folder(&self, path: &Path) -> bool {
        let is_it = |id: FileId| identity(path, Follow::Links).is_ok_and(|found| found == id);
        path == self.folder || path == self.copy || !path.starts_with(&self.folder) && self.folder_id.is_some_and(is_it)
    }
}

fn is_there(place: &Path) -> bool {
    place.symlink_metadata().is_ok()
}

/// Tell whether a path is written with a separator at its end, or with a separator and a dot.
pub(super) fn names_a_folder(path: &Path) -> bool {
    let written = path.as_os_str().as_encoded_bytes();
    written.strip_suffix(b".").unwrap_or(written).last().is_some_and(|last| std::path::is_separator(char::from(*last)))
}

/// Put the parts of a path on a stack, its first part on top, and give the drive and root it starts from, None for a relative one.
pub(super) fn walk_down(path: &Path, left: &mut Vec<OsString>) -> Option<PathBuf> {
    let parts = path.components().rev();
    left.extend(parts.filter(|part| matches!(part, Component::Normal(_) | Component::ParentDir)).map(|part| part.as_os_str().to_os_string()));
    path.has_root().then(|| path.components().take_while(|part| matches!(part, Component::Prefix(_) | Component::RootDir)).collect())
}
