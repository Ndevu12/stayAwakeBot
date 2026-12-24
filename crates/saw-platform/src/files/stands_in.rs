//! Finds where a path leads with a copy of a folder's files at the folder's place, and where to read what lies there.

use std::collections::{BTreeSet, HashSet};
use std::ffi::OsString;
use std::path::{Component, Path, PathBuf};
use std::sync::Arc;
use std::{fs, io};

use super::{FileId, Follow, identity};
use crate::sandbox::paths::real_path;

/// The most links followed for one path.
const MOST_LINKS: usize = 64;

/// A folder and a copy of other files that is read in its place, the way the folder would be with those files checked out there.
/// What is in the folder stays, but for the files its checkout tracks.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StandsIn {
    folder: PathBuf,
    folder_id: Option<FileId>,
    copy: PathBuf,
    as_made: PathBuf,
    tracked: Arc<HashSet<PathBuf>>,
    submodules: Vec<PathBuf>,
}

/// Whether the system can go the way a path leads.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Way {
    /// It can, up to the last part.
    Open,
    /// It goes up from something that is no folder.
    Broken,
    /// Its links lead back to themselves.
    Loops,
}

impl StandsIn {
    /// Read a copy in the place of a folder whose checkout tracks these files.
    pub fn new(folder: &Path, copy: &Path, tracked: Arc<HashSet<PathBuf>>) -> StandsIn {
        let folder = real_path(folder);
        StandsIn { folder_id: identity(&folder, Follow::Links).ok(), folder, copy: real_path(copy), as_made: copy.to_path_buf(), tracked, submodules: Vec::new() }
    }

    /// Name the places where the files of the copy have submodules.
    pub fn with_submodules(self, submodules: Vec<PathBuf>) -> StandsIn {
        StandsIn { submodules, ..self }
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

    /// Follow every link and `..` of a path as they lead with the copy at the folder's place. What lies in the copy is named as in the folder.
    pub fn real_path(&self, path: &Path) -> PathBuf {
        self.followed(path).0
    }

    /// Follow a path as `real_path` does, and give the place to read what it leads to.
    pub fn on_disk(&self, path: &Path) -> PathBuf {
        self.read_at(&self.real_path(path))
    }

    /// Follow a path as `real_path` does, and tell whether the system can go the same way.
    pub fn followed(&self, path: &Path) -> (PathBuf, Way) {
        let mut left = Vec::new();
        let from_here = std::path::absolute(path).unwrap_or_else(|_| path.to_path_buf());
        let Some(mut at) = walk_down(&self.in_the_folder(&from_here), &mut left) else { return (real_path(path), Way::Open) };
        let (mut links, mut way) = (0, Way::Open);
        while let Some(part) = left.pop() {
            if part == ".." {
                if !self.read_at(&at).is_dir() {
                    way = Way::Broken;
                }
                at.pop();
                continue;
            }
            at.push(part);
            if let Ok(target) = fs::read_link(self.read_at(&at)) {
                links += 1;
                if links > MOST_LINKS {
                    return (at, Way::Loops);
                }
                at.pop();
                at = walk_down(&target, &mut left).unwrap_or(at);
            }
            if self.is_the_folder(&at) {
                at = self.folder.clone();
            }
        }
        (at, way)
    }

    /// Name a path in the copy as in the folder.
    fn in_the_folder(&self, path: &Path) -> PathBuf {
        let inside = path.strip_prefix(&self.as_made).or_else(|_| path.strip_prefix(&self.copy));
        inside.map_or_else(|_| path.to_path_buf(), |inside| if inside.as_os_str().is_empty() { self.folder.clone() } else { self.folder.join(inside) })
    }

    /// Give the place to read what lies at a path with no link or `..` in it.
    fn read_at(&self, path: &Path) -> PathBuf {
        match path.strip_prefix(&self.folder) {
            Ok(inside) if inside.as_os_str().is_empty() => self.copy.clone(),
            Ok(inside) if !self.stays(inside) => self.copy.join(inside),
            _ => path.to_path_buf(),
        }
    }

    /// Tell whether something in the folder is still there with the copy's files checked out: the checkout does not track it, and the copy has nothing in its place.
    fn stays(&self, inside: &Path) -> bool {
        let is_there = |place: &Path| place.symlink_metadata().is_ok();
        let is_folder = |place: &Path| place.symlink_metadata().is_ok_and(|found| found.is_dir());
        let is_open = |above: &Path| is_folder(&self.folder.join(above)) && (is_folder(&self.copy.join(above)) || !is_there(&self.copy.join(above)));
        !self.tracked.contains(inside) && !is_there(&self.copy.join(inside)) && is_there(&self.folder.join(inside)) && inside.ancestors().skip(1).all(is_open)
    }

    fn is_the_folder(&self, path: &Path) -> bool {
        let is_it = |id: FileId| identity(path, Follow::Links).is_ok_and(|found| found == id);
        path == self.folder || path == self.copy || !path.starts_with(&self.folder) && self.folder_id.is_some_and(is_it)
    }
}

/// Put the parts of a path on a stack, its first part on top, and give the drive and root it starts from, None for a relative one.
fn walk_down(path: &Path, left: &mut Vec<OsString>) -> Option<PathBuf> {
    let parts = path.components().rev();
    left.extend(parts.filter(|part| matches!(part, Component::Normal(_) | Component::ParentDir)).map(|part| part.as_os_str().to_os_string()));
    path.has_root().then(|| path.components().take_while(|part| matches!(part, Component::Prefix(_) | Component::RootDir)).collect())
}
