//! Finds where a path leads with a copy of a folder's files at the folder's place, and where to read what lies there.

use std::ffi::OsString;
use std::fs;
use std::path::{Component, Path, PathBuf};

use super::{FileId, Follow, identity};
use crate::sandbox::paths::real_path;

/// The most links followed for one path.
const MOST_LINKS: usize = 64;

/// A folder, the copy of its files that is read in its place, and what is read in the folder itself.
#[derive(Debug, Clone)]
pub struct StandsIn {
    folder: PathBuf,
    folder_id: Option<FileId>,
    copy: PathBuf,
    as_made: PathBuf,
    kept: Vec<(PathBuf, Option<FileId>)>,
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
    /// Read a copy in the place of a folder, all but the places in the folder that are its own whatever files it has.
    pub fn new(folder: &Path, copy: &Path, kept: &[PathBuf]) -> StandsIn {
        let folder = real_path(folder);
        let entry_of = |place: &PathBuf| Some(real_path(place.parent()?).join(place.file_name()?));
        let mut inside: Vec<PathBuf> = kept.iter().flat_map(|place| [entry_of(place), Some(real_path(place))]).flatten().collect();
        inside.retain(|place| *place != folder && place.starts_with(&folder));
        inside.sort();
        inside.dedup();
        let kept = inside.into_iter().map(|place| (place.clone(), identity(&place, Follow::NoLinks).ok())).collect();
        StandsIn { folder_id: identity(&folder, Follow::Links).ok(), folder, copy: real_path(copy), as_made: copy.to_path_buf(), kept }
    }

    /// Give the copy.
    pub fn copy(&self) -> &Path {
        &self.copy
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
            at = self.kept_place(&at).unwrap_or(at);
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
            Ok(inside) if !self.kept.iter().any(|(place, _)| path.starts_with(place)) => self.copy.join(inside),
            _ => path.to_path_buf(),
        }
    }

    /// Give the kept place a path spells another way, on a disk that takes two names for one.
    fn kept_place(&self, path: &Path) -> Option<PathBuf> {
        let mut beside = self.kept.iter().filter(|(place, id)| id.is_some() && place.parent() == path.parent() && place != path).peekable();
        beside.peek()?;
        let found = identity(path, Follow::NoLinks).ok();
        beside.find(|(_, id)| *id == found).map(|(place, _)| place.clone())
    }

    /// Tell whether a path with no link or `..` in it is the folder.
    pub(super) fn is_the_folder(&self, path: &Path) -> bool {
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
