//! Finds where a path leads in a copy of a folder's files, the way it leads in the folder itself.

use std::ffi::OsString;
use std::fs;
use std::path::{Component, Path, PathBuf};

use super::exact_paths::normalised;
use super::{FileId, Follow, identity};
use crate::sandbox::paths::real_path;

/// The most links followed for one path.
const MOST_LINKS: usize = 64;

/// A folder, and the copy of its files that is read in its place.
#[derive(Debug, Clone)]
pub struct StandsIn {
    folder: PathBuf,
    folder_id: Option<FileId>,
    copy: PathBuf,
}

/// Whether the system can go the way a path leads.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Way {
    /// It can, as far as the last part.
    Open,
    /// It goes up from something that is no folder.
    Broken,
    /// Its links lead back to themselves.
    Loops,
}

impl StandsIn {
    /// Read a copy in the place of a folder.
    pub fn new(folder: &Path, copy: &Path) -> StandsIn {
        let folder = real_path(folder);
        StandsIn { folder_id: identity(&folder, Follow::Links).ok(), folder, copy: copy.to_path_buf() }
    }

    /// Give the folder, its own links followed.
    pub fn folder(&self) -> &Path {
        &self.folder
    }

    /// Give the copy.
    pub fn copy(&self) -> &Path {
        &self.copy
    }

    /// Follow every link and `..` of a path as they lead with the copy at the folder's place. What leads into the folder is given in the copy.
    pub fn real_path(&self, path: &Path) -> PathBuf {
        self.followed(path).0
    }

    /// Follow a path as `real_path` does, and tell whether the system can go the same way.
    pub fn followed(&self, path: &Path) -> (PathBuf, Way) {
        let mut left = Vec::new();
        let Some(mut at) = walk_down(path, &mut left) else { return (real_path(path), Way::Open) };
        let (mut links, mut way) = (0, Way::Open);
        while let Some(part) = left.pop() {
            if part == ".." {
                if !at.is_dir() {
                    way = Way::Broken;
                }
                at = if at == self.copy { &self.folder } else { &at }.parent().unwrap_or(&at).to_path_buf();
                continue;
            }
            at.push(part);
            if let Ok(target) = fs::read_link(&at) {
                links += 1;
                if links > MOST_LINKS {
                    return (at, Way::Loops);
                }
                at.pop();
                at = walk_down(&target, &mut left).unwrap_or(at);
            }
            if self.is_the_folder(&at) {
                at = self.copy.clone();
            }
        }
        (at, way)
    }

    /// Apply the `..` parts of a path as it is written, following no link. What it names in the folder is given in the copy.
    pub fn place_written(&self, path: &Path) -> PathBuf {
        let from_the_folder = path.strip_prefix(&self.copy).map_or_else(|_| path.to_path_buf(), |inside| self.folder.join(inside));
        let written = normalised(&from_the_folder);
        let above = written.ancestors().find(|above| self.is_the_folder(above));
        above.and_then(|above| written.strip_prefix(above).ok()).map_or_else(|| written.clone(), |inside| self.copy.join(inside))
    }

    fn is_the_folder(&self, path: &Path) -> bool {
        path == self.folder || self.folder_id.is_some_and(|folder| identity(path, Follow::Links).is_ok_and(|found| found == folder))
    }
}

/// Put the parts of a path on a stack, its first part on top, and give the drive and root it starts from, None for a relative one.
fn walk_down(path: &Path, left: &mut Vec<OsString>) -> Option<PathBuf> {
    let parts = path.components().rev();
    left.extend(parts.filter(|part| matches!(part, Component::Normal(_) | Component::ParentDir)).map(|part| part.as_os_str().to_os_string()));
    path.has_root().then(|| path.components().take_while(|part| matches!(part, Component::Prefix(_) | Component::RootDir)).collect())
}
