//! Walks a folder top-down as Python's `os.walk` does.

use std::collections::BTreeSet;
use std::fs;
use std::io;
use std::path::{Path, PathBuf};

use super::with_every_folder_there;

/// What walking a folder found.
#[derive(Debug, Default)]
pub struct Walk {
    /// Every file, relative to the root, in walk order.
    pub files: Vec<PathBuf>,
    /// The folder names left out.
    pub pruned: BTreeSet<String>,
    /// The folders that could not be listed, relative to the root, and why.
    pub unwalkable: Vec<(PathBuf, io::Error)>,
    /// Every symlink met, in the order `os.walk` lists it: a folder's linked folders, then its
    /// linked files.
    pub links: Vec<LinkMet>,
}

/// A symlink a walk met.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LinkMet {
    /// Its path, relative to the root.
    pub path: PathBuf,
    /// Whether it names a folder.
    pub names_folder: bool,
    /// Whether its name is one the walk leaves out.
    pub left_out: bool,
}

/// Walk a folder under the root top-down without entering a linked folder, asking `leave_out` of each folder name that is text.
pub fn walk(root: &Path, start: &Path, leave_out: &dyn Fn(&str) -> bool) -> Walk {
    walk_by_path(root, start, &|_, name| leave_out(name))
}

/// Walk a folder under the root as `walk` does, asking `leave_out` of each folder whose name is
/// text, by its path relative to the root and its name.
pub fn walk_by_path(root: &Path, start: &Path, leave_out: &dyn Fn(&Path, &str) -> bool) -> Walk {
    let mut found = Walk::default();
    walk_folder(root, start, leave_out, &mut found);
    found
}

fn walk_folder(root: &Path, folder: &Path, leave_out: &dyn Fn(&Path, &str) -> bool, found: &mut Walk) {
    let entries = match fs::read_dir(folder) {
        Ok(entries) => entries,
        Err(error) => {
            found.unwalkable.push((relative_or_whole(root, folder), error));
            return;
        }
    };
    let (mut files, mut folders, mut pruned) = (Vec::new(), Vec::new(), Vec::new());
    let (mut linked_folders, mut linked_files) = (Vec::new(), Vec::new());
    for entry in entries {
        let entry = match entry {
            Ok(entry) => entry,
            Err(error) => {
                found.unwalkable.push((relative_or_whole(root, folder), error));
                return;
            }
        };
        let path = entry.path();
        let kind = entry.file_type();
        let is_link = kind.as_ref().is_ok_and(fs::FileType::is_symlink);
        let is_folder = match kind {
            Ok(kind) if !kind.is_symlink() => kind.is_dir(),
            _ => with_every_folder_there(&path).is_dir(),
        };
        if !is_folder {
            if is_link {
                linked_files.push(LinkMet { path: relative_or_whole(root, &path), names_folder: false, left_out: false });
            }
            files.push(relative_or_whole(root, &path));
            continue;
        }
        let name = entry.file_name();
        let left_out_name = name.to_str().filter(|name| leave_out(&relative_or_whole(root, &path), name));
        let left_out = left_out_name.is_some();
        if is_link {
            linked_folders.push(LinkMet { path: relative_or_whole(root, &path), names_folder: true, left_out });
        }
        if let Some(name) = left_out_name {
            pruned.push(name.to_string());
            continue;
        }
        folders.push((path, is_link));
    }
    found.files.extend(files);
    found.pruned.extend(pruned);
    found.links.extend(linked_folders);
    found.links.extend(linked_files);
    for (path, is_link) in folders {
        if !is_link {
            walk_folder(root, &path, leave_out, found);
        }
    }
}

/// Give a path below a root, the path whole for one outside the root.
pub fn relative_or_whole(root: &Path, path: &Path) -> PathBuf {
    path.strip_prefix(root).map(Path::to_path_buf).unwrap_or_else(|_| path.to_path_buf())
}
