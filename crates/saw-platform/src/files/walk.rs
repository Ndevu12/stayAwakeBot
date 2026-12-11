//! Walks a folder top-down as Python's `os.walk` does.

use std::collections::BTreeSet;
use std::fs;
use std::io;
use std::path::{Path, PathBuf};

/// What walking a folder found.
#[derive(Debug, Default)]
pub struct Walk {
    /// Every file, relative to the root, in walk order.
    pub files: Vec<PathBuf>,
    /// The folder names left out.
    pub pruned: BTreeSet<String>,
    /// The folders that could not be listed, relative to the root, and why.
    pub unwalkable: Vec<(PathBuf, io::Error)>,
}

/// Walk a folder top-down without entering a linked folder. Takes the root, the folder to walk
/// under it, and whether a folder name is left out. Returns what the walk found.
pub fn walk(root: &Path, start: &Path, leave_out: &dyn Fn(&str) -> bool) -> Walk {
    let mut found = Walk::default();
    walk_folder(root, start, leave_out, &mut found);
    found
}

fn walk_folder(root: &Path, folder: &Path, leave_out: &dyn Fn(&str) -> bool, found: &mut Walk) {
    let entries = match fs::read_dir(folder) {
        Ok(entries) => entries,
        Err(error) => {
            found.unwalkable.push((relative(root, folder), error));
            return;
        }
    };
    let (mut files, mut folders, mut pruned) = (Vec::new(), Vec::new(), Vec::new());
    for entry in entries {
        let entry = match entry {
            Ok(entry) => entry,
            Err(error) => {
                found.unwalkable.push((relative(root, folder), error));
                return;
            }
        };
        let path = entry.path();
        let kind = entry.file_type();
        let is_link = kind.as_ref().is_ok_and(fs::FileType::is_symlink);
        let is_folder = match kind {
            Ok(kind) if !kind.is_symlink() => kind.is_dir(),
            _ => fs::metadata(&path).is_ok_and(|m| m.is_dir()),
        };
        if !is_folder {
            files.push(relative(root, &path));
            continue;
        }
        let shown = entry.file_name().to_string_lossy().into_owned();
        if leave_out(&shown) {
            pruned.push(shown);
            continue;
        }
        folders.push((path, is_link));
    }
    found.files.extend(files);
    found.pruned.extend(pruned);
    for (path, is_link) in folders {
        if !is_link {
            walk_folder(root, &path, leave_out, found);
        }
    }
}

fn relative(root: &Path, path: &Path) -> PathBuf {
    path.strip_prefix(root).map(Path::to_path_buf).unwrap_or_else(|_| path.to_path_buf())
}
