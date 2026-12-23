//! Tells how a disk spells the paths below a folder, where one place answers to several names.

use std::cell::RefCell;
use std::collections::HashMap;
use std::ffi::{OsStr, OsString};
use std::fs;
use std::path::{Component, Path, PathBuf};
use std::rc::Rc;

use saw_utils::git_paths::composed_path;

/// How a disk spells the paths below one folder, each folder listed once.
#[derive(Debug)]
pub struct SpelledOnDisk {
    root: PathBuf,
    listed: RefCell<HashMap<PathBuf, Rc<Vec<OsString>>>>,
}

impl SpelledOnDisk {
    /// Answer for the paths below a folder.
    pub fn below(root: &Path) -> SpelledOnDisk {
        SpelledOnDisk { root: root.to_path_buf(), listed: RefCell::default() }
    }

    /// Spell a path relative to the folder as the disk lists it, as far down as the disk has something there. A part no listing accounts for keeps the name it was asked by.
    pub fn spelled(&self, relative: &Path) -> PathBuf {
        let mut spelled = PathBuf::new();
        for part in relative.components() {
            let Component::Normal(name) = part else { continue };
            let names = self.names_in(&spelled);
            if names.iter().any(|listed| listed == name) {
                spelled.push(name);
                continue;
            }
            let folder = self.root.join(&spelled);
            if fs::symlink_metadata(folder.join(name)).is_err() {
                break;
            }
            spelled.push(listed_for(&folder, name, &names).unwrap_or(name));
        }
        spelled
    }

    fn names_in(&self, folder: &Path) -> Rc<Vec<OsString>> {
        let read = || Rc::new(fs::read_dir(self.root.join(folder)).map(|entries| entries.flatten().map(|entry| entry.file_name()).collect()).unwrap_or_default());
        Rc::clone(self.listed.borrow_mut().entry(folder.to_path_buf()).or_insert_with(read))
    }
}

/// Find the listed name of what a folder holds under another name, one that differs in letter case or Unicode form alone before any other.
fn listed_for<'n>(folder: &Path, name: &OsStr, listed: &'n [OsString]) -> Option<&'n OsStr> {
    let folded = |name: &OsStr| name.to_str().map(|text| composed_path(text, true));
    let wanted = folded(name);
    let (alike, others): (Vec<&OsString>, Vec<&OsString>) = listed.iter().partition(|entry| wanted.is_some() && folded(entry) == wanted);
    alike.into_iter().chain(others).find(|entry| are_one(&folder.join(name), &folder.join(entry))).map(OsString::as_os_str)
}

/// Tell whether two names give one entry of a folder, a link being itself and not where it leads.
#[cfg(unix)]
fn are_one(one: &Path, other: &Path) -> bool {
    use std::os::unix::fs::MetadataExt;
    match (fs::symlink_metadata(one), fs::symlink_metadata(other)) {
        (Ok(one), Ok(other)) => (one.dev(), one.ino()) == (other.dev(), other.ino()),
        _ => false,
    }
}

/// Tell whether two names give one entry of a folder.
#[cfg(not(unix))]
fn are_one(one: &Path, other: &Path) -> bool {
    match (fs::canonicalize(one), fs::canonicalize(other)) {
        (Ok(one), Ok(other)) => one == other,
        _ => false,
    }
}
