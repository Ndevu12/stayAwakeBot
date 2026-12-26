//! Tells whether a folder is the working folder of some search rules or lies in it, the working
//! folder resolved once for every folder asked about.

use std::path::{Path, PathBuf};

use crate::files::{FileId, Follow, identity};
use crate::sandbox::paths::real_path;
use crate::search_paths::SearchRules;

/// A working folder resolved to its real name and its file identity.
pub struct WorkingFolder {
    named: PathBuf,
    identity: Option<FileId>,
    only_itself: bool,
}

impl WorkingFolder {
    /// Resolve the rules' working folder, only the folder itself counting when it is the home folder
    /// or a folder above it. None when the rules name no working folder.
    pub fn of(rules: &SearchRules) -> Option<WorkingFolder> {
        let mut working = WorkingFolder::at(rules.working_folder.as_deref()?);
        let home_unknown = rules.home.to_string_lossy().starts_with('~');
        working.only_itself = !home_unknown && working.holds(&rules.home);
        Some(working)
    }

    /// Resolve a folder, every folder in it counting.
    pub fn at(folder: &Path) -> WorkingFolder {
        let identity = identity(folder, Follow::Links).ok().filter(|found| found.inode != 0);
        WorkingFolder { named: normcase(&real_path(folder)), identity, only_itself: false }
    }

    /// Tell whether a folder, its links resolved, is this folder or lies in it.
    pub fn holds(&self, folder: &Path) -> bool {
        let place = real_path(folder);
        match self.only_itself {
            true => self.is(&place),
            false => place.is_absolute() && place.ancestors().any(|above| self.is(above)),
        }
    }

    fn is(&self, place: &Path) -> bool {
        normcase(place) == self.named || self.identity.is_some_and(|known| identity(place, Follow::Links).ok() == Some(known))
    }
}

#[cfg(windows)]
fn normcase(path: &Path) -> PathBuf {
    PathBuf::from(path.to_string_lossy().replace('/', "\\").to_lowercase())
}

#[cfg(not(windows))]
fn normcase(path: &Path) -> PathBuf {
    path.to_path_buf()
}
