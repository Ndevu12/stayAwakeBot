//! One copy of a scanned repository's objects per scan, shared by every replay of its merges.

use std::cell::RefCell;
use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

use saw_platform::sandbox::scratch::Scratch;

use crate::calls::INIT_BARE;
use crate::history::GitRepo;
use crate::history::copied_store::{CopyFailure, CopyLimits, copy_every_object};
use crate::{self as git, Request};

/// A copy made in the scratch area or saw's disk folder, and its objects folder or why it could not be made.
struct SharedCopy {
    area: Option<PathBuf>,
    bare: Option<PathBuf>,
    copied: Result<PathBuf, CopyFailure>,
}

/// The copies of scanned repositories' objects a scan has made, each made once and removed when dropped.
pub struct SharedCopies<'a> {
    scratch: &'a Scratch,
    made: RefCell<BTreeMap<PathBuf, SharedCopy>>,
}

impl<'a> SharedCopies<'a> {
    /// Hold no copies yet, making them in the run's scratch area.
    pub fn new(scratch: &'a Scratch) -> SharedCopies<'a> {
        SharedCopies { scratch, made: RefCell::new(BTreeMap::new()) }
    }

    /// Count the copies made, one for each repository whose objects were asked for.
    pub fn copies_made(&self) -> usize {
        self.made.borrow().len()
    }

    /// Give the objects folder of the copy of a repository's objects, made on the first ask, or why it could not be made.
    pub(crate) fn objects_of(&self, scanned: &GitRepo<'_>, scanned_objects: &Path, format: &str, limits: Option<CopyLimits>) -> Result<PathBuf, CopyFailure> {
        if let Some(made) = self.made.borrow().get(scanned_objects) {
            return made.copied.clone();
        }
        let made = self.make(scanned, scanned_objects, format, limits);
        let copied = made.copied.clone();
        self.made.borrow_mut().insert(scanned_objects.to_path_buf(), made);
        copied
    }

    fn make(&self, scanned: &GitRepo<'_>, scanned_objects: &Path, format: &str, limits: Option<CopyLimits>) -> SharedCopy {
        let failed = |why: String| CopyFailure { why, collision_attack: None };
        let area = match self.scratch.new_dir_off_memory("a copy of a repository's objects", &[&scanned.repo, scanned_objects]) {
            Ok(area) => area,
            Err(error) => return SharedCopy { area: None, bare: None, copied: Err(failed(format!("a folder for the copy could not be made: {error}"))) },
        };
        let bare = area.join("objects.git");
        let shown = bare.display().to_string();
        if !scanned.git.run(&Request::new(None, INIT_BARE.with(&[format, &shown]))).is_ok_and(|done| done.succeeded()) {
            return SharedCopy { area: Some(area), bare: None, copied: Err(failed(format!("git could not create a repository at {shown}"))) };
        }
        git::own(&bare);
        let copy = GitRepo::new(&bare, scanned.git, scanned.pass);
        let copied = copy_every_object(scanned, scanned_objects, &copy, format, limits, self.scratch.storage()).map(|()| bare.join("objects"));
        SharedCopy { area: Some(area), bare: Some(bare), copied }
    }
}

impl Drop for SharedCopies<'_> {
    fn drop(&mut self) {
        for made in self.made.get_mut().values() {
            if let Some(bare) = &made.bare {
                git::disown(bare);
            }
            if let Some(area) = &made.area {
                self.scratch.release_path(area);
            }
        }
    }
}
