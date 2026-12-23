//! Makes a folder for one task done outside a run.

use std::io;
use std::path::{Path, PathBuf};

use super::Scratch;

/// A folder for one task, removed when dropped. When the program was ended first, the next run removes it.
pub struct TaskFolder {
    scratch: Scratch,
    path: PathBuf,
}

impl TaskFolder {
    /// Make the folder in the system's temporary folder, named for what it is for.
    pub fn new(purpose: &str) -> io::Result<TaskFolder> {
        TaskFolder::new_in(std::env::temp_dir(), purpose)
    }

    /// Make the folder in a temporary folder of the caller's.
    pub fn new_in(temporary: PathBuf, purpose: &str) -> io::Result<TaskFolder> {
        let scratch = Scratch::new(temporary.clone(), temporary);
        let path = scratch.new_dir(purpose, None)?;
        Ok(TaskFolder { scratch, path })
    }

    /// Give the folder's path.
    pub fn path(&self) -> &Path {
        &self.path
    }
}

impl Drop for TaskFolder {
    fn drop(&mut self) {
        let _ = self.scratch.release();
    }
}
