//! What git runs for a repository, with what the grading needs to read the files it names.

use std::path::PathBuf;

use saw_platform::files::Disk;

pub use saw_git::exec_surface::{ConfiguredCommand, ExecSurface, Hook, Include, Runs};

/// What git runs for a scanned repository, with what the grading needs to read the files it names.
pub struct GitExecView<'d> {
    pub root: PathBuf,
    pub max_file_bytes: u64,
    pub surface: ExecSurface,
    pub disk: &'d dyn Disk,
}
