//! The paths a working tree's index records as submodules.

use std::path::{Path, PathBuf};

use saw_platform::files::path_of_bytes;

use crate::calls::LS_FILES_STAGE;
use crate::{Git, Request};

const SUBMODULE: &[u8] = b"160000 ";

/// List a working tree's submodules by their path below it, checked out or not, None when git could not list them.
pub fn recorded_submodules(git: &Git, tree: &Path) -> Option<Vec<PathBuf>> {
    let done = git.run(&Request::new(Some(tree), LS_FILES_STAGE.call())).ok().filter(|done| done.succeeded())?;
    let entries = done.stdout.split(|byte| *byte == 0).filter(|entry| entry.starts_with(SUBMODULE));
    entries.map(|entry| path_of_bytes(&entry[entry.iter().position(|byte| *byte == b'\t')? + 1..])).collect()
}
