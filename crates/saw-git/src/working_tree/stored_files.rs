//! Writes every file a commit records into a folder exactly as stored, through a repository saw
//! makes over the operator's objects.

use std::path::Path;

use saw_platform::sandbox::scratch::Scratch;

use crate::Git;
use crate::working_tree::checkout_copy::CopyCheckout;

/// Write every file `commit` records in `repo` into `destination` exactly as stored. False when git
/// could not write every one.
pub fn write_stored_files(git: &Git, scratch: &Scratch, repo: &Path, commit: &str, destination: &Path) -> bool {
    CopyCheckout::open_as_stored(git, scratch, repo, commit, destination).is_some_and(|copy| copy.write_every_file())
}
