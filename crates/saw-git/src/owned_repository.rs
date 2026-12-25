//! Makes a repository in a folder this run owns.

use std::path::Path;

use crate::calls::INIT;
use crate::{Git, GitError, Request};

/// Make an empty repository in a folder this run recorded as its own. Takes the git and the
/// folder. Returns nothing once git made it, or why it did not.
pub fn make_owned_repository(git: &Git, folder: &Path) -> Result<(), GitError> {
    git.output(&Request::new(Some(folder), INIT.call())).map(|_| ())
}
