//! Reads whether git ignores a file that is new to a folder.

use std::path::Path;

use saw_platform::files::path_of_bytes;

use crate::calls::LS_FILES_UNTRACKED;
use crate::owned_repository::make_owned_repository;
use crate::{Git, Request, disown, own};

/// Tell whether git leaves a new file out of a folder this run made, by the folder's ignore files and the
/// operator's. Gives none when git did not answer.
pub fn is_ignored(git: &Git, folder: &Path, file: &Path) -> Option<bool> {
    own(folder);
    let made = make_owned_repository(git, folder);
    disown(folder);
    made.ok()?;
    let listed = git.output(&Request::new(Some(folder), LS_FILES_UNTRACKED.call())).ok()?;
    Some(!listed.split(|byte| *byte == 0).any(|path| path_of_bytes(path).as_deref() == Some(file)))
}
