//! Reads the operator's global git settings, run from no repository.

use std::path::PathBuf;
use std::time::Duration;

use saw_platform::programs::Finished;

use crate::calls::{CONFIG_GLOBAL_LIST, CONFIG_GLOBAL_TEMPLATE_DIR};
use crate::operator_scopes::path_of_git_bytes;
use crate::{Git, GitError, Request};

/// The longest the listing may take.
const LISTING_TIMEOUT: Duration = Duration::from_secs(10);

/// List the global git settings, NUL-separated. Takes the git handle. Returns what git did,
/// whatever its exit code, or why it gave no answer.
pub fn list_global_settings(git: &Git) -> Result<Finished, GitError> {
    let mut request = Request::new(None, CONFIG_GLOBAL_LIST.call());
    request.timeout = LISTING_TIMEOUT;
    git.run(&request)
}

/// Read the global `init.templateDir`, with the files it includes, byte for byte, or none when unset
/// or empty.
pub fn global_template_folder(git: &Git) -> Option<PathBuf> {
    let done = git.run(&Request::new(None, CONFIG_GLOBAL_TEMPLATE_DIR.call())).ok().filter(|done| done.succeeded())?;
    let value = done.stdout.strip_suffix(b"\n").unwrap_or(&done.stdout);
    path_of_git_bytes(value).filter(|folder| !folder.as_os_str().is_empty())
}
