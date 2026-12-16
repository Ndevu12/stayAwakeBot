//! Lists the operator's global git settings, run from no repository.

use std::time::Duration;

use saw_platform::programs::Finished;

use crate::calls::CONFIG_GLOBAL_LIST;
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
