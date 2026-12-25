//! Deletes a branch of a GitHub repository saw has no copy of, pushing from an empty repository saw owns
//! over the transport that last reached the repository.

use saw_platform::sandbox::scratch::Scratch;

use super::PUSH_TIME_LIMIT;
use super::{GithubCloner, leased};
use crate::branch_deletion::BranchTip;
use crate::calls::{INIT_BARE, PUSH_DELETE_GITHUB};
use crate::Request;

/// The object format of the empty repository a deletion is pushed from.
const EMPTY_FORMAT: &str = "sha1";

impl GithubCloner<'_> {
    /// Delete one branch of a GitHub repository while it names the commit given, from an empty repository in a
    /// folder of the run. Tell whether git did.
    pub fn delete_branch(&self, scratch: &Scratch, slug: &str, tip: &BranchTip) -> bool {
        let Ok(folder) = scratch.new_dir("an empty repository to push from", None) else { return false };
        let empty = folder.join("empty.git");
        let made = Request::new(None, INIT_BARE.with_bytes(&[EMPTY_FORMAT.as_bytes(), empty.as_os_str().as_encoded_bytes()]));
        let deleted = self.runner.run(&made).is_ok_and(|done| done.succeeded()) && {
            crate::own(&empty);
            let transport = self.order(slug)[0];
            let (url, env, settings) = self.transport_parts(transport, slug);
            let call = PUSH_DELETE_GITHUB.with(&[&leased(tip), &url, &tip.name]);
            let request = Request { env: Some(&env), saw_settings: settings.as_ref(), timeout: PUSH_TIME_LIMIT, ..Request::new(Some(&empty), call) };
            self.runner.run(&request).is_ok_and(|done| done.succeeded())
        };
        crate::disown(&empty);
        let _ = scratch.release_path(&folder);
        deleted
    }
}
