//! Brings the repository a git hook runs in up to the full, current set of saw's hooks, as recorded
//! at install.

use std::io;
use std::path::Path;

use saw_git::hook_folders::{repository_hooks_folder, repository_redirects_hooks};
use saw_platform::programs::on_path::runnable_file;

use super::outcome::{Action, CHAINED, IN_PLACE, LEFT, NOT_PUT_IN_PLACE};
use super::repair::{repair_repository, PutBack};
use super::{saw_executable, Installing};
use crate::hook_posture::HookAccount;

/// The states of a hook a refresh does not change.
const UNCHANGED: [&str; 3] = [IN_PLACE, CHAINED, LEFT];

/// Put back every hook of saw's in the repository at a root, giving the hooks changed.
pub fn keep_current(account: &HookAccount<'_>, root: &Path) -> io::Result<Vec<Action>> {
    let Some(recorded) = account.recorded.clone() else { return Ok(Vec::new()) };
    if repository_redirects_hooks(account.git, root) {
        return Ok(Vec::new());
    }
    let Some(hooks) = repository_hooks_folder(account.git, root, &account.environment.home()) else { return Ok(Vec::new()) };
    if account.inside_what_saw_keeps(&hooks) {
        return Ok(Vec::new());
    }
    let saw = if runnable_file(Path::new(&recorded.saw)) { Some(recorded.saw) } else { saw_executable(account) };
    let Some(saw) = saw else { return Ok(Vec::new()) };
    let context = Installing { account, saw, config: recorded.config };
    let repaired = repair_repository(&context, &hooks, PutBack::EveryHook).map_err(|_| io::Error::other(NOT_PUT_IN_PLACE))?;
    Ok(repaired.into_iter().filter(|action| !UNCHANGED.contains(&action.state)).collect())
}
