//! The step of `saw harden` that puts saw's git hooks in place, and what it notes about them after.

use saw_domains::hook_install::{saw_executable, settle_hooks};
use saw_domains::hook_posture::{any_hook_altered, HookAccount};
use saw_model::harden::HooksSettled;
use saw_platform::env::Environment;

use crate::commands::hook::show_status::account_git;

/// Put saw's git hooks in place as `saw hook install` does with nothing named, none when git cannot be asked.
pub fn settle_git_hooks(environment: &Environment) -> Option<HooksSettled> {
    let git = account_git(environment).ok()?;
    let account = HookAccount::new(&git, environment);
    let done = settle_hooks(&account, saw_executable(&account), None, &mut || false, &[]);
    Some(HooksSettled { settled: done.settled(), changed: done.changed(), repaired: done.repaired(), may_not_run: done.may_not_run.clone() })
}

/// Tell whether a file where git runs saw's hooks is not what saw installs.
pub fn saws_hooks_altered(environment: &Environment) -> bool {
    account_git(environment).is_ok_and(|git| any_hook_altered(&HookAccount::new(&git, environment)))
}

/// Tell whether the `saw` saw's git hooks were installed to run still runs, true when none was recorded.
pub fn hooks_run_saw(environment: &Environment) -> bool {
    account_git(environment).map_or(true, |git| !HookAccount::new(&git, environment).recorded_saw_is_gone())
}
