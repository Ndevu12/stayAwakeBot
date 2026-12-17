//! Brings the repository a git hook runs in up to the full, current set of saw's hooks before the hook
//! judges anything, naming in a line what changed.

use std::collections::BTreeSet;
use std::io::{self, Write};

use saw_domains::hook_install::{keep_current, Action, UNVERIFIED};
use saw_domains::hook_posture::HookAccount;
use saw_present::hook_messages::HookReport;

use super::run_event::HookRun;
use super::show_status::{account_git, here};

/// Bring the repository the hook runs in up to date with saw's hooks, naming the hooks put back and
/// those that could not be.
pub fn bring_up_to_date(needs: &HookRun<'_>, err: &mut dyn Write) -> io::Result<()> {
    let git = account_git(needs.environment)?;
    let Some(root) = here(&git) else { return Ok(()) };
    let report = HookReport { shown: "", quoted_root: "", colour: needs.colour };
    let changed = match keep_current(&HookAccount::new(&git, needs.environment), &root) {
        Ok(changed) => changed,
        Err(problem) => return write!(err, "{}", report.hooks_not_brought_up_to_date(&problem.to_string())),
    };
    let done = hook_names(changed.iter().filter(|action| action.state != UNVERIFIED));
    let failed = hook_names(changed.iter().filter(|action| action.state == UNVERIFIED));
    if !done.is_empty() {
        write!(err, "{}", report.brought_up_to_date(&done))?;
    }
    if !failed.is_empty() {
        write!(err, "{}", report.not_brought_up_to_date(&failed))?;
    }
    Ok(())
}

/// Name the hooks some actions were done to, each once, sorted.
fn hook_names<'a>(actions: impl Iterator<Item = &'a Action>) -> Vec<String> {
    let names: BTreeSet<String> = actions.filter_map(|action| action.path.file_name()).map(|name| name.to_string_lossy().into_owned()).collect();
    names.into_iter().collect()
}
