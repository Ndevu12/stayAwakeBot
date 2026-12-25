//! Puts back every hook saw installs, wherever git runs it on this account, for `saw hook repair`,
//! writing what main writes, in the order main writes it.

use std::path::{Path, PathBuf};

use saw_engine::policy::config_usable;
use saw_platform::files::same_place;
use saw_platform::programs::on_path::runnable_file;

use super::git_settings::{settle_hooks_folder, settle_settings_hooks};
use super::outcome::{Action, RECORD_NOT_WRITTEN, UNVERIFIED};
use super::put_back::put_back_saws_copies;
use super::record::record_what_was_written;
use super::repair::{repair_repository, PutBack};
use super::repositories::keep_seeded_current;
use super::settle::{settle, Stopped};
use super::{saw_executable, Installing};
use crate::hook_posture::HookAccount;
use crate::host::mechanism::git_hooks::{hook_install_record, installed_into};

/// The sentence for an account saw's hooks were never given to.
pub const NOTHING_TO_REPAIR: &str = "scan-on-clone has not seeded anything on this account; nothing to repair.";

/// The sentence for hooks saw has no record of.
const NO_RECORD: &str = "saw has no record of what it installed here. Run `saw hook install` once (with -c if you used one) so it knows what to put back, then repair.";

/// The sentence for no `saw` that runs.
const NO_SAW_THAT_RUNS: &str = "No hooks were put in place: no `saw` that can run was found. Make sure `saw` is on your path, then run `saw hook install`.";

/// The sentence for a config that is gone.
const CONFIG_GONE: &str = "the config your hooks scan with is gone. Run `saw hook install -c <your config>`, then `saw hook repair`.";

/// The sentence for a config that cannot be read.
const CONFIG_UNREADABLE: &str = "the config your hooks scan with cannot be read. Correct it, or run `saw hook install -c <your config>`, then `saw hook repair`.";

/// The sentence for hooks that could not all be put back.
const NOT_ALL_PUT_BACK: &str = "not every hook could be put back. Run `saw hook repair` to try again.";

/// What `saw hook repair` did: nothing to repair, the problem that stopped it with its exit status,
/// or what was done at each place.
#[derive(Debug)]
pub enum Repairing {
    NothingToRepair,
    Stopped { problem: String, code: u8 },
    Done(Vec<Action>),
}

impl Repairing {
    fn stopped(code: u8, problem: impl Into<String>) -> Repairing {
        Repairing::Stopped { problem: problem.into(), code }
    }
}

/// Put back every hook saw installs on the account, the repository the command runs in included,
/// moving aside what was found in their place.
pub fn repair_hooks(account: &HookAccount<'_>, here: Option<&Path>) -> Repairing {
    let own = account.saws_hooks_folder();
    let Some(recorded) = account.recorded.clone() else {
        let seeded = own.is_dir() || !account.seeded_repositories().is_empty();
        return if seeded { Repairing::stopped(2, NO_RECORD) } else { Repairing::NothingToRepair };
    };
    let saw = if runnable_file(Path::new(&recorded.saw)) { Some(recorded.saw) } else { saw_executable(account) };
    let Some(saw) = saw else { return Repairing::stopped(2, NO_SAW_THAT_RUNS) };
    if let Some(config) = recorded.config.as_deref().map(Path::new) {
        if !config.is_file() {
            return Repairing::stopped(2, CONFIG_GONE);
        }
        if !config_usable(config) {
            return Repairing::stopped(2, CONFIG_UNREADABLE);
        }
    }
    let context = Installing { account, saw, config: recorded.config };
    match put_everything_back(&context, here, &own) {
        Ok(actions) => Repairing::Done(actions),
        Err(Stopped::SavedCopyInTheWay(message)) => Repairing::stopped(2, message),
        Err(_) => Repairing::stopped(3, NOT_ALL_PUT_BACK),
    }
}

/// Settle saw's template folders, the one git gives new clones, every seeded repository, the settings
/// hooks, the folder git runs every repository's hooks from and every changed copy, then record it.
fn put_everything_back(context: &Installing<'_>, here: Option<&Path>, own: &Path) -> Result<Vec<Action>, Stopped> {
    let account = context.account;
    let mut templates: Vec<(PathBuf, bool)> = vec![(own.to_path_buf(), true)];
    templates.extend(account.installed_into().filter(|recorded| !same_place(recorded, own)).map(|recorded| (recorded, false)));
    let mut actions = Vec::new();
    let mut seeded_by: Vec<PathBuf> = templates.iter().map(|(folder, _)| folder.clone()).collect();
    for (folder, is_own) in &templates {
        if *is_own || folder.is_dir() {
            actions.extend(settle(context, folder, *is_own, None)?);
        }
    }
    let configured = account.configured_template().filter(|folder| folder.is_absolute()).map(|folder| folder.join("hooks"));
    if let Some(configured) = configured.filter(|hooks| !seeded_by.iter().any(|folder| same_place(hooks, folder))) {
        seeded_by.push(configured.clone());
        actions.extend(repair_repository(context, &configured, PutBack::HooksStillThere)?);
    }
    actions.extend(keep_seeded_current(context, &mut seeded_by));
    actions.extend(settle_settings_hooks(context));
    let (hooks_folder, folder_actions) = settle_hooks_folder(context, None)?;
    actions.extend(folder_actions);
    actions.extend(put_back_saws_copies(context, here)?);
    let record = hook_install_record(account.environment);
    let recorded = installed_into(&record, own).is_some_and(|hooks| record_what_was_written(context, &hooks, hooks_folder.as_deref(), true));
    if !recorded {
        actions.push(Action::new(UNVERIFIED, &record, RECORD_NOT_WRITTEN));
    }
    Ok(actions)
}
