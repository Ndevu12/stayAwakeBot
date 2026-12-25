//! Removes saw's hooks, puts back any hook of the operator's they ran before, and stops giving new
//! clones saw's hooks.

use std::fs;
use std::path::{Path, PathBuf};

use saw_git::hook_folders::{repository_hooks_folder, repository_own_hooks_folder, repository_redirects_hooks};
use saw_git::hook_scripts::{verdict, HookVerdict, EVENTS};
use saw_platform::files::same_place;
use saw_platform::sandbox::paths::real_path;
use saw_platform::sandbox::write;

use super::git_settings::{remove_settings_hook, still_in_settings, stop_giving_new_clones_saws_template};
use super::outcome::{Action, CHANGED, HOOKS_FOLDER_UNKNOWN, NOT_PUT_IN_PLACE, NOT_SAWS, SET_ASIDE, UNREAD, UNVERIFIED};
use super::record::{forget, hooks_written};
use super::set_aside::set_aside;
use super::settle::set_aside_or_not;
use super::{sorted_entries, Installing};
use crate::hook_posture::HookAccount;
use saw_platform::files::presence::{anything_at, is_link};

/// The sentence for hooks that could not all be removed.
pub const NOT_ALL_REMOVED: &str = "saw's hooks could not all be removed. Run `saw hook uninstall` to try again.";

/// What removing saw's hooks did: whether anything was removed, and what else was done or not.
#[derive(Debug, Default)]
pub struct Removal {
    pub actions: Vec<Action>,
    pub removed: bool,
}

impl Removal {
    /// Tell whether every hook of saw's is gone.
    pub fn finished(&self) -> bool {
        self.actions.iter().all(Action::is_settled)
    }

    fn add(&mut self, (removed, actions): (bool, Vec<Action>)) {
        self.removed |= removed;
        self.actions.extend(actions);
    }
}

/// Remove saw's hooks everywhere install put them, and forget what was installed once all are
/// gone. Gives what was done, or none when a folder could not be read.
pub fn uninstall(account: &HookAccount<'_>) -> Option<Removal> {
    let existing = account.configured_template();
    let (saw, config) = account.expected();
    let context = Installing { account, saw, config };
    let mut removal = Removal::default();
    let mut handled = Vec::new();
    for (hooks, own) in installed_hooks_folders(account) {
        handled.push(hooks.clone());
        removal.add(remove_from(&context, &hooks, own, None, true).ok()?);
    }
    removal.add(remove_from_repositories(&context, &mut handled));
    if existing.is_some_and(|folder| same_place(&folder, &account.saws_template_folder())) {
        stop_giving_new_clones_saws_template(&context);
        removal.removed = true;
    }
    for event in EVENTS {
        removal.removed |= remove_settings_hook(&context, event);
        removal.actions.extend(still_in_settings(&context, event));
    }
    if removal.finished() {
        forget(&context);
    }
    Some(removal)
}

/// List the hooks folders saw installs into, each with whether it is saw's own: its own, the one the
/// record names and every folder git runs every repository's hooks from that saw installed into.
fn installed_hooks_folders(account: &HookAccount<'_>) -> Vec<(PathBuf, bool)> {
    let mut folders = vec![(account.saws_hooks_folder(), true)];
    if let Some(recorded) = account.installed_into().filter(|recorded| !same_place(recorded, &account.saws_hooks_folder())) {
        folders.push((recorded, false));
    }
    for folder in account.installed_hooks_folders() {
        if !folders.iter().any(|(known, _)| same_place(&folder, known)) {
            folders.push((folder, false));
        }
    }
    folders
}

/// Remove saw's hooks from one hooks folder, set aside a changed one, put back the operator's own and
/// empty saw's own folder. Gives whether anything was removed and what else was done.
fn remove_from(context: &Installing<'_>, hooks: &Path, own: bool, repository: Option<&Path>, git_runs_it: bool) -> std::io::Result<(bool, Vec<Action>)> {
    let within = |action: Action| match repository {
        Some(repository) => action.in_repository(repository),
        None => action,
    };
    if is_link(hooks) || !hooks.is_dir() {
        return Ok((false, Vec::new()));
    }
    if fs::read_dir(hooks).is_err() {
        return Ok((false, vec![within(Action::new(UNVERIFIED, hooks, NOT_PUT_IN_PLACE))]));
    }
    let (saw, config) = (context.saw.as_str(), context.config.as_deref());
    let mut removed = false;
    let mut actions = Vec::new();
    for event in EVENTS {
        let (dest, saved) = (hooks.join(event), hooks.join(format!("{event}.local")));
        let yours = !own && anything_at(&saved);
        let state = verdict(&dest, saw, config);
        if matches!(state, HookVerdict::Altered | HookVerdict::Stale) {
            if set_aside(&dest, context.account.environment).is_none() {
                actions.push(within(Action::new(UNVERIFIED, &dest, NOT_PUT_IN_PLACE)));
                continue;
            }
            removed = true;
            actions.push(within(Action::new(SET_ASIDE, &dest, if state == HookVerdict::Altered { CHANGED } else { "" })));
        } else if !state.is_saws_own() && !(state == HookVerdict::Absent && yours && git_runs_it) {
            continue;
        }
        let done = if yours {
            fs::rename(&saved, &dest)
        } else if state.is_saws_own() {
            write::remove_file(&dest)
        } else {
            Ok(())
        };
        if done.is_err() {
            actions.push(within(Action::new(UNVERIFIED, &dest, NOT_PUT_IN_PLACE)));
            continue;
        }
        removed = true;
    }
    if own {
        actions.extend(sorted_entries(hooks)?.iter().map(|entry| set_aside_or_not(entry, context.account.environment, NOT_SAWS)));
    }
    Ok((removed, actions))
}

/// Remove saw's hooks from every hooks folder of the operator's install wrote into and every
/// repository saw keeps them current in, extending the folders handled.
fn remove_from_repositories(context: &Installing<'_>, handled: &mut Vec<PathBuf>) -> (bool, Vec<Action>) {
    let account = context.account;
    let mut removal = Removal::default();
    let unhandled = |folder: &Path, handled: &mut Vec<PathBuf>| {
        let fresh = !handled.iter().any(|done| same_place(folder, done)) && !account.inside_what_saw_keeps(folder);
        if fresh {
            handled.push(folder.to_path_buf());
        }
        fresh
    };
    for given in hooks_written(account.environment) {
        let hooks = real_path(&given);
        let repository = hooks.parent().map(Path::to_path_buf).unwrap_or_default();
        if unhandled(&hooks, handled) {
            match remove_from(context, &hooks, false, Some(&repository), true) {
                Ok(done) => removal.add(done),
                Err(_) => removal.actions.push(Action::new(UNVERIFIED, &hooks, NOT_PUT_IN_PLACE).in_repository(&repository)),
            }
        }
    }
    for repo in account.seeded_repositories() {
        let redirected = repository_redirects_hooks(account.git, &repo);
        let found = if redirected { repository_own_hooks_folder(account.git, &repo, &account.environment.home()) } else { repository_hooks_folder(account.git, &repo, &account.environment.home()) };
        let Some(found) = found else {
            removal.actions.push(Action::new(UNREAD, &repo, HOOKS_FOLDER_UNKNOWN).in_repository(&repo));
            continue;
        };
        let hooks = real_path(&found);
        if unhandled(&hooks, handled) {
            match remove_from(context, &hooks, false, Some(&repo), !redirected) {
                Ok(done) => removal.add(done),
                Err(_) => removal.actions.push(Action::new(UNVERIFIED, &repo, NOT_PUT_IN_PLACE).in_repository(&repo)),
            }
        }
    }
    (removal.removed, removal.actions)
}
