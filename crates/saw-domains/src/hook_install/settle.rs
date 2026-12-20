//! Makes one hooks folder carry the hooks saw installs, moving aside whatever stands in their way.

use std::path::{Path, PathBuf};

use saw_git::hook_scripts::{render, verdict, HookVerdict, EVENTS};
use saw_platform::sandbox::paths::real_path;
use saw_platform::sandbox::write::{self, AtALink, Mode};
use saw_platform::system_programs::is_runnable;

use super::outcome::{
    Action, BROKEN_LINK, CHANGED, IN_PLACE, NOT_PUT_IN_PLACE, NOT_SAWS, OUT_OF_DATE, PRESERVED, REPAIRED, SET_ASIDE, UNVERIFIED, UPDATED, WRITTEN,
    YOURS_RUNS_AFTER, YOUR_PUSH_HOOK_KEPT, LEFT,
};
use super::record::WrittenFolders;
use super::set_aside::set_aside;
use super::{sorted_entries, Installing};
use saw_platform::files::presence::is_link;

/// The event whose hook of the operator's saw leaves in place when a saved copy of it is there too.
const YIELDS_TO_THE_OPERATOR: &str = "pre-push";

/// Why settling a hooks folder stopped the install.
#[derive(Debug)]
pub enum Stopped {
    /// A hook of the operator's and its saved copy are both where saw's hook goes.
    SavedCopyInTheWay(String),
    /// A folder could not be made or read.
    NotPutInPlace,
    /// git could not be set to give new clones saw's template folder.
    TemplateNotSet,
}

/// Make a hooks folder carry the hooks saw installs, moving aside what stands in their way. Nothing
/// else stays in saw's own folder (`own`), and another folder is recorded in `written` first.
pub fn settle(context: &Installing<'_>, hooks: &Path, own: bool, written: Option<&mut WrittenFolders>) -> Result<Vec<Action>, Stopped> {
    let refused = || Ok(vec![Action::new(UNVERIFIED, hooks, NOT_PUT_IN_PLACE)]);
    if is_link(hooks) || hooks.parent().is_some_and(is_link) || (!own && context.account.inside_what_saw_keeps(hooks)) {
        return refused();
    }
    write::make_folder(hooks, None).map_err(|_| Stopped::NotPutInPlace)?;
    if !hooks.is_dir() {
        return refused();
    }
    let (saw, config) = (context.saw.as_str(), context.config.as_deref());
    let environment = context.account.environment;
    let mut actions = Vec::new();
    if own {
        for entry in sorted_entries(hooks).map_err(|_| Stopped::NotPutInPlace)? {
            if !EVENTS.iter().any(|event| entry.file_name().is_some_and(|name| name == *event)) {
                actions.push(set_aside_or_not(&entry, environment, NOT_SAWS));
            }
        }
    }
    let mut yielded = Vec::new();
    if !own {
        for event in EVENTS {
            let saved = hooks.join(format!("{event}.local"));
            if verdict(&hooks.join(event), saw, config) == HookVerdict::Foreign && saved.exists() {
                if event == YIELDS_TO_THE_OPERATOR {
                    yielded.push(event);
                    continue;
                }
                let message = format!("{} already exists — refusing to overwrite a preserved hook. Resolve it by hand, then re-run `saw hook install`.", saved.display());
                return Err(Stopped::SavedCopyInTheWay(message));
            }
        }
        if let Some(written) = written {
            if !written.append(context, &real_path(hooks)) {
                return refused();
            }
        }
    }
    for event in EVENTS {
        let dest = hooks.join(event);
        if yielded.contains(&event) {
            actions.push(Action::new(LEFT, &dest, YOUR_PUSH_HOOK_KEPT));
            continue;
        }
        let state = verdict(&dest, saw, config);
        if state == HookVerdict::Pristine {
            actions.push(Action::new(IN_PLACE, &dest, ""));
            continue;
        }
        let (mut outcome, mut kind) = (UPDATED, if state == HookVerdict::Outdated { OUT_OF_DATE } else { WRITTEN });
        let foreign = state == HookVerdict::Foreign;
        if matches!(state, HookVerdict::Altered | HookVerdict::Stale) || (foreign && own) {
            if set_aside(&dest, environment).is_none() {
                actions.push(Action::new(UNVERIFIED, &dest, NOT_PUT_IN_PLACE));
                continue;
            }
            (outcome, kind) = kept(state);
        } else if foreign && is_link(&dest) && !dest.is_file() {
            if set_aside(&dest, environment).is_none() {
                actions.push(Action::new(UNVERIFIED, &dest, NOT_PUT_IN_PLACE));
                continue;
            }
            (outcome, kind) = (SET_ASIDE, BROKEN_LINK);
        } else if foreign {
            match keep_the_operators_own(hooks, event) {
                Ok(saved) => actions.push(Action::new(PRESERVED, &saved, YOURS_RUNS_AFTER)),
                Err(failed) => {
                    actions.push(Action::new(UNVERIFIED, &failed, NOT_PUT_IN_PLACE));
                    continue;
                }
            }
        }
        let wanted = render(event, saw, config).unwrap_or_default();
        actions.push(if write_verified(&dest, &wanted, hooks) { Action::new(outcome, &dest, kind) } else { Action::new(UNVERIFIED, &dest, NOT_PUT_IN_PLACE) });
    }
    Ok(actions)
}

/// Name the outcome and its kind for a hook moved aside, by the hook's verdict.
pub fn kept(state: HookVerdict) -> (&'static str, &'static str) {
    match state {
        HookVerdict::Altered => (REPAIRED, CHANGED),
        HookVerdict::Stale => (UPDATED, OUT_OF_DATE),
        _ => (SET_ASIDE, NOT_SAWS),
    }
}

/// Set an entry aside and name it with a kind, or say it could not be.
pub fn set_aside_or_not(entry: &Path, environment: &saw_platform::env::Environment, kind: &'static str) -> Action {
    if set_aside(entry, environment).is_some() { Action::new(SET_ASIDE, entry, kind) } else { Action::new(UNVERIFIED, entry, NOT_PUT_IN_PLACE) }
}

/// Write a hook in one step, runnable. Tells whether it reads back unchanged and runs.
pub fn write_verified(dest: &Path, text: &str, hooks: &Path) -> bool {
    if is_link(hooks) || is_link(dest) || !real_path(dest).starts_with(real_path(hooks)) {
        return false;
    }
    write::replace(dest, text.as_bytes(), Mode::Set(0o755), AtALink::Refuse).is_ok() && is_runnable(dest)
}

/// Move the operator's own hook to its `.local` name, keeping it runnable. Gives the saved copy, or
/// the path left in place when it could not be kept.
fn keep_the_operators_own(hooks: &Path, event: &str) -> Result<PathBuf, PathBuf> {
    let (dest, saved_name) = (hooks.join(event), format!("{event}.local"));
    let saved = hooks.join(&saved_name);
    write::rename_in(hooks, event, &saved_name).map_err(|_| dest.clone())?;
    if runnable_as_the_operators_own(&saved) {
        return Ok(saved);
    }
    write::rename_in(hooks, &saved_name, event).map_err(|_| saved.clone())?;
    Err(dest)
}

/// Make a saved copy of the operator's hook runnable. Tells whether it is.
fn runnable_as_the_operators_own(saved: &Path) -> bool {
    if is_link(saved) || permissions_of(saved) == Some(0o755) {
        return true;
    }
    write::set_mode(saved, 0o755).is_ok()
}

/// Read the permission bits of an entry, none when it cannot be read.
#[cfg(unix)]
fn permissions_of(entry: &Path) -> Option<u32> {
    use std::os::unix::fs::PermissionsExt;
    std::fs::symlink_metadata(entry).ok().map(|found| found.permissions().mode() & 0o777)
}

/// Read the permission bits of an entry, none when it cannot be read.
#[cfg(windows)]
fn permissions_of(_entry: &Path) -> Option<u32> {
    Some(0o755)
}
