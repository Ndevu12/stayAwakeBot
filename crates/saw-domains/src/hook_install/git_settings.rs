//! Writes saw's hooks into the operator's git settings: the template folder new clones get, the
//! hook set for each event, and the folder git runs every repository's hooks from.

use std::fs;
use std::path::{Path, PathBuf};

use saw_git::global_settings_writes::{remove_global_section, replace_all_global, set_global, set_global_when_changed, unset_global_template_folder};
use saw_git::hook_folders::answers_inside_a_repository;
use saw_git::hook_scripts::EVENTS;
use saw_git::hook_settings::{hooks_path_git_uses, settings_hook_state, HooksPathSetting, SettingsHookState};
use saw_platform::files::same_place;
use saw_platform::sandbox::paths::expand_user_path;

use super::outcome::{Action, HOOKS_FOLDER_REFUSED, IN_PLACE, NOTED, SETTINGS_NOT_SET, SETTINGS_SWITCHED_OFF, STILL_IN_SETTINGS, UNVERIFIED, UPDATED, WRITTEN};
use super::record::WrittenFolders;
use super::settle::{settle, Stopped};
use super::Installing;
use crate::host::mechanism::git_hooks::{settings_command, SawsHookInstall};
use saw_platform::files::presence::anything_at;

/// Set git to give new clones saw's template folder. Tells whether git did it.
pub fn give_new_clones_saws_template(context: &Installing<'_>) -> bool {
    let template = context.account.saws_template_folder().display().to_string();
    set_global_when_changed(context.account.git, "init.templateDir", &template)
}

/// Stop git giving new clones saw's template folder. Tells whether git did it.
pub fn stop_giving_new_clones_saws_template(context: &Installing<'_>) -> bool {
    unset_global_template_folder(context.account.git)
}

/// Remove saw's hook for an event from the global settings. Tells whether git removed it.
pub fn remove_settings_hook(context: &Installing<'_>, event: &str) -> bool {
    remove_global_section(context.account.git, &format!("hook.saw-{event}"))
}

/// Say, for each event whose hook is still in the settings or cannot be read, that it is still set.
pub fn still_in_settings(context: &Installing<'_>, event: &str) -> Option<Action> {
    let still_set = settings_hook_state(context.account.git, event).is_none_or(|state| state.command.is_some());
    still_set.then(|| Action::new(UNVERIFIED, Path::new(&format!("hook.saw-{event}")), STILL_IN_SETTINGS))
}

/// Set saw's scan in the global settings for each event, leaving an event whose hook is switched off.
pub fn settle_settings_hooks(context: &Installing<'_>) -> Vec<Action> {
    let install = SawsHookInstall { saw: context.saw.clone(), config: context.config.clone() };
    let git = context.account.git;
    let mut actions = Vec::new();
    for event in EVENTS {
        let name = format!("hook.saw-{event}");
        let place = PathBuf::from(&name);
        let wanted = settings_command(event, &install);
        let is_wanted = |state: &SettingsHookState| state.command.as_deref() == Some(wanted.as_str()) && state.events == [event];
        let Some(state) = settings_hook_state(git, event) else {
            actions.push(Action::new(NOTED, &place, SETTINGS_NOT_SET));
            continue;
        };
        if state.enabled.as_deref() == Some("false") {
            actions.push(Action::new(NOTED, &place, SETTINGS_SWITCHED_OFF));
        } else if is_wanted(&state) {
            actions.push(Action::new(IN_PLACE, &place, ""));
        } else if !(set_global(git, &format!("{name}.command"), &wanted) && replace_all_global(git, &format!("{name}.event"), event)) {
            actions.push(Action::new(NOTED, &place, SETTINGS_NOT_SET));
        } else if settings_hook_state(git, event).is_some_and(|state| is_wanted(&state)) {
            actions.push(Action::new(UPDATED, &place, WRITTEN));
        } else {
            actions.push(Action::new(NOTED, &place, SETTINGS_NOT_SET));
        }
    }
    actions
}

/// Put saw's hooks in the folder git runs every repository's hooks from, when that folder is the
/// operator's alone, recording it in `written` when given. Gives that folder, if any, and what was done.
pub fn settle_hooks_folder(context: &Installing<'_>, written: Option<&mut WrittenFolders>) -> Result<(Option<PathBuf>, Vec<Action>), Stopped> {
    let account = context.account;
    let HooksPathSetting::Set(named) = hooks_path_git_uses(account.git, account.environment) else { return Ok((None, Vec::new())) };
    let folder = expand_user_path(Path::new(&named), &account.environment.home());
    if named.is_empty() || same_place(&folder, &account.saws_hooks_folder()) {
        return Ok((None, Vec::new()));
    }
    if let Some(problem) = hooks_folder_problem(context, &folder) {
        return Ok((None, vec![Action::new(NOTED, &folder, HOOKS_FOLDER_REFUSED).because(problem)]));
    }
    let actions = settle(context, &folder, false, written)?;
    Ok((Some(folder), actions))
}

/// Say why saw may not put its hooks in a folder git runs every repository's hooks from, none for a
/// real, absolute folder only the operator can write, outside any git working tree.
fn hooks_folder_problem(context: &Installing<'_>, folder: &Path) -> Option<&'static str> {
    if !folder.is_absolute() {
        return Some("is not an absolute path");
    }
    let Ok(found) = fs::symlink_metadata(folder) else { return Some("does not exist") };
    if found.file_type().is_symlink() {
        return Some("is a link");
    }
    if !found.is_dir() {
        return Some("is not a folder");
    }
    if let Some(problem) = ownership_problem(&found) {
        return Some(problem);
    }
    if folder.ancestors().any(|above| anything_at(&above.join(".git"))) {
        return Some("lies inside a git working tree");
    }
    answers_inside_a_repository(context.account.git, folder).then_some("lies inside a git repository")
}

/// Say why a folder's owner or mode keeps saw's hooks out of it, none when it is the operator's alone.
#[cfg(unix)]
fn ownership_problem(found: &fs::Metadata) -> Option<&'static str> {
    use std::os::unix::fs::MetadataExt;
    if found.uid() != saw_platform::account::effective_user_id() {
        return Some("is not yours");
    }
    (found.mode() & 0o022 != 0).then_some("can be written by others")
}

/// Say why a folder's owner or mode keeps saw's hooks out of it, none when it is the operator's alone.
#[cfg(windows)]
fn ownership_problem(_found: &fs::Metadata) -> Option<&'static str> {
    None
}
