//! Says why saw's hooks will not run, or may not: git's hooks setting and the shell's template folder.

use std::path::{Path, PathBuf};

use saw_git::hook_scripts::{verdict, EVENTS};
use saw_git::hook_settings::{event_switched_off, git_runs_settings_hooks, hooks_path_git_uses, settings_hook_state, HooksPathSetting};
use saw_platform::files::same_place;
use saw_platform::programs::on_path::runnable_file;
use saw_platform::sandbox::paths::expand_user_path;
use saw_utils::safe_text::plain;

use super::account::{HookAccount, PATH_LIMIT};
use crate::host::mechanism::git_hooks::settings_command;

/// One reason saw's hooks may not run, with the hooks folder its sentence names, if any.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Obstacle {
    pub code: &'static str,
    pub message: String,
    pub repair: String,
    pub folder: Option<String>,
}

/// Tell whether saw's scan is set in git's settings for every event, switched on, with the recorded
/// `saw` runnable and a git that runs settings hooks.
pub fn settings_hooks_set(account: &HookAccount<'_>) -> bool {
    let Some(install) = &account.recorded else { return false };
    if !runnable_file(Path::new(&install.saw)) || !git_runs_settings_hooks(account.git) {
        return false;
    }
    EVENTS.iter().all(|event| {
        let Some(state) = settings_hook_state(account.git, event) else { return false };
        state.command.as_deref() == Some(settings_command(event, install).as_str())
            && state.events == [event.to_string()]
            && state.enabled.as_deref() != Some("false")
            && !event_switched_off(account.git, event)
    })
}

/// Say why saw's hooks will not run, or may not, or None when nothing stands in their way.
pub fn why_saws_hooks_may_not_run(account: &HookAccount<'_>) -> Option<Obstacle> {
    let also = if settings_hooks_set(account) { " saw's scan in your git settings still runs." } else { "" };
    let obstacle = |code, message: String, repair: &str, folder| Some(Obstacle { code, message, repair: repair.to_string(), folder });
    match hooks_path_git_uses(account.git, account.environment) {
        HooksPathSetting::Unread => {
            return obstacle(
                "hooks-path-unread",
                "git's hooks setting could not be read, so it is not known whether new clones are scanned. Check it with `git config --global --get core.hooksPath`.".to_string(),
                "git config --global --get core.hooksPath",
                None,
            );
        }
        HooksPathSetting::Set(folder) if folder.is_empty() => {
            let message = format!("git is set to run every repository's hooks from its top folder, so saw's hooks will not run.{also}");
            return obstacle("hooks-from-top", message, "", None);
        }
        HooksPathSetting::Set(folder) if !is_saws_hooks_folder(account, &folder) => {
            let update = if !also.is_empty() || git_runs_settings_hooks(account.git) { "" } else { " Update git to 2.54 or later." };
            let shown = plain(&folder.as_str().into(), PATH_LIMIT);
            let message = format!("git is set to run every repository's hooks from {shown}, so saw's hooks will not run.{also}{update}");
            return obstacle("hooks-path-elsewhere", message, "", Some(folder));
        }
        _ => {}
    }
    let template = account.environment.get("GIT_TEMPLATE_DIR")?;
    if same_place(&expand_user_path(Path::new(&template), &account.environment.home()), &account.saws_template_folder()) {
        return None;
    }
    let shown = plain(&template.as_str().into(), PATH_LIMIT);
    obstacle("template-dir-set", format!("GIT_TEMPLATE_DIR in this shell gives new clones {shown}, so clones made here do not get saw's hooks.{also}"), "", None)
}

/// Tell whether a hooks folder git is set to use is saw's own, or one saw installed its hooks into
/// that still holds them.
fn is_saws_hooks_folder(account: &HookAccount<'_>, folder: &str) -> bool {
    if folder.is_empty() {
        return false;
    }
    let named: PathBuf = expand_user_path(Path::new(folder), &account.environment.home());
    if let Some(installed_into) = account.installed_hooks_folders().into_iter().find(|installed_into| same_place(&named, installed_into)) {
        let (saw, config) = account.expected();
        return EVENTS.iter().all(|event| verdict(&installed_into.join(event), &saw, config.as_deref()).is_saws_own());
    }
    same_place(&named, &account.saws_hooks_folder())
}
