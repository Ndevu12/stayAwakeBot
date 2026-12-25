//! Puts saw's hooks in place for new clones, the repositories named, every repository saw knows and
//! the folder git runs every repository's hooks from when it is the operator's alone.

use std::path::PathBuf;

use saw_platform::files::same_place;
use saw_utils::safe_text::plain;

use super::git_settings::{give_new_clones_saws_template, settle_hooks_folder, settle_settings_hooks};
use super::outcome::{Action, IN_PLACE, NOTED, NOT_SAWS, PRESERVED, RECORD_NOT_WRITTEN, REPAIRED, RESTORED, SET_ASIDE, UNVERIFIED};
use super::record::{record_what_was_written, WrittenFolders};
use super::repositories::{keep_seeded_current, seed_repositories};
use super::settle::{set_aside_or_not, settle, Stopped};
use super::{sorted_entries, Installing};
use crate::hook_posture::{why_saws_hooks_may_not_run, HookAccount};
use crate::host::mechanism::git_hooks::hook_install_record;
use saw_platform::files::presence::is_link;

/// The sentence for hooks that could not all be put in place.
const NOT_PUT_IN_PLACE: &str = "saw's hooks could not all be put in place. Run `saw hook install` to try again.";

/// The sentence for no `saw` that runs.
const NO_SAW_THAT_RUNS: &str = "No hooks were put in place: no `saw` that can run was found. Make sure `saw` is on your path, then run `saw hook install`.";

/// The sentence for a config whose path cannot be written into a hook.
const CONFIG_NO_HOOK_CAN_NAME: &str = "No hooks were put in place: the path of the named config is not UTF-8, so a hook cannot name it. Move the config to a path that is, then run `saw hook install` again.";

/// What settling the hooks did, with the problem that stopped it and its exit status.
#[derive(Debug, Default)]
pub struct Settling {
    pub actions: Vec<Action>,
    pub problem: Option<String>,
    pub code: u8,
    pub may_not_run: Option<String>,
}

impl Settling {
    fn stopped(code: u8, problem: impl Into<String>) -> Settling {
        Settling { problem: Some(problem.into()), code, ..Settling::default() }
    }

    /// Tell whether every hook is in place and will run.
    pub fn settled(&self) -> bool {
        self.problem.is_none() && self.may_not_run.is_none() && self.actions.iter().all(Action::is_settled)
    }

    /// Tell whether anything on the machine is different for having settled the hooks.
    pub fn changed(&self) -> bool {
        self.actions.iter().any(|action| ![IN_PLACE, NOTED].contains(&action.state))
    }

    /// Tell whether something found in place of saw's hook was moved aside or put back.
    pub fn repaired(&self) -> bool {
        self.actions.iter().any(|action| [SET_ASIDE, PRESERVED, RESTORED, REPAIRED].contains(&action.state))
    }
}

/// Put saw's hooks in place everywhere `saw hook install` puts them. `named_config_usable` is asked
/// once a `saw` is found, when a config is named.
pub fn settle_hooks(account: &HookAccount<'_>, saw: Option<String>, config: Option<PathBuf>, named_config_usable: &mut dyn FnMut() -> bool, roots: &[PathBuf]) -> Settling {
    let Some(saw) = saw else { return Settling::stopped(2, NO_SAW_THAT_RUNS) };
    if config.is_some() && !named_config_usable() {
        return Settling::stopped(2, "the named config could not be read");
    }
    let Ok(config) = config.map(|config| config.into_os_string().into_string()).transpose() else { return Settling::stopped(2, CONFIG_NO_HOOK_CAN_NAME) };
    let existing = account.configured_template();
    if let Some(relative) = existing.as_ref().filter(|folder| !folder.is_absolute()) {
        let shown = plain(&relative.display().to_string().as_str().into(), 4096);
        return Settling::stopped(2, format!("git's template folder is set to a relative path ({shown}); make it absolute, then install."));
    }
    let saws_template = account.saws_template_folder();
    let theirs = existing.filter(|folder| !same_place(folder, &saws_template));
    let target = theirs.clone().unwrap_or(saws_template);
    let context = Installing { account, saw, config };
    let mut written = WrittenFolders::new(target.join("hooks"));
    let settled = settle_templates(&context, theirs.is_some(), &target, &mut written);
    let (hooks_folder, mut actions) = match settled {
        Ok(settled) => settled,
        Err(Stopped::SavedCopyInTheWay(message)) => return Settling::stopped(2, message),
        Err(Stopped::NotPutInPlace) => return Settling::stopped(3, NOT_PUT_IN_PLACE),
        Err(Stopped::TemplateNotSet) => return Settling::stopped(2, "could not set git to give new clones saw's hooks."),
    };
    if !record_what_was_written(&context, &target.join("hooks"), hooks_folder.as_deref(), written.recorded) {
        actions.push(Action::new(UNVERIFIED, &hook_install_record(account.environment), RECORD_NOT_WRITTEN));
    }
    let mut handled = vec![target.join("hooks"), account.saws_hooks_folder()];
    actions.extend(seed_repositories(&context, roots, &mut handled, &mut written));
    actions.extend(keep_seeded_current(&context, &mut handled));
    let may_not_run = why_saws_hooks_may_not_run(&HookAccount::new(account.git, account.environment)).map(|obstacle| obstacle.message);
    Settling { actions, may_not_run, ..Settling::default() }
}

/// Settle the template hooks folder new clones get, saw's own, the settings hooks and the folder git
/// runs every repository's hooks from. Gives that folder, if settled, and what was done.
fn settle_templates(context: &Installing<'_>, theirs: bool, target: &std::path::Path, written: &mut WrittenFolders) -> Result<(Option<PathBuf>, Vec<Action>), Stopped> {
    let mut actions = if theirs {
        let mut actions = settle(context, &target.join("hooks"), false, Some(written))?;
        actions.extend(settle_own_only(context)?);
        actions
    } else {
        let actions = settle(context, &context.account.saws_hooks_folder(), true, None)?;
        if !give_new_clones_saws_template(context) {
            return Err(Stopped::TemplateNotSet);
        }
        actions
    };
    actions.extend(settle_settings_hooks(context));
    let (hooks_folder, folder_actions) = settle_hooks_folder(context, Some(written))?;
    actions.extend(folder_actions);
    Ok((hooks_folder, actions))
}

/// Move aside whatever is not a hook saw installs in saw's own folder, writing no hook.
fn settle_own_only(context: &Installing<'_>) -> Result<Vec<Action>, Stopped> {
    let account = context.account;
    let own = account.saws_hooks_folder();
    if !own.is_dir() || is_link(&own) {
        return Ok(Vec::new());
    }
    let (saw, config) = HookAccount::new(account.git, account.environment).expected();
    let entries = sorted_entries(&own).map_err(|_| Stopped::NotPutInPlace)?;
    Ok(entries
        .iter()
        .filter(|entry| {
            let named_for_an_event = saw_git::hook_scripts::EVENTS.iter().any(|event| entry.file_name().is_some_and(|name| name == *event));
            !(named_for_an_event && saw_git::hook_scripts::verdict(entry, &saw, config.as_deref()).is_saws_own())
        })
        .map(|entry| set_aside_or_not(entry, account.environment, NOT_SAWS))
        .collect())
}
