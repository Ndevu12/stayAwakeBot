//! Puts back saw's hooks that are changed or out of date in every hooks folder `saw hook status`
//! reads, naming each file in a folder saw does not write.

use std::path::{Path, PathBuf};

use saw_git::hook_scripts::{verdict, HookVerdict, EVENTS};

use super::outcome::{Action, NOT_REWRITTEN, UNVERIFIED};
use super::repair::{repair_repository, PutBack};
use super::settle::Stopped;
use super::Installing;
use crate::hook_posture::{hook_folders, hooks_folders_to_check, template_hooks_folders, why_saw_does_not_write};

/// Put back saw's hooks that are changed or out of date in every hooks folder status reads, the one
/// of the repository the command runs in included, leaving what is not saw's.
pub fn put_back_saws_copies(context: &Installing<'_>, here: Option<&Path>) -> Result<Vec<Action>, Stopped> {
    let account = context.account;
    let (saw, config) = (context.saw.as_str(), context.config.as_deref());
    let templates = template_hooks_folders(account);
    let mut actions = Vec::new();
    for (folder, repository) in hooks_folders_to_check(account, here, &hook_folders(account)) {
        let to_rewrite: Vec<PathBuf> = EVENTS
            .iter()
            .map(|event| folder.join(event))
            .filter(|path| matches!(verdict(path, saw, config), HookVerdict::Altered | HookVerdict::Stale | HookVerdict::Outdated))
            .collect();
        if to_rewrite.is_empty() {
            continue;
        }
        let in_repository = |action: Action| match &repository {
            Some(root) => action.in_repository(root),
            None => action,
        };
        if let Some(reason) = why_saw_does_not_write(account, &folder, &templates) {
            actions.extend(to_rewrite.iter().map(|path| in_repository(Action::new(UNVERIFIED, path, NOT_REWRITTEN).because(reason))));
            continue;
        }
        actions.extend(repair_repository(context, &folder, PutBack::HooksStillThere)?.into_iter().map(in_repository));
    }
    Ok(actions)
}
