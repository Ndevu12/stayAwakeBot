//! Brings a repository saw's hooks have run in up to the full, current set, leaving what is not
//! saw's.

use std::path::Path;

use saw_git::hook_scripts::{render, verdict, HookVerdict, EVENTS};
use saw_platform::sandbox::write;

use super::outcome::{Action, CHAINED, IN_PLACE, LEFT, NOT_PUT_IN_PLACE, OUT_OF_DATE, PUT_BACK, REPOSITORYS_OWN, RESTORED, UNVERIFIED, UPDATED, YOURS_RUNS_AFTER};
use super::set_aside::set_aside;
use super::settle::{kept, write_verified, Stopped};
use super::Installing;
use saw_platform::files::presence::{anything_at, is_link};

/// Which of saw's hooks a repair of one hooks folder puts back.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PutBack {
    /// Every hook, one that is gone written again, naming what is not saw's and the operator's own.
    EveryHook,
    /// Only the hooks of saw's still there that are changed or out of date.
    HooksStillThere,
}

/// Put back the hooks saw seeded into one hooks folder, leaving what is not saw's.
pub fn repair_repository(context: &Installing<'_>, hooks: &Path, put_back: PutBack) -> Result<Vec<Action>, Stopped> {
    let not_a_folder = anything_at(hooks) && !hooks.is_dir();
    if is_link(hooks) || hooks.parent().is_some_and(is_link) || not_a_folder || context.account.inside_what_saw_keeps(hooks) {
        return Ok(vec![Action::new(UNVERIFIED, hooks, NOT_PUT_IN_PLACE)]);
    }
    let every_hook = put_back == PutBack::EveryHook;
    if every_hook {
        write::make_folder(hooks, None).map_err(|_| Stopped::NotPutInPlace)?;
    } else if !hooks.is_dir() {
        return Ok(Vec::new());
    }
    let (saw, config) = (context.saw.as_str(), context.config.as_deref());
    let mut actions = Vec::new();
    for event in EVENTS {
        let dest = hooks.join(event);
        let wanted = || render(event, saw, config).unwrap_or_default();
        let state = verdict(&dest, saw, config);
        match state {
            HookVerdict::Pristine => actions.push(Action::new(IN_PLACE, &dest, "")),
            HookVerdict::Absent | HookVerdict::Foreign if !every_hook => continue,
            HookVerdict::Altered | HookVerdict::Stale | HookVerdict::Absent => {
                let absent = state == HookVerdict::Absent;
                if !absent && set_aside(&dest, context.account.environment).is_none() {
                    actions.push(Action::new(UNVERIFIED, &dest, NOT_PUT_IN_PLACE));
                } else if write_verified(&dest, &wanted(), hooks) {
                    let (outcome, kind) = if absent { (RESTORED, PUT_BACK) } else { kept(state) };
                    actions.push(Action::new(outcome, &dest, kind));
                } else {
                    actions.push(Action::new(UNVERIFIED, &dest, NOT_PUT_IN_PLACE));
                }
            }
            HookVerdict::Outdated => actions.push(if write_verified(&dest, &wanted(), hooks) {
                Action::new(UPDATED, &dest, OUT_OF_DATE)
            } else {
                Action::new(UNVERIFIED, &dest, NOT_PUT_IN_PLACE)
            }),
            HookVerdict::Foreign => actions.push(Action::new(LEFT, &dest, REPOSITORYS_OWN)),
        }
        let chained = hooks.join(format!("{event}.local"));
        if every_hook && chained.exists() {
            actions.push(Action::new(CHAINED, &chained, YOURS_RUNS_AFTER));
        }
    }
    Ok(actions)
}
