//! The report of `saw harden`: where the machine stands, then every line the operator can act on.

use std::collections::BTreeMap;

use saw_model::harden::{Asking, CONTROLS_INCOMPLETE, IN_PLACE, LIVE_CODE_LEFT, LiveCodeStop, PutInPlace};
use saw_model::host_denials::{DenialOutcome, DenialState, KitRemoval};
use saw_utils::encodings::surrogate_text::SurrogateText;
use saw_utils::safe_text::plain;

use super::agents_settled_lines;

/// The line printed where saw cannot place its controls.
pub const NOT_ON_THIS_SYSTEM: &str = "saw harden's controls are not available on this system.";

const ENDED_LIVE: &str = "Code was running here with no file behind it. It has been stopped.";
const STILL_LIVE: &str = "Code with no file behind it is still running on this machine.";
const GONE_LIVE: &str = "Code was running here with no file behind it. It is no longer running.";
const RUN_AGAIN: &str = "Run `saw harden` again to stop it.";
const UNIDENTIFIED_LEFT: &str = "Suspicious code was left running. Run `saw audit` to see it.";
const FROM_OUTSIDE: &str = "Run `saw harden` outside this container to stop it.";
const STILL_SPAWNING: &str = "It is starting again by itself. Run `saw audit` to find what starts it.";
const REFUSED_UNREAD: &str = "Running processes could not be examined, so this control was not applied.";
const CLAIM: &str = "saw harden's controls are in place on this machine.";
const NOT_EVERYWHERE: &str = "Some of saw harden's controls are not in place on this machine.";
const KIT_REMOVED: &str = "saw deleted a known worm's staging kit from this machine. Do NOT rotate any credential yet: run `saw audit` first.";
const KIT_LEFT: &str = "A known worm's staging kit could not be fully removed. Run `saw audit` before anything else, and do NOT rotate any credential yet.";
const MOVED_ASIDE: &str = "Something was where a control goes, so saw moved it aside, beside where it was, and placed the control. `saw harden --take-back` puts it back, unless it is a known worm's staging kit.";
const MOVED_ASIDE_LEFT: &str = "Something saw moved aside could not be put back after its control could not be placed; it is still beside where it was. Run `saw audit`.";
const LEFT_OPEN_NOTE: &str = "Something is here that should not be. Run `saw audit`.";
const DEAD_SAW_NOTE: &str = "saw's git hooks call a saw that is gone or cannot run, so clones are not scanned. Run `saw hook repair`.";
const ALTERED_HOOKS_NOTE: &str = "Something where saw's git hooks run is not what saw installed. Run `saw hook repair`.";
const HOOKS_ON: &str = "New clones and pulls on this machine will be scanned.";
const HOOKS_REPAIRED: &str = "A hook on this machine had been changed. It has been put back.";
const HOOKS_OFF: &str = "New clones are not scanned on this machine. Run `saw hook install`.";
const WATCH_ON: &str = "`saw watch` is now in place: it ends code saw has identified, from now on and after every login.";
const WATCH_REPAIRED: &str = "`saw watch` had been changed on this machine. It has been put back.";
const WATCH_OFF: &str = "`saw watch` could not be put in place. Run `saw watch`.";
const EDITORS_FIXED: &str = "An editor here could run code without asking you. That is now off.";
const EDITORS_STUCK: &str = "An editor on this machine still opens folders that can run code. Run `saw audit`.";

/// Write the refusal to place controls when running processes could not be examined, with what
/// stopped the check when it stopped.
pub fn live_check_refused(stopped_on: Option<&str>) -> String {
    match stopped_on {
        None => REFUSED_UNREAD.into(),
        Some(reason) => format!("{REFUSED_UNREAD} The check stopped on: {}", plain(&SurrogateText::from(reason), 200)),
    }
}

/// Tell whether every location that could be protected is.
fn every_reachable_one(outcomes: &[DenialOutcome]) -> bool {
    let reachable: Vec<_> = outcomes.iter().filter(|outcome| !matches!(outcome.state, DenialState::NotHereYet | DenialState::InALiveInstall)).collect();
    !reachable.is_empty() && reachable.iter().all(|outcome| outcome.state.is_held())
}

fn headline(outcomes: &[DenialOutcome], unresolved: bool, others_settled: bool, sudo_saw: &str) -> String {
    if unresolved {
        return STILL_LIVE.into();
    }
    if !others_settled || !every_reachable_one(outcomes) {
        return NOT_EVERYWHERE.into();
    }
    if outcomes.iter().any(|outcome| outcome.state == DenialState::EnforcingAsYou) {
        return format!("saw harden's controls are in place on this machine, but your account can undo them. Run `{sudo_saw} harden` so only an administrator can.");
    }
    CLAIM.into()
}

/// The lines an operator can act on from the denials, and only those, with no path printed.
fn what_to_do(outcomes: &[DenialOutcome], sudo_saw: &str) -> Vec<String> {
    let left_aside = |outcome: &DenialOutcome| outcome.moved_aside && !outcome.state.is_held();
    let kit_left = |outcome: &DenialOutcome| outcome.kit == Some(KitRemoval::Left);
    let mut counted: BTreeMap<DenialState, usize> = BTreeMap::new();
    for outcome in outcomes.iter().filter(|outcome| !left_aside(outcome) && !kit_left(outcome)) {
        *counted.entry(outcome.state).or_default() += 1;
    }
    let count = |state| counted.get(&state).copied().unwrap_or_default();
    let mut out = Vec::new();
    if outcomes.iter().any(|outcome| outcome.kit == Some(KitRemoval::Removed)) {
        out.push(KIT_REMOVED.into());
    }
    if outcomes.iter().any(kit_left) {
        out.push(KIT_LEFT.into());
    }
    if outcomes.iter().any(|outcome| outcome.moved_aside && outcome.state.is_held()) {
        out.push(MOVED_ASIDE.into());
    }
    if outcomes.iter().any(left_aside) {
        out.push(MOVED_ASIDE_LEFT.into());
    }
    if count(DenialState::NeedsRoot) > 0 {
        out.push(format!("Run `{sudo_saw} harden` to place the rest."));
    }
    if count(DenialState::LeftOpenOverContent) > 0 {
        out.push(LEFT_OPEN_NOTE.into());
    }
    let stuck_states = [DenialState::Occupied, DenialState::HeldByAnotherAccount, DenialState::NotWhereItWasNamed, DenialState::Unknown];
    let mut stuck: Vec<(&str, usize)> = Vec::new();
    for outcome in outcomes.iter().filter(|outcome| !left_aside(outcome) && !kit_left(outcome) && stuck_states.contains(&outcome.state)) {
        match stuck.iter_mut().find(|(detail, _)| *detail == outcome.detail) {
            Some((_, seen)) => *seen += 1,
            None => stuck.push((&outcome.detail, 1)),
        }
    }
    for (detail, seen) in stuck {
        out.push(if seen == 1 { format!("A control could not be placed: {detail}.") } else { format!("{seen} controls could not be placed: {detail}.") });
    }
    out
}

/// The lines saying what stopping the live code did.
fn stop_lines(stop: &LiveCodeStop, unresolved: bool, sudo_saw: &str) -> Vec<String> {
    let ending = match stop {
        LiveCodeStop::NoneFound => return Vec::new(),
        LiveCodeStop::Failed(_) => return vec![RUN_AGAIN.into(), String::new()],
        LiveCodeStop::Ended(ending) => ending,
    };
    let mut lines = Vec::new();
    if !unresolved {
        lines.push((if ending.matched { ENDED_LIVE } else { GONE_LIVE }).to_string());
    }
    if ending.survived || ending.frozen_left {
        lines.push(RUN_AGAIN.into());
    }
    if ending.refused && !ending.cannot_reach_the_machines_root {
        lines.push(match ending.asking {
            Asking::NotAnAdministrator => format!("An administrator can stop it with `{sudo_saw} harden`."),
            Asking::NotAvailable => "An administrator can stop it by running `saw harden` as root.".into(),
            Asking::Other => format!("Run `{sudo_saw} harden` to stop it."),
        });
    }
    if ending.left_unidentified {
        lines.push(UNIDENTIFIED_LEFT.into());
    }
    if ending.cannot_reach_the_machines_root && (ending.refused || ending.left_unidentified) {
        lines.push(FROM_OUTSIDE.into());
    }
    if !ending.quiet {
        lines.push(STILL_SPAWNING.into());
    }
    lines.push(String::new());
    lines
}

/// Write the report of `saw harden` and its exit status from what each step found.
pub fn put_in_place_report(run: &PutInPlace, sudo_saw: &str) -> (u8, String) {
    let unresolved = match &run.stop {
        LiveCodeStop::NoneFound => false,
        LiveCodeStop::Failed(_) => true,
        LiveCodeStop::Ended(ending) => !ending.finished,
    };
    let hooks_ok = run.hooks.as_ref().is_some_and(|hooks| hooks.settled);
    let editors_ok = run.editors.as_ref().is_some_and(|editors| editors.settled());
    let agents_ok = run.agents.as_ref().is_some_and(|agents| agents.settled());
    let mut lines = vec![headline(&run.outcomes, unresolved, hooks_ok && editors_ok && agents_ok, sudo_saw), String::new()];
    lines.extend(stop_lines(&run.stop, unresolved, sudo_saw));
    lines.extend(what_to_do(&run.outcomes, sudo_saw));
    match &run.hooks {
        Some(hooks) if hooks.settled && hooks.repaired => lines.push(HOOKS_REPAIRED.into()),
        Some(hooks) if hooks.settled && hooks.changed => lines.push(HOOKS_ON.into()),
        Some(hooks) if hooks.may_not_run.as_deref().is_some_and(|line| !line.is_empty()) => lines.push(hooks.may_not_run.clone().unwrap_or_default()),
        Some(hooks) if hooks.settled => {}
        _ => lines.push(HOOKS_OFF.into()),
    }
    match &run.watch {
        Some(watch) if watch.settled && watch.replaced => lines.push(WATCH_REPAIRED.into()),
        Some(watch) if watch.settled && watch.changed => lines.push(WATCH_ON.into()),
        Some(watch) if !watch.settled && watch.problem && run.watch_supported => lines.push(WATCH_OFF.into()),
        _ => {}
    }
    if run.editors.as_ref().is_some_and(|editors| editors.changed()) {
        lines.push(EDITORS_FIXED.into());
    }
    if !editors_ok {
        lines.push(EDITORS_STUCK.into());
    }
    lines.extend(agents_settled_lines(run.agents.as_ref()).into_iter().map(String::from));
    if run.hooks_altered {
        lines.extend([String::new(), ALTERED_HOOKS_NOTE.into()]);
    }
    if !run.hooks_run_saw {
        lines.extend([String::new(), DEAD_SAW_NOTE.into()]);
    }
    let body = lines.join("\n").trim_end().to_string();
    let status = if unresolved {
        LIVE_CODE_LEFT
    } else if !every_reachable_one(&run.outcomes) || !hooks_ok || !editors_ok || !agents_ok {
        CONTROLS_INCOMPLETE
    } else {
        IN_PLACE
    };
    (status, body)
}
