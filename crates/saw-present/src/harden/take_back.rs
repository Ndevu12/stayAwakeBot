//! The report of `saw harden --take-back`: whether every control came back, then what to do with
//! what is left.

use saw_model::harden::{TakenBack, WatchTakenBack};
use saw_model::host_denials::{DenialState, PutBack};

use super::{EDITORS_KEPT, agents_taken_back_line};

const TOOK_BACK: &str = "Every control saw harden placed has been taken back.";
const NOTHING_PLACED: &str = "No control saw harden places was found, so nothing was changed.";
const NOT_ALL_BACK: &str = "Not all of saw harden's controls could be taken back.";
const WATCH_LEFT: &str = "`saw watch` is still in place; it was not taken back. Run `saw watch stop`.";
const EDITORS_NOT_BACK: &str = "An editor setting saw changed could not be put back. Run `saw harden --take-back` again.";
const EDITORS_NOT_LOOKED_UP: &str = "The editor settings saw changed could not be looked up, so they were left as they are. Run `saw audit`.";
const SOMETHING_ELSE_THERE: &str = "A location saw guards holds something saw did not put there. `saw audit` checks what is in it.";
const LEFT_OPEN_NOTE: &str = "Something is here that should not be. Run `saw audit`.";
const COULD_NOT_TAKE_BACK: &str = "Some of it could not be taken back. Run `saw harden --take-back` again.";

const PUT_BACK_LINES: [(PutBack, &str); 4] = [
    (PutBack::PutBack, "What saw had moved aside so a control could be placed has been put back."),
    (PutBack::KeptAside, "What was where a control goes is a known worm's staging kit, so saw kept it aside. Run `saw audit` before anything else."),
    (PutBack::PathTaken, "Something saw had moved aside was not put back, because something else is now where it was. Run `saw audit`."),
    (PutBack::NotPutBack, "Something saw had moved aside could not be put back; it is still beside where it was. Run `saw audit`."),
];

/// The line for each state a location can be left in, in the order they are printed.
fn what_to_do_with(state: DenialState, sudo_saw: &str) -> Option<String> {
    Some(match state {
        DenialState::NeedsRoot => format!("Some of it needs an administrator. Run `{sudo_saw} harden --take-back` to take it back."),
        DenialState::HeldByAnotherAccount => {
            "Another account placed some of it, so it was left as it is. That account can take it back with `saw harden --take-back`.".into()
        }
        DenialState::LockedOverContent => "A location saw guards holds files saw did not put there, so it was left locked. Run `saw audit` before anything else.".into(),
        DenialState::NotWhereItWasNamed => "A location saw guards now leads somewhere else, so it was left as it is. Run `saw audit`.".into(),
        _ => return None,
    })
}

const TAKEN_BACK_OR_ABSENT: [DenialState; 3] = [DenialState::Removed, DenialState::NothingToRemove, DenialState::Occupied];

/// Write the report of `saw harden --take-back` and its exit status from what each step found.
pub fn take_back_report(back: &TakenBack, sudo_saw: &str) -> (u8, String) {
    let outcomes = &back.outcomes;
    let left_running = !matches!(back.watch, Some(WatchTakenBack::Removed | WatchTakenBack::NothingToRemove));
    let left_aside = outcomes.iter().any(|outcome| matches!(outcome.put_back, Some(PutBack::PathTaken | PutBack::NotPutBack)));
    let done = !outcomes.is_empty()
        && outcomes.iter().all(|outcome| TAKEN_BACK_OR_ABSENT.contains(&outcome.state))
        && !left_aside
        && !left_running
        && back.editors.as_ref().is_some_and(|editors| editors.done())
        && back.agents.as_ref().is_some_and(|agents| agents.done());
    let placed_nothing = done
        && back.watch == Some(WatchTakenBack::NothingToRemove)
        && outcomes.iter().all(|outcome| matches!(outcome.state, DenialState::NothingToRemove | DenialState::Occupied))
        && back.editors.as_ref().is_some_and(|editors| editors.restored.is_empty() && editors.kept.is_empty())
        && back.agents.as_ref().is_some_and(|agents| agents.restored.is_empty());
    let headline = if !done { NOT_ALL_BACK } else if placed_nothing { NOTHING_PLACED } else { TOOK_BACK };
    let mut lines: Vec<String> = vec![headline.into(), String::new()];
    let mut add = |line: &str| lines.extend([line.to_string(), String::new()]);
    for (state, line) in PUT_BACK_LINES {
        if outcomes.iter().any(|outcome| outcome.put_back == Some(state)) {
            add(line);
        }
    }
    if left_running {
        add(WATCH_LEFT);
    }
    match &back.editors {
        None => add(EDITORS_NOT_LOOKED_UP),
        Some(editors) if editors.unreadable_record => add(EDITORS_NOT_LOOKED_UP),
        Some(editors) if !editors.failed.is_empty() => add(EDITORS_NOT_BACK),
        Some(editors) if !editors.kept.is_empty() => add(EDITORS_KEPT),
        Some(_) => {}
    }
    if let Some(line) = agents_taken_back_line(back.agents.as_ref()) {
        add(line);
    }
    if outcomes.iter().any(|outcome| outcome.state == DenialState::Occupied) {
        add(SOMETHING_ELSE_THERE);
    }
    if outcomes.iter().any(|outcome| outcome.state == DenialState::LeftOpenOverContent) {
        add(LEFT_OPEN_NOTE);
    }
    let left: Vec<DenialState> = outcomes
        .iter()
        .map(|outcome| outcome.state)
        .filter(|state| !TAKEN_BACK_OR_ABSENT.contains(state) && *state != DenialState::LeftOpenOverContent)
        .collect();
    let mut unexplained = false;
    for state in [DenialState::NeedsRoot, DenialState::HeldByAnotherAccount, DenialState::LockedOverContent, DenialState::NotWhereItWasNamed] {
        if left.contains(&state)
            && let Some(line) = what_to_do_with(state, sudo_saw)
        {
            add(&line);
        }
    }
    for state in &left {
        unexplained |= what_to_do_with(*state, sudo_saw).is_none();
    }
    if unexplained {
        add(COULD_NOT_TAKE_BACK);
    }
    (if done { 0 } else { 3 }, lines.join("\n").trim_end().to_string())
}
