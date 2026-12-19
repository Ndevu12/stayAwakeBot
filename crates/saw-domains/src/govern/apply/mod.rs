//! `saw govern apply`: makes the open folder match the update `saw govern prepare` checked, without
//! fetching again, or says why it did not.

mod governing;
mod held_update;
mod in_progress;
pub mod interrupted;
mod replayed;
pub mod written_state;

use std::path::Path;

use saw_git::governed::apply::LEFT_PART_WAY;
use saw_git::governed::holding::{self, BUSY, STATE};
use saw_model::documents::govern::GovernField;
use saw_platform::env::Environment;
use saw_utils::data_value::Value;
use saw_utils::json::reading::loads;

use super::prepare::{Answer, CLEAN, INCOMPLETE, in_words};
pub use governing::{Governing, with_governing};

pub const BROUGHT_IN: &str = "brought_in";
pub const NOT_BROUGHT_IN: &str = "not_brought_in";
pub const STATE_CHANGED: &str = "state_changed";
pub const HELD: &str = "held";
pub const FOLDER_MAY_HAVE_CHANGED: &str = "folder_may_have_changed";
pub const NOTHING_TO_APPLY: &str = "nothing_to_apply";
pub const HOLDING_UNUSABLE: &str = "holding_unusable";
const BUSY_OUTCOME: &str = "busy";
const NO_CHECKED_UPDATE: &str = "there is no checked update to apply";
const MOST_STATE_BYTES: u64 = 1 << 30;

/// The command line of one apply: the open folder, the holding folder, the accepted commit, the
/// typed confirmation and the id of the state the caller's prepare recorded.
pub struct ApplyRequest<'a> {
    pub repo: &'a str,
    pub into: &'a str,
    pub accept: Option<&'a str>,
    pub confirm: Option<&'a str>,
    pub expect: Option<&'a str>,
}

/// Make the open folder match the checked tree, or say why it did not.
pub fn apply(request: &ApplyRequest<'_>, environment: &Environment) -> Answer {
    with_governing(environment, |governing| apply_with(governing, request)).unwrap_or_else(|| applied(false, "the holding directory could not be used", HOLDING_UNUSABLE))
}

fn apply_with(governing: &Governing<'_>, request: &ApplyRequest<'_>) -> Answer {
    let into = Path::new(request.into);
    if let Some(refused) = holding::in_a_repository(governing.git, into).or_else(|| holding::holds_other_files(governing.git, into)) {
        return applied(false, refused, HOLDING_UNUSABLE);
    }
    let Some(state) = into.is_dir().then(|| read_state(into)).flatten() else { return applied(false, NO_CHECKED_UPDATE, NOTHING_TO_APPLY) };
    if request.expect.is_some_and(|expect| text(&state, "state_id").as_deref() != Some(expect)) {
        return replaced();
    }
    let hold = match holding::hold(into) {
        Ok(hold) => hold,
        Err(why) if why == BUSY => return applied(false, BUSY, BUSY_OUTCOME),
        Err(why) => return applied(false, &format!("the holding directory could not be used: {}", in_words(&why)), HOLDING_UNUSABLE),
    };
    let answer = held_update::apply_held(governing, request);
    drop(hold);
    answer
}

/// Read the recorded check in a holding folder, None when there is none to read or it is not UTF-8.
fn read_state(into: &Path) -> Option<Value> {
    let raw = saw_git::attributes::regular_file(&into.join(STATE), MOST_STATE_BYTES)?;
    loads(std::str::from_utf8(&raw).ok()?).ok().filter(|state| state.as_map().is_some())
}

/// Read a text field of the recorded check.
fn text(state: &Value, key: &str) -> Option<String> {
    state.get(key)?.as_text().map(String::from)
}

/// Tell whether a recorded value counts as set: true, a non-zero number, or something not empty.
fn is_set(value: Option<Value>) -> bool {
    match value {
        None | Some(Value::Null) => false,
        Some(Value::Bool(set)) => set,
        Some(Value::Integer(number)) => number != 0,
        Some(Value::Float(number)) => number != 0.0,
        Some(Value::Text(words)) => !words.is_empty(),
        Some(other) => other.as_list().map_or_else(|| other.as_map().is_none_or(|map| map.iter().next().is_some()), |list| list.iter().next().is_some()),
    }
}

/// Build the answer of an apply: whether it was applied, the outcome and the reason when there is one.
pub fn applied(done: bool, sentence: &str, outcome: &str) -> Answer {
    let mut fields = vec![GovernField::Applied(done), GovernField::Outcome(outcome.into())];
    if !sentence.is_empty() {
        fields.push(GovernField::Reason(sentence.into()));
    }
    (fields, if done { CLEAN } else { INCOMPLETE })
}

/// Answer an apply whose released update another check replaced.
fn replaced() -> Answer {
    applied(false, "the checked update changed after it was released, so it was not applied", STATE_CHANGED)
}

/// Answer an apply that did not bring the update in: not brought in when the writer left the
/// folder unchanged, else that the folder may have changed and where it is.
fn not_brought_in(governing: &Governing<'_>, repo: &Path, reason: &str) -> Answer {
    if reason != LEFT_PART_WAY {
        governing.status.write(repo, "finished", None, &[reason.to_string()], None);
        return applied(false, reason, NOT_BROUGHT_IN);
    }
    let matches = interrupted::interrupted_apply(governing, repo).unwrap_or_else(|| "neither".into());
    governing.status.write(repo, "finished", None, &[reason.to_string()], None);
    let (mut fields, code) = applied(false, reason, FOLDER_MAY_HAVE_CHANGED);
    fields.push(GovernField::Matches(matches));
    (fields, code)
}
