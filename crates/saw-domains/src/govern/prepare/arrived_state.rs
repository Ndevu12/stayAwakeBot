//! Records a checked update a command left in progress in the holding folder for `saw govern
//! apply`, and words what such an update leaves to finish.

use std::fs;
use std::path::Path;

use saw_git::governed::holding::{STATE, STATE_BEING_WRITTEN};
use saw_git::governed::in_progress::{Arrived, CANNOT_CARRY, CANNOT_CARRY_IN_PROGRESS, CHERRY_PICK, MERGE, REBASE, REVERT, STAGED, Stopped, finish_command};
use saw_utils::data_value::Value;
use saw_utils::json::value_writing::dumps;

use super::super::recorded_names::{folder_value, name_value};

const SCHEMA: i64 = 1;

/// What a check adds to the record of an update left in progress.
#[derive(Default)]
pub struct Checked<'a> {
    pub releasable: bool,
    pub verdict: Option<&'a str>,
    pub written: Vec<(Vec<u8>, String)>,
    pub asks: bool,
}

fn text(value: &str) -> Value {
    Value::Text(value.to_string())
}

/// Write the record of a checked update left in progress, None when it could not be written.
pub fn write_arrived_state(into: &Path, arrived: &Arrived, state_id: &str, checked: &Checked<'_>) -> Option<()> {
    let pairs: Vec<(&str, Value)> = vec![
        ("schema", Value::Integer(SCHEMA)),
        ("state_id", text(state_id)),
        ("releasable", Value::Bool(checked.releasable)),
        ("root", folder_value(&arrived.root)),
        ("paths", Value::list(arrived.paths.iter().map(|path| name_value(path)).collect())),
        ("mode", text(&arrived.mode)),
        ("commit", text(&arrived.commit)),
        ("base", text(&arrived.base)),
        ("head", text(&arrived.head)),
        ("refs", Value::list(Vec::new())),
        ("stopped", arrived.stopped.as_ref().map_or(Value::Null, Stopped::record)),
        ("finished", Value::Bool(arrived.finished)),
        ("left_out", text(&arrived.left_out)),
        ("clean_mark", Value::Null),
        ("applied_mark", Value::Null),
        ("verdict", checked.verdict.map_or(Value::Null, text)),
        ("written", Value::map(checked.written.iter().map(|(path, digest)| (name_value(path), text(digest))).collect())),
        ("asks", Value::Bool(checked.asks)),
    ];
    let body = Value::map(pairs.into_iter().map(|(key, value)| (text(key), value)).collect());
    let written = dumps(&body)?;
    let temporary = into.join(STATE_BEING_WRITTEN);
    fs::write(&temporary, written).ok()?;
    fs::rename(&temporary, into.join(STATE)).ok()
}

/// Say why a stop stays out of the folder.
pub fn cannot_carry(stopped: Option<&Stopped>) -> &'static str {
    if stopped.is_none_or(|stopped| !stopped.conflicts().is_empty()) { CANNOT_CARRY } else { CANNOT_CARRY_IN_PROGRESS }
}

/// Say what the command leaves in progress and the git command that finishes it, worded for an
/// update in the folder or one not yet in it.
pub fn what_is_left(stopped: &Stopped, in_the_folder: bool) -> String {
    let finish = finish_command(&stopped.operation);
    let conflicts = stopped.conflicts();
    let (left, then) = if !conflicts.is_empty() {
        (format!("stops for conflicts in {}", listed(&conflicts)), format!("resolve them, then run `{finish}`"))
    } else if stopped.operation == STAGED {
        ("stages its changes without committing them".to_string(), format!("run `{finish}` to commit them"))
    } else {
        let named = match stopped.operation.as_str() {
            MERGE => "the merge",
            REBASE => "the rebase",
            CHERRY_PICK => "the cherry-pick",
            REVERT => "the revert",
            _ => "",
        };
        (format!("stops before committing {named}"), format!("run `{finish}` to finish it"))
    };
    if in_the_folder {
        return format!("The update is in the folder and {left}. {}.", capitalised(&then));
    }
    format!("The update {left}. Once it is in the folder, {then}.")
}

/// Write a sentence with its first letter capitalised.
pub fn capitalised(sentence: &str) -> String {
    let mut letters = sentence.chars();
    letters.next().map(|first| first.to_uppercase().chain(letters).collect()).unwrap_or_default()
}

/// Name up to three paths and count the rest.
fn listed(paths: &[String]) -> String {
    let shown = paths.iter().take(3).cloned().collect::<Vec<_>>().join(", ");
    if paths.len() <= 3 { shown } else { format!("{shown} and {} more", paths.len() - 3) }
}
