//! Carries a checked update that a command left in progress into the open folder, then records
//! what was let in and what is left to finish.

use std::path::Path;

use saw_git::governed::holding::{self, REPOSITORY};
use saw_git::governed::in_progress::{Arrived, CANNOT_CARRY, IN_PROGRESS, REBASE, Stopped, carry_in};
use saw_model::documents::govern::GovernField;
use saw_utils::data_value::Value;

use super::super::carried::remember;
use super::super::held::absolute;
use super::super::let_in_writes::{remember_accepted, remember_applied, remember_clean};
use super::super::prepare::{Answer, CLEAN, INCOMPLETE};
use super::super::prepare::arrived_state::what_is_left;
use super::{BROUGHT_IN, Governing, NOT_BROUGHT_IN, applied, is_set, not_brought_in, text};

/// Read the update a recorded check left in progress, None when a field is missing or not as written.
fn arrived_of(state: &Value) -> Option<Arrived> {
    let texts = |key: &str| -> Option<Vec<String>> { state.get(key)?.as_list()?.iter().map(|item| item.as_text().map(String::from)).collect() };
    let written = match state.get("written") {
        None | Some(Value::Null) => Vec::new(),
        Some(found) => found.as_map()?.iter().map(|(path, digest)| Some((path.as_text()?.to_string(), digest.as_text()?.to_string()))).collect::<Option<_>>()?,
    };
    let stopped = match state.get("stopped") {
        None | Some(Value::Null) => None,
        Some(record) => Some(Stopped::from_record(&record)?),
    };
    state.get("refs")?.as_list()?;
    Some(Arrived {
        root: text(state, "root")?.into(),
        paths: texts("paths")?.into_iter().map(String::into_bytes).collect(),
        mode: text(state, "mode")?,
        commit: text(state, "commit")?,
        base: text(state, "base")?,
        head: text(state, "head")?,
        written,
        stopped,
        finished: is_set(state.get("finished")),
        ..Arrived::default()
    })
}

/// Carry a checked update a command left in progress into the open folder, with the verdict the
/// user let in when they let in a held update.
pub(super) fn apply_in_progress(governing: &Governing<'_>, repo: &Path, into: &Path, state: &Value, accepted: Option<&str>) -> Answer {
    let Some(arrived) = arrived_of(state) else { return applied(false, "the checked update could not be read", NOT_BROUGHT_IN) };
    let paths: Vec<String> = arrived.paths.iter().map(|path| String::from_utf8_lossy(path).into_owned()).collect();
    governing.status.write_applying(repo, &arrived.base, &arrived.commit, &paths);
    let open = absolute(repo);
    let open = std::fs::canonicalize(&open).unwrap_or(open);
    holding::claim(into);
    let carried = if arrived.mode == IN_PROGRESS { carry_in(governing.git, governing.scratch, &open, &into.join(REPOSITORY), &arrived) } else { Err(CANNOT_CARRY.to_string()) };
    if let Err(reason) = carried {
        return not_brought_in(governing, repo, &reason);
    }
    let (records, stores) = (governing.records, governing.stores);
    let commit = text(state, "commit").unwrap_or_default();
    if let Some(stopped) = &arrived.stopped {
        return left_in_the_folder(governing, repo, state, &arrived, stopped, accepted);
    }
    if let Some(verdict) = accepted {
        remember_accepted(records, stores, repo, &commit, verdict);
        governing.status.write(repo, "applied", Some(verdict), &[format!("you let in an update saw found {verdict}")], None);
        return applied(true, "", BROUGHT_IN);
    }
    if let Some(mark) = text(state, "clean_mark").filter(|_| is_set(state.get("clean_mark"))) {
        remember_clean(records, stores, repo, &mark);
    }
    if let Some(mark) = text(state, "applied_mark").filter(|_| is_set(state.get("applied_mark"))) {
        remember_applied(records, stores, repo, &mark);
    }
    governing.status.write(repo, "applied", text(state, "verdict").as_deref(), &[], None);
    applied(true, "", BROUGHT_IN)
}

/// Answer an update now in the folder with an operation left in progress.
fn left_in_the_folder(governing: &Governing<'_>, repo: &Path, state: &Value, arrived: &Arrived, stopped: &Stopped, accepted: Option<&str>) -> Answer {
    let step = what_is_left(stopped, true);
    let mut reasons = vec![step.clone()];
    if stopped.operation == REBASE && !remember(governing.status, repo, &stopped.incoming, &stopped.picks) {
        reasons.push("the rebase brought in could not be recorded".into());
    }
    if let Some(verdict) = accepted {
        remember_accepted(governing.records, governing.stores, repo, &text(state, "commit").unwrap_or_default(), verdict);
        reasons.push(format!("you let in an update saw found {verdict}"));
    }
    governing.status.write(repo, "applied", text(state, "verdict").as_deref(), &reasons, None);
    let mut fields = vec![GovernField::Applied(true), GovernField::Outcome(BROUGHT_IN.into()), GovernField::NextSteps(vec![step])];
    let conflicts = stopped.conflicts();
    if !conflicts.is_empty() {
        fields.push(GovernField::Conflicts(conflicts));
    }
    (fields, if arrived.finished { CLEAN } else { INCOMPLETE })
}
